# EdgeFabric Local Docker + `tc netem` Chaos Lab

本目录提供一键可运行的本地多容器弱网混沌实验台，用于在不依赖公网真实服务器的情况下端到端验收 `Caddy v2.11+` + `edgefabric edge`（双出口）+ `edgefabric lan` 的数据面稳定性与热操作零断流能力。

## 拓扑

在独立 Docker bridge 网络中拉起 5 个容器：

- `edge-a` / `edge-b`：各自运行真实 `Caddy v2.11+`（`protocols h1 h2`、`grace_period 10m`、`versions h2c`、`flush_interval -1`、`request_buffers 0`、`response_buffers 0`）+ `edgefabric edge`
- `lan`：运行 `edgefabric lan`，同时连接 `edge-a` 与 `edge-b`（共享本地 EDG2 DecoderState），并注入 `tc netem rate 20mbit delay 30ms loss 2%`（若内核/权限支持 `NET_ADMIN`）
- `upstream`：模拟源站（JSON SHA-256 校验、长 SSE、WebSocket 101 回显）
- `load`：持续回放多轮 LLM JSON + PNG 截图、WebSocket 101、并发大上传与贯穿全过程的长 SSE

## 运行方式

```bash
# 快速验收（约 25-40 秒）
bash scripts/chaos/run-chaos.sh --quick

# 完整 10 分钟弱网稳定性压测
bash scripts/chaos/run-chaos.sh --full
```

退出码 `0` 表示全部指标通过（多轮 SHA-256 100% 一致、WebSocket 101 通过、并发大上传无损坏、`caddy reload` / `SIGHUP` / `SIGUSR2` / `edge-a SIGKILL` 期间 `edge-b` 长 SSE 0 断流且故障切换 100% 成功），脚本退出时自动清理全部临时容器与网络。

## Phase 1 云上 1 天试用机衔接 Checklist

在雨云额外账号 1 天试用机（双公网出口）进行真实公网验证前，按以下清单逐项核对：

1. **前置准备**：
   - 使用 `configs/Caddyfile.example` 部署 Caddy v2.11+，确认 `protocols h1 h2` 生效且 UDP `:443` 未监听（`ss -ulnp | grep 443` 为空）。
   - 使用 `openssl rand -hex 32` 生成独立 HMAC 密钥写入 `keys.yaml`，严格执行 `chmod 0600 keys.yaml`。
   - 严禁将真实公网 IP、私密域名或密钥写入仓库。
2. **安全基线核对**：
   - 公网未签名 `POST https://<egress-a>/api/v1/_sync/carrier` 必须返回静默 `404`。
   - `GET https://<egress-a>/readyz?host=api.example.com` 在 LAN 在线时返回 `200`，LAN 下线后返回 `503`。
3. **公网弱网与热操作验收**：
   - 启动长 SSE 流，依次在公网出口执行 `caddy reload`、`kill -HUP <lan_pid>`、`kill -USR2 <edge_pid>` 与单出口停机故障切换，确认 0 断流、0 502。
   - 观察 `/stats` 中 `dedup_ratio`、`edg2_missing` 与进程 RSS 峰值是否符合 `mem_limit_mib` 预算。
4. **Shadow 灰度隔离红线**：
   - 若开启 Shadow 影子验证，严禁将真实写请求双发至真实生产源站，仅允许发往只读 Shadow Sink。
