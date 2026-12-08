# EdgeLink：替代 FRP 的反向边缘传输与原生去重协议设计（v2）

状态：已完成架构评审、Wave 1–4 终态流式去重（`EDG2_STREAM`）、零明文泄漏护栏、多出口标签隔离、`SIGUSR2 + sd_notify` 无缝升级、静态反向 L4 TCP 隧道（`tcp_listeners`/`tcp_routes`）补齐及全网四出口零 FRP 迁移，公共库已导出至 `pkg/{edg2,webpstage}`，归属独立工程仓 **`edgefabric`**（主程序 `cmd/edgefabric`，配套 `scripts/anytls/` 与 `scripts/anytls-console/`）。

## 1. 背景与现状痛点

当前公网出口到内网源站的反向链路采用 **Caddy + `edge-dedup` + FRP** 七跳叠层架构：

```text
公网客户端 ─HTTPS─▶ Caddy (出口) ─HTTP─▶ edge-dedup encode ─h2c─▶ frps (:frp_port)
                                                                     ║ FRP (yamux + snappy + TLS, TCP :7000)
内网源站 ◀─HTTP─ edge-dedup decode ◀─h2c─ frpc (内网) ◀═══════════════╝
```

这套“叠叠乐”架构存在五类结构性问题：

1. **云商识别与风控高危**：
   - `frps` 暴露知名默认端口（`:7000`）与固定 FRP/yamux 握手特征；
   - 国内云商同时存在**协议/端口特征检测**、**宿主机网卡级字节与包数（PPS）对称中转检测**，以及极严苛的 UDP/QUIC 封禁（实测 UDP/QUIC 半小时封停；大流量 1:1 对称中转即使走 HTTPS/WSS 也会触发封停）。
2. **多层协议栈打架与队头阻塞**：
   - `h2c` 叠在 FRP `yamux/tcpMux` 上再叠在单条 TCP 上，丢包时整条链路队头阻塞（实测上行打满时重传 11%、积压数 MB，拖垮同机所有服务）；
   - `EDG2` 已用流式 `zstd` 压到极限，部分代理又叠一层 `snappy`。
3. **连接语义与热更新错配**：
   - `frpc` 热重载不断开旧保活连接，曾导致去重帧错发给源站报 `400`；
   - `h2c` 对 WebSocket `Upgrade` 不友好（曾触发 `502`，被迫另走 HTTP/1.1 分支）；
   - 每个服务需要静态分配维护 `frp_port`/`encoder_port`/`decoder_port` 端口表，易漂移。
4. **升级清缓存引发瞬时对称流量尖峰与 Prompt Cache 击穿**：
   - 现有解码端或编码端重启会清空数 GiB 缓存/索引与 WebP 映射，冷启动数分钟内去重率从 70×–80× 跌回 1×（撞上对等流量红线），且同会话图片格式突变会击穿上游 LLM Prompt Cache。
5. **出口内存周转受慢推理拖累**：
   - 现有 HTTP 模式下，出口为应对 `409` 缺块重试必须把完整未压缩请求体保留至源站吐出首字节（推理模型常思考 30–60s），白占几十 MiB `inflight` 内存预算。

---

## 2. 设计目标与首版范围（MVP 边界）

### 目标

1. **去 FRP 化与合规抗识别**：彻底关闭 `:7000` 与一切 UDP 隧道端口；复用出口 `:443` 真实主业务域名与标准 **TLS 1.3 + RFC 9113 HTTP/2（`h2`）**；从协议与进程层硬禁止正向代理（非“梯子”）。
2. **增删映射零干扰**：动态热同步路由表 + 流级快照绑定，增删改映射不重启进程、不断连、不截断在途 SSE/WebSocket/大上传。
3. **原生融合 `EDG2` 去重 + `libwebp` 转码 + `EDG2_OK` 早确认**：消除中间 `h2c`/`frp` 跳数，1 RTT 释放出口原文内存；保持高去重不对称比且不击穿 Prompt Cache。
4. **三层无缝刷新（含双端热缓存/热索引交接）**：路由热刷、连接池平滑轮换、双端零停机升级且 **去重率不掉坡**。
5. **零侵入 Shadow → 双轨主备 → FRP 退场**：先通过现有 `encode` 的只读异步 UDS Tee Hook 做粘性会话 Shadow 校验，验证达标后再灰度接管。

### 首版明确裁剪（非目标 / 延后至 Phase 4 前按需评估）

- **不做通用正向代理 / 翻墙协议**：不实现客户端指定任意外网 `host:port` 的 SOCKS5/CONNECT 转发。
- **首版不做 `mode: tcp`（L4 任意 TCP 透传）**：现网核心压力 100% 来自 HTTP/HTTPS/SSE/WS；首版砍掉 L4 透传可收敛协议面并杜绝误配把 TLS-in-TLS 流量引上雨云高敏机（**演进注记**：后续已在 FRP 退场阶段按需补齐静态反向 L4 TCP 隧道 `tcp_listeners`/`tcp_routes`，并完成全网四出口零 FRP 迁移）。
- **首版不做“同域名跨多台内网机多活自动切换”**：允许**多台内网机按不同域名分片接入同一出口**（如节点 A 负责 `api2`，节点 B 负责 `lingualink`），但同一时刻每个 `Host` 仅绑定唯一 `node_id`（仅允许同机升级时同 `node_id` 新旧实例接力），避免跨机缓存不一致触发缺块风暴。
- **不承诺仅靠换协议绕过 1:1 大流量对称中转风控**：高吞吐不可去重业务仍须原生部署在公网机，或分流至家宽公网 IPv6 / 无对等风控出口（如 HK）。

---

## 3. 防“梯子”与防“中转”合规风控设计

针对国内云商（尤其是雨云）的两层检测与全部隐蔽盲区，做如下硬设计：

| 风控维度 | 风险来源 | EdgeLink 根治对策 |
|---|---|---|
| **1. 端口与协议指纹** | `:7000`、自定义二进制握手、翻墙 `paddingScheme` 特征、Go 1.24 降级 TLS 指纹 | 彻底关闭 `:7000`；外层 100% 走标准 **Caddy `:443` TLS 1.3 + `h2`**，**绝不引入 `anytls` 的 `paddingScheme`**；`cmd/edgefabric` 必须维护 `godebug*.go` 保持 Go 1.27+ 原生 TLS 指纹；绝不使用 HTTP `CONNECT`；未认证探测返回与主站一致的 `404`。 |
| **2. 冷门 SNI 暴露** | 单独为控制通道开冷门 `<control-host>`，呈现“单一源 IP 24h 独占大流量 SNI” | **直接复用高流量已备案主业务域名本身作为 Carrier 入口 SNI**，路径采用普通 API 风格（如 `/api/v1/_sync/carrier`），在 SNI 层混入正常公网访客群。 |
| **3. TLS-in-TLS 与反向约束** | 隧道内嵌套 TLS 握手；正向代理访问海量随机外网 IP | HTTP/API 由出口 Caddy 终结外部 TLS，隧道内为明文 HTTP 头 + `EDG2` 帧，**零 TLS-in-TLS**；出口仅与固定 1~2 个内网接入点通信，只路由内网显式注册的白名单目标，进程与防火墙硬禁止出站连接随机公网 IP。 |
| **4. 字节对称 + PPS 包数对称** | 1:1 字节比触发对等流量封停；**SSE 逐 token 小包导致进出网卡 1:1 PPS 镜像** | 上行靠 `EDG2` + `libwebp` 压至 30×–80×；下行 SSE **首包 0ms 立即 flush 保 TTFB**，后续响应流做 **`3ms` 或 `4 KiB` 微批合并（Micro-batch Coalescing）**，人眼无感但隧道 PPS 降 5×–15×，彻底打碎逐包时序关联。 |
| **5. 建连突刺与周期心跳脉冲** | 8 条相同 JA4 连接 1ms 内同时建连；Go H2 默认 `15.000s` 精准周期 PING 脉冲 | 强制**错峰拨号**（每条 Carrier 间隔随机 `250ms–1.5s`，重连指数退避 + Full Jitter）；TTL 随机抖动 `15–45m` 平滑轮换；底层 H2 Ping 放宽至 `60s` 无读活动兜底，应用层 `PING` 采用 **`18s–45s` 随机抖动 + `0–64B` 随机长度负载**。 |
| **6. 内核层防 UDP 泄露** | 第三方库或误配发出 QUIC/UDP 包触发半小时封停 | 协议代码与配置 schema 硬禁止 UDP；雨云出口机宿主机 `nftables/iptables` 直接 **`DROP` 除 DNS `:53` 以外的全部入站/出站 UDP 包**。 |

---

## 4. 总体架构与传输协议（已裁决定稿）

### 4.1 拓扑与代码拆分形态

在独立工程仓 `edgefabric` 中**维护主命令 `cmd/edgefabric`**（含 `edge`、`lan`、`version` 子命令；历史最初抽离自 `anytls-go`，不污染面向 1 GiB ARM64 路由器的 `cmd/dedup`）；将可复用模块导出至 `pkg/`、核心引擎收敛在 `internal/`，实现零代码复制与统一 `-race` 测试：

- `pkg/edg2`：历史抽离自 `cmd/dedup` 的 `cdc.go`、`lru.go`、`frame.go`、`zstd.go`（纯算法与缓存，零 HTTP/传输耦合，已导出为公共基础库）；
- `pkg/webpstage`：流式内联 `libwebp` 调度与像素预算公共库（复用 `internal/webpnative`）；
- `internal/edgemux`：**全新实现**带严格 Per-Stream Credit 流控与独立双向半关闭的多路复用器（**严禁直接复用历史上游 `proxy/session`**，因 `proxy/session` 的阻塞 `recvCh(16)` 会单慢流死锁整条 Carrier，且收到 `cmdFIN` 直接删除 stream 无法承载长 SSE 半关闭）；
- `internal/hotreload`：多 UDS/TCP Listener FD 继承（强制 `SetUnlinkOnClose(false)`）与状态管道交接；
- `cmd/edgefabric/godebug*.go`：历史同步复制自 `cmd/dedup`，锁死 Go 1.27+ TLS 默认值。

```text
                             公网出口 (Edge VPS, 仅开放 :80/:443 TCP, 禁非53 UDP)
                      ┌──────────────────────────────────────────────────────────┐
 公网用户 ──HTTPS──▶  │ Caddy v2.11+ (:443, 主业务域名 TLS 1.3 + h2)             │
                      │   ├── 业务请求 ──UDS(front.sock)──▶ edgelink-edge        │
                      │   └── 内部路径 ──H2C/UDS(tunnel.sock)──▶ edgelink-edge   │
                      └────────────────────────────▲─────────────────────────────┘
                                                   │ N=4~8 条标准 TLS 1.3 + H2 Carrier 连接
                                                   │ (内网错峰拨号, 随机 TTL 轮换, 应用层抖动心跳)
                      ┌────────────────────────────┴─────────────────────────────┐
                      │ edgelink-lan (按域名分片多节点, e.g. lan-8-12 / lan-8-6) │
                      │   ├── 路由引擎 (SIGHUP 热加载, 每流快照绑定)             │
                      │   ├── pkg/edg2 解码器 + 4 GiB LRU (UDS 热交接)           │
                      │   └── Shadow Sink (校验 pre_encode_sha256 + 模拟 SSE)    │
                      └──────────────────┬───────────────────────┬───────────────┘
                                         ▼                       ▼
                                    源站 A (本机)           源站 B (局域网)
```

### 4.2 入口接入：Caddy `:443` 同口 UDS `h2c`（默认）+ 原生 TLS 备选

- **默认方案（选项 A）**：复用出口 Caddy `:443`，并**强制落实 4 项配置硬规范**：
  1. Caddy 隧道反代块强制声明 `transport http { versions h2c }`、`flush_interval -1`、`request_buffers 0`、`response_buffers 0`；
  2. `edgelink-edge` 隧道 Server 强制仅接受 H2C，Carrier Handler 首行调用 `http.NewResponseController(w).EnableFullDuplex()` 并立即写 `200 OK` + `Flush()`，Server 设 `ReadTimeout: 0, WriteTimeout: 0, ReadHeaderTimeout: 15s`，并在建连后 1s 内执行双向 `HELLO / HELLO_ACK` 往返自检（不通过直接拒连，防止半双工缓冲带病上线）；
  3. 双端 `HTTP2Config` 显式配置 `MaxReceiveBufferPerConnection: 32 << 20`、`MaxReceiveBufferPerStream: 16 << 20`（打破 Go 默认 1 MiB 窗口的 BDP 瓶颈）；
  4. Caddy `grace_period` 显式配置为 `10m`（覆盖最长 SSE 生成时长），确保常规 `caddy reload` 不会在 30s 后强杀活跃 Carrier。
- **预留备选**：首日不编写复杂 L4 SNI 分流器，仅在 `edgelink-edge` 预留 `-tunnel-tls-cert/-key` 直接监听开关，必要时可零代码改动切换。

### 4.3 反向流复用协议：`internal/edgemux`（模型 2 定稿）

选用 **多路 H2 Carrier + `internal/edgemux` 轻复用**（否决预挂起 H2 流池，避免半悬空态超时、突发等待 RTT 及同流重编帧难题）：

1. **9 字节固定帧头**：
   `type (1B) | flags (1B) | stream_id (4B) | payload_len (2B, 最大 32 KiB) | credit_hint (1B)`
   - 大载荷自动切分 `<= 32 KiB` 分片；
   - 写侧采用**两级优先级队列**：控制帧（`HELLO`/`PING`/`WINDOW_UPDATE`/`OPEN`/`EDG2_OK`/`EDG2_MISSING`/`ROUTE_SYNC`/`DRAIN`）严格优先于 `DATA` 帧，避免大上传饿死心跳与小控制包。
2. **严格 Per-Stream Credit 流控（`recvLoop` 永不阻塞）**：
   - 每流默认初始窗口 `512 KiB`（大上传路由可按需配置至 `2 MiB`）；
   - 发送方 `Stream.Write` 耗尽 `sendWindow` 时仅挂起当前业务 goroutine；
   - 接收方 `recvLoop` 收到超出 `recvWindow` 的字节时立即对该流回发 `RESET(FLOW_CONTROL_ERR)` 并丢弃，**绝不阻塞 `recvLoop`**；
   - 消费方读走 `>= 50%` 窗口时回发 `WINDOW_UPDATE`。
3. **读写独立半关闭（保障长 SSE）**：
   - 每个 `Stream` 维护 `localClosed` 与 `remoteClosed` 两个状态位；`FLAG_FIN` 仅关闭单侧发送方向，两侧均关闭或收到 `RESET` 后才从 `streams` map 移除。
4. **多 Carrier 调度**：
   - 出口按 **P2C（Power-of-Two-Choices：最少活跃流 + 最近 EWMA RTT）** 在 N 条健康 Carrier 间分配新流，天然打散单连接丢包与队头阻塞；某 Carrier 劣化时提前触发 L2 轮换。

---

## 5. 核心需求详细设计

### 5.1 认证与防重放

- 密钥文件 `0600` 注入（支持 `current` + `next` 双密钥重叠轮换，严禁密钥入 Git/命令行/日志）；
- Carrier 建连头携带 `X-Edge-Node`、`X-Edge-Ts`（±60s 容差）、`X-Edge-Nonce` 与 `HMAC-SHA256` 签名；
- **校验顺序硬要求**：**先执行常量时间 `hmac.Equal` 验签 + 时间戳校验，全部通过后才查/写有界 2 分钟 Nonce 表**，防止未认证随机 Nonce 洪水打爆内存；校验失败静默返回主站一致的 `404`。

### 5.2 增删映射不干扰在途服务（动态路由 + 流级快照）

1. 内网 `edgelink-lan` 维护声明式 `routes.yaml`（`host`, `upstream`, `dedup: edg2|zstd|off`, `images: webp|off`, `images_wait`, `max_body_mib`, `sse_coalesce_ms`）；
2. 修改后向 `edgelink-lan` 发 `SIGHUP`（或管理 Socket `POST /reload`）：原子解析校验（失败保留旧表）→ 通过控制流推送 `ROUTE_SYNC(node_id, gen, routes)` → 出口按 `node_id` 命名空间原子更新路由表；
3. **流级快照绑定**：每条请求在 `OPEN` 时绑定当时的 `upstream` 与策略快照；后续修改或删除映射仅影响新建请求，在途 SSE/WebSocket/大上传自然跑完零截断；
4. 配合通配符 DNS-01 证书（如 `*.ai.example.com`），同父域新增子站连 Caddy 也无需 reload。

### 5.3 原生 `EDG2` 去重 + 终态流式 `EDG2_STREAM` + `libwebp` + 零明文泄漏护栏

1. **按 `node_id` 隔离出口编码态**：
   - `edgefabric edge` 维护 `map[nodeID]*NodeEncoderState`（各自独立的 `known *lru`、`recipes *lru`、`imageStage`、`baseEpoch`、`instanceGen`），多内网节点互不干扰、互不清零；
   - 握手阶段按 `node_id` 独立强制对齐 `index_mib <= 0.90 * cache_mib`，并通过能力位 `CapEDG2Stream` 协商启用终态流式协议（旧端无此能力位时自动回落兼容路径）。
2. **终态流式 `EDG2_STREAM`（`O(1)` 内存与段级早确认）**：
   - **流式读管线**：`r.Body (http.MaxBytesReader)` → 可选流式 `zstd`/`gzip` 解压（`edg2.NewZstdStreamReader` / `NewGzipStreamReader`，实时校验 `max_body_mib` 防压缩炸弹）→ 可选流式 `webpstage.NewStreamReader`（受有界 spool 预算与 `WithBudgetHooks` 约束，首轮钉住 PNG/WebP 格式）→ `edg2.StreamChunker`（按 ~2 MiB FastCDC 边界切段）；
   - **固定 `O(1)` 单请求内存预算**：每条 `EDG2_STREAM` 请求仅占用固定份额（纯文本 `4.5 MiB` / WebP `5.5 MiB` / zstd 或 gzip `7.5 MiB`），与总 `Content-Length` 无关（200 MiB 巨包、未知长度 `Transfer-Encoding: chunked`、`Content-Encoding: zstd` 均保持 `O(1)` 堆内存）；
   - **分段帧协议与无明文重传**：每段写入 `SEG_DATA(seg_index, flags, orig_len, frame)`，LAN 端 `edg2SegDecoder` 解码重组后立即回发 `FrameEDG2OK(seg_index)`，并在解码后通过 `io.Pipe` 边解边推源站（`BodyCoding` 为 `zstd`/`gzip` 时同步流式还原压缩编码）；若遇缺块或中途清缓存，LAN 端回发 `FrameEDG2Missing(seg_index, ForceRaw=false)`，Edge 端剔除缺失指纹并用 `SEG_RETRY` 重发（第 1 轮 `EncodeSegment2`，第 2 轮 `EncodeLiteralSegment2` 纯字面量 zstd 帧，**严禁退回裸明文 `ForceRaw`**）；末尾由 `FlagSegFinal` 或 `SEG_EOF(total_orig)` 闭合，异常由 `SEG_ABORT(status, reason)` 精准中止并取消上游请求；
   - **早释放内存**：末段确认后立即释放 `InflightBudget` 份额，不为 30–60s 慢推理 SSE 响应占内存。
3. **零明文泄漏护栏矩阵（`strict_dedup` + `on_dedup_bypass`）**：
   - 在高敏对称流量出口（如 `strict_dedup: true`、`on_dedup_bypass: reject_503`），任何无法进入去重或压缩链路的请求绝不静默降级为裸明文透传，确保 `total_plain_bypass_bytes == 0`：

| 场景 / 异常输入 | 处置状态码 | 行为与 `/stats` 指标闭合 |
|---|---|---|
| 并发超 `inflight_mib` 且等待超时 | `503`（含 `Retry-After`） | 拒收不裸传；计入 `rejected_503_busy` 与 `rejected_503_by_reason["busy"]` |
| 超 `max_body_mib`（已知 `CL` / `chunked` / zstd 压缩炸弹） | `413` | 在读满/解压超限时立即中止并发送 `SEG_ABORT`；计入 `rejected_413_requests`、`rejected_413_bytes` |
| 损坏 `Content-Encoding: zstd` / `gzip` | `400` | 流式解压校验失败直接拒绝；计入 `rejected_400_corrupt_encoding` |
| 不支持的 `Content-Encoding`（如 `br`、叠加编码） | `503` | 严禁裸传；计入 `rejected_503_by_reason["ce_other"]` |
| 路由未开启 `allow_upgrade` 却带 `Upgrade:` 头 | `403` | 在进入 `max_body_mib`/EDG2 前硬拦截；计入 `rejected_503_by_reason["upgrade_disallowed"]` |
| `strict_dedup` 出口收到带请求体的 `dedup: off` 路由 | `503` | 超过 `max_plain_bypass_kib` 时拒收；计入 `rejected_503_by_reason["route_off_strict"]` |

4. **多出口标签隔离（`egress_tags` / `egresses`）**：
   - `lan` 端为每个出口配置 `tags`（如 `egress-rainyun: ["rainyun"]`、`egress-hk: ["hk"]`），路由按 `egress_tags` 或 `egresses` 声明允许落点的出口集合；
   - **控制面与数据面双重隔离**：`ROUTE_SYNC` 仅向标签匹配的出口同步对应路由，同时 `lan` 端数据面准入再次校验 `RouteMatchesEgress`；低去重域名（如 `audio.example.test` 绑定 `["hk"]`）打到非匹配出口 100% 返回 `404`；支持通过 `ReloadEgresses` 动态热更新出口标签并即时重同步。

### 5.4 三层无缝刷新与双端热缓存/热索引交接

| 层次 | 机制 | 核心防坑设计 |
|---|---|---|
| **L1：路由热刷新** | `SIGHUP` + `ROUTE_SYNC` | 0 断连、0 清缓存、在途流快照绑定 |
| **L2：连接池平滑轮换** | 达到随机 TTL（15–45m）或劣化时先建新 Carrier，对旧 Carrier 发 `DRAIN` | 停接新流、排空在途流后关闭，消除超长单连接特征 |
| **L3a：出口端 `SIGUSR2` + `sd_notify` 无缝升级** | `EDGELINK_INHERIT_FDS="front=3,tunnel=4"` 多 UDS 继承 + 匿名 `os.Pipe()` 移交编码态 + systemd `Type=notify`（`NotifyAccess=all`） | 1. 所有 `*net.UnixListener`（含 `FileListener` 恢复实例）强制 **`SetUnlinkOnClose(false)`**，防止旧进程退出删除 `.sock`；<br>2. `admin.sock` **不共享 FD**，新进程原子接管，旧进程 Drain 期间切至 `edge-admin.<pid>.sock`；<br>3. 通过匿名管道 `<100ms` 移交 `known`（~20–30 MiB）+ `recipes`（~8 MiB）+ `imageStage` 映射（<=128 MiB），**0 去重掉坡、0 Prompt Cache 击穿**；<br>4. **`sd_notify` 状态机闭环**：冷启动发送 `READY=1`；触发 `SIGUSR2` 升级先发 `RELOADING=1`，子进程继承 `NOTIFY_SOCKET` 并在热状态与监听就绪后经匿名管道回报父进程；升级失败由父进程补发 `READY=1` 恢复服务态，升级成功由父进程发送 `MAINPID=<child_pid>\nREADY=1` 并静默进入 Drain（不发 `STOPPING=1` 避免 systemd 误杀新主进程）；仅非升级常规 `SIGTERM`/Drain 发送 `STOPPING=1`，支持 Gen1 → Gen2 → Gen3 连续多代平滑接力。 |
| **L3b：内网端 Make-Before-Break + UDS 缓存直传** | 双实例平滑接力 + **本地 Unix Socket 流式直传 4 GiB LRU**（否决 `tmpfs` 快照） | 1. 16 GiB 机器若用 `tmpfs` 快照叠加双实例会冲至 14.5+ GiB 触发 OOM；改为 UDS 直传（校验同 UID `SO_PEERCRED`），因 `lruEntry.value` 不可变，旧进程 `<5ms` 锁内拷指针切片、锁外 `0.7–1.2s` 流式直传，**零落盘、零额外 RAM**；<br>2. 引入 `(base_epoch, instance_gen)` 二元组：交接成功保持 `base_epoch` 不变、递增 `instance_gen`，出口不重置 `known`；<br>3. **关键减峰**：已在途 SSE 响应完全不再访问 `d.cache`，旧进程完成交接并进入 `DRAIN` 后**立即 `cache.reset(); recipes.reset(); debug.FreeOSMemory()`**，把双倍内存峰值窗口压至 **~1.5 秒**。 |

---

## 6. 零侵入 Shadow 模式、1 天试用机实验与五阶段演进

### 6.1 生产 Shadow 模式：只读异步 UDS Tee + 粘性会话采样

**严禁在 Phase 2 将 `edgelink-edge` 串入生产主干道前端**。正确做法：

1. **在现有 `cmd/dedup encode` 加 ~60 行只读异步 UDS Tee Hook**：
   - 复用 `encoder.ServeHTTP` 已读入内存的 `raw` 请求体切片，非阻塞投递至有界 `shadowBudget`（上限 64 MiB），后台经 `/run/edgelink/shadow.sock` 发给独立运行的 `edgelink-edge`；队列满或 UDS 未监听直接丢弃，**对主路径 0 阻塞、0 故障传染、随时 `stop` 零成本回滚**。
2. **一致性哈希粘性会话采样（严禁逐请求随机采样）**：
   - 按 `hash(Host + Authorization前段或会话标识) % 100 < sample_pct` 做粘性采样，确保哪怕只采 `2%`，被选中的 2% 对话从第 1 轮到第 50 轮完整连续走完 Shadow 链路，真实还原 70×–80× 去重率与 LRU 淘汰行为。
3. **无假告警校验 + 下行 SSE 模拟**：
   - 出口在 Shadow 元数据中附带送入 `encodeFrame2` 前的 `pre_encode_sha256`（避开 WebP 排程超时竞争带来的假 mismatch），内网 Shadow Sink 严格断言 `sha256(decoded) == pre_encode_sha256` 且**不转发给真实源站**；
   - 对带 `Accept: text/event-stream` 的采样请求，Shadow Sink 模拟持续 `15–30s` 慢速回传校验心跳（出口读完即弃），在 Phase 2 同步验透上下行全双工长流与 Caddy `reload` 表现。

### 6.2 五阶段安全演进门禁

| 阶段 | 环境 | 核心动作 | 过关硬指标 |
|---|---|---|---|
| **Phase 0：本地混沌仿真** | 本地 Docker / `netns` + `tc netem` + 真实 Caddy v2.11+ | 单元 + `-race` + 弱网（20Mbps/30ms/2%丢包）压测：并发 30MB、长 SSE、WS、热增删路由、`caddy reload`、`SIGUSR2`、UDS 缓存交接、10 分钟 RSS 水位 | 100% 自动化通过，0 死锁、0 断流、0 OOM、0 竞态 |
| **Phase 1：HK 联调 + 1 天试用机验证** | 先空置 `egress-hk`，再**隔离账号+独立已备案测试域的雨云 1 天试用机** | 四段式 24 小时实网验收（见 6.3 节） | 真实网卡入出字节比 `>= 25:1`，PPS 不呈 1:1 镜像，0 断流/307/RST/告警 |
| **Phase 2：生产 Shadow 校验** | 生产出口（现有 `cmd/dedup encode` 挂只读 UDS Tee Hook） | 粘性会话采样 `2% → 25% → 100%` | 连续 72h `shadow_mismatch == 0`、`panic == 0`、去重率 ≥ 现有方案、RSS 平稳 |
| **Phase 3：双轨主备灰度** | 先低流出口，再生产主出口 | `edgelink-edge` 内建按路由 `-fallback-upstream`（读取 `r.Body` **之前** `O(1)` 判定健康与 `canary_pct`，不满足零拷贝直转现有 `edge-dedup -> frps`；Caddy `lb_policy first` 作进程崩溃第二保险） | 连续 14–30 天零 P0，P99 延迟、RSS 与稳定性全面优于 FRP |
| **Phase 4：FRP 退场** | 逐台单出口 `--egress` 执行 | 下线 `frps`/`frpc`、关闭 `:7000`、撤除独立 `edge-dedup` 单元 | `edgectl verify` 全绿，保留回滚快照与演练记录 |

### 6.3 雨云 1 天（24 小时）试用机四段式实验编排

**隔离铁律**：使用独立测试账号 + **专用已备案测试域名（严禁绑定生产主域名证书/SNI）**，实验前宿主机防火墙先 `DROP` 一切非 `:53` UDP 包，且只跑合规去重业务回放、不跑 1:1 裸中转。

- **0h–2h（控制面与无缝刷新破坏测）**：持续跑 10 分钟长 SSE 的同时，每分钟轮番触发 `caddy reload`、`edgelink-edge` `SIGUSR2`、`edgelink-lan` UDS 缓存交接、`SIGHUP` 增删映射；外部 `nmap`/无签名 `curl` 扫 `:443` 验伪装；门槛：**0 断流、0 个 502/307/RST**。
- **2h–16h（14h 多轮 LLM 合成回放——核对宿主机内核网卡总账）**：回放增长上下文 + PNG 截图 + 30s SSE 响应，**必须采集 `/sys/class/net/<iface>/statistics/{rx_bytes,tx_bytes,rx_packets,tx_packets}`**（含 TLS 头与 TCP ACK），验证真实网卡入出字节比 `>= 25:1` 且开启 3ms SSE 微批后进出 PPS 无 1:1 镜像。
- **16h–20h（单连接劣化逃生）**：对 6 条 Carrier 中的 2 条注入 `tc netem 10% 丢包 + 150ms 延迟`，验证 P2C 秒级绕行并提前 L2 轮换。
- **20h–24h（内存极限与冷启动保护）**：并发灌入 64 MiB 大包打满 `inflight-mib`，验证 RSS 钉在 `GOMEMLIMIT` 内并测试冷启动 1:1 流量告警/限流保护。

---

## 7. 稳定开发机制与历史踩坑硬映射

### 7.1 历史踩坑 → 硬约束映射

| 历史真实踩坑 | EdgeLink 硬防范 |
|---|---|
| 雨云 UDP/QUIC 半小时封停 | 代码禁 UDP + 宿主机防火墙 `DROP` 非 `:53` UDP |
| 雨云对等流量封停（字节 + PPS） | 原生 EDG2+WebP + 下行 SSE 3ms/4KiB 微批 + 网卡级 `asymmetry_ratio` 监控 |
| NAT 明文 Host / 未备案 SNI 拦 307 | 全程复用已备案主域名 `:443` TLS 1.3 |
| FRP 单 TCP 队头阻塞 | 4–8 条并行 H2 Carrier + P2C 调度 |
| `frpc` 热重载不断老连接串流 400 | 动态 `ROUTE_SYNC` + 流级快照 + `EDG2` 帧头与 `base_epoch` 校验 |
| `h2c` 遇 WebSocket 502 | `internal/edgemux` 原生支持 Upgrade 双向全双工流 |
| Go GC 2× 堆触发 OOM | 按 `node_id` 强制 `index_mib <= 0.90 * cache_mib` + `GOMEMLIMIT` + `EDG2_OK` 早释放 |
| 重启清缓存引发 1:1 流量尖峰与 Prompt Cache 击穿 | 出口管道移交索引/WebP 状态 + 内网 UDS 流式交接 LRU 并即时释放旧缓存 |
| 运维脚本缺省操作全量主机 / 单体过胖 | `edge-gateway` 拆 `ops/edgeops.py` 为可插拔 `transport` 模块，强制 `--egress <host>` |
| 证书续签单域偶发 SERVFAIL 中断整批 | `edgectl certs renew` 补充单域重试与继续续签其余域名再汇总报错 |
| 突发并发或 chunked/异常编码静默降级裸明文漏出 | `EDG2_STREAM` 固定 `O(1)` 预算 + `strict_dedup` 零明文护栏矩阵（`400`/`403`/`413`/`503` 精准拦截）+ `SEG_RETRY` 禁 `ForceRaw` + 自动化 200 MiB / 中途清缓存 / 三代 `SIGUSR2` 混沌门禁（`internal/edge/e2e_stream_guardrail_test.go`） |

### 7.2 推荐 Phase 0 实施拆解（供立项参考）

1. **包抽离与基础护栏**：在 `edgefabric`（历史自 `anytls-go` 抽离）沉淀公共库 `pkg/edg2`、`pkg/webpstage` 与内部包 `internal/hotreload`，保持全量 `-race` 与原生 WebP 测试全绿；
2. **`internal/edgemux` 实现与混沌单测**：9B 帧头、两级写队列、Per-Stream Credit 流控、双向半关闭、慢消费者不死锁测试；
3. **`cmd/edgefabric` 最小闭环（含 `godebug*.go`）**：Caddy UDS `h2c` 接入、HMAC+Nonce 认证、多 Carrier 错峰连接池、P2C 调度、动态 `ROUTE_SYNC`、`EDG2_OK` 早确认、SSE 微批；
4. **无缝升级与热交接**：出口多 UDS `SIGUSR2` + 匿名管道状态移交、内网 UDS 4 GiB 缓存直传 + 即时释放；
5. **Shadow Hook 与本地仿真套**：在 `cmd/dedup encode` 补 ~60 行只读 UDS Tee Hook（粘性采样 + `pre_encode_sha256`），配齐 Docker + 真实 Caddy + `tc netem` 一键混沌验收脚本。
