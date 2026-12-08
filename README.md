<p align="center">
  <img src="docs/assets/edgefabric-banner.webp" alt="EdgeFabric — Zero-FRP Reverse Edge Transport & Streaming Deduplication" width="1983" height="793">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-0EA5E9?style=flat-square" alt="Apache-2.0 License"></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+">
  <img src="https://img.shields.io/badge/Transport-TLS%201.3%20%C2%B7%20HTTP%2F2-22D3EE?style=flat-square" alt="TLS 1.3 HTTP/2">
  <img src="https://img.shields.io/badge/AnyTLS-v1%2Fv2%20Server%20%26%20Console-38BDF8?style=flat-square" alt="AnyTLS Server and Console">
</p>

# EdgeFabric

**EdgeFabric** 是一个面向自托管源站的**零 FRP 反向边缘传输、原生流式去重数据平面与 AnyTLS 服务端管理**工程仓，整合标准 `:443` TLS 1.3 + 多路 HTTP/2 Carrier、`O(1)` 内存流式 `EDG2_STREAM` 内容分块去重、流式 `libwebp` 内联转码、静态反向 L4 TCP 隧道、纯 Go `systemd Type=notify` 三层零停机热升级与多出口 Active-Active 双活，同时统一收口 **AnyTLS v1/v2 多密钥服务端、单二进制内嵌 Web 管理控制台与事务性运维脚本套件**。

---

## 架构总览

```text
                           公网出口 Edge VPS (仅开放 :80/:443 TCP, 禁非 53 UDP)
                    ┌──────────────────────────────────────────────────────────┐
公网客户端 ──HTTPS──▶│ Caddy v2.11+ (:443, 标准 TLS 1.3 + h2)                   │
                    │   ├── 业务请求 ──UDS(front.sock)───▶ edgefabric edge     │
                    │   └── 隧道路径 ──H2C/UDS(tunnel)───▶ edgefabric edge     │
                    └──────────────────────────▲───────────────────────────────┘
                                               │ 多条错峰拨号 TLS 1.3 + H2 Carrier
                                               │ (HMAC-SHA256 鉴权 + 随机抖动心跳)
                    ┌──────────────────────────┴───────────────────────────────┐
                    │ edgefabric lan (支持多出口 Active-Active 并发 Carrier 池) │
                    │   ├── 动态路由表 (SIGHUP 热重载, 流级快照绑定)             │
                    │   ├── pkg/edg2 共享块缓存 + webpnative 转码               │
                    │   └── L3b SO_PEERCRED 零落盘热缓存交接                    │
                    └───────────────────┬──────────────────┬───────────────────┘
                                        ▼                  ▼
                                  内网源站 A          内网源站 B
```

---

## 核心特性与实测亮点

- **去 FRP 化与标准协议栈**：彻底关闭 `:7000` 及一切 UDP/QUIC 隧道端口；外层复用标准 Caddy `:443` TLS 1.3 + `h2`，未认证探测返回静默 `404`；同时支持静态反向 L4 TCP 隧道（`tcp_listeners` / `tcp_routes`）以替代 FRP `type = "tcp"` 透传（如自托管 Git SSH / HTTPS passthrough）。
- **终态 `O(1)` 流式 `EDG2_STREAM` + 流式 `libwebp` + 零明文绕过护栏**：按 `2 MiB` 分段边解压（`gzip`/`zstd`）、边 JSON 内联 PNG→WebP 转码、边 FastCDC 分块去重传输，彻底消除整包内存上限悬崖；`strict_dedup` 严禁大载荷明文绕过并按原因提供精细字节账本。
- **独立流控多路复用器（`internal/edgemux`）**：每流独立信用窗口与双向半关闭，控制帧严格优先于数据帧，`ErrCodeRefusedStream` + 跨 Carrier 无损容错切换杜绝轮换期 502。
- **纯 Go `systemd Type=notify` 三层零停机无缝刷新**：
  - **L1 路由与密钥热刷（`SIGHUP`）**：原子重载 `routes.yaml`（含 `tcp_routes`）、热增删 `egresses:` 列表与双密钥（`current` / `next`）平滑轮换；
  - **L2 连接池错峰轮换**：全抖动退避 + 随机 TTL 轮换 + 抗公网 bufferbloat 退化检测，消除建连突刺与周期脉冲；
  - **L3 双端热态交接**：Edge 侧 `SIGUSR2` FD 继承（含 TCP 监听 FD）+ 纯 Go `sd_notify`（`RELOADING=1` / `MONOTONIC_USEC=` / `MAINPID=` / `READY=1`），LAN 侧 Unix Socket `SO_PEERCRED` 零落盘热拉取块缓存。
- **AnyTLS v1/v2 服务端与内嵌 Web 控制台（`cmd/anytls-console` + `pkg/anytlsconsole`）**：多 Key 用户管理、0-RTT 去重能力协商（100% 向后兼容老 v1 客户端）、内置 `O(1)` 流式 `edg2_stream` HTTP 解码器、默认 `:9443` / `127.0.0.1:19443` 与老 `:8443` 零冲突共存。
- **AnyTLS 服务端事务性运维套件（`scripts/anytls/` & `scripts/anytls-console/`）**：一键引导安装、`--dry-run` 变更预览、`client-config`、`rotate-password` 零停机密码轮换与失败自动回滚、`:9443` 零冲突共存部署与全隔离回归测试。

---

## 目录结构

- [`cmd/edgefabric/`](cmd/edgefabric/)：主程序 CLI（`version` / `edge` / `lan` / `dial`）、`godebug*.go` TLS 指纹锁定与真实 Caddy v2.11+ / L4 TCP E2E 测试
- [`cmd/anytls-console/`](cmd/anytls-console/)：多 Key AnyTLS v1/v2 兼容服务端 + 单二进制内嵌 Web 管理控制台 + 内置 `edg2_stream` 解码器（默认 `:9443` / `127.0.0.1:19443` 与老 `:8443` 零冲突共存）
- [`pkg/`](pkg/)：可复用核心协议与服务端库（`edg2` 流式分块去重、`webpstage` 流式内联转码、`anytlsconsole` 多 Key 服务端与控制台引擎）
- [`internal/`](internal/)：边缘数据面与基础设施内部包（`edge`、`lan`、`edgemux`、`edgeproto`、`hotreload`、`webpnative`）
- [`docs/assets/`](docs/assets/)：EdgeFabric 品牌 Logo（`edgefabric-logo.png`）与 README 题图（`edgefabric-banner.webp`）
- [`configs/`](configs/)：脱敏生产样例配置（`Caddyfile.example`、`edge.example.yaml`、`lan.example.yaml`、`dial.example.yaml`、`routes.example.yaml`、`keys.example.yaml`）
- [`scripts/anytls/`](scripts/anytls/)：AnyTLS 服务端与 `anytls-dedup` 安装、运维与全隔离回归测试套件（详见 [scripts/anytls/README.md](scripts/anytls/README.md)）
- [`scripts/anytls-console/`](scripts/anytls-console/)：多 Key `anytls-console` 共存安装器、Caddy 反代片段生成与全隔离回归测试套件（详见 [scripts/anytls-console/README.md](scripts/anytls-console/README.md)）
- [`scripts/chaos/`](scripts/chaos/)：本地 Docker + `tc netem` 多容器弱网混沌实验台（详见 [scripts/chaos/README.md](scripts/chaos/README.md)）
- [`docs/design/`](docs/design/)：架构与协议设计文档（详见 [docs/design/edgelink-v2.md](docs/design/edgelink-v2.md)）

---

## 快速开始

### 1. 构建并运行 `edgefabric`

```bash
# 构建（推荐 Go 1.26+ / 1.27.2，最低 Go 1.25+）
CGO_ENABLED=0 go build -trimpath -o ./edgefabric ./cmd/edgefabric
./edgefabric version

# 启动公网出口端（配合 Caddy v2.11+，参考 configs/Caddyfile.example）
./edgefabric edge -config configs/edge.example.yaml
# 热操作：
#   kill -HUP  <edge_pid>   # 原子重载 HMAC KeyRing（双密钥平滑轮换）
#   kill -USR2 <edge_pid>   # L3a 零停机升级（继承 UDS/TCP FD + 匿名管道移交索引）

# 启动内网端（支持单出口或双出口 active-active）
./edgefabric lan -config configs/lan.example.yaml
# 热操作：
#   kill -HUP <lan_pid>     # 原子重载 routes.yaml 与 egresses 列表
#   ./edgefabric lan -config configs/lan.example.yaml -handoff-from /run/edgefabric/lan-handoff.sock

# 隐匿命名 TCP 拨号客户端（支持 SSH ProxyCommand stdio 透传与 -listen 本地转发，参考 configs/dial.example.yaml）
./edgefabric dial -config configs/dial.example.yaml -listen 127.0.0.1:2222
```

### 2. 部署与运维 AnyTLS 服务端（`scripts/anytls/`）

```bash
# 预览安装计划（零文件写入、零 systemctl 调用）
sudo bash scripts/anytls/install-anytls-server.sh install \
  --server-name your.domain.example --non-interactive --dry-run

# 一键安装并导出客户端配置（URI / Sing-box JSON / Clash YAML）
sudo bash scripts/anytls/install-anytls-server.sh install \
  --server-name your.domain.example --non-interactive
sudo bash scripts/anytls/install-anytls-server.sh client-config
```

更多用法（预编译二进制直装、`rotate-password`、`logs`、`doctor`、`SIGUSR2` 升级与回滚）请参见 [AnyTLS 服务端一键安装与运维指南](scripts/anytls/README.md)。

### 2b. 部署多 Key `anytls-console` 与内嵌 Web 控制台（默认 `:9443` 共存）

```bash
# 构建单二进制（内置 Web UI，零 Node/npm 依赖）
CGO_ENABLED=0 go build -trimpath -o ./anytls-console ./cmd/anytls-console

# 预览共存安装计划（默认数据面 :9443，控制台 127.0.0.1:19443，不触碰老 :8443）
sudo bash scripts/anytls-console/install-anytls-console.sh install \
  --server-name your.domain.example --non-interactive --dry-run

# 一键安装并导入老 :8443 密码
sudo bash scripts/anytls-console/install-anytls-console.sh install \
  --server-name your.domain.example --import-legacy --non-interactive
```

详细共存部署、SSH 隧道 / Caddy 反代与平滑迁移指南请参见 [AnyTLS Console 共存安装与运维指南](scripts/anytls-console/README.md)。

### 3. 本地 Docker 弱网混沌实验台与全仓验证

```bash
# 统一本地全量 CI 门禁（等价于 GitHub Actions 全套测试 + 安装脚本 + 脱敏护栏）
bash scripts/ci-local.sh
# 可选：安装本地 pre-push 钩子（推送前自动执行 --quick 校验）
bash scripts/ci-local.sh --install-hook

# 本地 5 容器 + tc netem 弱网混沌验收（~25-40s）
bash scripts/chaos/run-chaos.sh --quick
```

---

## 文档与工程规范

- [架构与协议设计（EdgeLink v2）](docs/design/edgelink-v2.md)
- [AnyTLS 服务端一键安装与运维指南](scripts/anytls/README.md)
- [AnyTLS Console 共存安装与运维指南](scripts/anytls-console/README.md)
- [安全策略与合规边界（SECURITY.md）](SECURITY.md)
- [贡献指南与开发护栏（CONTRIBUTING.md）](CONTRIBUTING.md)
- [第三方开源组件与许可声明（THIRD_PARTY_NOTICES.md）](THIRD_PARTY_NOTICES.md)
- [开源许可协议（Apache-2.0）](LICENSE)

## 开源许可

本仓库代码及脚本采用 [Apache License 2.0](LICENSE)（Copyright 2026 EdgeFabric Contributors），与内嵌的 `libwebp`（BSD-3-Clause）及 Go 模块依赖完全兼容；详细第三方归属与许可条款见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
