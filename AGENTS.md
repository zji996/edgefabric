# EdgeFabric - Agent Contract

`edgefabric` 是自有边缘网络拓扑与数据平面工程仓，负责：

1. **反向边缘传输与原生去重数据面**（`cmd/edgefabric` + `pkg/edg2` + `pkg/webpstage` + `internal/{edge,lan,edgemux,edgeproto,hotreload,webpnative}`），替代 `Caddy + edge-dedup + FRP` 叠层链路。
2. **AnyTLS 服务端、多 Key Web 管理控制台及事务性运维套件**（`cmd/anytls-console` + `pkg/anytlsconsole` + `scripts/anytls/` + `scripts/anytls-console/`），统一收口服务端部署与管理资产。
3. **跨出口/内网边缘网络组件演进**（后续可扩展边缘加密缓存等数据面能力）。

## 职责边界

- **本仓（`edgefabric`）**：数据面 Go 代码、协议设计文档、混沌/仿真测试与服务端安装脚本。
- **`edge-gateway`（内网发布控制主机）**：生产期望状态库存、Caddy/DNS 编排与发布控制面。不得在本仓硬编码生产公网 IP、私密域名、token、私钥或雨云 API key。
- **`anytls-go`**：历史与上游 AnyTLS 协议核心仓；`edgefabric` 接管新边缘传输引擎与后续服务端安装脚本演进。

## 目录布局

- `cmd/edgefabric/`: 主 CLI 入口（`edge` / `lan` / `version`）与 `godebug*.go` TLS 指纹锁定。
- `cmd/anytls-console/`: 多 Key AnyTLS v1/v2 服务端与内嵌 Web 控制台入口。
- `pkg/`: 可复用核心包（`edg2`、`webpstage`、`anytlsconsole`）。
- `internal/`: 核心引擎内部包（`edge`、`lan`、`edgemux`、`edgeproto`、`hotreload`、`webpnative`）。
- `docs/design/`: 架构与协议设计文档（基准：[edgelink-v2.md](docs/design/edgelink-v2.md)、[anytls-console.md](docs/design/anytls-console.md)）。
- `scripts/anytls/` & `scripts/anytls-console/`: AnyTLS 服务端与控制台的事务性安装器及隔离测试套件。

## 构建与验证

- 标准验证：`go vet ./... && go test -race -count=1 ./...`
- 发行构建优先使用 `GOTOOLCHAIN=go1.27.2`（最低 Go 1.26+），保持 `godebug*.go` 锁定原生 TLS 默认值（禁 SHA-1、启用后量子混合密钥交换）。
- 安装脚本隔离测试：`bash scripts/anytls/test-installation.sh`
- 协议与热更新开发红线：
  - 严禁引入 UDP/QUIC 隧道传输与翻墙 `paddingScheme`；
  - 严禁在 `internal/edgemux` 中引入会阻塞 `recvLoop` 的无流控通道；
  - 严禁在生产 Shadow 模式把真实写请求双发至真实源站。

## 提交规范

- 完成清晰独立的子任务并验证通过后即可提交，不混入无关改动。
- 始终在提交前核对文档与脚本无私密主机 IP 或凭据泄露。
