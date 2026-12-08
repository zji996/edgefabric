# AnyTLS Console：多 Key AnyTLS 兼容服务端与嵌入式 Web 管理控制台设计

状态：已完成核心实施与生产共存验证（含 AnyTLS v2 0-RTT 去重能力协商、内置流式 `edg2_stream` HTTP 解码器、嵌入式 Web UI 与共存安装器），归属 **`edgefabric`** 仓库独立二进制 **`cmd/anytls-console`** 与公共包 **`pkg/anytlsconsole`**。

---

## 1. 背景与设计目标

现有 `anytls-server`（部署于 `:8443`，配置位于 `/etc/anytls/`）采用**单密码静态文件**模式：

- 仅支持单个共享密码，无法为不同设备或使用者独立签发、统计与吊销凭据；
- 更换密码需要执行 CLI 轮换脚本，且会同时影响所有客户端；
- 缺乏按凭据维度的流量计量、到期/配额控制、活跃连接治理（立即踢线）及可审计的操作记录；
- 缺乏开箱即用的可视化管理与客户端配置（URI / Sing-box / Mihomo / 二维码）一键分发能力。

为解决上述问题，同时保证线上 `:8443` 存量业务**零风险、零中断**，设计全新的单二进制服务端与控制台 **`cmd/anytls-console`**，核心目标如下：

1. **全维度避开 `:8443` 共存与平滑切换**：数据面默认监听 `:9443`，Web 管理面默认仅绑定 `127.0.0.1:19443`；二进制、systemd 单元、系统用户、配置与状态目录全维度独立；支持一键导入老 `/etc/anytls/server.password` 为命名 Key（如 `legacy-default`），双轨验证无误后可按需平滑切流或切回 `:8443` 下线老服务。
2. **100% 兼容现有 AnyTLS 客户端的动态多 Key 机制**：无需修改客户端，完全兼容 Sing-box、Mihomo / Clash Meta 及 `anytls-go` 客户端；支持 0 重启 0 断连新增 Key、实时暂停/吊销并毫秒级踢断名下全部活跃会话、按 Key 实时流量统计、可选过期时间与流量配额、未命中或非 TLS 流量透明 `fallback` 隐身。
3. **单二进制嵌入式 Web 控制台与 REST API**：使用 Go `embed.FS` 内嵌零构建依赖的单页 Web UI 与本地纯 JS 二维码生成器；具备完整的认证、会话、CSRF、限速、原子持久化与脱敏审计日志体系。
4. **与 `edgefabric` 反向边缘数据面严格解耦**：同仓独立二进制、独立公共包 `pkg/anytlsconsole`，绝不污染 `cmd/edgefabric` 的合规与协议边界。

---

## 2. 与 `edgefabric` 反向边缘数据面的严格解耦

`edgefabric` 仓库承载两个职责完全正交的二进制产物，必须在包边界、编译产物与运行时层面硬隔离：

| 维度 | `cmd/edgefabric`（反向边缘数据面） | `cmd/anytls-console`（AnyTLS 多 Key 服务端与控制台） |
|---|---|---|
| 核心定位 | 替代 FRP 的反向边缘传输与原生 EDG2 去重 | 面向个人/小团队的多 Key AnyTLS 服务端与 Web 管理面 |
| 协议边界 | 标准 TLS 1.3 + HTTP/2 + `internal/edgemux` + `EDG2` | 标准 AnyTLS v1/v2 帧复用 + SOCKS5/UoT 转发 + 可选 `paddingScheme` |
| 代理方向 | 严禁正向代理，仅路由白名单内网源站 | AnyTLS 客户端到目标站点的标准正向代理（含本机回环防 SSRF 护栏） |
| 包归属 | `pkg/{edg2,webpstage}` + `internal/{edge,lan,edgemux,edgeproto,hotreload,webpnative}` | `pkg/anytlsconsole`（含 `pkg/anytlsconsole/web`） |
| 依赖红线（严格单向隔离） | **严禁**导入 `pkg/anytlsconsole`（及其任何子包） | **严禁**导入 `internal/{edge,lan,edgemux,edgeproto,hotreload,webpnative}`；可按需复用已导出的公共基础库 `pkg/edg2`（如内置 `edg2_stream` HTTP 解码器）与 `pkg/webpstage` |
| 可选共享 | `godebug*.go`（保持 Go 原生 TLS 指纹锁定，各自独立文件） | 独立维护 `godebug*.go`；不强耦合 `internal/hotreload` |

**强制守卫措施**：在 `go test`（`cmd/anytls-console/main_test.go` 中的 `TestReverseDependencyIsolation`，通过 `go list -f '{{.ImportPath}} -> {{.Imports}}'` 校验 `./cmd/edgefabric/...`、`./internal/{edge,lan,edgemux}/...` 与 `./pkg/{edg2,webpstage}/...`）及本地/CI 卫生门禁（`scripts/ci-local.sh`）中持续强制检查，确保 `cmd/edgefabric` 及其核心依赖树中永不出现 `pkg/anytlsconsole`、`paddingScheme` 或 SOCKS5/UoT 代码。

---

## 3. 全维度共存与平滑切换架构

### 3.1 新旧服务资源隔离矩阵

为确保 `anytls-console` 可在已运行老 `anytls-server` 的同一台 VPS 上安全并行上线，所有系统资源默认完全隔离：

| 资源项 | 老服务（`anytls-server`） | 新服务（`anytls-console`） | 冲突评估 |
|---|---|---|---|
| 数据面监听端口 | `0.0.0.0:8443` | `0.0.0.0:9443`（可配置） | 零冲突 |
| 管理面监听端口 | 无 | `127.0.0.1:19443`（仅本机回环） | 零冲突且不暴露公网 |
| 二进制路径 | `/usr/local/bin/anytls-server` | `/usr/local/bin/anytls-console` | 零冲突 |
| systemd 单元 | `anytls-server.service` | `anytls-console.service` | 零冲突 |
| 系统用户 / 组 | `anytls:anytls` | `anytls-console:anytls-console` | 权限完全隔离 |
| 配置目录 | `/etc/anytls/` | `/etc/anytls-console/` | 零冲突 |
| 状态与审计目录 | 无（仅静态密码文件） | `/var/lib/anytls-console/` | 零冲突 |
| 防火墙受管状态 | `/etc/anytls/firewall.state` | `/etc/anytls-console/firewall.state` | 独立增删互不覆盖 |
| 回落目标 | `127.0.0.1:80` | `127.0.0.1:80`（只读共享下游 Web） | 可共享同一反落站点 |

### 3.2 管理面安全接入方式

Web 控制台默认绑定 `127.0.0.1:19443`，**默认禁止直接监听 `0.0.0.0` 暴露公网**。推荐两种运维接入方式：

1. **SSH 本地端口转发（零额外组件，默认推荐）**：
   ```bash
   ssh -N -L 19443:127.0.0.1:19443 admin@example.com
   # 随后在本地浏览器访问 http://127.0.0.1:19443
   ```
2. **同机 Caddy HTTPS 反向代理（适合常驻浏览器管理）**：
   ```caddyfile
   console.example.com {
       reverse_proxy 127.0.0.1:19443 {
           header_up X-Forwarded-Proto {scheme}
           header_up X-Forwarded-For {remote_host}
       }
   }
   ```
   当 `config.yaml` 中显式配置 `console.trust_proxy: true`（仅信任 `127.0.0.1`/`::1` 来源的 `X-Forwarded-*` 头）时，服务端自动识别真实客户端 IP 用于限速与审计，并为会话 Cookie 附加 `Secure` 属性。

### 3.3 老 `/etc/anytls/server.password` 一键导入策略

老密码文件 `/etc/anytls/server.password` 默认权限为 `0640 root:anytls`，而新服务以最小权限用户 `anytls-console` 运行。为兼顾**最小权限原则**与**Web 一键导入体验**，提供两条互补通道：

1. **CLI 一次性导入（推荐，无需给服务长期授予老目录读权限）**：
   ```bash
   sudo /usr/local/bin/anytls-console import-legacy \
     --source /etc/anytls/server.password \
     --name legacy-default \
     --state /var/lib/anytls-console/state.json
   ```
   - 仅以只读方式读取 `/etc/anytls/server.password`，去除首尾换行（兼容无换行与单行尾换行格式），**绝不修改或删除老文件**；
   - 校验密码非空后计算 `SHA256(password)`；若状态文件中已存在相同 `password_hash`，保持幂等返回已有 Key 信息，不重复创建；
   - 新建 Key 时标记 `source: "legacy-default"`（或 `source: "legacy-import"`、默认 `name: "legacy-default"`），原子写回 `state.json` 并修正属主为 `anytls-console:anytls-console`（`0600`）；若服务正在运行，可通过向运行中实例发送 `SIGHUP` 或调用本地受控重载机制刷新内存快照。
2. **Web UI / API 一键导入**：
   - 在控制台「导入老 Key」面板中，支持两种方式：
     - **服务器文件直读**：当管理员显式配置 `legacy.password_file: /etc/anytls/server.password`（且安装脚本已按需将 `anytls-console` 加入只读辅助组 `anytls` 或由管理员显式授权只读 ACL）时，点击「一键导入老 `:8443` Key」即调用 `POST /api/v1/legacy/import` 完成幂等导入；
     - **无文件权限时的引导降级**：若 `anytls-console` 无权读取 `/etc/anytls/server.password`，接口返回 `readable: false` 与上述一键 CLI 命令，同时支持管理员直接手动粘贴老密码导入为 `legacy-default`。

### 3.4 四阶段零风险迁移路径

```text
Phase A: 双轨并行            Phase B: 灰度验证            Phase C: 切回 :8443            Phase D: 归档下线
┌────────────────────┐      ┌────────────────────┐      ┌────────────────────┐      ┌────────────────────┐
│ :8443 anytls-server│      │ :8443 存量客户端    │      │ 停 anytls-server   │      │ disable 老 service │
│ :9443 anytls-console│ ──▶ │ :9443 新/导入 Key  │ ──▶  │ 改 config.yaml     │ ──▶  │ 保留 /etc/anytls   │
│ 互不干扰，全量隔离   │      │ 测速/踢线/配额验证  │      │ listen: :8443      │      │ 备份 7 天后归档     │
└────────────────────┘      └────────────────────┘      └────────────────────┘      └────────────────────┘
```

- **任意阶段秒级回滚**：Phase A/B 不触碰老服务；Phase C 若切回 `:8443` 异常，仅需停止 `anytls-console` 并 `systemctl start anytls-server` 即可秒级恢复老链路。

---

## 4. AnyTLS 协议兼容层与动态多 Key 数据面设计

### 4.1 数据面整体架构

```text
                             TCP :9443 (数据面入口)
                                       │
                                       ▼
                        ┌──────────────────────────────┐
                        │   First-Byte Sniffer (Peek)  │
                        └──────┬───────────────┬───────┘
                     != 0x16   │               │ == 0x16 (TLS ClientHello)
               ┌───────────────┘               └───────────────┐
               ▼                                               ▼
   ┌───────────────────────┐                     ┌──────────────────────────┐
   │  ReplayConn -> Fallback│                     │   TLS Server Handshake   │
   │  (e.g. 127.0.0.1:80)  │                     │  (Cert / Self-Signed)    │
   └───────────────────────┘                     └─────────────┬────────────┘
                                                               │ 明文流
                                                               ▼
                                                 ┌──────────────────────────┐
                                                 │ AnyTLS Auth Handshake    │
                                                 │ [32B SHA256][2B len][pad]│
                                                 └──────┬──────────┬────────┘
                                               未命中/   │          │ 命中且 active
                                              暂停/过期  │          │ 未过期/未超配额
                                                        ▼          ▼
                                         ┌──────────────────┐  ┌──────────────────────────┐
                                         │ Inner Replay to  │  │ Register ActiveSession   │
                                         │ Fallback (隐身)  │  │ (key_id -> conn/cancel)  │
                                         └──────────────────┘  └─────────────┬────────────┘
                                                                             ▼
                                                               ┌──────────────────────────┐
                                                               │ AnyTLS v1/v2 Frame Mux   │
                                                               │ cmdWaste(0)..Settings(10)│
                                                               └──────┬────────────┬──────┘
                                                                      │            │
                                                             SOCKS5 TCP         UoT v1/v2
                                                                      │            │
                                                                      ▼            ▼
                                                               ┌──────────────────────────┐
                                                               │ Egress Guard (禁回环SSRF) │
                                                               │ + Per-Key 原子流量计数    │
                                                               └──────────────────────────┘
```

### 4.2 入口嗅探与隐身回落（Fallback）

1. **外层非 TLS 嗅探**：
   - Accept TCP 连接后设置短首包读超时（默认 `10s`，防 Slowloris 占满连接数），读取首字节；
   - 若首字节 `!= 0x16`（TLS Record ContentType Handshake），立刻构造 `replayConn`（先吐出已读字节，再直连原 `net.Conn`），透明双向转发至 `fallback` 地址（默认 `127.0.0.1:80`）；若 `fallback` 为空则静默关闭连接。
2. **TLS 握手**：
   - 首字节为 `0x16` 时，将 `replayConn` 交给 `tls.Server(rc, tlsCfg)` 完成标准 TLS 握手；
   - 证书策略：
     - 若配置了 `tls.cert_file` 与 `tls.key_file`，通过原子缓存加载磁盘 PEM 证书并支持 `SIGHUP`/热加载；
     - 若未配置，自动在内存中生成 ECDSA P-256 自签证书（与标准 `anytls-server` 行为一致，客户端可配 `insecure: true` 或自定义 SNI 接入）；
   - TLS 最低版本默认 `TLS 1.2`（推荐并优先协商 `TLS 1.3`），并配备 `godebug*.go` 锁定原生 Go TLS 指纹。
3. **内层认证失败隐身回落**：
   - TLS 握手完成后，使用 `bufio.Reader` 预读 AnyTLS 认证头部（先记录已读字节至小型缓冲，上限如 `4 KiB`）；
   - 若读到的数据不符合 AnyTLS 认证格式、padding 长度异常、或 `passwordHash` 未命中/Key 已暂停/已吊销/已过期/超配额，**不发送任何 AnyTLS 错误帧或明文提示**；
   - 若配置了 `fallback`，将 TLS 解密后的已读字节与后续流通过 `replayConn` 透明转发至 `fallback`（例如本地 Nginx/Caddy HTTP 站点），主动探测者（如直接用 HTTPS 浏览器或扫描器访问 `:9443`）将看到正常的伪装网页响应；若未配置 `fallback`，则直接关闭 TLS 连接。

### 4.3 动态多 Key 握手匹配与原子只读快照

AnyTLS 客户端认证帧格式固定为：

```text
+---------------------------+----------------------+-------------------------+
|   SHA256(password) (32B)  |  paddingLen (2B BE)  |  padding (0..65535 B)   |
+---------------------------+----------------------+-------------------------+
```

服务端多 Key 路由核心数据结构：

```go
type KeyStatus string

const (
    KeyStatusActive  KeyStatus = "active"
    KeyStatusPaused  KeyStatus = "paused"
    KeyStatusRevoked KeyStatus = "revoked"
)

type KeyRecord struct {
    ID           string
    Name         string
    Note         string
    Password     string       // 供控制台导出配置使用；不写入任何日志
    PasswordHash [32]byte     // SHA-256(Password)
    Status       KeyStatus
    CreatedAt    time.Time
    UpdatedAt    time.Time
    ExpiresAt    *time.Time   // 可选；nil 表示永不过期
    QuotaBytes   int64        // 可选；<=0 表示不限流量
    Source       string       // "manual" | "legacy-import"

    // 热路径无锁原子统计（与配置快照跨版本共享同一 *KeyMetrics 实例）
    Metrics      *KeyMetrics
}

type KeyMetrics struct {
    BytesUp     atomic.Int64
    BytesDown   atomic.Int64
    ActiveConns atomic.Int64
    TotalConns  atomic.Int64
    LastSeenAt  atomic.Int64 // Unix seconds
}

// 不可变只读快照：通过 atomic.Pointer[KeySnapshot] 零锁替换
type KeySnapshot struct {
    ByHash map[[32]byte]*KeyRecord // 仅包含 Status == KeyStatusActive 的 Key
    ByID   map[string]*KeyRecord   // 包含全部未物理删除的 Key
}
```

**关键工程细节**：
- **O(1) 哈希查找 + 常量时间二次比对**：先用 `snap.ByHash[clientHash]` 在 O(1) 内定位候选 `*KeyRecord`，再用 `subtle.ConstantTimeCompare(clientHash[:], rec.PasswordHash[:]) == 1` 做最终核验；即使 Key 数量增长至数千个，握手认证仍保持微秒级 O(1) 延迟。
- **实时准入检查**：命中后立即检查：
  1. `rec.Status == KeyStatusActive`；
  2. 若 `rec.ExpiresAt != nil`，要求 `now.Before(*rec.ExpiresAt)`；
  3. 若 `rec.QuotaBytes > 0`，要求 `rec.Metrics.BytesUp.Load() + rec.Metrics.BytesDown.Load() < rec.QuotaBytes`。
- **统计指针跨快照复用**：修改 Key 备注、配额或新增其他 Key 生成新 `KeySnapshot` 时，现有 Key 继续复用原来的 `*KeyMetrics` 指针，确保在途连接的原子计数不丢失、不回退。
- **单密码唯一性约束**：不允许两个活跃/暂停 Key 使用相同明文密码（即 `PasswordHash` 全局唯一），避免路由歧义。

### 4.4 AnyTLS v1 / v2 会话帧多路复用协议

认证通过后，连接进入 AnyTLS 会话多路复用阶段。每个帧采用 7 字节定长头：

```text
+----------+--------------------+--------------------+----------------------+
| cmd (1B) |   sid (4B uint32)  |  len (2B uint16)   |   payload (len B)    |
+----------+--------------------+--------------------+----------------------+
```

完整支持全部 11 种标准帧命令（`cmdWaste = 0` 至 `cmdServerSettings = 10`）：

| 命令码 | 名称 | 方向 | 协议版本 | 语义与处理 |
|---|---|---|---|---|
| `0` | `cmdWaste` | 双向 | v1 / v2 | 填充废弃数据，读取并直接丢弃（可计入底层字节但不计入业务载荷或按策略统计） |
| `1` | `cmdSYN` | C → S | v1 / v2 | 客户端发起新逻辑流 `sid`；创建流对象并启动 SOCKS5/UoT 目标建连 |
| `2` | `cmdPSH` | 双向 | v1 / v2 | 流 `sid` 的业务数据载荷；写入对应流缓冲或发回客户端 |
| `3` | `cmdFIN` | 双向 | v1 / v2 | 关闭逻辑流 `sid`（支持半关闭与资源清理） |
| `4` | `cmdSettings` | C → S | v1 / v2 | 客户端上报 `k=v\n` 配置表（含 `v` 协议版本、`client`、`padding_md5` 等） |
| `5` | `cmdAlert` | S → C | v1 / v2 | 服务端通知客户端协议错误消息并关闭会话 |
| `6` | `cmdUpdatePaddingScheme` | S → C | v1 / v2 | 当客户端 `padding_md5` 与服务端配置不一致时下发新 `paddingScheme` 文本 |
| `7` | `cmdSYNACK` | S → C | v2 | 对 `cmdSYN` 的确认帧；空载荷表示成功，非空 UTF-8 载荷表示建连失败原因 |
| `8` | `cmdHeartRequest` | 双向 | v2 | 心跳探测请求，收到后立即回发同 `sid` 的 `cmdHeartResponse` |
| `9` | `cmdHeartResponse` | 双向 | v2 | 心跳响应，刷新会话活跃时间 |
| `10` | `cmdServerSettings` | S → C | v2 | 服务端在收到客户端 `v=2` 的 `cmdSettings` 后下发 `v=2\n` 等服务端参数 |

**协议与健壮性约束**：
- **v1/v2 自动兼容**：默认按 v1 启动；收到客户端 `cmdSettings` 且解析出 `v >= 2` 时，切换该会话为 v2 模式，立即回发 `cmdServerSettings`（`v=2`），并在后续每个 `cmdSYN` 建立目标连接成功/失败后回发 `cmdSYNACK`。
- **`paddingScheme` 兼容**：默认内置标准 AnyTLS 默认 padding 方案（支持在 `config.yaml` 中指定自定义文件路径），计算其 MD5 并在 `cmdSettings` 阶段与客户端 `padding_md5` 比对，不一致时下发 `cmdUpdatePaddingScheme`，确保与 Sing-box / Mihomo / `anytls-go` 行为 100% 一致。
- **资源与背压护栏**：
  - 单会话默认最大并发流数 `max_streams_per_session: 512`（可配），超限在 v2 返回 `cmdSYNACK(err)` 或关闭流；
  - 单流写缓冲有界，防止慢出站目标拖死整条 TLS 连接读循环；
  - 会话空闲超时默认 `5m`（可配），自动回收僵尸 TCP 连接。

#### 4.4.1 0-RTT 去重能力协商扩展（`cmdSettings` / `cmdServerSettings`）

为在不破坏现有 `dedup.anytls.arpa` 路由兼容（既有 v1 去重客户端）的前提下支持新客户端 0-RTT 自动感知服务端去重能力，AnyTLS v2 在 `cmdSettings`（`cmd=4`）与 `cmdServerSettings`（`cmd=10`）上采用按需扩展约定：

- **客户端能力声明（`cmdSettings`）**：可选携带 `caps` 键（逗号分隔能力列表），例如 `caps=dedup:edg2,edg2_stream` 或 `caps=dedup`；服务端通过 `ClientSupportsDedup` 检查是否存在 `dedup` 或 `dedup:` 前缀项。
- **老客户端零字节变更保证**：当客户端 `v < 2`、或未在 `caps` 中声明 `dedup` 能力、或服务端未配置 `dedup_backend` 时，服务端对 `v >= 2` 连接**严格只回复原封不动的 `v=2`**（不附带任何额外字段、不触发后端探测），确保 100% 向后兼容且零抗探测指纹变化。
- **按需 0-RTT 能力应答（`cmdServerSettings`）**：仅当客户端 `v >= 2` 且声明了 `dedup` 能力且服务端已配置 `dedup_backend` 时，服务端在 `cmdServerSettings` 中下发：

```text
v=2
dedup=1
dedup-proto=edg2,edg2_stream
dedup-target=dedup.anytls.arpa
```

- **可选健康元信息缓存与无阻塞降级**：服务端按需通过配置的 `dedup_backend` 轻量探测 `GET http://dedup.anytls.arpa/health`（超时 `300ms`，TTL 缓存 `10s`，过期后后台异步刷新）：
  - 若探测返回 `2xx` 且包含 `X-Edge-Dedup-Epoch` / `Epoch`，附带 `dedup-epoch=<epoch>`；
  - 若包含 `X-Edge-Dedup-Domains` / `Domains`，附带 `dedup-domains-hash=<sha256前4字节8位小写hex>`；
  - 若探测失败或超时，静默降级为上述 4 个基础字段，绝不阻塞或中断主握手。

### 4.5 SOCKS5 目标解析、TCP/UoT 转发与防 SSRF 护栏

客户端发送 `cmdSYN(sid)` 后，该逻辑流的首段 `cmdPSH` 数据遵循标准 SOCKS5 地址编码：

```text
ATYP (1B):
  0x01: IPv4 (4B addr + 2B port BE)
  0x03: Domain (1B len + len B domain + 2B port BE)
  0x04: IPv6 (16B addr + 2B port BE)
```

1. **普通 TCP 转发**：
   - 解析出目标 `host:port` 后，经过**出站安全护栏（Egress Guard）**校验；
   - 使用带连接超时（默认 `15s`）的 `net.Dialer` 建立出站 TCP 连接；
   - 双向拷贝数据，复用 `32 KiB` `sync.Pool` 缓冲区，同时累加对应 Key 的 `Metrics.BytesUp` / `Metrics.BytesDown` 并更新 `LastSeenAt`（按节流间隔如 1s 更新时间戳，减少原子写抖动）。
2. **UoT（UDP over TCP）转发**：
   - 识别标准魔术域名：`sp.udp-over-tcp.arpa`（UoT v1）与 `sp.v2.udp-over-tcp.arpa`（UoT v2，兼容 Sing-box / Mihomo）；
   - UoT v2 解析 `isConnect (1B)` + 目标 SOCKS5 地址：
     - `isConnect == 1`：绑定单一目标的 connected UDP socket，后续帧为 `[2B len][payload]`；
     - `isConnect == 0`：创建 unconnected UDP socket，每帧携带 `[SOCKS5 addr][2B len][payload]`，回包按同格式封装写回流；
   - 每个 UoT 目标地址同样必须经过出站安全护栏校验；UDP socket 设默认空闲超时 `60s` 自动清理。
3. **出站防 SSRF 护栏（关键安全设计）**：
   - **默认强制阻断本机回环出站**（`security.block_loopback_egress: true`）：在 `Dialer.Control` / DNS 解析后阶段，检查实际连接的目标 IP 是否属于 `127.0.0.0/8`、`::1/128` 或本机未指定地址 `0.0.0.0`/`::`；若命中则拒绝建连（v2 返回 `cmdSYNACK("destination blocked")`）。
   - 此护栏彻底杜绝持有任意普通代理 Key 的用户通过 AnyTLS 隧道直接访问本机 `127.0.0.1:19443` 管理控制台或本机其他内部服务。
   - 可选支持 `security.block_private_cidr: false`（按需开启以阻断 RFC1918 / Link-Local 内网扫描）。

### 4.6 实时会话注册表与毫秒级踢线机制

为满足**“暂停 / 吊销 Key 时立即关闭该 `key_id` 名下全部活跃 TCP/TLS 会话”**的硬要求，数据面维护全局 `SessionRegistry`：

```go
type ActiveSession struct {
    SessionID  uint64
    KeyID      string
    RemoteAddr string
    CreatedAt  time.Time
    Conn       net.Conn           // 底层 TCP/TLS 连接
    Cancel     context.CancelFunc // 取消该会话下全部出站拨号与流协程
}

type SessionRegistry struct {
    mu     sync.RWMutex
    byKey  map[string]map[uint64]*ActiveSession
    nextID atomic.Uint64
}
```

**即时踢线流程（`Revoke` / `Pause` / `Kick` / 过期 / 超配额）**：

1. **原子移除快照**：先从 `KeySnapshot.ByHash` 中移除目标 Key 并原子发布新快照，保证此刻起不再有任何新握手通过认证；
2. **拉取活跃会话列表**：调用 `registry.KickByKey(keyID)`，在锁内摘取该 `key_id` 对应的全部 `*ActiveSession` 切片并立即释放锁（避免在持锁状态下做网络 I/O）；
3. **强制瞬断**：遍历切片并发执行：
   - `sess.Cancel()`（立即中止在途 DNS 解析、出站 `DialContext` 与所有逻辑流循环）；
   - `sess.Conn.SetDeadline(time.Now())` + `sess.Conn.Close()`（打破阻塞中的 `Read`/`Write`，立即向对端发 FIN/RST）；
4. **收尾归零**：各会话 `defer` 注销注册表并将 `rec.Metrics.ActiveConns.Add(-1)`，同时返回被强制断开的会话数 `kicked_conns` 给管理 API 与审计日志。

**周期巡检器（Quota & Expiry Enforcer）**：
- 后台每 `5s` 扫描当前活跃 Key 列表：
  - 若 `ExpiresAt != nil && now.After(*ExpiresAt)`：自动触发 `KickByKey(keyID)` 并记录审计日志（`action: "key.expired_kick"`）；
  - 若 `QuotaBytes > 0 && (BytesUp + BytesDown) >= QuotaBytes`：自动触发 `KickByKey(keyID)` 并记录审计日志（`action: "key.quota_kick"`）。

---

## 5. 配置、状态持久化与审计日志设计

### 5.1 静态配置文件 `/etc/anytls-console/config.yaml`

权限 `0640 root:anytls-console`，仅存放部署与网络参数，不存放动态 Key 与管理员密码：

```yaml
server:
  listen: "0.0.0.0:9443"
  fallback: "127.0.0.1:80"          # 为空则禁用回落，直接关闭非法连接
  tls:
    cert_file: ""                   # 为空时自动生成内存自签证书
    key_file: ""
  padding_scheme_file: ""           # 可选自定义 padding scheme 文件
  handshake_timeout: "10s"
  idle_timeout: "5m"
  max_streams_per_session: 512

console:
  listen: "127.0.0.1:19443"         # 默认仅绑定本机回环
  trust_proxy: false                # 仅在同机 Caddy/Nginx 反代时设为 true
  session_idle_ttl: "12h"
  session_max_ttl: "7d"

public:
  host: "example.com"               # 导出客户端配置与二维码时使用的公网域名或 IP
  port: 9443                        # 导出端口（默认跟随 server.listen 端口）
  sni: "example.com"                # 客户端 TLS SNI
  insecure: true                    # 自签证书默认 true；使用正规域名证书时设为 false

security:
  block_loopback_egress: true       # 默认禁止代理访问 127.0.0.0/8 与 ::1
  block_private_cidr: false         # 按需开启以阻断私有内网出站

storage:
  state_file: "/var/lib/anytls-console/state.json"
  audit_file: "/var/lib/anytls-console/audit.jsonl"
  flush_interval: "30s"             # 流量计数异步刷盘间隔

legacy:
  password_file: "/etc/anytls/server.password"
```

### 5.2 动态状态文件 `/var/lib/anytls-console/state.json`

权限强制 `0600 anytls-console:anytls-console`，结构示例：

```json
{
  "schema_version": 1,
  "admin": {
    "username": "admin",
    "password_hash": "$pbkdf2-sha256$600000$<base64-salt>$<base64-dk>",
    "session_secret": "<base64-32B-random>",
    "password_updated_at": "2026-12-08T00:00:00Z"
  },
  "public_override": {
    "host": "example.com",
    "port": 9443,
    "sni": "example.com",
    "insecure": true
  },
  "keys": [
    {
      "id": "key_01JEXAMPLE0000000000000001",
      "name": "legacy-default",
      "note": "Imported from /etc/anytls/server.password",
      "password": "<generated-or-imported-secret>",
      "password_hash": "<64-hex-sha256>",
      "status": "active",
      "source": "legacy-import",
      "created_at": "2026-12-08T00:00:00Z",
      "updated_at": "2026-12-08T00:00:00Z",
      "expires_at": null,
      "quota_bytes": 0,
      "bytes_up": 1048576,
      "bytes_down": 10485760,
      "last_seen_at": "2026-12-08T01:00:00Z"
    }
  ]
}
```

**原子写入协议**：
1. 所有写操作在 `Store` 写锁保护下串行化；
2. 序列化 JSON 写入同目录临时文件 `state.json.tmp.<pid>.<seq>`（`O_CREATE|O_EXCL|O_WRONLY`, `0600`）；
3. 调用 `tmpFile.Sync()` 刷入磁盘并关闭；
4. 调用 `os.Rename(tmpPath, statePath)` 原子替换；
5. 对父目录 `/var/lib/anytls-console` 执行 `dir.Sync()`，确保崩溃或断电后绝不出现半截损坏文件。

**优雅退出刷盘**：收到 `SIGINT`/`SIGTERM` 时先停止接受新连接，等待短暂排空后强制将所有 Key 的最新原子流量计数落盘。

### 5.3 审计日志 `/var/lib/anytls-console/audit.jsonl`

权限 `0600`，追加式 JSON Lines，单文件达到 `10 MiB` 自动轮转保留最近 5 份（`.1`..`.5`）。每条记录格式：

```json
{"ts":"2026-12-08T01:12:34Z","actor":"admin","remote_ip":"127.0.0.1","action":"key.revoke","target_key_id":"key_01JEXAMPLE0000000000000001","target_key_name":"phone-main","result":"ok","detail":{"kicked_conns":2}}
```

**审计覆盖事件**：`auth.login_ok`、`auth.login_failed`、`auth.logout`、`auth.password_change`、`key.create`、`key.update`、`key.pause`、`key.resume`、`key.kick`、`key.revoke`、`key.delete`、`key.expired_kick`、`key.quota_kick`、`legacy.import`、`settings.update`。

**脱敏红线**：审计日志、标准输出日志（journald）与 API 错误响应中**严禁出现任何明文 Key 密码、管理员密码、Session Cookie 或 CSRF Token**。

---

## 6. 单二进制嵌入式 Web 控制台与 REST API 设计

### 6.1 零构建依赖嵌入式前端（`embed.FS`）

静态资产统一置于 `pkg/anytlsconsole/web/dist/` 并通过 `pkg/anytlsconsole/web/embed.go` 中的 `//go:embed all:dist` 打入单一二进制：

- `index.html`：单页应用骨架，零外部 CDN 依赖；
- `style.css`：响应式深浅色/现代暗色调仪表盘样式；
- `app.js`：原生 ES2020 模块化逻辑（Fetch 封装、自动附带 `X-CSRF-Token`、轮询刷新状态、剪贴板复制、客户端配置格式化）；
- `qr.js`：纯 JS 本地 QR Code 矩阵生成器（渲染为本地 `<canvas>` 或内联 SVG），**绝不调用任何第三方在线二维码 API**，避免凭据外泄。

**页面功能模块**：
1. **登录页**：用户名/密码登录，失败提示与限速退避提示；
2. **总览卡片**：服务监听端口（`:9443`）、在线时长、活跃 Key / 总 Key 数、当前活跃连接数、累计上行/下行流量、老 `:8443` 共存导入提示条；
3. **Key 列表与操作**：按名称/备注搜索、按状态（全部 / 活跃 / 暂停 / 过期 / 超配额 / 已吊销）筛选；行内展示活跃连接数、流量进度条（有配额时）、过期倒计时、最近活跃时间；快捷按钮：导出配置与二维码、暂停（并立即踢线）、恢复、编辑配额/到期时间、强制踢线、吊销/删除；
4. **新增 Key 弹窗**：名称、备注、自动生成 32 字节安全随机密码（可刷新或自定义）、可选过期时间（预设 7d/30d/90d/自定义）、可选流量配额（GiB）；
5. **配置导出抽屉**：一键复制 `anytls://` URI、Sing-box JSON、Mihomo/Clash Meta YAML；本地即时渲染二维码；默认支持密码脱敏显示开关，方便安全截屏；
6. **导入老 Key 面板**：检测 `/etc/anytls/server.password` 状态并一键导入为 `legacy-default`（不可读时展示 CLI 命令与手动粘贴入口）；
7. **审计日志与系统设置**：分页查看审计事件；在线修改管理员密码；配置对外导出用的 `public.host`/`public.port`/`public.sni`/`public.insecure`。

### 6.2 REST API 契约（`/api/v1`）

所有 `/api/v1/*` 接口返回 `application/json; charset=utf-8`；错误响应统一为：

```json
{"error":{"code":"KEY_NOT_FOUND","message":"key does not exist"}}
```

| 方法 | 路径 | 认证 / CSRF | 功能说明 |
|---|---|---|---|
| `GET` | `/healthz` | 无（仅本地） | 返回 `{"status":"ok"}`，不含敏感信息 |
| `POST` | `/api/v1/auth/login` | 无 / 限速 | 校验管理员凭据，下发 `HttpOnly` Session Cookie 与 CSRF Token |
| `POST` | `/api/v1/auth/logout` | 需登录 + CSRF | 销毁服务端会话并清除 Cookie |
| `GET` | `/api/v1/auth/me` | 需登录 | 返回当前登录状态、用户名及当前会话 `csrf_token` |
| `POST` | `/api/v1/auth/password` | 需登录 + CSRF | 校验旧密码、更新哈希、作废其他全部活跃会话 |
| `GET` | `/api/v1/overview` | 需登录 | 返回运行态总览（监听地址、uptime、总连接、总流量、Key 计数、老 Key 状态） |
| `GET` | `/api/v1/settings` | 需登录 | 获取可编辑配置（`public` 导出参数） |
| `PATCH` | `/api/v1/settings` | 需登录 + CSRF | 更新 `public` 导出参数并原子落盘 |
| `GET` | `/api/v1/keys` | 需登录 | Key 列表（默认不含明文密码，支持 `?q=&status=` 过滤） |
| `POST` | `/api/v1/keys` | 需登录 + CSRF | 新建 Key（0 重启生效），返回完整 Key 信息 |
| `GET` | `/api/v1/keys/{id}` | 需登录 | 查询单个 Key 详情与实时连接/流量统计 |
| `PATCH` | `/api/v1/keys/{id}` | 需登录 + CSRF | 更新 `name`/`note`/`expires_at`/`quota_bytes`（若调低配额/过期立即触发检查） |
| `POST` | `/api/v1/keys/{id}/pause` | 需登录 + CSRF | 暂停 Key + 原子移出快照 + **立即踢断全部活跃会话**，返回 `kicked_conns` |
| `POST` | `/api/v1/keys/{id}/resume` | 需登录 + CSRF | 恢复已暂停 Key（需未过期且未超配额），原子放回快照 |
| `POST` | `/api/v1/keys/{id}/kick` | 需登录 + CSRF | 保持 Key 状态不变，仅强制断开当前全部活跃会话 |
| `DELETE` | `/api/v1/keys/{id}` | 需登录 + CSRF | 吊销并移除 Key + **立即踢断全部活跃会话**，返回 `kicked_conns` |
| `GET` | `/api/v1/keys/{id}/export` | 需登录 | 返回该 Key 的 `uri`、`sing_box`、`mihomo` 配置片段（支持 `?mask=1` 脱敏） |
| `GET` | `/api/v1/legacy/status` | 需登录 | 检查老 `/etc/anytls/server.password` 是否存在、可读及是否已导入 |
| `POST` | `/api/v1/legacy/import` | 需登录 + CSRF | 一键导入老密码为命名 Key（默认 `legacy-default`，幂等），支持可选传入密码文本 |
| `GET` | `/api/v1/audit` | 需登录 | 分页读取审计日志（`?limit=50&offset=0&action=&key_id=`） |

### 6.3 客户端配置导出格式规范

以 `public.host = "example.com"`、`public.port = 9443`、`public.sni = "example.com"`、Key 名称 `phone-main` 为例：

1. **标准 `anytls://` URI**：
   ```text
   anytls://<url-encoded-password>@example.com:9443/?sni=example.com&insecure=1#phone-main
   ```
2. **Sing-box Outbound JSON**：
   ```json
   {
     "type": "anytls",
     "tag": "phone-main",
     "server": "example.com",
     "server_port": 9443,
     "password": "<key-password>",
     "tls": {
       "enabled": true,
       "server_name": "example.com",
       "insecure": true
     }
   }
   ```
3. **Mihomo / Clash Meta Proxy YAML**：
   ```yaml
   - name: "phone-main"
     type: anytls
     server: example.com
     port: 9443
     password: "<key-password>"
     sni: example.com
     skip-cert-verify: true
     udp: true
   ```

---

## 7. 安全设计汇总

1. **管理员密码哈希**：
   - 采用 Go 标准库 `crypto/pbkdf2`（零额外第三方依赖，`PBKDF2-HMAC-SHA256`，`600,000` 次迭代 + 16 字节 `crypto/rand` 随机盐，32 字节派生密钥）或兼容识别 `scrypt`（`$scrypt$N$r$p$<salt>$<dk>`）；
   - 带算法与参数版本前缀存储，比对全程使用 `subtle.ConstantTimeCompare`；
   - **严禁硬编码默认密码**：首次部署必须通过 `anytls-console init` 交互设置或自动生成 24 位强随机密码并仅在终端打印一次，写入 `0600` 的 `state.json`。
2. **会话与 Cookie 安全**：
   - 服务端内存保存随机 32 字节 `session_id`（重启或登出即失效，改密时全量失效）；
   - Cookie 属性：`anytls_console_sid=<token>; Path=/; HttpOnly; SameSite=Strict`（HTTPS 反代时自动加 `Secure`）；
   - 默认空闲超时 `12h`、绝对超时 `7d`。
3. **CSRF 双重防护**：
   - 所有状态变更请求（`POST`/`PATCH`/`DELETE`，除 `/api/v1/auth/login`）必须携带请求头 `X-CSRF-Token`，与服务端当前会话绑定的随机 CSRF Token 做常量时间比对；
   - 同时校验 `Origin` / `Sec-Fetch-Site` 头（允许 `same-origin` 或空 `Origin` 的非浏览器 CLI，拒绝跨站 `Origin`）。
4. **登录防爆破限速**：
   - 按来源 IP 维护内存滑动窗口与失败计数：5 分钟内连续失败 5 次即触发锁定（递增退避 `1m → 5m → 15m`），同时设最大追踪 IP 桶上限（如 `4096` LRU 淘汰）防止内存耗尽。
5. **HTTP 安全响应头**：
   - 全局注入：`Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`；
   - `/api/v1/*` 额外注入 `Cache-Control: no-store`。
6. **最小权限与文件保护**：
   - `state.json`、`audit.jsonl` 强制 `0600`；`config.yaml` 强制 `0640`；
   - 启动时自检关键文件权限，若发现 `state.json` 对 group/other 可读（`mode & 0077 != 0`），打印明确告警并拒绝降级放宽。

---

## 8. 代码目录布局与 CLI 子命令

```text
cmd/anytls-console/
├── main.go                  # CLI 入口：serve / reset-admin / import-legacy / version
├── serve.go                 # 子命令实现（serve / reset-admin / import-legacy）与优雅退出
├── godebug.go               # 与 cmd/edgefabric 独立同步，锁定 Go 原生 TLS 指纹
├── godebug_go125.go
├── godebug_go126.go
└── *_test.go                # CLI 行为与反向依赖隔离守卫测试（TestReverseDependencyIsolation）

pkg/anytlsconsole/
├── protocol.go              # AnyTLS v1/v2 帧编解码、cmdWaste(0)..cmdServerSettings(10)、paddingScheme 与 0-RTT 去重能力协商
├── store.go                 # KeyRecord、KeyMetrics、KeySnapshot 原子快照、状态原子持久化、审计日志与老密码幂等导入
├── server.go                # 首字节嗅探、ReplayConn fallback、TLS 终结、多 Key 握手认证、SessionRegistry、TCP/UoT 与防 SSRF 护栏
├── dedup_builtin.go         # 内置流式 edg2_stream HTTP 解码器（复用公共库 pkg/edg2）
├── auth.go                  # 管理员密码哈希、Session/CSRF、登录限速与安全头中间件
├── api.go                   # REST API（/api/v1/*）、客户端配置导出器与管理面路由
└── web/
    ├── embed.go             # //go:embed all:dist 嵌入式文件系统封装
    └── dist/                # 零构建前端资产（index.html / style.css / app.js / qr.js）
```

**CLI 子命令**：
- `anytls-console serve [flags]`：同时启动数据面（默认 `:9443`）与管理面（默认 `127.0.0.1:19443`）；
- `anytls-console reset-admin [flags]`：离线初始化或重置管理员密码；
- `anytls-console import-legacy [flags]`：幂等导入老 `/etc/anytls/server.password` 密码文件；
- `anytls-console version`：打印版本与 Go 工具链信息。

---

## 9. 部署与 systemd 沙箱单元设计

独立 systemd 单元 `/etc/systemd/system/anytls-console.service`：

```ini
[Unit]
Description=AnyTLS Multi-Key Server and Embedded Web Console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=anytls-console
Group=anytls-console
ExecStart=/usr/local/bin/anytls-console serve -config /etc/anytls-console/config.yaml
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

# 最小权限与文件系统沙箱加固
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadOnlyPaths=/etc/anytls-console
ReadWritePaths=/var/lib/anytls-console

[Install]
WantedBy=multi-user.target
```

> 注：若后续切回低端口（如 `:443`），可按需在 drop-in 中追加 `AmbientCapabilities=CAP_NET_BIND_SERVICE` 与 `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`；默认 `:9443` 与 `:19443` 均为非特权端口，零特权运行。

配套安装脚本已独立沉淀为 `scripts/anytls-console/install-anytls-console.sh`（配套隔离回归测试 `scripts/anytls-console/test-console-installation.sh` 与运维文档 `scripts/anytls-console/README.md`，不改动现有 `scripts/anytls/install-anytls-server.sh`），支持 `--dry-run`、`--non-interactive`、`install` / `update` / `status` / `import-legacy` / `uninstall`，并独立管理防火墙规则（默认放行 `9443/tcp`，**绝不放行 `19443/tcp`**）。

---

## 10. 分阶段实施计划与验收矩阵

### 10.1 实施路线图（已完成）

| 阶段 | 状态 | 交付范围 | 关键验收点 |
|---|---|---|---|
| **Phase 1：协议与动态多 Key 数据面** | 已完成 | `pkg/anytlsconsole/{protocol,store,server,dedup_builtin}.go` | 完整 AnyTLS v1/v2 帧交互、0-RTT 去重能力协商与内置 `edg2_stream` HTTP 解码器、TCP/UoT 转发、非 TLS 与认证失败 `fallback` 重放、毫秒级踢线、防回环 SSRF、`-race` 全绿 |
| **Phase 2：持久化、审计与 CLI** | 已完成 | `pkg/anytlsconsole/store.go`、`cmd/anytls-console` | 崩溃恢复不损坏 `state.json`、`0600` 权限、审计零明文密码、`import-legacy` 幂等导入、反向依赖隔离守卫（`TestReverseDependencyIsolation`）通过 |
| **Phase 3：REST API 与嵌入式 Web UI** | 已完成 | `pkg/anytlsconsole/{auth,api}.go`、`pkg/anytlsconsole/web`（`embed.FS` + 纯 JS QR） | 登录/限速/CSRF/Cookie 安全测试、全 CRUD 与暂停踢线端到端测试、URI/Sing-box/Mihomo 导出与本地二维码渲染 |
| **Phase 4：部署脚本与真实客户端联调** | 已完成 | `anytls-console.service`、`scripts/anytls-console/install-anytls-console.sh`、实测回归 | Sing-box / Mihomo / `anytls-go` 客户端联调通过；`:8443` 与 `:9443` 同机共存验证通过；导入 `legacy-default` 与切流回滚验证通过 |

### 10.2 核心验收测试矩阵

1. **协议兼容性测试**：使用 v1 与 v2 客户端握手（含随机 padding、`cmdSettings`/`cmdUpdatePaddingScheme`/`cmdSYNACK`/心跳）、TCP 转发、UoT v1/v2 DNS/UDP 转发均通过。
2. **隐身回落测试**：
   - 直接向 `:9443` 发送明文 HTTP `GET /`（首字节 `!= 0x16`），准确收到 `fallback` 站点响应；
   - 通过标准 HTTPS 客户端（TLS ClientHello 首字节 `0x16`）发送 HTTP `GET /` 或错误密码握手，准确收到 `fallback` 站点响应且无任何 AnyTLS 特征泄露。
3. **动态多 Key 与即时踢线测试**：
   - 运行中新增 Key B，不重启、不断开 Key A 活跃长连接，Key B 立即连通；
   - 暂停或吊销 Key A，Key A 正在传输的长连接在 `< 200ms` 内被强制中断，且再次握手失败；Key B 连接不受影响；
   - 设置短过期时间或小流量配额，触达阈值后后台巡检自动踢线并拒绝新连接。
4. **安全与隔离测试**：
   - 持有合法代理 Key 尝试通过 AnyTLS 访问 `127.0.0.1:19443`，被出站防 SSRF 护栏拦截；
   - 缺失或错误 `X-CSRF-Token`、跨站 `Origin` 的写请求一律返回 `403`；
   - 连续错误密码登录触发 IP 限速返回 `429`；
   - 扫描全部测试生成的 `audit.jsonl` 与日志输出，确认零明文密码泄露；
   - `go vet ./... && go test -race -count=1 ./...` 全量通过，且 `cmd/edgefabric` 依赖树中不包含 `pkg/anytlsconsole`。
