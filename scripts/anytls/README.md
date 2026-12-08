# AnyTLS 服务端一键安装与运维指南

本目录提供面向 systemd Linux VPS 的 **AnyTLS 服务端** 与配套 **`anytls-dedup` 请求去重解码器** 的事务性安装、零停机热更新、配置导出、密码轮换与隔离回归测试套件。

## 目录内容

- [bootstrap-anytls-server.sh](bootstrap-anytls-server.sh)：一键引导脚本（依赖准备、Go 工具链管理、源码拉取或预编译二进制直装、两阶段候选更新协调器）。
- [install-anytls-server.sh](install-anytls-server.sh)：核心事务性安装与运维 CLI（支持 `install` / `update` / `status` / `doctor` / `client-config` / `rotate-password` / `logs` / `restart` / `uninstall` / `menu`）。
- [install-dedup.sh](install-dedup.sh)：`anytls-dedup` 解码器安装、域名白名单 `SIGHUP` 热重载与事务回滚逻辑（由 `install-anytls-server.sh` 自动加载）。
- [test-installation.sh](test-installation.sh)：全隔离回归测试套件（自建 mock 源码仓、mock `systemctl`/`iptables`/`journalctl`/探针，不修改宿主机状态）。
- [test-systemd-dedup.py](test-systemd-dedup.py)：systemd 单元渲染与迁移行为单元测试。

---

## 快速开始

### 方式 1：一键引导安装（支持任意上游或 Fork 仓库）

```bash
curl -fsSL https://raw.githubusercontent.com/<owner>/<repo>/main/scripts/anytls/bootstrap-anytls-server.sh \
  -o /tmp/bootstrap-anytls-server.sh
sudo bash /tmp/bootstrap-anytls-server.sh \
  --repo https://github.com/<owner>/<repo>.git \
  --branch main
```

不传子命令时默认进入交互式运维菜单。如需无人值守自动安装：

```bash
sudo bash /tmp/bootstrap-anytls-server.sh \
  --repo https://github.com/<owner>/<repo>.git \
  --branch main \
  install --non-interactive --server-name your.domain.example
```

### 方式 2：本地源码目录直接安装

```bash
sudo bash scripts/anytls/install-anytls-server.sh install \
  --listen 0.0.0.0:8443 \
  --server-name your.domain.example \
  --non-interactive
```

### 方式 3：预编译二进制直装（适合小内存 VPS）

对于内存不足以本地编译 Go 源码的 VPS，可通过 `--binary-url` 与 `--binary-sha256` 直接下载并校验预编译服务端二进制：

```bash
sudo bash scripts/anytls/bootstrap-anytls-server.sh \
  --repo https://github.com/<owner>/<repo>.git \
  --branch main \
  --binary-url https://example.com/releases/anytls-server-linux-amd64 \
  --binary-sha256 <64位十六进制SHA256> \
  install --non-interactive --without-dedup --server-name your.domain.example
```

> 若 SHA-256 校验不匹配，脚本会立即删除临时文件并中止安装，绝不写入系统目录。

### 先预览、再执行（`--dry-run`）

首次部署或变更参数前，可使用 `--dry-run` 完整校验参数并预览将要写入的路径、监听端口、防火墙规则、systemd 单元与 dedup 状态——**零文件写入、零 systemctl 调用、零防火墙改动**：

```bash
sudo bash scripts/anytls/install-anytls-server.sh install \
  --listen 0.0.0.0:8443 \
  --server-name your.domain.example \
  --non-interactive \
  --dry-run
```

`update --dry-run` 与 `uninstall --dry-run` 同样支持预览。

---

## 交互菜单与非交互参数表

### 交互式菜单

直接运行 `sudo bash scripts/anytls/install-anytls-server.sh`（或子命令 `menu`）：

| 编号 | 功能 |
|---|---|
| `1` | 安装 / 重装服务 |
| `2` | 拉取分支更新并零停机升级 |
| `3` | 查看服务状态与当前 `anytls://` URI |
| `4` | 运行 `doctor` 全面自检与端到端探针 |
| `5` | 重启服务 |
| `6` | 卸载并清理受管文件与防火墙规则 |
| `7` / `8` | 启用 / 禁用 `anytls-dedup` 请求去重解码器 |
| `9` | 导出客户端配置（URI / Sing-box JSON / Clash YAML） |
| `10` | 零停机原子轮换密码 |
| `11` | 查看服务日志 |

### 常用 CLI 参数速查

| 参数 | 适用子命令 | 说明 | 默认值 |
|---|---|---|---|
| `-p, --password PASS` | `install` / `update` / `rotate-password` | 指定服务端密码（不填时自动安全生成） | 自动生成 |
| `-l, --listen ADDR` | `install` / `update` | 监听地址（`HOST:PORT` 或 `[IPv6]:PORT`） | `0.0.0.0:8443` |
| `-s, --server-name HOST` | `install` / `update` | 客户端配置中使用的公网 IP 或域名 | 自动探测公网 IP |
| `--fallback ADDR` | `install` / `update` | 非法探测回落地址；传空串 `''` 禁用 | `127.0.0.1:80` |
| `--branch NAME` | `install` / `update` | 期望部署的 Git 分支 | `main`（或 `ANYTLS_BRANCH`） |
| `--binary FILE` | `install` / `update` | 指定已有本地 `anytls-server` 二进制 | 源码编译 |
| `--with-dedup` / `--without-dedup` | `install` / `update` | 启用或禁用 `anytls-dedup` 解码器（后续升级自动记忆） | 新装默认启用 |
| `--no-firewall` | `install` / `update` | 跳过本机防火墙规则修改 | 自动放行监听端口 |
| `--non-interactive` | `install` / `update` / `rotate-password` / `uninstall` | 非交互模式，适合 CI / Ansible 自动化 | 交互模式 |
| `--dry-run` | `install` / `update` / `uninstall` | 校验并输出变更计划，不做任何实际修改 | 关闭 |
| `--format FMT` | `client-config` | 输出格式：`uri` / `sing-box` / `clash` / `all` | `all` |
| `--mask-password` | `client-config` | 将密码脱敏为 `***REDACTED***`，便于安全截屏 | 关闭 |
| `--qr` | `client-config` | 强制渲染终端二维码（需安装 `qrencode`） | 终端未脱敏时自动 |
| `--lines N` / `-f, --follow` / `--dedup` | `logs` | 指定行数、实时跟踪、切换查看 `anytls-dedup` 日志 | `100` 行、`anytls-server` |

---

## 日常运维命令

### 1. 导出客户端配置（`client-config`）

```bash
# 输出全部格式（URI + Sing-box JSON + Mihomo/Clash Meta YAML）
sudo bash scripts/anytls/install-anytls-server.sh client-config

# 仅输出 Sing-box outbound JSON 片段
sudo bash scripts/anytls/install-anytls-server.sh client-config --format sing-box

# 仅输出 Mihomo / Clash Meta proxy YAML 片段
sudo bash scripts/anytls/install-anytls-server.sh client-config --format clash

# 仅输出标准 anytls:// URI（支持终端二维码）
sudo bash scripts/anytls/install-anytls-server.sh client-config --format uri --qr

# 脱敏输出（安全截屏 / 提交 issue）
sudo bash scripts/anytls/install-anytls-server.sh client-config --mask-password
```

### 2. 零停机密码轮换（`rotate-password`）

不重装二进制、不动防火墙与 `anytls-dedup`，原子替换密码文件并通过 `SIGUSR2` 热重载平滑生效，随后执行端到端 `health-probe` 校验；**若探针失败，自动回滚旧密码并恢复服务**：

```bash
# 自动生成 32 位安全随机密码并热轮换
sudo bash scripts/anytls/install-anytls-server.sh rotate-password --non-interactive

# 指定新密码轮换
sudo bash scripts/anytls/install-anytls-server.sh rotate-password --password 'your-new-strong-secret' --non-interactive
```

### 3. 查看日志（`logs`）

```bash
# 查看 anytls-server 最近 100 行日志
sudo bash scripts/anytls/install-anytls-server.sh logs

# 实时跟踪最近 50 行日志
sudo bash scripts/anytls/install-anytls-server.sh logs --lines 50 --follow

# 查看 anytls-dedup 解码器日志
sudo bash scripts/anytls/install-anytls-server.sh logs --dedup --lines 200
```

### 4. 健康自检（`doctor`）

```bash
sudo bash scripts/anytls/install-anytls-server.sh doctor
```

自动核查 systemd 单元状态、二进制与配置权限、监听端口、防火墙放行、回落目标、`anytls-dedup` 状态，并执行真实端到端 AnyTLS 协议探针。

---

## 零停机 `SIGUSR2` 升级与事务回滚机制

1. **两阶段候选验证**：`update` 时先在临时 `git worktree` 中构建并运行测试与 `systemd-analyze verify`，全部通过后才进入安装事务。
2. **文件级变更检测**：
   - 若二进制与配置均未变化，**不重启服务**，零连接抖动；
   - 若仅二进制 / 密码 / padding 变化，走 `systemctl reload`（`SIGUSR2` FD 交接）**不断开活跃连接**；
   - 若 `server.env` 或 systemd unit 变化，执行受控重启。
3. **自动事务回滚**：在替换文件、重载/重启、端到端探针、`doctor` 或源码树快进任一步失败时，事务自动还原旧二进制、旧配置、旧密码、旧 unit 与旧 Git 提交，确保服务不中断。
4. **`anytls-dedup` 白名单热刷**：仅编辑 `/etc/anytls/dedup-domains` 时通过 `SIGHUP` 热重载，不清空内存 LRU 缓存。

---

## 防火墙与 BBR 建议

- **本机防火墙**：脚本按 `ufw` → `firewalld` → `iptables` 顺序自动放行监听的 TCP 端口，并在 `/etc/anytls/firewall.state` 中记录受管规则；换端口或卸载时自动清理旧规则。若由外部编排管理防火墙，请加 `--no-firewall`。
- **云厂商安全组**：除本机防火墙外，请务必在云控制台安全组放行对应 `TCP` 端口（默认 `8443/tcp`）。
- **启用 BBR 拥塞控制**（推荐，改善弱网高延迟吞吐）：

```bash
cat <<'EOF' | sudo tee /etc/sysctl.d/99-anytls-bbr.conf
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
sudo sysctl --system
```

---

## 常见问题排查

1. **`another AnyTLS deployment is already running`（退出码 75）**
   - 同一时间仅允许一个部署/轮换事务持有 `/run/lock/anytls-server.install.lock`。确认无其他并发脚本运行后重试。
2. **`insufficient host memory for the recommended dedup profile`**
   - 小内存机器（< 640 MiB）请加 `--without-dedup` 安装，或配合 `--binary-url` + `--binary-sha256` 免编译安装。
3. **`source tree has tracked or untracked changes`**
   - 为避免覆盖手工改动，`update` 拒绝在脏工作区自动快进。清理或提交本地修改后再执行。
4. **验证脚本完整性（开发/CI）**
   ```bash
   bash -n scripts/anytls/*.sh
   bash scripts/anytls/test-installation.sh
   ```
