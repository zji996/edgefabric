# AnyTLS Console 共存安装与运维指南

`anytls-console` 是单二进制多 Key AnyTLS v1/v2 服务端与内嵌 Web 管理控制台，默认设计为与现有老 `anytls-server`（`:8443`）**全维度零冲突共存**：

| 维度 | 老 `anytls-server` | 新 `anytls-console` |
| --- | --- | --- |
| Systemd 服务名 | `anytls-server` | `anytls-console` |
| 系统用户 | `anytls` | `anytls-console` |
| 数据面端口 | `0.0.0.0:8443` | `0.0.0.0:9443`（默认避让 `:8443`） |
| Web 控制台 | 无 | `127.0.0.1:19443`（仅本机监听） |
| 配置目录 | `/etc/anytls/` | `/etc/anytls-console/` |
| 数据目录 | - | `/var/lib/anytls-console/` |
| 二进制路径 | `/usr/local/bin/anytls-server` | `/usr/local/bin/anytls-console` |

---

## 1. 一键共存安装

```bash
# 预览安装计划（零文件写入、零 systemctl/ufw 调用）
sudo bash scripts/anytls-console/install-anytls-console.sh install \
  --server-name your.domain.example --non-interactive --dry-run

# 安装并启动（默认 :9443 + 127.0.0.1:19443，不触碰 /etc/anytls/）
sudo bash scripts/anytls-console/install-anytls-console.sh install \
  --server-name your.domain.example --non-interactive

# 如需安装时自动导入老 :8443 密码（只读 /etc/anytls/server.password）
sudo bash scripts/anytls-console/install-anytls-console.sh install \
  --server-name your.domain.example --import-legacy --non-interactive
```

首次启动会自动生成高熵随机管理员密码并写入 `/var/lib/anytls-console/admin.json`（`0600`），通过日志查看一次初始密码：

```bash
sudo bash scripts/anytls-console/install-anytls-console.sh logs -n 50 --no-pager
```

---

## 2. 访问 Web 控制台

### 方式 A：SSH 端口转发（推荐，无需公网暴露控制台）

```bash
ssh -N -L 19443:127.0.0.1:19443 root@<your-server>
# 浏览器打开 http://127.0.0.1:19443
```

### 方式 B：Caddy HTTPS 反向代理

一键生成可直接粘贴进 `/etc/caddy/Caddyfile` 的反代配置：

```bash
bash scripts/anytls-console/install-anytls-console.sh caddy-snippet --domain console.example.com
```

---

## 3. 从老 `:8443` 平滑迁移

1. 在 Web 控制台点击 **「导入老 :8443 密码」**，或执行命令行：
   ```bash
   sudo bash scripts/anytls-console/install-anytls-console.sh import-legacy
   ```
2. 使用客户端测试连接新端口 `:9443`（旧密码与新建多 Key 均可同时接入）。
3. 确认全部客户端已切换至 `:9443`（或已改用独立 Key）后，再按需停用老 `anytls-server`。

---

## 4. 常用运维与隔离测试

```bash
# 查看状态与老 :8443 共存检测
sudo bash scripts/anytls-console/install-anytls-console.sh status

# 重置管理员密码（留空随机生成并打印）
sudo bash scripts/anytls-console/install-anytls-console.sh reset-admin

# 卸载（不触碰老 anytls-server 与 /etc/anytls/）
sudo bash scripts/anytls-console/install-anytls-console.sh uninstall --purge --yes

# 运行隔离回归测试（无需 root、不修改系统）
bash scripts/anytls-console/test-console-installation.sh
```
