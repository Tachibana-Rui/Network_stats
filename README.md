# Network Stats
<img width="2559" height="716" alt="network_stats_screenshot" src="https://github.com/user-attachments/assets/73d2c787-0f3e-4f9b-b2ea-0c70c94e2da3" />

轻量级 Linux 本机网络连接统计工具。初版包含：

- YAML 配置 FastAPI 监听地址和端口
- SQLite 存储按时间桶累计的 IP 入站/出站流量
- Linux `/proc/net/tcp*` 当前连接数展示
- 日志文件大小、数据库大小展示
- FastAPI API 与前端页面
- 登录页和签名会话 cookie 鉴权
- 可选 nftables 统计与封禁入口

## 安装

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 启动

```bash
python run.py --config config.yaml
```

端口在 `config.yaml` 中配置：

```yaml
server:
  host: 0.0.0.0
  port: 8080
```

访问：

```text
http://服务器IP:8080/
```

## 容器化部署

如果要统计和封禁宿主机网络，容器需要共享宿主机网络命名空间，并获得 `NET_ADMIN` 权限。项目已提供：

```text
Dockerfile
compose.yaml
config.container.yaml
```

### 服务器上直接构建

先生成管理口令：

```bash
openssl rand -hex 32
```

把生成的值写入 `config.container.yaml`：

```yaml
auth:
  enabled: true
  admin_token: "your-generated-token"
```

启动：

```bash
docker compose up -d --build
```

查看日志：

```bash
docker logs -f network-stats
```

检查健康状态：

```bash
curl http://127.0.0.1:8080/api/health
```

浏览器访问：

```text
http://服务器IP:8080/
```

### 离线打包传到服务器

在构建机上：

```bash
docker build -t network-stats:latest .
docker save network-stats:latest | gzip > network-stats.tar.gz
```

把这些文件传到服务器：

```text
network-stats.tar.gz
compose.yaml
config.container.yaml
```

服务器上：

```bash
gunzip -c network-stats.tar.gz | docker load
mkdir -p data logs
docker compose up -d
```

### compose 配置说明

`compose.yaml` 默认使用：

```yaml
network_mode: host
cap_add:
  - NET_ADMIN
  - NET_RAW
```

这让容器内的 `nft` 命令作用于宿主机网络命名空间。因为使用了 `network_mode: host`，不要再配置 `ports:`；监听端口由 `config.container.yaml` 的 `server.port` 决定。

SQLite 和日志通过卷持久化：

```yaml
volumes:
  - ./config.container.yaml:/app/config.yaml:ro
  - ./data:/var/lib/netstats
  - ./logs:/var/log/netstats
```

如果只想运行 Web 页面和状态检查，不操作宿主机 nftables，可以在 `config.container.yaml` 中关闭：

```yaml
nftables:
  enabled: false
```

同时可以从 `compose.yaml` 中移除 `network_mode: host` 和 `cap_add`，改成普通端口映射：

```yaml
ports:
  - "8080:8080"
```

## Linux 权限

nftables 统计和封禁需要 root 或 `CAP_NET_ADMIN`。如果只是查看页面、连接数、日志大小，可以把 `config.yaml` 中的 `nftables.enabled` 设为 `false`。

```yaml
nftables:
  enabled: false
```

## 登录鉴权

默认开启网页登录鉴权：

```yaml
auth:
  enabled: true
  admin_token: "replace-with-a-long-random-token"
```

`admin_token` 为空时服务会失败关闭：除 `/login` 和 `/api/health` 外，页面和 API 都不会暴露数据。设置 token 并重启后，浏览器访问 `/` 会跳转到 `/login`，登录成功后使用 HttpOnly 签名 cookie 访问管理页。

CLI/API 仍可使用请求头：

```text
X-Admin-Token: your-token
Authorization: Bearer your-token
```

如果只在可信本机调试，可以显式关闭鉴权：

```yaml
auth:
  enabled: false
```

公网部署建议放在 HTTPS 反向代理后，并设置：

```yaml
auth:
  secure_cookie: true
```

## API

```text
GET    /api/status
GET    /api/top?k=20&minutes=60&direction=all
GET    /api/blocks
POST   /api/block
DELETE /api/block/{ip}
POST   /api/collector/run
```

封禁示例：

```bash
curl -X POST http://127.0.0.1:8080/api/block \
  -H 'Content-Type: application/json' \
  -H 'X-Admin-Token: your-token' \
  -d '{"ips":["203.0.113.10"],"reason":"manual"}'
```

## systemd 示例

```ini
[Unit]
Description=Network Stats
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/network-stats
ExecStart=/opt/network-stats/.venv/bin/python /opt/network-stats/run.py --config /opt/network-stats/config.yaml
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```
