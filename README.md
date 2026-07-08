# Network Stats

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
