# WireGuardManager

单二进制的 WireGuard Web 管理端 (Go + 内嵌前端)。

功能：管理员登录、客户端增删改/启停、客户端 .conf 下载与二维码、接口状态与流量统计、服务端配置与启停 (wg-quick)、热加载 (`wg syncconf`)、Docker 部署。

## 运行
```
go build -o wgmanager . && sudo ./wgmanager     # 需 root + wireguard-tools
# 或
docker compose up -d --build
```
访问 http://服务器:8080 。首次启动若未设置 `WGM_ADMIN_PASS`，随机密码会打印在日志中。

## 环境变量
| 变量 | 默认 | 说明 |
|---|---|---|
| WGM_LISTEN | :8080 | Web 监听地址 |
| WGM_DATA | ./data | 数据目录 (data.json，含密钥，权限 600) |
| WGM_CONF_DIR | /etc/wireguard | wg-quick 配置目录 |
| WGM_ENDPOINT | your.server.ip:51820 | 首次初始化的公网地址 |
| WGM_ADMIN_USER / WGM_ADMIN_PASS | admin / 随机 | 首次初始化管理员 |
| WGM_AUTOSTART | 1 | 启动时自动拉起接口 |
| WGM_DRY_RUN | | =1 时不调用 wg 命令 (开发调试) |

## 安全提示
建议置于 HTTPS 反向代理之后；登录有每 IP 5 次/10 分钟限速，会话 Cookie 为 HttpOnly + SameSite=Strict。
