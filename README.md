# Traffic Query API

基于 [port-traffic-dog](https://github.com/zywe03/realm-xwPF) 的端口流量查询 API，通过 token 机制实现多用户分端口流量查询。

## 功能

- 按端口查询实时流量（上行/下行/总计/剩余）
- 自动从 nftables counters 或 traffic_data.json 读取流量数据
- 自动从 port-traffic-dog 配置中读取流量配额，计算剩余流量
- 支持双向/单向计费模式
- Admin token 管理用户 token，每个 token 只能查询指定端口
- 启动时自动保存 token 信息到 tokens.txt

## 安装

在 VPS 上执行（需要已安装 Go 和 port-traffic-dog）：

```bash
git clone https://github.com/gibaragibara/traffic-query-api.git
cd traffic-query-api
bash install.sh
```

安装完成后会输出 Admin Token，请妥善保管。

## API 接口

### 查询单个端口流量

```
GET /api/traffic?port=8388&token=USER_TOKEN
```

返回示例：

```json
{"上行":"2.40 GB","下行":"9.40 GB","总共":"11.80 GB","剩余":"188.20 GB"}
```

### 查询所有端口流量

```
GET /api/traffic/all?token=TOKEN
```

Admin token 可查看所有端口，普通 token 只能查看已授权的端口。

### 生成用户 Token

```
GET /api/admin/token/generate?token=ADMIN_TOKEN&ports=8388,8443
```

### 列出所有 Token

```
GET /api/admin/token/list?token=ADMIN_TOKEN
```

### 删除 Token

```
GET /api/admin/token/delete?token=ADMIN_TOKEN&delete=USER_TOKEN
```

## 配置文件

配置文件位于 `/etc/traffic-query-api/config.json`：

```json
{
    "listen": 9876,
    "admin_token": "你的管理员token",
    "tokens": {}
}
```

## 服务管理

```bash
# 查看状态
systemctl status traffic-query-api

# 查看日志
journalctl -u traffic-query-api -f

# 重启服务
systemctl restart traffic-query-api
```
