# 脱敏后证据（示例输出）

> 同一批证据，脱敏后可放入报告。结构、状态码、时间差均保留，仅敏感值被替换。

## 证据 1：登录接口未授权访问 + 会话固定（脱敏后）

```http
POST /api/login HTTP/1.1
Host: 10.20.33.x:8443
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
Cookie: JSESSIONID=9E8A****1E3F
Content-Type: application/json

{"username":"admin","password":"[REDACTED]"}

---

HTTP/1.1 200 OK
Content-Type: application/json
Set-Cookie: JSESSIONID=9E8A****1E3F; Path=/; HttpOnly

{"token":"eyJh****KyWj","role":"admin"}
```

> 已脱敏：内网 IP 隐藏主机位、明文口令、JWT Token。请求与响应的 JSESSIONID 打码后均为 `9E8A****1E3F`，可验证两处值一致（会话固定证据点保留）。

## 证据 2：SQL 注入时间盲注（脱敏后）

```
Parameter: q (GET)
    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind
    Payload: q=product' AND SLEEP(5)--
```

> ⚠️ 原始证据含 UNION SELECT 数据提取载荷（多字段 + 编码），已移除；仅保留验证性载荷 `SLEEP(5)`。原始工具输出未记录时间差数据，如需时间差佐证请在授权范围内重新采集。

## 证据 3：服务器日志（脱敏后）

```
192.168.15.x - - [02/Sep/2026:09:14:23 +0800] "POST /admin/login HTTP/1.1" 401 187
192.168.15.x - - [02/Sep/2026:09:14:26 +0800] "GET /admin/config.php.bak HTTP/1.1" 200 5123
10.20.33.x - - [02/Sep/2026:09:15:01 +0800] "POST /api/login HTTP/1.1" 200 348
```

> 已脱敏：内网 IP 隐藏主机位，保留网段；时间、状态码、请求路径保留，可复核。

## 证据 4：用户信息泄露接口响应（脱敏后）

```json
{
  "code": 0,
  "data": [
    {
      "id": 10086,
      "name": "张**",
      "phone": "138****5678",
      "email": "z***@163.com",
      "id_card": "110101****1234",
      "company": "Acme Corp"
    }
  ]
}
```

> 已脱敏：真实姓名、手机号、邮箱、身份证号按规则打码；用户 ID 与公司名保留（非敏感）；接口返回结构完整，可复核。
