# HTTP 问题分析参考

## HTTP 基础

### HTTP 请求方法
| 方法 | 说明 | 幂等 |
|------|------|------|
| GET | 获取资源 | 是 |
| POST | 创建资源 | 否 |
| PUT | 更新/创建资源 | 是 |
| DELETE | 删除资源 | 是 |
| PATCH | 部分更新 | 否 |
| HEAD | 获取头信息 | 是 |
| OPTIONS | 获取支持的方法 | 是 |

### HTTP 状态码分类
| 范围 | 分类 | 说明 |
|------|------|------|
| 1xx | 信息 | 请求已接收，继续处理 |
| 2xx | 成功 | 请求成功 |
| 3xx | 重定向 | 需要进一步操作 |
| 4xx | 客户端错误 | 请求有误 |
| 5xx | 服务器错误 | 服务器处理失败 |

---

## HTTP 状态码详解

### 2xx 成功
| 代码 | 名称 | 说明 |
|------|------|------|
| 200 | OK | 成功 |
| 201 | Created | 已创建 |
| 204 | No Content | 成功但无返回内容 |
| 206 | Partial Content | 部分内容 (Range 请求) |

### 3xx 重定向
| 代码 | 名称 | 说明 |
|------|------|------|
| 301 | Moved Permanently | 永久重定向 |
| 302 | Found | 临时重定向 |
| 304 | Not Modified | 缓存有效 |
| 307 | Temporary Redirect | 临时重定向 (保持方法) |
| 308 | Permanent Redirect | 永久重定向 (保持方法) |

### 4xx 客户端错误
| 代码 | 名称 | 说明 | 常见原因 |
|------|------|------|----------|
| 400 | Bad Request | 请求格式错误 | JSON 格式错误、参数缺失 |
| 401 | Unauthorized | 未认证 | Token 无效/过期 |
| 403 | Forbidden | 禁止访问 | 权限不足 |
| 404 | Not Found | 资源不存在 | URL 错误、资源已删除 |
| 405 | Method Not Allowed | 方法不允许 | 用 GET 访问 POST 接口 |
| 408 | Request Timeout | 请求超时 | 客户端发送太慢 |
| 413 | Payload Too Large | 请求体过大 | 上传文件太大 |
| 429 | Too Many Requests | 请求过多 | 限流/Rate Limit |

### 5xx 服务器错误
| 代码 | 名称 | 说明 | 常见原因 |
|------|------|------|----------|
| 500 | Internal Server Error | 服务器内部错误 | 代码异常、配置错误 |
| 502 | Bad Gateway | 网关错误 | 后端服务不可达 |
| 503 | Service Unavailable | 服务不可用 | 服务过载、维护中 |
| 504 | Gateway Timeout | 网关超时 | 后端响应太慢 |

---

## HTTP 问题分析

### 1. HTTP 4xx 错误分析

**过滤器**: `http.response.code >= 400 && http.response.code < 500`

**分析命令**:
```bash
# 4xx 错误统计
tshark -r file.pcap -Y "http.response.code >= 400 && http.response.code < 500" -T fields -e http.response.code | sort | uniq -c | sort -rn

# 4xx 错误详情
tshark -r file.pcap -Y "http.response.code >= 400 && http.response.code < 500" -T fields -e frame.time -e http.response.code -e http.request.uri

# 按 URI 统计 4xx
tshark -r file.pcap -Y "http.response.code >= 400 && http.response.code < 500" -T fields -e http.request.uri | sort | uniq -c | sort -rn | head -10
```

### 2. HTTP 5xx 错误分析

**过滤器**: `http.response.code >= 500`

**分析命令**:
```bash
# 5xx 错误统计
tshark -r file.pcap -Y "http.response.code >= 500" -T fields -e http.response.code | sort | uniq -c | sort -rn

# 5xx 错误时间线
tshark -r file.pcap -Y "http.response.code >= 500" -T fields -e frame.time -e http.response.code -e http.request.uri

# 5xx 错误速率
tshark -r file.pcap -Y "http.response.code >= 500" -q -z io,stat,1
```

### 3. HTTP 响应时间分析

**过滤器**: `http.time`

**分析命令**:
```bash
# 慢请求 (>1秒)
tshark -r file.pcap -Y "http.time > 1" -T fields -e http.request.uri -e http.time | sort -t$'\t' -k2 -rn

# 响应时间统计
tshark -r file.pcap -Y "http.time" -T fields -e http.time | \
    awk '{sum+=$1; count++; if($1>max) max=$1} END {print "平均:", sum/count, "秒, 最大:", max, "秒"}'

# 按 URI 统计平均响应时间
tshark -r file.pcap -Y "http.time" -T fields -e http.request.uri -e http.time | \
    awk -F'\t' '{sum[$1]+=$2; count[$1]++} END {for(uri in sum) print uri, sum[uri]/count[uri]}' | sort -k2 -rn | head -10
```

### 4. HTTP 请求/响应配对分析

**分析命令**:
```bash
# 统计请求数
requests=$(tshark -r file.pcap -Y "http.request" | wc -l)
responses=$(tshark -r file.pcap -Y "http.response" | wc -l)
echo "请求: $requests, 响应: $responses"

# 按方法统计请求
tshark -r file.pcap -Y "http.request" -T fields -e http.request.method | sort | uniq -c | sort -rn

# 按主机统计请求
tshark -r file.pcap -Y "http.request" -T fields -e http.host | sort | uniq -c | sort -rn | head -10
```

---

## 特定场景分析

### 502 Bad Gateway 分析

**常见原因**:
- 后端服务宕机
- 连接被拒绝
- 后端响应超时
- 负载均衡器配置错误

**分析步骤**:
```bash
# 1. 统计 502 错误
tshark -r file.pcap -Y "http.response.code == 502" | wc -l

# 2. 检查 502 时间分布
tshark -r file.pcap -Y "http.response.code == 502" -T fields -e frame.time | head -20

# 3. 检查对应的请求 URI
tshark -r file.pcap -Y "http.response.code == 502" -T fields -e http.request.uri | sort | uniq -c | sort -rn

# 4. 检查是否有到后端的 TCP RST
tshark -r file.pcap -Y "tcp.flags.reset == 1" -T fields -e ip.src -e ip.dst | head -20
```

### 503 Service Unavailable 分析

**常见原因**:
- 服务过载
- 维护模式
- 资源耗尽
- 熔断器打开

**分析步骤**:
```bash
# 1. 503 错误统计
tshark -r file.pcap -Y "http.response.code == 503" | wc -l

# 2. 检查 Retry-After 头
tshark -r file.pcap -Y "http.response.code == 503" -T fields -e http.retry_after

# 3. 503 时间分布 (是否突发)
tshark -r file.pcap -Y "http.response.code == 503" -q -z io,stat,1
```

### 504 Gateway Timeout 分析

**常见原因**:
- 后端处理太慢
- 数据库查询超时
- 外部 API 调用超时
- 网络延迟高

**分析步骤**:
```bash
# 1. 504 错误统计
tshark -r file.pcap -Y "http.response.code == 504" | wc -l

# 2. 检查对应请求的 URI
tshark -r file.pcap -Y "http.response.code == 504" -T fields -e http.request.uri | sort | uniq -c | sort -rn

# 3. 检查整体 HTTP 响应时间
tshark -r file.pcap -Y "http.time" -T fields -e http.time | sort -rn | head -10
```

### 429 Too Many Requests (限流) 分析

**分析步骤**:
```bash
# 1. 429 错误统计
tshark -r file.pcap -Y "http.response.code == 429" | wc -l

# 2. 被限流的客户端
tshark -r file.pcap -Y "http.response.code == 429" -T fields -e ip.src | sort | uniq -c | sort -rn

# 3. 检查 Rate Limit 相关头
tshark -r file.pcap -Y "http.response.code == 429" -T fields -e http.x_ratelimit_limit -e http.x_ratelimit_remaining

# 4. 请求频率分析
tshark -r file.pcap -Y "http.request" -T fields -e ip.src | sort | uniq -c | sort -rn | head -10
```

---

## HTTP/2 分析

**过滤器**: `http2`

**分析命令**:
```bash
# HTTP/2 流量
tshark -r file.pcap -Y "http2"

# HTTP/2 错误
tshark -r file.pcap -Y "http2.type == 3"  # RST_STREAM
tshark -r file.pcap -Y "http2.type == 7"  # GOAWAY

# HTTP/2 设置
tshark -r file.pcap -Y "http2.type == 4"  # SETTINGS
```

---

## HTTP 分析综合脚本

```bash
#!/bin/bash
PCAP=$1

echo "=== HTTP 分析报告 ==="
echo "文件: $PCAP"
echo ""

echo "=== 请求统计 ==="
echo "总请求数: $(tshark -r "$PCAP" -Y "http.request" 2>/dev/null | wc -l)"
echo "总响应数: $(tshark -r "$PCAP" -Y "http.response" 2>/dev/null | wc -l)"

echo ""
echo "=== 请求方法分布 ==="
tshark -r "$PCAP" -Y "http.request" -T fields -e http.request.method 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 响应码分布 ==="
tshark -r "$PCAP" -Y "http.response" -T fields -e http.response.code 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 错误统计 ==="
echo "4xx 错误: $(tshark -r "$PCAP" -Y "http.response.code >= 400 && http.response.code < 500" 2>/dev/null | wc -l)"
echo "5xx 错误: $(tshark -r "$PCAP" -Y "http.response.code >= 500" 2>/dev/null | wc -l)"

echo ""
echo "=== 错误详情 ==="
echo "400 Bad Request: $(tshark -r "$PCAP" -Y "http.response.code == 400" 2>/dev/null | wc -l)"
echo "401 Unauthorized: $(tshark -r "$PCAP" -Y "http.response.code == 401" 2>/dev/null | wc -l)"
echo "403 Forbidden: $(tshark -r "$PCAP" -Y "http.response.code == 403" 2>/dev/null | wc -l)"
echo "404 Not Found: $(tshark -r "$PCAP" -Y "http.response.code == 404" 2>/dev/null | wc -l)"
echo "429 Too Many Requests: $(tshark -r "$PCAP" -Y "http.response.code == 429" 2>/dev/null | wc -l)"
echo "500 Internal Server Error: $(tshark -r "$PCAP" -Y "http.response.code == 500" 2>/dev/null | wc -l)"
echo "502 Bad Gateway: $(tshark -r "$PCAP" -Y "http.response.code == 502" 2>/dev/null | wc -l)"
echo "503 Service Unavailable: $(tshark -r "$PCAP" -Y "http.response.code == 503" 2>/dev/null | wc -l)"
echo "504 Gateway Timeout: $(tshark -r "$PCAP" -Y "http.response.code == 504" 2>/dev/null | wc -l)"

echo ""
echo "=== 慢请求 (>1秒) Top 10 ==="
tshark -r "$PCAP" -Y "http.time > 1" -T fields -e http.request.uri -e http.time 2>/dev/null | sort -t$'\t' -k2 -rn | head -10

echo ""
echo "=== 请求主机 Top 10 ==="
tshark -r "$PCAP" -Y "http.request" -T fields -e http.host 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== 错误 URI Top 10 ==="
tshark -r "$PCAP" -Y "http.response.code >= 400" -T fields -e http.request.uri 2>/dev/null | sort | uniq -c | sort -rn | head -10
```
