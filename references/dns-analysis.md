# DNS 问题分析参考

## DNS 基础

### DNS 查询流程
```
客户端 → 本地 DNS 缓存 → 递归解析器 → 根服务器 → TLD 服务器 → 权威服务器
```

### DNS 记录类型
| 类型 | 代码 | 说明 |
|------|------|------|
| A | 1 | IPv4 地址 |
| AAAA | 28 | IPv6 地址 |
| CNAME | 5 | 别名记录 |
| MX | 15 | 邮件交换记录 |
| NS | 2 | 名称服务器 |
| PTR | 12 | 反向解析 |
| SOA | 6 | 授权起始 |
| TXT | 16 | 文本记录 |
| SRV | 33 | 服务记录 |

### DNS 响应码 (RCODE)
| 代码 | 名称 | 说明 |
|------|------|------|
| 0 | NOERROR | 成功 |
| 1 | FORMERR | 格式错误 |
| 2 | SERVFAIL | 服务器失败 |
| 3 | NXDOMAIN | 域名不存在 |
| 4 | NOTIMP | 未实现 |
| 5 | REFUSED | 拒绝 |

---

## DNS 问题分析

### 1. DNS 查询失败 (NXDOMAIN)

**含义**: 查询的域名不存在

**过滤器**: `dns.flags.rcode == 3`

**分析命令**:
```bash
# 查找 NXDOMAIN 响应
tshark -r file.pcap -Y "dns.flags.rcode == 3" -T fields -e frame.time -e dns.qry.name

# 统计失败的域名
tshark -r file.pcap -Y "dns.flags.rcode == 3" -T fields -e dns.qry.name | sort | uniq -c | sort -rn
```

**可能原因**:
- 域名拼写错误
- 域名未注册
- DNS 记录已删除
- DNS 缓存污染

---

### 2. DNS 服务器失败 (SERVFAIL)

**含义**: DNS 服务器无法处理查询

**过滤器**: `dns.flags.rcode == 2`

**分析命令**:
```bash
tshark -r file.pcap -Y "dns.flags.rcode == 2" -T fields -e frame.time -e dns.qry.name -e ip.src
```

**可能原因**:
- DNS 服务器故障
- 上游 DNS 不可达
- DNSSEC 验证失败
- 服务器过载

---

### 3. DNS 解析慢

**分析方法**:
```bash
# 查看 DNS 响应时间
tshark -r file.pcap -Y "dns.flags.response == 1" -T fields -e dns.qry.name -e dns.time | sort -t$'\t' -k2 -rn | head -20

# 响应时间 > 100ms
tshark -r file.pcap -Y "dns.time > 0.1" -T fields -e dns.qry.name -e dns.time

# 响应时间 > 500ms
tshark -r file.pcap -Y "dns.time > 0.5" -T fields -e dns.qry.name -e dns.time
```

**DNS 响应时间参考**:
| 范围 | 评级 |
|------|------|
| < 10ms | 优秀 (本地缓存) |
| 10-50ms | 良好 |
| 50-100ms | 一般 |
| 100-500ms | 较差 |
| > 500ms | 差 |

---

### 4. DNS 查询无响应

**分析方法**:
```bash
# 统计查询和响应数量
queries=$(tshark -r file.pcap -Y "dns.flags.response == 0" 2>/dev/null | wc -l)
responses=$(tshark -r file.pcap -Y "dns.flags.response == 1" 2>/dev/null | wc -l)
echo "查询: $queries, 响应: $responses, 差值: $((queries - responses))"

# 查找无响应的查询 (需要更复杂的分析)
# 比较 Transaction ID
tshark -r file.pcap -Y "dns.flags.response == 0" -T fields -e dns.id -e dns.qry.name | sort > queries.txt
tshark -r file.pcap -Y "dns.flags.response == 1" -T fields -e dns.id | sort > responses.txt
comm -23 queries.txt responses.txt
```

**可能原因**:
- DNS 服务器不可达
- 防火墙阻止 UDP 53
- DNS 服务器过载
- 网络丢包

---

### 5. DNS 被拒绝 (REFUSED)

**过滤器**: `dns.flags.rcode == 5`

**分析命令**:
```bash
tshark -r file.pcap -Y "dns.flags.rcode == 5" -T fields -e frame.time -e ip.src -e ip.dst -e dns.qry.name
```

**可能原因**:
- 客户端 IP 不在允许列表
- 递归查询被拒绝
- ACL 配置问题
- DNS 服务器策略限制

---

## Kubernetes/AKS DNS 问题

### CoreDNS 分析

**常见 CoreDNS 服务 IP**:
- `10.0.0.10` (Azure CNI 默认)
- `10.96.0.10` (kubenet 默认)

**分析命令**:
```bash
# 查看到 CoreDNS 的 DNS 流量
tshark -r file.pcap -Y "dns && (ip.dst == 10.0.0.10 || ip.dst == 10.96.0.10)"

# CoreDNS 响应错误
tshark -r file.pcap -Y "dns.flags.rcode != 0 && (ip.src == 10.0.0.10 || ip.src == 10.96.0.10)" -T fields -e dns.qry.name -e dns.flags.rcode

# 集群内部 DNS 查询 (svc.cluster.local)
tshark -r file.pcap -Y "dns.qry.name contains \"cluster.local\"" -T fields -e dns.qry.name -e dns.flags.rcode
```

### 常见 AKS DNS 问题

| 问题 | 表现 | 排查方向 |
|------|------|----------|
| CoreDNS Pod 不健康 | 大量 DNS 超时 | 检查 CoreDNS Pod 状态 |
| ndots 配置问题 | 外部域名解析慢 | 检查 Pod DNS 配置 |
| DNS 策略问题 | 特定 Pod 无法解析 | 检查 dnsPolicy 设置 |
| 上游 DNS 问题 | 外部域名失败 | 检查 Azure DNS 或自定义 DNS |

---

## DNS 综合分析脚本

```bash
#!/bin/bash
PCAP=$1

echo "=== DNS 分析报告 ==="
echo "文件: $PCAP"
echo ""

# 总查询/响应数
queries=$(tshark -r "$PCAP" -Y "dns.flags.response == 0" 2>/dev/null | wc -l)
responses=$(tshark -r "$PCAP" -Y "dns.flags.response == 1" 2>/dev/null | wc -l)
echo "DNS 查询: $queries"
echo "DNS 响应: $responses"
echo "未响应: $((queries - responses))"

echo ""
echo "=== 响应码统计 ==="
tshark -r "$PCAP" -Y "dns.flags.response == 1" -T fields -e dns.flags.rcode 2>/dev/null | sort | uniq -c | sort -rn | while read count code; do
    case $code in
        0) name="NOERROR" ;;
        1) name="FORMERR" ;;
        2) name="SERVFAIL" ;;
        3) name="NXDOMAIN" ;;
        5) name="REFUSED" ;;
        *) name="OTHER" ;;
    esac
    echo "  $name (code $code): $count"
done

echo ""
echo "=== 失败的域名 (Top 10) ==="
tshark -r "$PCAP" -Y "dns.flags.rcode != 0" -T fields -e dns.qry.name 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== 查询类型统计 ==="
tshark -r "$PCAP" -Y "dns.flags.response == 0" -T fields -e dns.qry.type 2>/dev/null | sort | uniq -c | sort -rn | while read count type; do
    case $type in
        1) name="A" ;;
        28) name="AAAA" ;;
        5) name="CNAME" ;;
        15) name="MX" ;;
        2) name="NS" ;;
        12) name="PTR" ;;
        33) name="SRV" ;;
        16) name="TXT" ;;
        *) name="TYPE$type" ;;
    esac
    echo "  $name: $count"
done

echo ""
echo "=== 慢 DNS 查询 (>100ms, Top 10) ==="
tshark -r "$PCAP" -Y "dns.time > 0.1" -T fields -e dns.qry.name -e dns.time 2>/dev/null | sort -t$'\t' -k2 -rn | head -10

echo ""
echo "=== DNS 服务器统计 ==="
tshark -r "$PCAP" -Y "dns.flags.response == 0" -T fields -e ip.dst 2>/dev/null | sort | uniq -c | sort -rn | head -5
```
