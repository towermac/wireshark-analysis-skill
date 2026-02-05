# Wireshark Network Traffic Analysis Skill

AKS/Azure 技术支持专用网络抓包分析 Skill - 自动分析 PCAP 文件、诊断网络问题、生成分析报告。

## Trigger

当用户描述以下场景时自动触发：
- "分析这个 pcap 文件"
- "网络抓包分析"
- "TCP 重传问题"
- "DNS 解析失败"
- "HTTP 502/503 错误"
- "网络延迟高"
- "连接超时"
- "TLS 握手失败"
- "AKS 网络问题抓包"

## Inputs / Prerequisites

### Required Tools
```bash
# 检查必要工具
which tshark || echo "需要安装: apt-get install tshark"
which capinfos || echo "需要安装: apt-get install wireshark-common"
which tcpdump || echo "可选安装: apt-get install tcpdump"
```

### Supported File Formats
- `.pcap` - 标准抓包格式
- `.pcapng` - 新一代抓包格式
- `.cap` - 兼容格式
- `.gz` - 压缩的抓包文件

### Technical Requirements
- 理解网络协议 (TCP, UDP, HTTP, DNS, TLS)
- 熟悉 IP 地址和端口
- 了解 OSI 模型
- 了解常见攻击模式

---

## Workflow

### Step 0: 文件预处理

**检查并解压文件（如需要）：**
```bash
# 如果是 .gz 文件，先解压
gunzip -k filename.pcap.gz

# 获取文件基本信息
capinfos -c -d -e -y filename.pcap
```

### Step 1: 获取抓包概览

**使用 capinfos 获取基本信息：**
```bash
capinfos filename.pcap
```

输出示例：
```
File name:           filename.pcap
File type:           Wireshark/tcpdump/... - pcap
File encapsulation:  Ethernet
Packet size limit:   file hdr: 65535 bytes
Number of packets:   12345
File size:           1234567 bytes
Data size:           1200000 bytes
Capture duration:    300.123456 seconds
First packet time:   2024-01-15 10:00:00.000000
Last packet time:    2024-01-15 10:05:00.123456
```

### Step 2: 协议分布分析

**获取协议层次统计：**
```bash
tshark -r filename.pcap -q -z io,phs
```

### Step 3: 问题分类与针对性分析

根据用户描述的问题或自动检测，选择对应的分析模块。

### Step 4: 生成诊断报告

基于分析结果生成结构化报告。

---

## 网络问题分类与分析

### 🔴 传输层问题 (TCP/UDP)

| 问题类型 | 关键词 | tshark 过滤器 | 分析命令 |
|----------|--------|---------------|----------|
| TCP 重传 | retransmission | `tcp.analysis.retransmission` | `tshark -r file.pcap -Y "tcp.analysis.retransmission" -q -z io,stat,1` |
| TCP 快速重传 | fast retransmission | `tcp.analysis.fast_retransmission` | `tshark -r file.pcap -Y "tcp.analysis.fast_retransmission"` |
| TCP 重复 ACK | duplicate ack | `tcp.analysis.duplicate_ack` | `tshark -r file.pcap -Y "tcp.analysis.duplicate_ack"` |
| TCP 乱序 | out of order | `tcp.analysis.out_of_order` | `tshark -r file.pcap -Y "tcp.analysis.out_of_order"` |
| TCP 零窗口 | zero window | `tcp.analysis.zero_window` | `tshark -r file.pcap -Y "tcp.analysis.zero_window"` |
| TCP 窗口已满 | window full | `tcp.analysis.window_full` | `tshark -r file.pcap -Y "tcp.analysis.window_full"` |
| TCP RST | reset, 连接重置 | `tcp.flags.reset == 1` | `tshark -r file.pcap -Y "tcp.flags.reset == 1" -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport` |
| TCP 连接超时 | timeout, SYN 无响应 | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | `tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0"` |
| TCP Keep-Alive | keepalive | `tcp.analysis.keep_alive` | `tshark -r file.pcap -Y "tcp.analysis.keep_alive"` |
| TCP 半开连接 | half-open | 分析 SYN 无 SYN-ACK | 统计 SYN vs SYN-ACK 数量 |
| 端口不可达 | port unreachable | `icmp.type == 3 && icmp.code == 3` | `tshark -r file.pcap -Y "icmp.type == 3 && icmp.code == 3"` |

**TCP 综合分析命令：**
```bash
# 获取 TCP 专家信息
tshark -r file.pcap -q -z expert,note,tcp

# 统计 TCP 会话
tshark -r file.pcap -q -z conv,tcp

# TCP 重传统计
tshark -r file.pcap -Y "tcp.analysis.retransmission" | wc -l
```

---

### 🟠 应用层问题 (HTTP/HTTPS/DNS/TLS)

| 问题类型 | 关键词 | tshark 过滤器 | 分析命令 |
|----------|--------|---------------|----------|
| HTTP 4xx 错误 | 400, 401, 403, 404 | `http.response.code >= 400 && http.response.code < 500` | `tshark -r file.pcap -Y "http.response.code >= 400 && http.response.code < 500" -T fields -e http.response.code -e http.request.uri` |
| HTTP 5xx 错误 | 500, 502, 503, 504 | `http.response.code >= 500` | `tshark -r file.pcap -Y "http.response.code >= 500" -T fields -e frame.time -e http.response.code -e http.request.uri` |
| HTTP 慢响应 | slow response | `http.time > 1` | `tshark -r file.pcap -Y "http.time > 1" -T fields -e http.request.uri -e http.time` |
| DNS 解析失败 | NXDOMAIN, SERVFAIL | `dns.flags.rcode != 0` | `tshark -r file.pcap -Y "dns.flags.rcode != 0" -T fields -e dns.qry.name -e dns.flags.rcode` |
| DNS 解析慢 | DNS latency | `dns.time > 0.1` | `tshark -r file.pcap -Y "dns.time > 0.1" -T fields -e dns.qry.name -e dns.time` |
| TLS 握手失败 | TLS handshake failure | `tls.alert_message` | `tshark -r file.pcap -Y "tls.alert_message" -T fields -e ip.src -e ip.dst -e tls.alert_message.desc` |
| 证书错误 | certificate error | `tls.alert_message.description == 42` 或 `46` | `tshark -r file.pcap -Y "tls.handshake.type == 11"` |
| TLS 版本问题 | TLS version | `tls.handshake.version` | `tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e tls.handshake.version` |

**HTTP 分析命令：**
```bash
# HTTP 请求统计
tshark -r file.pcap -Y "http.request" -T fields -e http.request.method -e http.host -e http.request.uri | sort | uniq -c | sort -rn

# HTTP 响应码分布
tshark -r file.pcap -Y "http.response" -T fields -e http.response.code | sort | uniq -c | sort -rn

# HTTP 响应时间分析
tshark -r file.pcap -q -z http,stat
```

**DNS 分析命令：**
```bash
# DNS 查询统计
tshark -r file.pcap -Y "dns.flags.response == 0" -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head -20

# DNS 错误统计
tshark -r file.pcap -Y "dns.flags.rcode != 0" -T fields -e dns.qry.name -e dns.flags.rcode

# DNS 响应时间
tshark -r file.pcap -Y "dns.flags.response == 1" -T fields -e dns.qry.name -e dns.time | sort -t$'\t' -k2 -rn | head -20
```

**TLS 分析命令：**
```bash
# TLS 版本统计
tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e tls.handshake.version | sort | uniq -c

# TLS 握手失败
tshark -r file.pcap -Y "tls.alert_message" -T fields -e frame.time -e ip.src -e ip.dst -e tls.alert_message.desc

# 证书信息
tshark -r file.pcap -Y "tls.handshake.type == 11" -T fields -e tls.handshake.certificate
```

---

### 🟡 网络层问题 (IP/ICMP/路由)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|----------|--------|---------------|------|
| TTL 过期 | TTL expired | `icmp.type == 11` | 路由环路或跳数过多 |
| 目标不可达 | destination unreachable | `icmp.type == 3` | 网络/主机/端口不可达 |
| 分片问题 | fragmentation | `ip.flags.mf == 1 or ip.frag_offset > 0` | IP 分片/重组问题 |
| MTU 问题 | MTU, fragmentation needed | `icmp.type == 3 && icmp.code == 4` | 需要分片但设置了 DF |
| ICMP 重定向 | ICMP redirect | `icmp.type == 5` | 路由重定向 |
| IP 地址冲突 | IP conflict | 相同 IP 不同 MAC | IP 地址重复 |

**ICMP 分析命令：**
```bash
# ICMP 错误统计
tshark -r file.pcap -Y "icmp" -T fields -e icmp.type -e icmp.code | sort | uniq -c | sort -rn

# 目标不可达详情
tshark -r file.pcap -Y "icmp.type == 3" -T fields -e frame.time -e ip.src -e ip.dst -e icmp.code
```

---

### 🟢 数据链路层问题 (ARP/MAC/VLAN)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|----------|--------|---------------|------|
| ARP 欺骗 | ARP spoofing | `arp.duplicate-address-detected` | MAC 地址欺骗 |
| ARP 无响应 | ARP timeout | `arp.opcode == 1` | 目标主机离线或隔离 |
| VLAN 问题 | VLAN tagging | `vlan` | 802.1Q VLAN 配置问题 |

**ARP 分析命令：**
```bash
# ARP 请求/响应统计
tshark -r file.pcap -Y "arp" -T fields -e arp.opcode -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 | sort | uniq -c

# 检测 ARP 欺骗 (同一 IP 多个 MAC)
tshark -r file.pcap -Y "arp.opcode == 2" -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac | sort | uniq | awk -F'\t' '{print $1}' | sort | uniq -d
```

---

### 🔵 性能问题 (延迟/吞吐量/抖动)

| 问题类型 | 关键词 | 分析方法 | 说明 |
|----------|--------|----------|------|
| 高延迟 | latency, RTT | `tcp.analysis.ack_rtt` | 往返时间过长 |
| 抖动 | jitter | RTT 标准差 | 延迟不稳定 |
| 带宽不足 | bandwidth, throughput | IO Graph 分析 | 吞吐量低于预期 |
| 拥塞 | congestion | 重传 + 窗口变化 | 网络拥塞导致丢包 |

**性能分析命令：**
```bash
# RTT 分析
tshark -r file.pcap -Y "tcp.analysis.ack_rtt" -T fields -e ip.src -e ip.dst -e tcp.analysis.ack_rtt | awk -F'\t' '{sum+=$3; count++} END {print "Average RTT:", sum/count, "seconds"}'

# 吞吐量统计
tshark -r file.pcap -q -z io,stat,1

# 每秒数据包数
tshark -r file.pcap -q -z io,stat,1,"COUNT(frame)"
```

---

### 🟣 安全问题 (攻击/异常流量)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|----------|--------|---------------|------|
| SYN Flood | SYN flood | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | SYN 攻击 |
| 端口扫描 | port scan | 短时间内连接多端口 | 探测开放端口 |
| DDoS | DDoS, 大量请求 | 流量异常峰值 | 分布式拒绝服务 |
| ARP 攻击 | ARP attack | 大量 ARP 包 | ARP 欺骗/泛洪 |
| DNS 放大攻击 | DNS amplification | DNS 响应远大于请求 | 利用 DNS 放大流量 |

**安全分析命令：**
```bash
# SYN Flood 检测
tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src | sort | uniq -c | sort -rn | head -10

# 端口扫描检测 (单个源访问多个端口)
tshark -r file.pcap -Y "tcp.flags.syn == 1" -T fields -e ip.src -e tcp.dstport | sort | uniq | cut -f1 | sort | uniq -c | sort -rn | head -10

# 大流量源
tshark -r file.pcap -T fields -e ip.src | sort | uniq -c | sort -rn | head -10
```

---

### ⚪ 云/容器网络问题 (AKS/Azure 特定)

| 问题类型 | 关键词 | 分析要点 | 说明 |
|----------|--------|----------|------|
| Pod 间通信失败 | pod-to-pod | 检查 CNI 封装 | Kubernetes 网络问题 |
| Service 不通 | ClusterIP, NodePort | 检查 DNAT/SNAT | K8s Service 问题 |
| Ingress 问题 | ingress, 502, 503 | 检查 LB 探测 | 入口控制器问题 |
| NSG 阻断 | NSG, blocked | 检查 RST/无响应 | Azure 网络安全组 |
| SNAT 端口耗尽 | SNAT exhaustion | 出站连接失败 | SNAT 端口不足 |
| MTU 问题 (overlay) | overlay MTU | VXLAN/Geneve 封装 | 封装导致的 MTU 问题 |
| CoreDNS 问题 | CoreDNS, kube-dns | DNS 超时/失败 | K8s DNS 问题 |

**AKS 网络分析命令：**
```bash
# 检查 VXLAN 封装流量 (Azure CNI overlay)
tshark -r file.pcap -Y "vxlan"

# 检查到 API Server 的连接
tshark -r file.pcap -Y "tcp.port == 443" -T fields -e ip.dst | sort | uniq -c | sort -rn

# DNS 到 CoreDNS (通常是 10.0.0.10 或 kube-dns 服务 IP)
tshark -r file.pcap -Y "dns && ip.dst == 10.0.0.10" -T fields -e dns.qry.name -e dns.flags.rcode

# 检查 MTU 相关 ICMP
tshark -r file.pcap -Y "icmp.type == 3 && icmp.code == 4"
```

---

## 快速分析命令集

### 综合健康检查

```bash
#!/bin/bash
# 快速网络健康检查脚本
PCAP_FILE=$1

echo "=== 文件信息 ==="
capinfos -c -d -e "$PCAP_FILE"

echo ""
echo "=== 协议分布 ==="
tshark -r "$PCAP_FILE" -q -z io,phs 2>/dev/null | head -30

echo ""
echo "=== TCP 问题统计 ==="
echo "重传数: $(tshark -r "$PCAP_FILE" -Y "tcp.analysis.retransmission" 2>/dev/null | wc -l)"
echo "重复ACK: $(tshark -r "$PCAP_FILE" -Y "tcp.analysis.duplicate_ack" 2>/dev/null | wc -l)"
echo "零窗口: $(tshark -r "$PCAP_FILE" -Y "tcp.analysis.zero_window" 2>/dev/null | wc -l)"
echo "RST包数: $(tshark -r "$PCAP_FILE" -Y "tcp.flags.reset == 1" 2>/dev/null | wc -l)"

echo ""
echo "=== DNS 问题 ==="
echo "DNS错误: $(tshark -r "$PCAP_FILE" -Y "dns.flags.rcode != 0" 2>/dev/null | wc -l)"

echo ""
echo "=== HTTP 错误 ==="
tshark -r "$PCAP_FILE" -Y "http.response.code >= 400" -T fields -e http.response.code 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 专家信息摘要 ==="
tshark -r "$PCAP_FILE" -q -z expert 2>/dev/null | head -50
```

### 会话分析

```bash
# TCP 会话统计
tshark -r file.pcap -q -z conv,tcp

# UDP 会话统计
tshark -r file.pcap -q -z conv,udp

# IP 端点统计
tshark -r file.pcap -q -z endpoints,ip
```

### 流重建

```bash
# 跟踪特定 TCP 流
tshark -r file.pcap -q -z follow,tcp,ascii,0

# 导出所有 HTTP 对象
tshark -r file.pcap --export-objects http,./http_objects/
```

---

## 诊断报告模板

分析完成后，按以下格式生成报告：

```markdown
## 🔍 网络抓包分析报告

### 基本信息
| 项目 | 值 |
|------|-----|
| **文件名** | {filename} |
| **文件大小** | {size} |
| **抓包时长** | {duration} |
| **数据包总数** | {packet_count} |
| **时间范围** | {start_time} - {end_time} |

### 协议分布
```
{protocol_hierarchy}
```

### 问题摘要
| 问题类型 | 数量 | 严重程度 |
|----------|------|----------|
| TCP 重传 | {count} | 🔴/🟡/🟢 |
| DNS 错误 | {count} | 🔴/🟡/🟢 |
| HTTP 错误 | {count} | 🔴/🟡/🟢 |
| ... | ... | ... |

### 详细分析

#### TCP 分析
- **重传数**: {retransmissions} ({retransmission_rate}%)
- **重复 ACK**: {duplicate_acks}
- **零窗口事件**: {zero_windows}
- **RST 数量**: {rst_count}
- **乱序包**: {out_of_order}

#### 延迟分析
- **平均 RTT**: {avg_rtt} ms
- **最大 RTT**: {max_rtt} ms
- **P95 RTT**: {p95_rtt} ms
- **抖动**: {jitter} ms

#### DNS 分析
- **总查询数**: {dns_queries}
- **失败查询**: {dns_failures}
- **平均响应时间**: {avg_dns_time} ms
- **失败域名**: {failed_domains}

#### HTTP 分析
- **请求总数**: {http_requests}
- **4xx 错误**: {4xx_count}
- **5xx 错误**: {5xx_count}
- **平均响应时间**: {avg_http_time} ms

### 专家信息 (Expert Info)
| 级别 | 类型 | 数量 | 说明 |
|------|------|------|------|
| Error | {type} | {count} | {description} |
| Warning | {type} | {count} | {description} |
| Note | {type} | {count} | {description} |

### 根因分析
{root_cause_analysis}

### 建议操作
1. {recommendation_1}
2. {recommendation_2}
3. {recommendation_3}

### 进一步分析
以下过滤器可用于深入分析：
```
{suggested_filters}
```

### 附录：Top 10 通信对
| 源 IP | 目标 IP | 包数 | 字节数 |
|-------|--------|------|--------|
| ... | ... | ... | ... |
```

---

## Constraints and Guardrails

### Operational Boundaries
- 仅分析授权的网络流量
- 处理抓包数据时遵守隐私政策
- 避免不必要地捕获敏感凭据
- 妥善保护包含敏感数据的 PCAP 文件

### Technical Limitations
- 大型抓包文件消耗大量内存
- 加密流量内容在没有密钥的情况下不可见
- 高速网络可能丢包
- 某些协议需要插件才能完全解码

### Best Practices
- 使用捕获过滤器限制数据收集
- 长时间会话期间定期保存
- 使用显示过滤器而不是删除数据包
- 记录分析结果和方法

---

## Reference Documentation

详细参考文档：
- [TCP 问题分析参考](references/tcp-analysis.md)
- [HTTP 问题分析参考](references/http-analysis.md)
- [DNS 问题分析参考](references/dns-analysis.md)
- [TLS 问题分析参考](references/tls-analysis.md)
- [性能问题分析参考](references/performance-analysis.md)
- [安全问题分析参考](references/security-analysis.md)
- [云/容器网络分析参考](references/cloud-network.md)
- [常用过滤器速查表](filters/common-filters.md)
