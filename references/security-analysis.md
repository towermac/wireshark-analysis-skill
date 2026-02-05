# 安全问题分析参考

## 安全威胁分类

```
安全威胁
├── 侦察阶段
│   ├── 端口扫描
│   ├── 服务探测
│   └── OS 指纹识别
├── 攻击阶段
│   ├── DoS/DDoS
│   ├── 中间人攻击
│   ├── 会话劫持
│   └── 注入攻击
├── 数据泄露
│   ├── 明文凭据
│   ├── 敏感数据传输
│   └── DNS 隧道
└── 网络欺骗
    ├── ARP 欺骗
    ├── DNS 劫持
    └── IP 欺骗
```

---

## 1. 端口扫描检测

### SYN 扫描 (半开扫描)

**特征**: 大量 SYN 包，很少或没有完整握手

**过滤器**: `tcp.flags.syn == 1 && tcp.flags.ack == 0`

**分析命令**:
```bash
# 检测潜在扫描源 (单源访问多端口)
tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src -e tcp.dstport | \
    awk -F'\t' '{print $1}' | sort | uniq -c | sort -rn | head -10

# 查看特定 IP 扫描的端口
tshark -r file.pcap -Y "tcp.flags.syn == 1 && ip.src == SUSPECT_IP" -T fields -e tcp.dstport | sort -n | uniq

# 统计扫描时间窗口
tshark -r file.pcap -Y "tcp.flags.syn == 1 && ip.src == SUSPECT_IP" -T fields -e frame.time | head -1
tshark -r file.pcap -Y "tcp.flags.syn == 1 && ip.src == SUSPECT_IP" -T fields -e frame.time | tail -1
```

### Connect 扫描 (全连接扫描)

**特征**: 完整三次握手后立即 RST

```bash
# 检测快速连接-断开模式
tshark -r file.pcap -Y "tcp.flags.syn == 1" -T fields -e ip.src -e ip.dst -e tcp.dstport -e frame.time
```

### NULL/FIN/Xmas 扫描

**过滤器**:
```bash
# NULL 扫描 (无标志)
tshark -r file.pcap -Y "tcp.flags == 0x000"

# FIN 扫描
tshark -r file.pcap -Y "tcp.flags.fin == 1 && tcp.flags.ack == 0 && tcp.flags.syn == 0"

# Xmas 扫描 (FIN+PSH+URG)
tshark -r file.pcap -Y "tcp.flags.fin == 1 && tcp.flags.push == 1 && tcp.flags.urg == 1"
```

---

## 2. DoS/DDoS 攻击检测

### SYN Flood

**特征**: 大量 SYN 包淹没目标

**分析命令**:
```bash
# SYN 包统计 (按源 IP)
tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src | sort | uniq -c | sort -rn | head -20

# SYN 包速率
tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -q -z io,stat,1

# SYN vs SYN-ACK 比率
syn=$(tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" | wc -l)
synack=$(tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1" | wc -l)
echo "SYN: $syn, SYN-ACK: $synack, 比率: $(echo "scale=2; $syn / $synack" | bc)"
```

### UDP Flood

**分析命令**:
```bash
# UDP 包统计
tshark -r file.pcap -Y "udp" -T fields -e ip.src | sort | uniq -c | sort -rn | head -20

# UDP 包速率
tshark -r file.pcap -Y "udp" -q -z io,stat,1
```

### ICMP Flood (Ping Flood)

**分析命令**:
```bash
# ICMP Echo Request 统计
tshark -r file.pcap -Y "icmp.type == 8" -T fields -e ip.src | sort | uniq -c | sort -rn | head -20

# ICMP 速率
tshark -r file.pcap -Y "icmp" -q -z io,stat,1
```

### DNS 放大攻击

**特征**: 小查询触发大响应，响应目标是受害者 IP

```bash
# DNS 响应大小分析
tshark -r file.pcap -Y "dns.flags.response == 1" -T fields -e ip.dst -e frame.len | \
    awk -F'\t' '{sum[$1]+=$2; count[$1]++} END {for(ip in sum) print ip, sum[ip], count[ip], sum[ip]/count[ip]}' | sort -k2 -rn

# 检测 ANY 查询 (常用于放大攻击)
tshark -r file.pcap -Y "dns.qry.type == 255"
```

---

## 3. 中间人攻击 (MITM) 检测

### ARP 欺骗

**分析命令**:
```bash
# 检测同一 IP 多个 MAC
tshark -r file.pcap -Y "arp.opcode == 2" -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac | sort | uniq | \
    awk -F'\t' '{ip[$1]++; mac[$1]=$2} END {for(i in ip) if(ip[i]>1) print i, "has multiple MACs"}'

# ARP 响应频率异常
tshark -r file.pcap -Y "arp.opcode == 2" -q -z io,stat,1

# Gratuitous ARP (可能是欺骗)
tshark -r file.pcap -Y "arp.isgratuitous == 1"
```

### DNS 劫持

**分析命令**:
```bash
# 检测同一域名不同响应 IP
tshark -r file.pcap -Y "dns.flags.response == 1 && dns.a" -T fields -e dns.qry.name -e dns.a | sort | uniq

# 检测异常快的 DNS 响应 (可能是抢答)
tshark -r file.pcap -Y "dns.flags.response == 1" -T fields -e frame.time -e dns.qry.name -e dns.time | \
    awk -F'\t' '$3 < 0.001 {print "可疑快速响应:", $2, $3}'
```

### TLS 中间人

**分析命令**:
```bash
# 检查证书变化
tshark -r file.pcap -Y "tls.handshake.type == 11" -T fields -e ip.src -e ip.dst -e tls.handshake.certificate

# 检查证书警报
tshark -r file.pcap -Y "tls.alert_message.desc == 42 || tls.alert_message.desc == 48"
```

---

## 4. 会话劫持检测

### TCP RST 注入

**特征**: 异常 RST 包中断合法连接

```bash
# RST 包分析
tshark -r file.pcap -Y "tcp.flags.reset == 1" -T fields -e frame.time -e ip.src -e ip.dst -e tcp.seq

# 检测 RST 时序异常
tshark -r file.pcap -Y "tcp.flags.reset == 1" -q -z io,stat,0.1
```

---

## 5. 数据泄露检测

### 明文凭据

**分析命令**:
```bash
# HTTP POST 请求 (可能包含凭据)
tshark -r file.pcap -Y "http.request.method == POST" -T fields -e http.request.uri -e http.file_data | head -20

# 搜索常见凭据关键词
tshark -r file.pcap -Y "frame contains \"password\" || frame contains \"passwd\" || frame contains \"pwd\""
tshark -r file.pcap -Y "frame contains \"username\" || frame contains \"user\" || frame contains \"login\""

# FTP 认证 (明文)
tshark -r file.pcap -Y "ftp.request.command == USER || ftp.request.command == PASS"

# Telnet 流量
tshark -r file.pcap -Y "telnet"

# HTTP Basic Auth
tshark -r file.pcap -Y "http.authorization"
```

### DNS 隧道

**特征**: 异常长的 DNS 查询或响应

```bash
# 检测长域名查询 (可能是 DNS 隧道)
tshark -r file.pcap -Y "dns.qry.name" -T fields -e dns.qry.name | awk 'length($0) > 50 {print length($0), $0}' | sort -rn | head -20

# 检测 TXT 记录查询 (常用于隧道)
tshark -r file.pcap -Y "dns.qry.type == 16" -T fields -e dns.qry.name

# DNS 流量异常大
tshark -r file.pcap -Y "dns" -T fields -e ip.src -e frame.len | \
    awk -F'\t' '{sum[$1]+=$2} END {for(ip in sum) print ip, sum[ip]}' | sort -k2 -rn
```

---

## 6. 异常流量检测

### 非标准端口协议

```bash
# HTTP 在非标准端口
tshark -r file.pcap -Y "http && tcp.port != 80 && tcp.port != 8080 && tcp.port != 443"

# DNS 在非标准端口
tshark -r file.pcap -Y "dns && udp.port != 53 && tcp.port != 53"
```

### 内网横向移动

```bash
# SMB 流量 (可能是横向移动)
tshark -r file.pcap -Y "smb || smb2" -T fields -e ip.src -e ip.dst

# RDP 连接
tshark -r file.pcap -Y "tcp.dstport == 3389" -T fields -e ip.src -e ip.dst

# SSH 连接
tshark -r file.pcap -Y "tcp.dstport == 22" -T fields -e ip.src -e ip.dst

# WMI/WinRM (远程管理)
tshark -r file.pcap -Y "tcp.dstport == 5985 || tcp.dstport == 5986"
```

### 数据外泄

```bash
# 大流量外传
tshark -r file.pcap -T fields -e ip.src -e ip.dst -e frame.len | \
    awk -F'\t' '{key=$1"->"$2; sum[key]+=$3} END {for(k in sum) print k, sum[k]}' | sort -k2 -rn | head -20

# 非工作时间流量
tshark -r file.pcap -T fields -e frame.time -e ip.src -e ip.dst -e frame.len | \
    grep -E "(0[0-5]:|2[2-3]:)" | head -20
```

---

## 安全分析综合脚本

```bash
#!/bin/bash
PCAP=$1

echo "=== 安全分析报告 ==="
echo "文件: $PCAP"
echo ""

echo "=== 潜在端口扫描 ==="
echo "Top 10 SYN 发送源:"
tshark -r "$PCAP" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== DoS/DDoS 指标 ==="
echo "SYN 包总数: $(tshark -r "$PCAP" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" 2>/dev/null | wc -l)"
echo "UDP 包总数: $(tshark -r "$PCAP" -Y "udp" 2>/dev/null | wc -l)"
echo "ICMP 包总数: $(tshark -r "$PCAP" -Y "icmp" 2>/dev/null | wc -l)"

echo ""
echo "=== ARP 异常 ==="
echo "Gratuitous ARP: $(tshark -r "$PCAP" -Y "arp.isgratuitous == 1" 2>/dev/null | wc -l)"
echo "同 IP 多 MAC:"
tshark -r "$PCAP" -Y "arp.opcode == 2" -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac 2>/dev/null | sort | uniq | \
    awk -F'\t' '{count[$1]++} END {for(ip in count) if(count[ip]>1) print ip, count[ip], "MACs"}'

echo ""
echo "=== 明文凭据风险 ==="
echo "FTP 认证: $(tshark -r "$PCAP" -Y "ftp.request.command == USER || ftp.request.command == PASS" 2>/dev/null | wc -l)"
echo "Telnet: $(tshark -r "$PCAP" -Y "telnet" 2>/dev/null | wc -l)"
echo "HTTP Basic Auth: $(tshark -r "$PCAP" -Y "http.authorization" 2>/dev/null | wc -l)"

echo ""
echo "=== DNS 隧道指标 ==="
echo "长域名查询 (>50字符):"
tshark -r "$PCAP" -Y "dns.qry.name" -T fields -e dns.qry.name 2>/dev/null | awk 'length($0) > 50 {print}' | wc -l
echo "TXT 记录查询: $(tshark -r "$PCAP" -Y "dns.qry.type == 16" 2>/dev/null | wc -l)"

echo ""
echo "=== 异常端口 ==="
echo "非标准 HTTP 端口:"
tshark -r "$PCAP" -Y "http && tcp.port != 80 && tcp.port != 8080 && tcp.port != 443" -T fields -e tcp.dstport 2>/dev/null | sort | uniq -c | sort -rn | head -5

echo ""
echo "=== RST 包统计 ==="
echo "RST 总数: $(tshark -r "$PCAP" -Y "tcp.flags.reset == 1" 2>/dev/null | wc -l)"
echo "Top RST 源:"
tshark -r "$PCAP" -Y "tcp.flags.reset == 1" -T fields -e ip.src 2>/dev/null | sort | uniq -c | sort -rn | head -5
```

---

## 威胁指标 (IOC) 速查

| 指标 | 阈值/特征 | 说明 |
|------|----------|------|
| SYN 包率 | > 1000/秒 | 可能是 SYN Flood |
| 单源访问端口数 | > 100 | 可能是端口扫描 |
| 同 IP 多 MAC | > 1 | ARP 欺骗嫌疑 |
| DNS 查询长度 | > 50 字符 | DNS 隧道嫌疑 |
| TXT 记录比例 | > 10% | DNS 隧道嫌疑 |
| RST 比例 | > 5% | 可能有扫描或攻击 |
