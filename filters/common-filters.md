# Wireshark/tshark 常用过滤器速查表

## 基础过滤语法

### IP 地址过滤
```
ip.addr == 192.168.1.1              # 所有与该 IP 相关的流量
ip.src == 192.168.1.1               # 源 IP
ip.dst == 192.168.1.1               # 目标 IP
ip.addr == 192.168.1.0/24           # 子网过滤
!(ip.addr == 192.168.1.1)           # 排除特定 IP
```

### 端口过滤
```
tcp.port == 80                       # TCP 端口 80
udp.port == 53                       # UDP 端口 53
tcp.dstport == 443                   # 目标端口 443
tcp.srcport == 22                    # 源端口 22
tcp.port in {80 443 8080}           # 多端口
```

### 逻辑运算符
```
&&  或  and                          # 与
||  或  or                           # 或
!   或  not                          # 非
```

---

## 按协议分类

### TCP 过滤器

#### 连接状态
```
tcp.flags.syn == 1 && tcp.flags.ack == 0    # SYN (新连接请求)
tcp.flags.syn == 1 && tcp.flags.ack == 1    # SYN-ACK (连接响应)
tcp.flags.fin == 1                           # FIN (关闭连接)
tcp.flags.reset == 1                         # RST (重置连接)
tcp.flags.push == 1                          # PSH (推送数据)
```

#### TCP 问题分析
```
tcp.analysis.retransmission          # 重传
tcp.analysis.fast_retransmission     # 快速重传
tcp.analysis.duplicate_ack           # 重复 ACK
tcp.analysis.out_of_order            # 乱序
tcp.analysis.zero_window             # 零窗口
tcp.analysis.window_full             # 窗口满
tcp.analysis.keep_alive              # 保活包
tcp.analysis.ack_rtt                 # RTT 分析
tcp.analysis.lost_segment            # 丢失段
tcp.analysis.ack_lost_segment        # ACK 丢失段
```

#### TCP 序列号分析
```
tcp.seq == 0                         # 序列号为 0
tcp.ack == 0                         # ACK 号为 0
tcp.window_size == 0                 # 窗口大小为 0
tcp.window_size_value < 1000         # 小窗口
```

### HTTP 过滤器

#### 请求过滤
```
http                                  # 所有 HTTP 流量
http.request                          # 所有请求
http.request.method == "GET"          # GET 请求
http.request.method == "POST"         # POST 请求
http.request.method == "PUT"          # PUT 请求
http.request.method == "DELETE"       # DELETE 请求
http.request.uri contains "api"       # URI 包含 "api"
http.host contains "example.com"      # Host 包含域名
```

#### 响应过滤
```
http.response                         # 所有响应
http.response.code == 200             # 200 OK
http.response.code == 301             # 301 重定向
http.response.code == 302             # 302 重定向
http.response.code == 400             # 400 Bad Request
http.response.code == 401             # 401 Unauthorized
http.response.code == 403             # 403 Forbidden
http.response.code == 404             # 404 Not Found
http.response.code == 500             # 500 Internal Server Error
http.response.code == 502             # 502 Bad Gateway
http.response.code == 503             # 503 Service Unavailable
http.response.code == 504             # 504 Gateway Timeout
http.response.code >= 400             # 所有错误
http.response.code >= 400 && http.response.code < 500  # 4xx 错误
http.response.code >= 500             # 5xx 错误
```

#### HTTP 性能
```
http.time > 1                         # 响应时间 > 1秒
http.time > 0.5                       # 响应时间 > 500ms
```

#### HTTP 内容
```
http contains "password"              # 包含 "password"
http.content_type contains "json"     # JSON 响应
http.content_type contains "html"     # HTML 响应
http.content_length > 1000000         # 大于 1MB 的响应
```

### DNS 过滤器

#### 基础 DNS
```
dns                                   # 所有 DNS 流量
dns.flags.response == 0               # DNS 查询
dns.flags.response == 1               # DNS 响应
```

#### DNS 查询类型
```
dns.qry.type == 1                     # A 记录
dns.qry.type == 28                    # AAAA 记录
dns.qry.type == 5                     # CNAME 记录
dns.qry.type == 15                    # MX 记录
dns.qry.type == 2                     # NS 记录
dns.qry.type == 12                    # PTR 记录
dns.qry.type == 6                     # SOA 记录
dns.qry.type == 16                    # TXT 记录
dns.qry.type == 33                    # SRV 记录
```

#### DNS 响应码
```
dns.flags.rcode == 0                  # No Error
dns.flags.rcode == 1                  # Format Error
dns.flags.rcode == 2                  # Server Failure
dns.flags.rcode == 3                  # NXDOMAIN (域名不存在)
dns.flags.rcode == 5                  # Refused
dns.flags.rcode != 0                  # 所有错误
```

#### DNS 域名
```
dns.qry.name contains "example.com"   # 查询特定域名
dns.qry.name matches ".*\.example\.com$"  # 正则匹配
```

#### DNS 性能
```
dns.time > 0.1                        # 响应时间 > 100ms
dns.time > 0.5                        # 响应时间 > 500ms
```

### TLS/SSL 过滤器

#### 基础 TLS
```
tls                                   # 所有 TLS 流量
ssl                                   # 旧版过滤器 (同 tls)
tls.handshake                         # 握手消息
```

#### TLS 握手类型
```
tls.handshake.type == 1               # Client Hello
tls.handshake.type == 2               # Server Hello
tls.handshake.type == 11              # Certificate
tls.handshake.type == 12              # Server Key Exchange
tls.handshake.type == 13              # Certificate Request
tls.handshake.type == 14              # Server Hello Done
tls.handshake.type == 15              # Certificate Verify
tls.handshake.type == 16              # Client Key Exchange
tls.handshake.type == 20              # Finished
```

#### TLS 版本
```
tls.handshake.version == 0x0301       # TLS 1.0
tls.handshake.version == 0x0302       # TLS 1.1
tls.handshake.version == 0x0303       # TLS 1.2
tls.handshake.version == 0x0304       # TLS 1.3
tls.record.version == 0x0300          # SSL 3.0
```

#### TLS 警报
```
tls.alert_message                     # 所有警报
tls.alert_message.level == 2          # Fatal 警报
tls.alert_message.desc == 0           # close_notify
tls.alert_message.desc == 10          # unexpected_message
tls.alert_message.desc == 20          # bad_record_mac
tls.alert_message.desc == 40          # handshake_failure
tls.alert_message.desc == 42          # bad_certificate
tls.alert_message.desc == 43          # unsupported_certificate
tls.alert_message.desc == 44          # certificate_revoked
tls.alert_message.desc == 45          # certificate_expired
tls.alert_message.desc == 46          # certificate_unknown
tls.alert_message.desc == 47          # illegal_parameter
tls.alert_message.desc == 48          # unknown_ca
tls.alert_message.desc == 70          # protocol_version
```

#### TLS SNI (Server Name Indication)
```
tls.handshake.extensions_server_name contains "example.com"
```

### ICMP 过滤器

#### ICMP 类型
```
icmp                                  # 所有 ICMP
icmp.type == 0                        # Echo Reply (ping 响应)
icmp.type == 3                        # Destination Unreachable
icmp.type == 4                        # Source Quench
icmp.type == 5                        # Redirect
icmp.type == 8                        # Echo Request (ping 请求)
icmp.type == 11                       # Time Exceeded (TTL 过期)
```

#### ICMP 不可达代码 (type 3)
```
icmp.type == 3 && icmp.code == 0      # Network Unreachable
icmp.type == 3 && icmp.code == 1      # Host Unreachable
icmp.type == 3 && icmp.code == 2      # Protocol Unreachable
icmp.type == 3 && icmp.code == 3      # Port Unreachable
icmp.type == 3 && icmp.code == 4      # Fragmentation Needed (MTU问题)
icmp.type == 3 && icmp.code == 13     # Communication Prohibited (被防火墙阻止)
```

### ARP 过滤器
```
arp                                   # 所有 ARP
arp.opcode == 1                       # ARP Request
arp.opcode == 2                       # ARP Reply
arp.src.proto_ipv4 == 192.168.1.1     # 特定源 IP
arp.duplicate-address-detected        # 重复地址检测
```

### VLAN 过滤器
```
vlan                                  # 所有 VLAN 标记流量
vlan.id == 100                        # 特定 VLAN ID
```

---

## 场景化过滤器

### 网络故障排查
```
# 连接问题
tcp.flags.reset == 1                  # RST 包
tcp.flags.syn == 1 && !tcp.flags.ack  # SYN 无响应
icmp.type == 3                        # 不可达

# 性能问题
tcp.analysis.retransmission           # 重传
tcp.analysis.zero_window              # 零窗口
tcp.time_delta > 0.5                  # 包间延迟 > 500ms
```

### 安全分析
```
# 扫描检测
tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size <= 1024

# 异常流量
frame.len > 1500                      # 超大包
frame.len < 64                        # 过小包 (可能是扫描)

# 可疑端口
tcp.port == 4444                      # 常见后门端口
tcp.port == 31337                     # 常见黑客端口
```

### 云/容器网络
```
# Kubernetes 相关
tcp.port == 6443                      # API Server
tcp.port == 10250                     # kubelet
tcp.port == 10255                     # kubelet read-only
tcp.port == 2379 || tcp.port == 2380  # etcd

# 封装协议
vxlan                                 # VXLAN
geneve                                # Geneve
gre                                   # GRE
```

### 应用调试
```
# API 调试
http.request.uri contains "/api/"
http.response.code >= 400 && http.request.uri contains "/api/"

# 数据库连接
tcp.port == 3306                      # MySQL
tcp.port == 5432                      # PostgreSQL
tcp.port == 1433                      # SQL Server
tcp.port == 27017                     # MongoDB
tcp.port == 6379                      # Redis
```

---

## tshark 命令行示例

### 基础使用
```bash
# 读取文件并应用过滤器
tshark -r file.pcap -Y "http"

# 输出特定字段
tshark -r file.pcap -T fields -e ip.src -e ip.dst -e tcp.port

# 统计分析
tshark -r file.pcap -q -z io,stat,1
tshark -r file.pcap -q -z conv,tcp
tshark -r file.pcap -q -z endpoints,ip
tshark -r file.pcap -q -z expert
tshark -r file.pcap -q -z http,stat
tshark -r file.pcap -q -z dns,tree
```

### 常用字段 (-e 参数)
```
frame.time                            # 时间戳
frame.len                             # 帧长度
ip.src                                # 源 IP
ip.dst                                # 目标 IP
tcp.srcport                           # 源端口
tcp.dstport                           # 目标端口
tcp.flags                             # TCP 标志
tcp.analysis.ack_rtt                  # RTT
http.request.method                   # HTTP 方法
http.request.uri                      # HTTP URI
http.response.code                    # HTTP 状态码
http.time                             # HTTP 响应时间
dns.qry.name                          # DNS 查询域名
dns.flags.rcode                       # DNS 响应码
dns.time                              # DNS 响应时间
tls.handshake.version                 # TLS 版本
```
