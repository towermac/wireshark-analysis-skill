# 云/容器网络分析参考

## AKS/Kubernetes 网络架构

### 网络模型
```
┌──────────────────────────────────────────────────────────────────┐
│                          Azure VNet                               │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │                      AKS Cluster                            │  │
│  │  ┌──────────────────┐    ┌──────────────────┐              │  │
│  │  │     Node 1       │    │     Node 2       │              │  │
│  │  │  ┌────┐ ┌────┐   │    │  ┌────┐ ┌────┐   │              │  │
│  │  │  │Pod1│ │Pod2│   │    │  │Pod3│ │Pod4│   │              │  │
│  │  │  └────┘ └────┘   │    │  └────┘ └────┘   │              │  │
│  │  └──────────────────┘    └──────────────────┘              │  │
│  │                                                             │  │
│  │  CoreDNS (kube-dns)    kube-proxy    Azure CNI/kubenet     │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  Azure Load Balancer    NSG    UDR    VNet Peering               │
└──────────────────────────────────────────────────────────────────┘
```

### 关键端口
| 端口 | 服务 | 说明 |
|------|------|------|
| 443 | API Server | Kubernetes API |
| 10250 | kubelet | 节点代理 |
| 10255 | kubelet | 只读端口 |
| 2379/2380 | etcd | 分布式存储 |
| 53 | CoreDNS | 集群 DNS |
| 30000-32767 | NodePort | 服务暴露端口范围 |

---

## 常见问题分析

### 1. Pod 间通信失败

**分析步骤**:
```bash
# 1. 检查 TCP 连接是否建立
tshark -r file.pcap -Y "ip.addr == POD1_IP && ip.addr == POD2_IP && tcp.flags.syn == 1"

# 2. 检查是否有 RST
tshark -r file.pcap -Y "ip.addr == POD1_IP && ip.addr == POD2_IP && tcp.flags.reset == 1"

# 3. 检查是否有 ICMP 不可达
tshark -r file.pcap -Y "icmp.type == 3 && (ip.src == POD1_IP || ip.src == POD2_IP)"
```

**可能原因**:
- Network Policy 阻止
- CNI 插件问题
- 路由表配置错误
- Azure NSG 规则

---

### 2. Service 访问失败

**分析步骤**:
```bash
# 1. 检查到 ClusterIP 的流量
tshark -r file.pcap -Y "ip.dst == SERVICE_CLUSTER_IP"

# 2. 检查 DNAT 后的流量 (到 Pod IP)
tshark -r file.pcap -Y "ip.dst == POD_IP && tcp.dstport == TARGET_PORT"

# 3. 检查 kube-proxy 相关流量
tshark -r file.pcap -Y "tcp.port == 10256"  # kube-proxy 健康检查
```

**可能原因**:
- Endpoints 为空 (没有健康的 Pod)
- kube-proxy 配置问题
- iptables/IPVS 规则问题
- Service 选择器不匹配

---

### 3. 外部访问失败 (LoadBalancer/Ingress)

**分析步骤**:
```bash
# 1. 检查 LB 健康探测
tshark -r file.pcap -Y "tcp.dstport == HEALTH_CHECK_PORT && ip.src == 168.63.129.16"

# 2. 检查来自外部的流量
tshark -r file.pcap -Y "ip.src == EXTERNAL_IP && tcp.dstport == SERVICE_PORT"

# 3. 检查 SNAT 流量
tshark -r file.pcap -Y "tcp.srcport >= 1024 && tcp.srcport <= 65535" | head -20
```

**Azure LB 健康探测源 IP**: `168.63.129.16`

**可能原因**:
- 健康探测失败
- NSG 阻止入站流量
- Backend Pool 配置错误
- SNAT 端口耗尽

---

### 4. DNS 解析问题 (CoreDNS)

**分析步骤**:
```bash
# 1. 检查到 CoreDNS 的 DNS 查询
tshark -r file.pcap -Y "dns && ip.dst == 10.0.0.10"

# 2. 检查 DNS 错误响应
tshark -r file.pcap -Y "dns.flags.rcode != 0 && ip.src == 10.0.0.10" -T fields -e dns.qry.name -e dns.flags.rcode

# 3. 检查 cluster.local 查询
tshark -r file.pcap -Y "dns.qry.name contains \"cluster.local\"" -T fields -e dns.qry.name -e dns.flags.rcode

# 4. 检查 ndots 导致的多余查询
tshark -r file.pcap -Y "dns.qry.name contains \"svc.cluster.local\"" | wc -l
```

**常见问题**:
| 问题 | 表现 | 解决方案 |
|------|------|----------|
| CoreDNS 不可达 | DNS 超时 | 检查 CoreDNS Pod 状态 |
| ndots 配置 | 外部域名解析慢 | 设置 `ndots: 2` 或使用 FQDN |
| 上游 DNS 问题 | 外部域名失败 | 检查 CoreDNS ConfigMap |

---

### 5. NSG 阻断

**分析步骤**:
```bash
# 1. 检查 SYN 无响应 (可能被 NSG 丢弃)
tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn

# 2. 检查 ICMP 不可达 (type 3, code 13 = 被防火墙阻止)
tshark -r file.pcap -Y "icmp.type == 3 && icmp.code == 13"

# 3. 检查 RST (可能是 NSG 配置为 reset)
tshark -r file.pcap -Y "tcp.flags.reset == 1" -T fields -e ip.src -e ip.dst -e tcp.dstport
```

**NSG 阻断特征**:
- SYN 发出但无 SYN-ACK 响应
- 可能收到 ICMP 不可达 (code 13)
- 可能直接无响应 (丢弃)

---

### 6. SNAT 端口耗尽

**分析步骤**:
```bash
# 1. 统计出站连接数
tshark -r file.pcap -Y "tcp.flags.syn == 1 && ip.src == NODE_IP" | wc -l

# 2. 检查连接失败 (SYN 无响应)
tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.dst | sort | uniq -c | sort -rn | head -10

# 3. 检查短时间内大量连接
tshark -r file.pcap -Y "tcp.flags.syn == 1" -q -z io,stat,1
```

**SNAT 耗尽特征**:
- 出站连接突然失败
- 大量 SYN 无响应
- 错误信息: "Cannot assign requested address"

**解决方案**:
- 使用 NAT Gateway
- 增加出站 IP
- 使用连接池
- 减少短连接

---

### 7. MTU 问题 (Overlay 网络)

**分析步骤**:
```bash
# 1. 检查 ICMP 需要分片
tshark -r file.pcap -Y "icmp.type == 3 && icmp.code == 4"

# 2. 检查 DF (Don't Fragment) 标志
tshark -r file.pcap -Y "ip.flags.df == 1 && frame.len > 1400"

# 3. 检查 VXLAN 封装
tshark -r file.pcap -Y "vxlan"
```

**MTU 参考值**:
| 网络类型 | MTU |
|----------|-----|
| 标准以太网 | 1500 |
| Azure VXLAN | 1400 |
| Jumbo Frame | 9000 |

---

### 8. API Server 连接问题

**分析步骤**:
```bash
# 1. 检查到 API Server 的连接
tshark -r file.pcap -Y "tcp.dstport == 443 && ip.dst == API_SERVER_IP"

# 2. 检查 TLS 握手
tshark -r file.pcap -Y "tls.handshake && ip.dst == API_SERVER_IP"

# 3. 检查证书错误
tshark -r file.pcap -Y "tls.alert_message && ip.addr == API_SERVER_IP"

# 4. 检查认证失败 (HTTP 401/403)
tshark -r file.pcap -Y "http.response.code == 401 || http.response.code == 403"
```

---

## AKS 网络综合分析脚本

```bash
#!/bin/bash
PCAP=$1

echo "=== AKS 网络分析报告 ==="
echo "文件: $PCAP"
echo ""

echo "=== 通信端点 Top 10 ==="
tshark -r "$PCAP" -T fields -e ip.src -e ip.dst 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== 目标端口统计 ==="
tshark -r "$PCAP" -T fields -e tcp.dstport 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== DNS 查询 (CoreDNS) ==="
tshark -r "$PCAP" -Y "dns && (ip.dst == 10.0.0.10 || ip.dst == 10.96.0.10)" -T fields -e dns.qry.name 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== DNS 错误 ==="
tshark -r "$PCAP" -Y "dns.flags.rcode != 0" -T fields -e dns.qry.name -e dns.flags.rcode 2>/dev/null | head -10

echo ""
echo "=== TCP 问题统计 ==="
echo "重传: $(tshark -r "$PCAP" -Y "tcp.analysis.retransmission" 2>/dev/null | wc -l)"
echo "RST: $(tshark -r "$PCAP" -Y "tcp.flags.reset == 1" 2>/dev/null | wc -l)"
echo "零窗口: $(tshark -r "$PCAP" -Y "tcp.analysis.zero_window" 2>/dev/null | wc -l)"

echo ""
echo "=== ICMP 错误 ==="
tshark -r "$PCAP" -Y "icmp.type == 3" -T fields -e icmp.type -e icmp.code -e ip.src -e ip.dst 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 潜在 NSG 阻断 (SYN 无响应) ==="
# 统计 SYN vs SYN-ACK
syn=$(tshark -r "$PCAP" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" 2>/dev/null | wc -l)
synack=$(tshark -r "$PCAP" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1" 2>/dev/null | wc -l)
echo "SYN: $syn, SYN-ACK: $synack, 差值: $((syn - synack))"

echo ""
echo "=== Azure LB 健康探测 ==="
tshark -r "$PCAP" -Y "ip.src == 168.63.129.16" 2>/dev/null | wc -l
echo "探测包数量: $(tshark -r "$PCAP" -Y "ip.src == 168.63.129.16" 2>/dev/null | wc -l)"
```

---

## 常见场景过滤器

```bash
# Pod 到 API Server
tshark -r file.pcap -Y "tcp.dstport == 443 || tcp.dstport == 6443"

# kubelet 通信
tshark -r file.pcap -Y "tcp.port == 10250 || tcp.port == 10255"

# etcd 通信
tshark -r file.pcap -Y "tcp.port == 2379 || tcp.port == 2380"

# CoreDNS 通信
tshark -r file.pcap -Y "udp.port == 53 || tcp.port == 53"

# NodePort 服务
tshark -r file.pcap -Y "tcp.port >= 30000 && tcp.port <= 32767"

# Azure LB 健康探测
tshark -r file.pcap -Y "ip.src == 168.63.129.16"

# VXLAN 封装流量
tshark -r file.pcap -Y "vxlan"
```
