# TCP 问题分析参考

## TCP 连接生命周期

```
客户端                                服务器
   |                                    |
   |  -------- SYN (seq=x) --------->  |  三次握手
   |  <---- SYN-ACK (seq=y,ack=x+1) -- |
   |  -------- ACK (ack=y+1) -------->  |
   |                                    |
   |  <======= 数据传输 =======>        |
   |                                    |
   |  -------- FIN (seq=m) --------->  |  四次挥手
   |  <------- ACK (ack=m+1) --------  |
   |  <------- FIN (seq=n) ----------  |
   |  -------- ACK (ack=n+1) -------->  |
```

---

## TCP 问题类型详解

### 1. TCP 重传 (Retransmission)

**含义**: 发送方在超时后重新发送未确认的数据包

**过滤器**: `tcp.analysis.retransmission`

**分析命令**:
```bash
# 统计重传数量
tshark -r file.pcap -Y "tcp.analysis.retransmission" | wc -l

# 查看重传详情
tshark -r file.pcap -Y "tcp.analysis.retransmission" -T fields -e frame.time -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.seq

# 计算重传率
total=$(tshark -r file.pcap -Y "tcp" | wc -l)
retrans=$(tshark -r file.pcap -Y "tcp.analysis.retransmission" | wc -l)
echo "重传率: $(echo "scale=2; $retrans * 100 / $total" | bc)%"
```

**可能原因**:
- 网络拥塞
- 链路丢包
- 带宽不足
- 网络设备故障

**正常阈值**: < 1%

**排查建议**:
1. 检查网络链路质量
2. 查看交换机/路由器丢包统计
3. 检查 MTU 配置
4. 考虑 QoS 策略

---

### 2. TCP 快速重传 (Fast Retransmission)

**含义**: 收到 3 个重复 ACK 后立即重传，无需等待超时

**过滤器**: `tcp.analysis.fast_retransmission`

**分析命令**:
```bash
tshark -r file.pcap -Y "tcp.analysis.fast_retransmission" -T fields -e frame.time -e ip.src -e ip.dst -e tcp.seq
```

**解释**:
- 快速重传是 TCP 拥塞控制机制的一部分
- 表明网络中存在丢包，但恢复较快
- 比超时重传效率更高

---

### 3. TCP 重复 ACK (Duplicate ACK)

**含义**: 接收方多次确认同一序列号

**过滤器**: `tcp.analysis.duplicate_ack`

**分析命令**:
```bash
# 统计重复 ACK
tshark -r file.pcap -Y "tcp.analysis.duplicate_ack" | wc -l

# 查看重复 ACK 详情
tshark -r file.pcap -Y "tcp.analysis.duplicate_ack" -T fields -e frame.time -e ip.src -e ip.dst -e tcp.ack
```

**可能原因**:
- 数据包乱序到达
- 数据包丢失
- 接收方请求快速重传

**解释**:
- 3 个连续重复 ACK 触发快速重传
- 偶尔的重复 ACK 可能是正常的乱序

---

### 4. TCP 乱序 (Out-of-Order)

**含义**: 数据包到达顺序与发送顺序不同

**过滤器**: `tcp.analysis.out_of_order`

**分析命令**:
```bash
tshark -r file.pcap -Y "tcp.analysis.out_of_order" -T fields -e frame.time -e ip.src -e ip.dst -e tcp.seq
```

**可能原因**:
- 多路径路由 (ECMP)
- 负载均衡器
- 网络拥塞
- 不同路径延迟差异

**解释**:
- 少量乱序通常是正常的
- 大量乱序可能导致应用性能下降

---

### 5. TCP 零窗口 (Zero Window)

**含义**: 接收方通告窗口大小为 0，请求发送方暂停发送

**过滤器**: `tcp.analysis.zero_window`

**分析命令**:
```bash
# 统计零窗口事件
tshark -r file.pcap -Y "tcp.analysis.zero_window" | wc -l

# 查看零窗口详情
tshark -r file.pcap -Y "tcp.analysis.zero_window" -T fields -e frame.time -e ip.src -e ip.dst -e tcp.window_size
```

**可能原因**:
- 接收方应用处理慢
- 接收方内存不足
- 接收方 CPU 过载
- 应用阻塞

**排查建议**:
1. 检查接收方应用性能
2. 检查接收方系统资源
3. 调整 TCP 缓冲区大小
4. 优化应用处理逻辑

---

### 6. TCP 窗口已满 (Window Full)

**含义**: 发送方已发送的未确认数据量达到接收方窗口大小

**过滤器**: `tcp.analysis.window_full`

**分析命令**:
```bash
tshark -r file.pcap -Y "tcp.analysis.window_full" -T fields -e frame.time -e ip.src -e ip.dst
```

**解释**:
- 发送方被接收方限流
- 通常与零窗口同时出现
- 表明接收方处理能力不足

---

### 7. TCP RST (Connection Reset)

**含义**: 连接被强制重置

**过滤器**: `tcp.flags.reset == 1`

**分析命令**:
```bash
# 统计 RST 包
tshark -r file.pcap -Y "tcp.flags.reset == 1" | wc -l

# 查看 RST 详情
tshark -r file.pcap -Y "tcp.flags.reset == 1" -T fields -e frame.time -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport

# 按源 IP 统计 RST
tshark -r file.pcap -Y "tcp.flags.reset == 1" -T fields -e ip.src | sort | uniq -c | sort -rn
```

**可能原因**:
- 目标端口未监听
- 防火墙阻止连接
- 应用崩溃
- 连接被管理员中断
- 半开连接清理
- 负载均衡器健康检查失败

**分类分析**:
```bash
# 来自服务器的 RST (通常是端口未监听或应用问题)
tshark -r file.pcap -Y "tcp.flags.reset == 1 && ip.src == SERVER_IP"

# 来自客户端的 RST (通常是客户端主动关闭)
tshark -r file.pcap -Y "tcp.flags.reset == 1 && ip.src == CLIENT_IP"
```

---

### 8. TCP 半开连接 (Half-Open Connection)

**含义**: SYN 发出但未收到 SYN-ACK 响应

**分析方法**:
```bash
# SYN 包数量
syn_count=$(tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" | wc -l)

# SYN-ACK 包数量
synack_count=$(tshark -r file.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1" | wc -l)

echo "SYN: $syn_count, SYN-ACK: $synack_count"
echo "差值: $((syn_count - synack_count))"
```

**可能原因**:
- 服务器不可达
- 防火墙阻止
- 服务器过载
- SYN Flood 攻击

---

### 9. TCP Keep-Alive

**含义**: 连接保活探测包

**过滤器**: `tcp.analysis.keep_alive`

**分析命令**:
```bash
tshark -r file.pcap -Y "tcp.analysis.keep_alive" -T fields -e frame.time -e ip.src -e ip.dst
```

**解释**:
- 用于检测连接是否仍然有效
- 长时间无数据传输时发送
- 正常行为，通常不需要担心

---

## RTT (往返时间) 分析

**过滤器**: `tcp.analysis.ack_rtt`

**分析命令**:
```bash
# 提取所有 RTT 值
tshark -r file.pcap -Y "tcp.analysis.ack_rtt" -T fields -e tcp.analysis.ack_rtt > rtt.txt

# 计算平均 RTT
awk '{sum+=$1; count++} END {print "平均 RTT:", sum/count, "秒"}' rtt.txt

# 计算最大 RTT
sort -rn rtt.txt | head -1

# RTT 分布统计
tshark -r file.pcap -Y "tcp.analysis.ack_rtt" -T fields -e ip.src -e ip.dst -e tcp.analysis.ack_rtt | \
awk -F'\t' '{key=$1"->"$2; sum[key]+=$3; count[key]++} END {for(k in sum) print k, "avg RTT:", sum[k]/count[k]*1000, "ms"}'
```

**RTT 参考值**:
| 范围 | 评级 | 说明 |
|------|------|------|
| < 10ms | 优秀 | 同数据中心/局域网 |
| 10-50ms | 良好 | 同区域 |
| 50-100ms | 一般 | 跨区域 |
| 100-200ms | 较差 | 跨洲际 |
| > 200ms | 差 | 需要优化 |

---

## 综合 TCP 健康检查脚本

```bash
#!/bin/bash
PCAP=$1

echo "=== TCP 健康检查报告 ==="
echo "文件: $PCAP"
echo ""

# 总包数
total=$(tshark -r "$PCAP" -Y "tcp" 2>/dev/null | wc -l)
echo "TCP 总包数: $total"

# 重传
retrans=$(tshark -r "$PCAP" -Y "tcp.analysis.retransmission" 2>/dev/null | wc -l)
retrans_pct=$(echo "scale=2; $retrans * 100 / $total" | bc 2>/dev/null || echo "0")
echo "重传: $retrans ($retrans_pct%)"

# 快速重传
fast_retrans=$(tshark -r "$PCAP" -Y "tcp.analysis.fast_retransmission" 2>/dev/null | wc -l)
echo "快速重传: $fast_retrans"

# 重复 ACK
dup_ack=$(tshark -r "$PCAP" -Y "tcp.analysis.duplicate_ack" 2>/dev/null | wc -l)
echo "重复 ACK: $dup_ack"

# 乱序
ooo=$(tshark -r "$PCAP" -Y "tcp.analysis.out_of_order" 2>/dev/null | wc -l)
echo "乱序: $ooo"

# 零窗口
zero_win=$(tshark -r "$PCAP" -Y "tcp.analysis.zero_window" 2>/dev/null | wc -l)
echo "零窗口: $zero_win"

# RST
rst=$(tshark -r "$PCAP" -Y "tcp.flags.reset == 1" 2>/dev/null | wc -l)
echo "RST: $rst"

echo ""
echo "=== 健康评估 ==="
if [ "$retrans_pct" != "0" ] && [ $(echo "$retrans_pct > 1" | bc) -eq 1 ]; then
    echo "⚠️ 重传率较高 ($retrans_pct%)，可能存在网络问题"
fi
if [ "$zero_win" -gt 10 ]; then
    echo "⚠️ 零窗口事件较多，接收方可能处理能力不足"
fi
if [ "$rst" -gt 100 ]; then
    echo "⚠️ RST 较多，可能存在连接异常"
fi
```
