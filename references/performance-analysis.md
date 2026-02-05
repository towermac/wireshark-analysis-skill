# 性能问题分析参考

## 网络性能指标

| 指标 | 说明 | 计算方法 |
|------|------|----------|
| **延迟 (Latency)** | 数据传输时间 | RTT / 2 |
| **RTT** | 往返时间 | SYN 到 SYN-ACK 时间 |
| **吞吐量 (Throughput)** | 单位时间传输数据量 | 字节/秒 |
| **带宽 (Bandwidth)** | 最大传输能力 | bps |
| **丢包率 (Packet Loss)** | 丢失包比例 | 重传数/总包数 |
| **抖动 (Jitter)** | 延迟变化 | RTT 标准差 |

---

## 延迟分析

### RTT 分析

**过滤器**: `tcp.analysis.ack_rtt`

**分析命令**:
```bash
# 提取所有 RTT 值
tshark -r file.pcap -Y "tcp.analysis.ack_rtt" -T fields -e tcp.analysis.ack_rtt > rtt.txt

# 计算统计值
awk '{sum+=$1; sumsq+=$1*$1; count++; if($1>max) max=$1; if(min=="" || $1<min) min=$1}
     END {
         avg=sum/count;
         std=sqrt(sumsq/count - avg*avg);
         print "样本数:", count;
         print "平均 RTT:", avg*1000, "ms";
         print "最小 RTT:", min*1000, "ms";
         print "最大 RTT:", max*1000, "ms";
         print "标准差:", std*1000, "ms";
     }' rtt.txt

# 按目标 IP 统计 RTT
tshark -r file.pcap -Y "tcp.analysis.ack_rtt" -T fields -e ip.dst -e tcp.analysis.ack_rtt | \
    awk -F'\t' '{sum[$1]+=$2; count[$1]++} END {for(ip in sum) print ip, sum[ip]/count[ip]*1000, "ms"}' | sort -k2 -rn

# RTT 分布 (百分位数)
sort -n rtt.txt | awk '{a[NR]=$1} END {
    print "P50:", a[int(NR*0.5)]*1000, "ms";
    print "P90:", a[int(NR*0.9)]*1000, "ms";
    print "P95:", a[int(NR*0.95)]*1000, "ms";
    print "P99:", a[int(NR*0.99)]*1000, "ms";
}'
```

### RTT 参考值

| 场景 | 典型 RTT | 说明 |
|------|----------|------|
| 同机房 | < 1ms | 直连 |
| 同城 | 1-5ms | 城域网 |
| 同区域 | 5-20ms | 区域网络 |
| 跨区域 | 20-50ms | 骨干网 |
| 跨国 | 50-150ms | 国际链路 |
| 跨洲 | 100-300ms | 洲际链路 |

---

## 吞吐量分析

### 统计吞吐量

```bash
# 每秒字节数
tshark -r file.pcap -q -z io,stat,1

# 每秒包数
tshark -r file.pcap -q -z io,stat,1,"COUNT(frame)"

# 按 IP 统计传输量
tshark -r file.pcap -T fields -e ip.src -e frame.len | \
    awk -F'\t' '{sum[$1]+=$2} END {for(ip in sum) print ip, sum[ip], "bytes"}' | sort -k2 -rn

# 按会话统计
tshark -r file.pcap -q -z conv,tcp

# 计算平均吞吐量
total_bytes=$(tshark -r file.pcap -T fields -e frame.len | awk '{sum+=$1} END {print sum}')
duration=$(capinfos -d file.pcap | grep "Capture duration" | awk '{print $3}')
echo "平均吞吐量: $(echo "scale=2; $total_bytes / $duration / 1024" | bc) KB/s"
```

### TCP 吞吐量优化因素

| 因素 | 影响 | 优化建议 |
|------|------|----------|
| **窗口大小** | 限制在途数据量 | 增大接收窗口 |
| **RTT** | 影响 ACK 等待时间 | 减少网络跳数 |
| **丢包率** | 触发重传降速 | 改善网络质量 |
| **带宽延迟积 (BDP)** | 理论最大在途数据 | 窗口 ≥ BDP |

**带宽延迟积计算**:
```
BDP = 带宽 (bps) × RTT (秒) / 8
例: 100Mbps × 50ms = 100,000,000 × 0.05 / 8 = 625,000 bytes
```

---

## 丢包分析

### 统计丢包

```bash
# 重传统计
retrans=$(tshark -r file.pcap -Y "tcp.analysis.retransmission" | wc -l)
total=$(tshark -r file.pcap -Y "tcp" | wc -l)
echo "重传数: $retrans"
echo "总包数: $total"
echo "重传率: $(echo "scale=4; $retrans * 100 / $total" | bc)%"

# 按连接统计重传
tshark -r file.pcap -Y "tcp.analysis.retransmission" -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport | \
    sort | uniq -c | sort -rn | head -10

# 重传时间分布
tshark -r file.pcap -Y "tcp.analysis.retransmission" -q -z io,stat,1
```

### 丢包率参考

| 丢包率 | 评级 | 影响 |
|--------|------|------|
| < 0.1% | 优秀 | 无明显影响 |
| 0.1-1% | 良好 | 轻微降速 |
| 1-3% | 一般 | 明显降速 |
| 3-5% | 较差 | 严重降速 |
| > 5% | 差 | 连接不稳定 |

---

## 拥塞分析

### 识别拥塞

```bash
# 拥塞相关事件
echo "重传: $(tshark -r file.pcap -Y "tcp.analysis.retransmission" | wc -l)"
echo "快速重传: $(tshark -r file.pcap -Y "tcp.analysis.fast_retransmission" | wc -l)"
echo "重复 ACK: $(tshark -r file.pcap -Y "tcp.analysis.duplicate_ack" | wc -l)"
echo "零窗口: $(tshark -r file.pcap -Y "tcp.analysis.zero_window" | wc -l)"

# 窗口大小变化
tshark -r file.pcap -Y "tcp" -T fields -e frame.time -e ip.src -e tcp.window_size | head -100
```

### 窗口分析

```bash
# 零窗口事件
tshark -r file.pcap -Y "tcp.analysis.zero_window" -T fields -e frame.time -e ip.src -e ip.dst

# 窗口满事件
tshark -r file.pcap -Y "tcp.analysis.window_full" -T fields -e frame.time -e ip.src -e ip.dst

# 窗口大小统计
tshark -r file.pcap -Y "tcp" -T fields -e tcp.window_size | \
    awk '{sum+=$1; count++; if($1>max) max=$1; if(min=="" || $1<min) min=$1}
         END {print "平均:", sum/count, "最小:", min, "最大:", max}'
```

---

## 抖动分析

### 计算抖动

```bash
# 提取 RTT 并计算抖动 (标准差)
tshark -r file.pcap -Y "tcp.analysis.ack_rtt" -T fields -e tcp.analysis.ack_rtt | \
    awk '{sum+=$1; sumsq+=$1*$1; count++}
         END {
             avg=sum/count;
             std=sqrt(sumsq/count - avg*avg);
             print "平均 RTT:", avg*1000, "ms";
             print "抖动 (标准差):", std*1000, "ms";
         }'

# 连续 RTT 差值 (RFC 3550 抖动定义)
tshark -r file.pcap -Y "tcp.analysis.ack_rtt" -T fields -e tcp.analysis.ack_rtt | \
    awk 'NR>1 {d=$1-prev; if(d<0) d=-d; sum+=d; count++} {prev=$1} END {print "平均抖动:", sum/count*1000, "ms"}'
```

### 抖动参考值

| 抖动 | 评级 | 影响 |
|------|------|------|
| < 10ms | 优秀 | 适合实时应用 |
| 10-30ms | 良好 | 大部分应用正常 |
| 30-50ms | 一般 | VoIP 可能有问题 |
| > 50ms | 差 | 实时应用受影响 |

---

## 时序分析

### I/O 图表

```bash
# 每秒流量
tshark -r file.pcap -q -z io,stat,1

# 每 100ms 流量
tshark -r file.pcap -q -z io,stat,0.1

# 按协议统计
tshark -r file.pcap -q -z io,stat,1,"tcp","udp","icmp"

# 按过滤器统计
tshark -r file.pcap -q -z io,stat,1,"http","dns","tls"
```

### 流量突发检测

```bash
# 检测流量突发 (每秒包数超过阈值)
tshark -r file.pcap -q -z io,stat,1,"COUNT(frame)" | \
    awk '/[0-9]+\.[0-9]+/ {if($4 > 10000) print "突发:", $1"-"$3, $4, "packets"}'

# 检测大包
tshark -r file.pcap -Y "frame.len > 1400" -T fields -e frame.time -e frame.len | head -20
```

---

## 协议效率分析

### HTTP 效率

```bash
# HTTP 响应时间
tshark -r file.pcap -Y "http.time" -T fields -e http.request.uri -e http.time | \
    sort -t$'\t' -k2 -rn | head -10

# HTTP 请求/响应比
requests=$(tshark -r file.pcap -Y "http.request" | wc -l)
responses=$(tshark -r file.pcap -Y "http.response" | wc -l)
echo "请求: $requests, 响应: $responses, 比率: $(echo "scale=2; $responses / $requests" | bc)"
```

### DNS 效率

```bash
# DNS 响应时间
tshark -r file.pcap -Y "dns.time" -T fields -e dns.qry.name -e dns.time | \
    sort -t$'\t' -k2 -rn | head -10

# DNS 查询/响应比
queries=$(tshark -r file.pcap -Y "dns.flags.response == 0" | wc -l)
responses=$(tshark -r file.pcap -Y "dns.flags.response == 1" | wc -l)
echo "查询: $queries, 响应: $responses"
```

---

## 性能分析综合脚本

```bash
#!/bin/bash
PCAP=$1

echo "=== 网络性能分析报告 ==="
echo "文件: $PCAP"
echo ""

# 基本信息
echo "=== 基本信息 ==="
capinfos -c -d -e "$PCAP" 2>/dev/null

echo ""
echo "=== RTT 分析 ==="
tshark -r "$PCAP" -Y "tcp.analysis.ack_rtt" -T fields -e tcp.analysis.ack_rtt 2>/dev/null | \
    awk '{sum+=$1; sumsq+=$1*$1; count++; if($1>max) max=$1; if(min=="" || $1<min) min=$1; a[NR]=$1}
         END {
             if(count > 0) {
                 avg=sum/count;
                 std=sqrt(sumsq/count - avg*avg);
                 print "样本数:", count;
                 print "平均 RTT:", avg*1000, "ms";
                 print "最小 RTT:", min*1000, "ms";
                 print "最大 RTT:", max*1000, "ms";
                 print "标准差 (抖动):", std*1000, "ms";
             } else {
                 print "无 RTT 数据";
             }
         }'

echo ""
echo "=== 丢包分析 ==="
total=$(tshark -r "$PCAP" -Y "tcp" 2>/dev/null | wc -l)
retrans=$(tshark -r "$PCAP" -Y "tcp.analysis.retransmission" 2>/dev/null | wc -l)
fast_retrans=$(tshark -r "$PCAP" -Y "tcp.analysis.fast_retransmission" 2>/dev/null | wc -l)
dup_ack=$(tshark -r "$PCAP" -Y "tcp.analysis.duplicate_ack" 2>/dev/null | wc -l)

echo "TCP 总包数: $total"
echo "重传: $retrans ($(echo "scale=2; $retrans * 100 / $total" | bc 2>/dev/null || echo "0")%)"
echo "快速重传: $fast_retrans"
echo "重复 ACK: $dup_ack"

echo ""
echo "=== 拥塞指标 ==="
zero_win=$(tshark -r "$PCAP" -Y "tcp.analysis.zero_window" 2>/dev/null | wc -l)
win_full=$(tshark -r "$PCAP" -Y "tcp.analysis.window_full" 2>/dev/null | wc -l)
ooo=$(tshark -r "$PCAP" -Y "tcp.analysis.out_of_order" 2>/dev/null | wc -l)

echo "零窗口: $zero_win"
echo "窗口满: $win_full"
echo "乱序: $ooo"

echo ""
echo "=== 吞吐量分析 ==="
tshark -r "$PCAP" -q -z io,stat,1 2>/dev/null | head -20

echo ""
echo "=== 性能评估 ==="
# 评估
if [ "$retrans" -gt 0 ]; then
    rate=$(echo "scale=2; $retrans * 100 / $total" | bc 2>/dev/null || echo "0")
    if [ $(echo "$rate > 5" | bc 2>/dev/null || echo "0") -eq 1 ]; then
        echo "⚠️ 重传率过高 ($rate%)，网络质量差"
    elif [ $(echo "$rate > 1" | bc 2>/dev/null || echo "0") -eq 1 ]; then
        echo "⚠️ 重传率较高 ($rate%)，可能有丢包"
    else
        echo "✅ 重传率正常 ($rate%)"
    fi
fi

if [ "$zero_win" -gt 10 ]; then
    echo "⚠️ 零窗口事件较多 ($zero_win)，接收方可能处理能力不足"
fi

if [ "$ooo" -gt 100 ]; then
    echo "⚠️ 乱序包较多 ($ooo)，可能有多路径或网络问题"
fi
```
