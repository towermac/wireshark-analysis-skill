# TLS/SSL 问题分析参考

## TLS 握手流程

```
客户端                                              服务器
   |                                                  |
   |  -------- Client Hello ---------------------->   |  1. 支持的版本/密码套件/随机数
   |                                                  |
   |  <------- Server Hello -----------------------   |  2. 选择的版本/密码套件/随机数
   |  <------- Certificate ------------------------   |  3. 服务器证书
   |  <------- Server Key Exchange ---------------   |  4. 密钥交换参数 (DHE/ECDHE)
   |  <------- Server Hello Done -----------------   |  5. 服务器完成
   |                                                  |
   |  -------- Client Key Exchange --------------->   |  6. 客户端密钥交换
   |  -------- [Change Cipher Spec] -------------->   |  7. 切换到加密模式
   |  -------- Finished -------------------------->   |  8. 客户端验证完成
   |                                                  |
   |  <------- [Change Cipher Spec] ---------------   |  9. 切换到加密模式
   |  <------- Finished ---------------------------   |  10. 服务器验证完成
   |                                                  |
   |  <========= 加密通信 =========>                  |
```

## TLS 版本

| 版本 | 代码 | 发布年份 | 安全性 |
|------|------|----------|--------|
| SSL 3.0 | 0x0300 | 1996 | ❌ 不安全 |
| TLS 1.0 | 0x0301 | 1999 | ⚠️ 弃用 |
| TLS 1.1 | 0x0302 | 2006 | ⚠️ 弃用 |
| TLS 1.2 | 0x0303 | 2008 | ✅ 安全 |
| TLS 1.3 | 0x0304 | 2018 | ✅ 最安全 |

---

## TLS 握手类型

| 类型 | 代码 | 说明 |
|------|------|------|
| client_hello | 1 | 客户端问候 |
| server_hello | 2 | 服务器问候 |
| new_session_ticket | 4 | 新会话票据 |
| end_of_early_data | 5 | 早期数据结束 |
| encrypted_extensions | 8 | 加密扩展 |
| certificate | 11 | 证书 |
| server_key_exchange | 12 | 服务器密钥交换 |
| certificate_request | 13 | 证书请求 |
| server_hello_done | 14 | 服务器问候完成 |
| certificate_verify | 15 | 证书验证 |
| client_key_exchange | 16 | 客户端密钥交换 |
| finished | 20 | 完成 |

---

## TLS 警报消息

### 警报级别
| 级别 | 代码 | 说明 |
|------|------|------|
| warning | 1 | 警告 (可继续) |
| fatal | 2 | 致命 (终止连接) |

### 常见警报描述
| 代码 | 名称 | 说明 | 常见原因 |
|------|------|------|----------|
| 0 | close_notify | 正常关闭 | 正常 |
| 10 | unexpected_message | 意外消息 | 协议错误 |
| 20 | bad_record_mac | MAC 错误 | 数据被篡改 |
| 40 | handshake_failure | 握手失败 | 密码套件不匹配 |
| 42 | bad_certificate | 证书错误 | 证书无效 |
| 43 | unsupported_certificate | 不支持的证书 | 证书类型不支持 |
| 44 | certificate_revoked | 证书已吊销 | 证书被 CA 吊销 |
| 45 | certificate_expired | 证书过期 | 证书超过有效期 |
| 46 | certificate_unknown | 证书未知 | 证书链验证失败 |
| 47 | illegal_parameter | 非法参数 | 参数错误 |
| 48 | unknown_ca | 未知 CA | CA 不受信任 |
| 70 | protocol_version | 协议版本 | 版本不兼容 |
| 71 | insufficient_security | 安全性不足 | 密码套件太弱 |
| 80 | internal_error | 内部错误 | 服务器错误 |
| 112 | unrecognized_name | 未识别的名称 | SNI 不匹配 |

---

## TLS 问题分析

### 1. TLS 握手失败

**过滤器**: `tls.alert_message`

**分析命令**:
```bash
# 所有 TLS 警报
tshark -r file.pcap -Y "tls.alert_message" -T fields -e frame.time -e ip.src -e ip.dst -e tls.alert_message.desc

# Fatal 警报
tshark -r file.pcap -Y "tls.alert_message.level == 2" -T fields -e frame.time -e ip.src -e ip.dst -e tls.alert_message.desc

# 按警报类型统计
tshark -r file.pcap -Y "tls.alert_message" -T fields -e tls.alert_message.desc | sort | uniq -c | sort -rn
```

### 2. 证书问题

**过滤器**: `tls.handshake.type == 11`

**分析命令**:
```bash
# 查看证书信息
tshark -r file.pcap -Y "tls.handshake.type == 11" -T fields -e ip.src -e ip.dst -e tls.handshake.certificate

# 证书相关警报
tshark -r file.pcap -Y "tls.alert_message.desc >= 42 && tls.alert_message.desc <= 48"

# 证书过期警报
tshark -r file.pcap -Y "tls.alert_message.desc == 45"

# 未知 CA 警报
tshark -r file.pcap -Y "tls.alert_message.desc == 48"
```

### 3. 版本兼容性问题

**分析命令**:
```bash
# Client Hello 中支持的版本
tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e ip.src -e tls.handshake.version

# Server Hello 选择的版本
tshark -r file.pcap -Y "tls.handshake.type == 2" -T fields -e ip.src -e tls.handshake.version

# 版本不兼容警报
tshark -r file.pcap -Y "tls.alert_message.desc == 70"

# 统计版本分布
tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e tls.handshake.version | sort | uniq -c | sort -rn
```

### 4. 密码套件问题

**分析命令**:
```bash
# Client Hello 提供的密码套件
tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e tls.handshake.ciphersuite

# Server Hello 选择的密码套件
tshark -r file.pcap -Y "tls.handshake.type == 2" -T fields -e tls.handshake.ciphersuite

# 握手失败 (可能是密码套件不匹配)
tshark -r file.pcap -Y "tls.alert_message.desc == 40"
```

### 5. SNI (Server Name Indication) 问题

**过滤器**: `tls.handshake.extensions_server_name`

**分析命令**:
```bash
# 查看 SNI
tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e ip.dst -e tls.handshake.extensions_server_name

# SNI 不匹配警报
tshark -r file.pcap -Y "tls.alert_message.desc == 112"

# 按 SNI 统计连接
tshark -r file.pcap -Y "tls.handshake.extensions_server_name" -T fields -e tls.handshake.extensions_server_name | sort | uniq -c | sort -rn
```

---

## 常见问题场景

### 场景 1: 证书过期

**表现**:
- TLS Alert: certificate_expired (45)
- 浏览器显示 "证书已过期"

**分析**:
```bash
tshark -r file.pcap -Y "tls.alert_message.desc == 45" -T fields -e frame.time -e ip.src -e ip.dst
```

### 场景 2: 证书链不完整

**表现**:
- TLS Alert: unknown_ca (48)
- 浏览器显示 "证书颁发者不受信任"

**分析**:
```bash
tshark -r file.pcap -Y "tls.alert_message.desc == 48" -T fields -e frame.time -e ip.src -e ip.dst
```

### 场景 3: TLS 版本不兼容

**表现**:
- TLS Alert: protocol_version (70)
- 连接无法建立

**分析**:
```bash
# 检查客户端支持的版本
tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e ip.src -e tls.handshake.version

# 检查版本警报
tshark -r file.pcap -Y "tls.alert_message.desc == 70"
```

### 场景 4: 密码套件不匹配

**表现**:
- TLS Alert: handshake_failure (40)
- 连接在 Server Hello 前失败

**分析**:
```bash
# 检查握手失败
tshark -r file.pcap -Y "tls.alert_message.desc == 40"

# 对比客户端和服务器支持的密码套件
```

### 场景 5: SNI 错误

**表现**:
- TLS Alert: unrecognized_name (112)
- 多域名服务器返回错误证书

**分析**:
```bash
tshark -r file.pcap -Y "tls.alert_message.desc == 112"
tshark -r file.pcap -Y "tls.handshake.type == 1" -T fields -e tls.handshake.extensions_server_name
```

---

## TLS 解密 (如果有密钥)

### 配置 Wireshark 解密

**方法 1: 使用服务器私钥**
```
Wireshark > Edit > Preferences > Protocols > TLS
RSA keys list: <IP>,<Port>,<Protocol>,<Key file>
```

**方法 2: 使用预主密钥日志**
```bash
# 设置环境变量 (Chrome/Firefox)
export SSLKEYLOGFILE=/path/to/sslkey.log

# 在 Wireshark 中配置
Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log filename
```

### tshark 解密
```bash
# 使用私钥解密
tshark -r file.pcap -o "tls.keys_list:192.168.1.1,443,http,/path/to/server.key"

# 使用预主密钥日志解密
tshark -r file.pcap -o "tls.keylog_file:/path/to/sslkey.log"
```

---

## TLS 分析综合脚本

```bash
#!/bin/bash
PCAP=$1

echo "=== TLS 分析报告 ==="
echo "文件: $PCAP"
echo ""

echo "=== TLS 握手统计 ==="
echo "Client Hello: $(tshark -r "$PCAP" -Y "tls.handshake.type == 1" 2>/dev/null | wc -l)"
echo "Server Hello: $(tshark -r "$PCAP" -Y "tls.handshake.type == 2" 2>/dev/null | wc -l)"
echo "Certificate: $(tshark -r "$PCAP" -Y "tls.handshake.type == 11" 2>/dev/null | wc -l)"
echo "Finished: $(tshark -r "$PCAP" -Y "tls.handshake.type == 20" 2>/dev/null | wc -l)"

echo ""
echo "=== TLS 版本分布 (Client Hello) ==="
tshark -r "$PCAP" -Y "tls.handshake.type == 1" -T fields -e tls.handshake.version 2>/dev/null | sort | uniq -c | sort -rn | while read count version; do
    case $version in
        0x0301) name="TLS 1.0" ;;
        0x0302) name="TLS 1.1" ;;
        0x0303) name="TLS 1.2" ;;
        0x0304) name="TLS 1.3" ;;
        *) name="Unknown ($version)" ;;
    esac
    echo "  $name: $count"
done

echo ""
echo "=== TLS 警报统计 ==="
alerts=$(tshark -r "$PCAP" -Y "tls.alert_message" 2>/dev/null | wc -l)
fatal=$(tshark -r "$PCAP" -Y "tls.alert_message.level == 2" 2>/dev/null | wc -l)
echo "总警报数: $alerts"
echo "Fatal 警报: $fatal"

echo ""
echo "=== 警报类型分布 ==="
tshark -r "$PCAP" -Y "tls.alert_message" -T fields -e tls.alert_message.desc 2>/dev/null | sort | uniq -c | sort -rn | while read count desc; do
    case $desc in
        0) name="close_notify" ;;
        40) name="handshake_failure" ;;
        42) name="bad_certificate" ;;
        43) name="unsupported_certificate" ;;
        44) name="certificate_revoked" ;;
        45) name="certificate_expired" ;;
        46) name="certificate_unknown" ;;
        48) name="unknown_ca" ;;
        70) name="protocol_version" ;;
        112) name="unrecognized_name" ;;
        *) name="code_$desc" ;;
    esac
    echo "  $name ($desc): $count"
done

echo ""
echo "=== SNI 统计 (Top 10) ==="
tshark -r "$PCAP" -Y "tls.handshake.extensions_server_name" -T fields -e tls.handshake.extensions_server_name 2>/dev/null | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== 握手失败详情 ==="
tshark -r "$PCAP" -Y "tls.alert_message.desc == 40" -T fields -e frame.time -e ip.src -e ip.dst 2>/dev/null | head -10

echo ""
echo "=== 证书问题详情 ==="
tshark -r "$PCAP" -Y "tls.alert_message.desc >= 42 && tls.alert_message.desc <= 48" -T fields -e frame.time -e ip.src -e ip.dst -e tls.alert_message.desc 2>/dev/null | head -10
```
