# 探测摘要日志

> 更新时间：2026-12-25 14:23:34 (UTC+8)　探测目标：gstatic_204=https://www.gstatic.com/generate_204 (期望 [204])；cloudflare_204=https://cp.cloudflare.com/generate_204 (期望 [204])；x_com=https://x.com/ (期望 [200])

- 有效订阅：**45** 条；去重后候选节点：**9912** 个
- 可用节点（写入 `data/verified_nodes.txt`）：**291** 个
- 合并重复节点：**9503** 个；格式解析失败条目：**46** 条

## 状态统计

| 状态 | 数量 |
|---|---|
| verified | 291 |
| degraded | 30 |
| dead | 9575 |
| unsupported | 16 |

## 协议分布

| 协议 | verified | 其他 | 合计 |
|---|---|---|---|
| anytls | 14 | 22 | 36 |
| http | 143 | 111 | 254 |
| hysteria | 23 | 35 | 58 |
| hysteria2 | 3 | 374 | 377 |
| socks5 | 42 | 95 | 137 |
| ss | 18 | 3158 | 3176 |
| ssr | 0 | 1 | 1 |
| trojan | 1 | 143 | 144 |
| tuic | 0 | 3 | 3 |
| vless | 24 | 2819 | 2843 |
| vmess | 23 | 2860 | 2883 |

## 失败阶段统计

| 阶段 | 数量 |
|---|---|
| config | 16 |
| connect | 8858 |
| handshake | 124 |
| request | 30 |
| startup | 139 |
| timeout | 454 |

## 常见失败原因（前 15）

| 数量 | 原因 |
|---|---|
| 7999 | TCP 预检失败: TimeoutError: timed out |
| 636 | 所有目标均未通过: ConnectionResetError: [WinError 10054] 远程主机强迫关闭了一个现有的连接。 |
| 427 | 所有目标均未通过: TimeoutError: _ssl.c:1064: The handshake operation timed out |
| 144 | TCP 预检失败: gaierror: [Errno 11001] getaddrinfo failed |
| 81 | 所有目标均未通过: SSLEOFError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1082) |
| 72 | 所有目标均未通过: ConnectionResetError: [WinError 10054] 远程主机强迫关闭了一个现有的连接。；TimeoutError: _ssl.c:1064: The handshake operation timed out |
| 44 | sing-box 启动失败: 内核提前退出（exit=1）: [31mFATAL[0m[0000] create service: initialize outbound[0]: unknown uTLS fingerprint: unsafe |
| 30 | 所有目标均未通过: SSLError: [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1082) |
| 23 | 所有目标均未通过: TimeoutError: _ssl.c:1064: The handshake operation timed out；ConnectionResetError: [WinError 10054] 远程主机强迫关闭了一个现有的连接。 |
| 11 | 仅部分通过：2/3 个目标，成功率 67% |
| 10 | 仅部分通过：1/3 个目标，成功率 33% |
| 8 | xray 启动失败: 内核提前退出（exit=23）: Penetrates Everything.) cb0b20e (go1.27.5 windows/amd64) A unified platform for anti-censorship. Failed to start: main: failed to lo |
| 6 | sing-box: sing-box 不支持该传输方式: udp；xray: Xray 不支持协议 hysteria |
| 4 | 所有目标均未通过: SSLEOFError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1082)；SSLError: [SSL: WRONG_VERSION_NUMBER] wrong versi |
| 4 | sing-box: Hysteria 缺少认证密码；xray: Xray 不支持协议 hysteria |

## 格式解析失败样例（前 15）

| 来源 | 原始片段 | 原因 |
|---|---|---|
| https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy1.kipfel.dev:33000,33000-39000?insecure=1&sni=hy1.kipfel.dev#%F0%9F%87%A7%F0%9F%87%B7%20%E5%B7%B4%E8%A5%BF%20%7C%20BRA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy0.kipfel.dev:33000,33000-39000?insecure=1&sni=hy0.kipfel.dev#%F0%9F%87%B9%F0%9F%87%AD%20%E6%B3%B0%E5%9B%BD%20%7C%20THA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://fastly.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy1.kipfel.dev:33000,33000-39000?insecure=1&sni=hy1.kipfel.dev#%F0%9F%87%A7%F0%9F%87%B7%20%E5%B7%B4%E8%A5%BF%20%7C%20BRA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://fastly.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy0.kipfel.dev:33000,33000-39000?insecure=1&sni=hy0.kipfel.dev#%F0%9F%87%B9%F0%9F%87%AD%20%E6%B3%B0%E5%9B%BD%20%7C%20THA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://gcore.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy1.kipfel.dev:33000,33000-39000?insecure=1&sni=hy1.kipfel.dev#%F0%9F%87%A7%F0%9F%87%B7%20%E5%B7%B4%E8%A5%BF%20%7C%20BRA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://gcore.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy0.kipfel.dev:33000,33000-39000?insecure=1&sni=hy0.kipfel.dev#%F0%9F%87%B9%F0%9F%87%AD%20%E6%B3%B0%E5%9B%BD%20%7C%20THA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/main/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy2.kipfel.dev:33000,33000-39000?insecure=1&sni=hy2.kipfel.dev#%F0%9F%87%AF%F0%9F%87%B5%20%E6%97%A5%E6%9C%AC%20%7C%20JPN` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy1.kipfel.dev:33000,33000-39000?insecure=1&sni=hy1.kipfel.dev#%F0%9F%87%A7%F0%9F%87%B7%20%E5%B7%B4%E8%A5%BF%20%7C%20BRA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy0.kipfel.dev:33000,33000-39000?insecure=1&sni=hy0.kipfel.dev#%F0%9F%87%B9%F0%9F%87%AD%20%E6%B3%B0%E5%9B%BD%20%7C%20THA` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://raw.githubusercontent.com/clashfreenodecom/clashfreenode.com/main/feed/clash-20261224.yaml | `{'name': '🇨🇳CN_1\|636KB/s\|P002-260618 [f671f3601df6]', 'ip': '172.16.0.2', 'ipv6': '2606:4700:110:8af2:447b:a9b9:b420:ebff', 'mtu': 1420, 'port': 878, 'private-key': 'eGpcqvonUvA7/m1lcaERbf2opGESbp375ieSliLc3WU=', 'public-key': 'bmXOC+F1FxEM` | 不支持的代理类型: wireguard |
| https://raw.githubusercontent.com/kooker/FreeSubsCheck/main/kooker.jp.txt | `vless://Fluffy_VPN-IrUwcGXw@138.16.160.132:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ya.ru&fp=chrome&pbk=lkZzqxPF5q1EkMvxjoBIMwBDqtaz3Adsv18--DH-JUY&type=tcp&headerType=none#%F0%9F%87%BA%F0%9F%87%B8%20%E7%BE%8E%E5%9B%BD` | 无效的 UUID: 'fluffy_vpn-iruwcgxw' |
| https://raw.githubusercontent.com/kooker/FreeSubsCheck/main/kooker.jp.txt | `vmess://eyJ2IjoiMiIsInBzIjoi5pyq55+lMTA5IiwiYWRkIjoidGltZS5pciIsInBvcnQiOiI0NDMiLCJpZCI6Imxhc3QtdXBkYXRlLXRpbWUiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0IjoidGltZS5pciIsInBhdGgiOiIvIiwidGxzIjoidGxzIiwic25pIjoi` | 无效的 UUID: 'last-update-time' |
| https://raw.githubusercontent.com/kooker/FreeSubsCheck/main/kooker.jp.txt | `hysteria2://21a94b87-449a-4542-8537-af5f97599d5b@hy2.kipfel.dev:33000,33000-39000?insecure=1&sni=hy2.kipfel.dev#%F0%9F%87%AF%F0%9F%87%B5%20%E6%97%A5%E6%9C%AC%20545` | 节点地址或端口无效: Port could not be cast to integer value as '33000,33000-39000' |
| https://raw.githubusercontent.com/kooker/FreeSubsCheck/main/kooker.jp.txt | `vless://Fluffy_VPN-31IiMnqX@138.16.185.27:443?security=reality&type=tcp&packetEncoding=xudp&sni=ya.ru&fp=chrome&flow=xtls-rprx-vision&pbk=879p0H6n4rszvZ0O_TAJ-I5qH24a2Wkm03wYIF_jqiI#%F0%9F%87%B3%F0%9F%87%B1%20%E8%8D%B7%E5%85%B0%2029` | 无效的 UUID: 'fluffy_vpn-31iimnqx' |
| https://raw.githubusercontent.com/kooker/FreeSubsCheck/master/kooker.jp.txt | `vmess://eyJ2IjoiMiIsInBzIjoi5pyq55+lNTciLCJhZGQiOiJodHRwczovL2dpdGh1Yi5jb20vQUxJSUxBUFJPL3YycmF5TkctQ29uZmlnIiwicG9ydCI6IjQ0MyIsImlkIjoiYWxpaWxhcHJvLXYycmF5bmctY29uZmlnIiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsInR5cGUiOiJub25lIiwiaG9z` | 服务器地址包含非法字符: 'https://github.com/ALIILAPRO/v2rayNG-Config' |

> 完整逐节点明细不再写入仓库；如需排查单个节点，可在本地运行时加 `KEEP_DETAILED_LOG=1`。
