# 免费 V2Ray / Clash 节点自动采集器

每天自动抓取公开 GitHub 仓库分享的免费订阅，**解析出里面真正能用的节点**（而不是订阅地址本身），去重后输出。零第三方依赖，纯 Python 标准库。

## 它做什么

1. 从下列仓库的 README 和常见数据文件中发现订阅地址，并逐个请求校验
2. 解析订阅内容里的每一条节点：
   - 明文节点行：`ss://` `vmess://` `vless://` `trojan://` `hysteria2://` …
   - base64 订阅（含多层套娃、base64 里再包一份 Clash YAML）
   - Clash / Mihomo YAML 的 `proxies:` 列表 → 转换成节点 URI
   - sing-box / JSON 的 `outbounds` / `proxies` 数组
3. 结构化校验（协议、地址、端口、认证齐全，剔掉 `127.0.0.1`、`192.0.2.x` 等示例占位）、按「协议+认证+地址+端口」去重
4. 输出到 `output/`：
   - **`nodes.txt`** —— 主交付物，一行一个节点 URI，可直接导入客户端（就是 `ss://…@ip:port#名字` 这种格式）
   - `nodes.md` —— 节点明细表（含来源订阅）
   - `subscriptions.txt` —— 有效的订阅地址列表（追溯用）
   - `result.json` —— 结构化数据

## 采集的仓库

- chengaopan/AutoMergePublicNodes
- shaoyouvip/free
- Pawdroid/Free-servers
- free-nodes/v2rayfree
- v2raynodes/v2raynodes.github.io
- kooker/FreeSubsCheck
- clashfreenodecom/clashfreenode.com
- zhuhaiuk/free-nodes

想增删源，改 `collect.py` 顶部的 `REPOS` 列表即可。

## 本地运行

```bash
python collect.py
```

需要 Python 3.9+（用了 `str | None` 类型注解）。运行完看 `output/` 目录，重点看 `nodes.txt`。

## 上传到 GitHub + 每日自动运行

1. 新建仓库（建议公开），把本项目所有文件传上去
2. 进入仓库 **Settings → Actions → General**，把 **Workflow permissions** 设为 **Read and write permissions**（这样定时任务才能提交结果）
3. 完成。`.github/workflows/daily.yml` 已配置：
   - 每天 **UTC 02:00**（北京时间 10:00）自动运行一次
   - 也可以在 Actions 页面点 **Run workflow** 手动触发
   - 每次把最新结果提交回 `output/`
   - 已加并发控制 + push 前 rebase，避免多次运行互相冲突

改运行时间：编辑 `daily.yml` 里的 `cron`（注意是 UTC，北京时间 = UTC+8）。

> 提示：GitHub Actions 的定时任务在仓库一段时间无活动后可能被暂停，手动点一次 Run workflow 即可恢复。

## 免责声明

本项目仅聚合公开网络上他人自行分享的节点，不做任何节点托管，也不保证可用性或稳定性。节点随时可能失效，请自行验证。请勿用于任何违反法律法规的用途。
