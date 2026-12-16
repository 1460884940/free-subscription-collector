# 免费 V2Ray / Clash 订阅地址自动采集器

每天自动抓取几个公开 GitHub 仓库里分享的免费节点订阅地址，校验有效性、去重后输出列表。零第三方依赖，纯 Python 标准库。

## 它做什么

1. 读取下列仓库的 README 和常见数据文件（`sub`、`list.txt`、`base64.txt`、`*.yaml` 等）
2. 从中提取出订阅地址候选
3. **逐个请求验证**：确认返回的是 base64 节点串 / Clash YAML / 明文节点行（排除失效和广告页）
4. 去重后输出到 `output/`：
   - `subscriptions.txt` —— 纯地址，一行一个，可直接导入客户端
   - `subscriptions.md` —— 带来源和格式的表格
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

需要 Python 3.9+（用了 `str | None` 类型注解）。运行完看 `output/` 目录。

## 上传到 GitHub + 每日自动运行

1. 新建仓库（建议公开），把本项目所有文件传上去
2. 进入仓库 **Settings → Actions → General**，把 **Workflow permissions** 设为 **Read and write permissions**（这样定时任务才能提交结果）
3. 完成。`.github/workflows/daily.yml` 已配置：
   - 每天 **UTC 02:00**（北京时间 10:00）自动运行一次
   - 也可以在 Actions 页面点 **Run workflow** 手动触发
   - 每次把最新结果提交回 `output/`

改运行时间：编辑 `daily.yml` 里的 `cron`（注意是 UTC，北京时间 = UTC+8）。

> 提示：GitHub Actions 的定时任务在仓库一段时间无活动后可能被暂停，手动点一次 Run workflow 即可恢复。

## 免责声明

本项目仅聚合公开网络上他人自行分享的订阅链接，不做任何节点托管，也不保证可用性或稳定性。请勿用于任何违反法律法规的用途。
