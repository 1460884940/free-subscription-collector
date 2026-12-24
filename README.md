# 免费 V2Ray / Clash 节点自动采集器

从公开 GitHub 仓库收集订阅，解析并去重节点，然后用真实的本地代理内核（sing-box / Xray）做端到端 HTTPS 探测。**只有实际通过代理请求的节点才会写入 `nodes.txt`**；不再用“TCP 能连上”或“TLS 握手成功”冒充节点可用。

只需 Python 3.9+ 标准库；探测需要至少安装一个本地内核（sing-box 或 Xray）。

## 工作流程

1. **发现订阅**：从 `collect.py` 顶部 `REPOS` 列表中的仓库读取 README 和常见数据文件，并用 GitHub API 查找 `v2raynodes/v2raynodes.github.io` 最新上传的 YAML/TXT/JSON。
2. **解析节点**：把明文 URI、base64（可多层嵌套）、Clash/Mihomo YAML 的 `proxies:`、sing-box/JSON 的 `proxies`/`outbounds` 统一解析为 `NodeConfig`。
3. **规范化去重**：按完整连接配置（协议、地址、端口、认证、传输、TLS 等）生成 `dedup_key`，名称不同但连接配置相同的节点合并，并保留全部来源。
4. **端到端探测**：每个去重后的节点单独启动一个私有代理内核进程，内核只监听 `127.0.0.1` 的随机端口，且路由只有该节点这一条出站，不配置直连回退。通过本地 HTTP 代理向多个独立 HTTPS 目标发请求，并校验真实 HTTP 状态码。
5. **输出**：只把 `verified` 节点写入主列表；所有候选节点的具体失败原因和每轮探测明细保存在报告中。

## 可用性判定

默认探测目标（三个独立 HTTPS 目标）：

| 目标 | URL | 期望状态码 |
|---|---|---|
| gstatic_204 | `https://www.gstatic.com/generate_204` | 204 |
| cloudflare_204 | `https://cp.cloudflare.com/generate_204` | 204 |
| x_com | `https://x.com/` | 200 |

默认判定规则：

- 每个目标最多探测 `PROBE_ROUNDS=2` 轮；如果第一轮全部失败，直接停止该节点的后续轮次。
- 至少通过 `PROBE_MIN_TARGETS=2` 个不同目标，且所有已执行请求的总成功率不低于 `PROBE_MIN_SUCCESS_RATE=0.75`，状态才是 **verified**。
- 有成功请求但未达到阈值 → **degraded**（不会进入 `nodes.txt`）。
- 节点配置无法被已安装内核安全构造、或未安装任何内核 → **unsupported**（`failure_stage=config`）。
- 内核启动失败/提前退出，或所有目标均请求失败 → **dead**（`failure_stage=startup` / `connect` / `handshake` / `timeout` / `request`）。
- 关闭探测时 → **unchecked**（不会进入 `nodes.txt`）。
- 探测过程未捕获异常 → **error**（`failure_stage=internal`，不会进入 `nodes.txt`）。

`failure_stage` 会出现在 `result.json`、`probe_report.md/.json` 和 `dead_report.json` 中，方便区分「内核没起来」「TLS 握手失败」「超时」「HTTP 状态码不符」「配置不支持」。

> 默认目标均为公网 HTTPS 地址。如果自定义目标指向内网/回环地址，必须显式设置 `PROBE_ALLOW_PRIVATE=1`；否则会被拒绝。

## 安装代理内核

`collect.py` 会在以下位置查找内核：

1. 环境变量 `SING_BOX_BIN` / `SINGBOX_BIN`、`XRAY_BIN`
2. `PATH` 中的 `sing-box`、`xray`
3. 项目目录下的 `bin/`、`.tools/`、`tools/`、`cores/`、`dlnh/`
4. 环境变量 `CORE_BIN_DIR` 指定的目录

从官方 Release 下载对应平台的二进制并放到项目 `bin/` 目录即可，例如 Windows：

```powershell
# 把下载并解压后的 exe 放到项目目录（任选其一或两个都装）
# bin\sing-box.exe
# bin\xray.exe

$env:SING_BOX_BIN = "D:\tools\sing-box.exe"
$env:XRAY_BIN = "D:\tools\xray.exe"
python collect.py
```

Linux/macOS 可以把二进制放到 `bin/sing-box` 或 `bin/xray` 并 `chmod +x`，或直接设置环境变量。

GitHub Actions 会自动安装（固定 sing-box `1.14.11` + 官方 Xray 稳定版）：

```bash
curl -fsSL https://sing-box.app/install.sh | sudo sh -s -- --version 1.14.11
bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
```

如果两个内核都没有找到，采集仍会完成，但所有节点都会被标记为 `unsupported`（原因：未找到可用的 sing-box 或 Xray 内核），`nodes.txt` 为空；不会退回到旧版的“仅连通性保留”。

## 本地运行

```bash
python collect.py
```

只做发现和解析、不启动内核：

```bash
# PowerShell
$env:DISABLE_NODE_PROBE = "1"
python collect.py

# bash
DISABLE_NODE_PROBE=1 python collect.py
```

此时所有节点为 `unchecked`，`nodes.txt` 为空，但 `result.json`、`subscriptions.txt` 和报告仍会生成，便于先验证采集链路。

### 输出文件（`output/`）

| 文件 | 内容 |
|---|---|
| `nodes.txt` | **主交付物**：仅 `verified` 节点，一行一个 URI |
| `nodes.md` | 仅 `verified` 节点表格：协议、内核、通过目标数、成功率、延迟、URI |
| `verified.json` | 机器可读的 `verified` 节点明细与更新时间 |
| `subscriptions.txt` | 本次成功解析出节点的订阅 URL |
| `degraded.txt` | 部分通过但未达阈值的节点 URI（不进 `nodes.txt`） |
| `unsupported.txt` | 内核不支持或未安装内核的节点 URI |
| `dead_report.json` | 所有非 `verified` 节点、失败阶段统计与格式解析错误 |
| `result.json` | 全部去重节点及各自状态/检查详情、探测目标、统计、订阅来源 |
| `probe_report.md` | 状态/协议统计，以及所有非 `verified` 节点的具体原因 |
| `probe_report.json` | 结构化探测报告，含每轮、每个目标的明细 |

### 可调环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `OUTPUT_DIR` | `./output` | 输出目录 |
| `DISABLE_NODE_PROBE` | 空 | 设为 `1` 时只采集不探测 |
| `PROBE_TARGETS` | 上述三个默认目标 | JSON 数组或逗号/换行分隔的 URL；可带 `expected_status` |
| `PROBE_REQUEST_TIMEOUT` | `6.0` | 单次 HTTPS 请求超时（秒） |
| `PROBE_START_TIMEOUT` | `5.0` | 等待内核监听本地端口（秒） |
| `PROBE_ROUNDS` | `2` | 每个节点每个目标最多轮数 |
| `PROBE_WORKERS` | `16` | 并发探测节点数 |
| `PROBE_MIN_TARGETS` | `2` | 至少通过的目标数 |
| `PROBE_MIN_SUCCESS_RATE` | `0.75` | 最低总成功率 |
| `PROBE_ALLOW_PRIVATE` | 空 | 设为 `1` 才允许内网/回环探测目标（本地测试用） |
| `PROBE_MAX_CORE_LOG_CHARS` | `1200` | 报告中保留的内核日志尾部长度 |

`PROBE_TARGETS` 示例：

```bash
PROBE_TARGETS='[{"name":"gstatic","url":"https://www.gstatic.com/generate_204","expected_status":[204]},{"name":"x","url":"https://x.com/","expected_status":[200]}]' python collect.py
```

## 可选：按单个目标分别输出

`run_targets.py` 保留为兼容旧版“每个目标一个目录”的诊断入口：

```bash
python run_targets.py
```

会依次以 `https://x.com/` 和 `https://www.google.com/generate_204` 为单目标，分别写入 `output/x_com/` 和 `output/google_204/`；仍然只把端到端通过该目标的节点写入各自 `nodes.txt`。主流程推荐直接使用 `python collect.py`。

## 离线测试

```bash
python -m unittest discover -s tests -v
```

测试完全离线：用本地假 HTTP 代理验证真实探测流程的 verified/degraded/dead/startup/unsupported 判定、失败阶段、输出文件分离与 SSRF 防护，不依赖真实订阅或代理内核。

## 已知限制

- SSR 不在 sing-box/Xray 的安全配置支持范围内，会标记为 `unsupported` 而不是误报可用。
- 某些 Shadowsocks 插件、特殊传输或非标准配置可能被内核拒绝，也会以 `unsupported` 加具体原因呈现。
- 真实可用性依赖内核版本和目标网络；请保持 sing-box / Xray 为较新的官方版本。
- 探测仅验证 HTTPS 可达性，不做速度/带宽测试。

## 上传到 GitHub + 每日自动运行

1. 新建仓库（建议公开），把本项目所有文件传上去。
2. 进入仓库 **Settings → Actions → General**，把 **Workflow permissions** 设为 **Read and write permissions**（这样定时任务才能提交结果）。
3. `.github/workflows/daily.yml` 已配置：
   - 安装 sing-box 和 Xray，然后执行 `python collect.py`
   - 每次把最新结果提交回 `output/`
   - 已加并发控制 + push 前 rebase，避免多次运行互相冲突
   - 当前 `schedule` 保持注释状态（仅手动 `workflow_dispatch`）；需要恢复每日自动运行时取消注释即可

改运行时间：编辑 `daily.yml` 里的 `cron`（注意是 UTC，北京时间 = UTC+8）。

> 提示：GitHub Actions 的定时任务在仓库一段时间无活动后可能被暂停，手动点一次 Run workflow 即可恢复。

## 免责声明

本项目仅聚合公开网络上他人自行分享的节点，不做任何节点托管，也不保证可用性或稳定性。节点随时可能失效，请自行验证。请勿用于任何违反法律法规的用途。
