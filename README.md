# 免费 V2Ray / Clash 节点自动采集器

从公开 GitHub 仓库收集订阅，解析并去重节点，然后用真实的本地代理内核（sing-box / Xray）做端到端 HTTPS 探测。**只有实际通过代理请求的节点才会写入 `data/verified_nodes.txt`**；不再用“TCP 能连上”或“TLS 握手成功”冒充节点可用。

只需 Python 3.9+ 标准库；探测需要至少安装一个本地内核（sing-box 或 Xray）。

## 工作流程

1. **发现订阅**：从 `collect.py` 顶部 `REPOS` 列表中的仓库读取 README 和常见数据文件，并用 GitHub API 查找 `v2raynodes/v2raynodes.github.io` 最新上传的 YAML/TXT/JSON。对 `raw.githubusercontent.com` / `api.github.com` 的请求会并发竞速 GitHub 直连和加速镜像，先返回的可用内容胜出；若镜像先成功，本次运行会在冷却期内跳过直连，避免每个文件都重复等待连接超时。
2. **解析节点**：把明文 URI、base64（可多层嵌套）、Clash/Mihomo YAML 的 `proxies:`、sing-box/JSON 的 `proxies`/`outbounds` 统一解析为 `NodeConfig`。
3. **规范化去重**：按完整连接配置（协议、地址、端口、认证、传输、TLS 等）生成 `dedup_key`，名称不同但连接配置相同的节点合并，并保留全部来源。
4. **端到端探测**：每个去重后的节点单独启动一个私有代理内核进程，内核只监听 `127.0.0.1` 的随机端口，且路由只有该节点这一条出站，不配置直连回退。通过本地 HTTP 代理向多个独立 HTTPS 目标发请求，并校验真实 HTTP 状态码。
5. **输出**：有效订阅、探测到的全部节点、测试后的可用节点分别写入 `data/` 下的三个独立列表；`logs/` 只保留紧凑摘要日志。

## 可用性判定

默认探测目标（三个独立 HTTPS 目标）：

| 目标 | URL | 期望状态码 |
|---|---|---|
| gstatic_204 | `https://www.gstatic.com/generate_204` | 204 |
| cloudflare_204 | `https://cp.cloudflare.com/generate_204` | 204 |
| x_com | `https://x.com/` | 200 |

默认判定规则：

- 每个目标最多探测 `PROBE_ROUNDS=2` 轮；一旦已满足 verified 阈值，或即使剩余请求全部成功也达不到最低成功率，就提前停止后续轮次；第一轮全部失败时也直接停止。
- 对 TCP 类协议（SS / VMess / VLESS / Trojan / SOCKS / HTTP / AnyTLS）先做 TCP 预检，连接不通直接判 `dead`（`failure_stage=connect`），不再启动内核；Hysteria2 等 UDP 协议不参与该预检。
- 至少通过 `PROBE_MIN_TARGETS=2` 个不同目标，且所有已执行请求的总成功率不低于 `PROBE_MIN_SUCCESS_RATE=0.75`，状态才是 **verified**。
- 有成功请求但未达到阈值 → **degraded**（不会进入 `data/verified_nodes.txt`）。
- 节点配置无法被已安装内核安全构造、或未安装任何内核 → **unsupported**（`failure_stage=config`）。
- 内核启动失败/提前退出，或所有目标均请求失败 → **dead**（`failure_stage=startup` / `connect` / `handshake` / `timeout` / `request`）。
- 关闭探测时 → **unchecked**（不会进入 `data/verified_nodes.txt`）。
- 探测过程未捕获异常 → **error**（`failure_stage=internal`，不会进入 `data/verified_nodes.txt`）。

`failure_stage` 统计会出现在 `data/summary.json` 与 `logs/probe_summary.md/.json` 中，方便区分「内核没起来」「TLS 握手失败」「超时」「HTTP 状态码不符」「配置不支持」。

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

如果两个内核都没有找到，采集仍会完成，但所有节点都会被标记为 `unsupported`（原因：未找到可用的 sing-box 或 Xray 内核），`data/verified_nodes.txt` 为空；不会退回到旧版的“仅连通性保留”。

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

此时所有节点为 `unchecked`，`data/verified_nodes.txt` 为空，但 `data/subscriptions.txt`、`data/discovered_nodes.txt` 和摘要日志仍会生成，便于先验证采集链路。

### 输出文件（结果 `data/`，日志 `logs/`）

`data/` 只放三类清单和紧凑汇总，不掺杂探测日志：

| 文件 | 内容 |
|---|---|
| `subscriptions.txt` | **有效订阅地址**，一行一个 URL |
| `discovered_nodes.txt` | **探测到的全部节点**（解析、去重后的候选），一行一个 URI |
| `verified_nodes.txt` | **测试后的可用节点**（仅 `verified`），一行一个 URI |
| `verified_nodes_v2rayng.txt` | **v2rayNG 兼容的可用节点子集**：从 `verified_nodes.txt` 中只保留 v2rayNG 订阅解析器识别的 URI scheme（如 `vmess`、`vless`、`ss`、`socks5`、`trojan`、`hysteria2`），过滤掉 `https://`、`hysteria://`（v1）、`anytls://` 等 v2rayNG 不支持的格式；完整列表不受影响 |
| `verified_nodes.md` | 可用节点可读表格：协议、内核、通过目标数、成功率、延迟、URI |
| `summary.json` | 紧凑统计：更新时间、订阅/候选/可用数、状态与失败阶段分布、探测目标 |

每次运行在覆盖更新 `data/` 的同时，会把上面这 6 个文件原样归档到 `history/YYYY-MM-DD/`（按北京时间 UTC+8 的日期）。不同日期各自保留；同一天多次运行，当天归档会更新为当天最新一次结果。归档根目录可用 `HISTORY_DIR` 修改。

`logs/` 只保留紧凑摘要，不再输出几 MB 的逐节点明细表：

| 文件 | 内容 |
|---|---|
| `probe_summary.md` | 状态统计、协议分布、失败阶段统计、常见失败原因 Top 15、解析错误样例 |
| `probe_summary.json` | 同上统计的机器可读版本（无逐节点大数组） |
| `run.log` | 本次运行的简短里程碑日志 |

探测期间控制台会定期输出进度（已完成数、各状态计数、已用/预计剩余时间），并同步到 `logs/run.log`；内核临时配置文件统一放在被忽略的 `logs/.tmp/`，运行结束自动清理，不再在项目根目录留下 `fsc-sing-box-*` 文件夹。

如需在本地排查单个节点，可设置 `KEEP_DETAILED_LOG=1`，额外生成 `logs/probe_details.json`（默认关闭，且已被 `.gitignore` 忽略）。

### 可调环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `DATA_DIR` | `./data` | 结果目录（兼容旧变量 `OUTPUT_DIR`） |
| `LOG_DIR` | `./logs` | 摘要日志目录 |
| `HISTORY_DIR` | `./history` | 按日期归档的根目录，实际文件写入 `history/YYYY-MM-DD/` |
| `KEEP_DETAILED_LOG` | 空 | 设为 `1` 时额外输出 `logs/probe_details.json` 全量明细 |
| `DISABLE_NODE_PROBE` | 空 | 设为 `1` 时只采集不探测 |
| `FETCH_WORKERS` | `24` | 订阅拉取与校验的并发线程数 |
| `GITHUB_MIRRORS` | 内置 gh-proxy + jsDelivr 模板 | 逗号/换行分隔的镜像模板；支持 `{url}` 或 `{repo}`/`{branch}`/`{path}`；设为 `off` 关闭镜像 |
| `GITHUB_TIMEOUT` | `6.0` | 单个 GitHub 直连通道的超时（秒）；注意底层可能按解析出的地址逐个尝试 |
| `GITHUB_MIRROR_TIMEOUT` | `8.0` | 单个 GitHub 镜像通道的超时（秒） |
| `GITHUB_RACE_TIMEOUT` | `10.0` | GitHub 直连与镜像竞速的总等待上限（秒），超时即放弃本次请求 |
| `GITHUB_DIRECT_COOLDOWN` | `120` | 直连失败或被镜像抢先后的冷却时间（秒），期间只走镜像 |
| `FETCH_CACHE_TTL` | `300` | 同一 URL 响应的内存缓存时间（秒） |
| `PROBE_TARGETS` | 上述三个默认目标 | JSON 数组或逗号/换行分隔的 URL；可带 `expected_status` |
| `PROBE_REQUEST_TIMEOUT` | `6.0` | 单次 HTTPS 请求超时（秒） |
| `PROBE_START_TIMEOUT` | `5.0` | 等待内核监听本地端口（秒） |
| `PROBE_ROUNDS` | `2` | 每个节点每个目标最多轮数 |
| `PROBE_WORKERS` | `16` | 并发探测节点数 |
| `PROBE_TCP_PRECHECK` | 开启 | 设为 `0`/`false`/`off` 可关闭 TCP 可达性预检 |
| `PROBE_TCP_TIMEOUT` | `2.0` | TCP 预检超时（秒），最小 `0.2` |
| `PROBE_MIN_TARGETS` | `2` | 至少通过的目标数 |
| `PROBE_MIN_SUCCESS_RATE` | `0.75` | 最低总成功率 |
| `PROBE_ALLOW_PRIVATE` | 空 | 设为 `1` 才允许内网/回环探测目标（本地测试用） |
| `PROBE_MAX_CORE_LOG_CHARS` | `1200` | 报告中保留的内核日志尾部长度 |

`PROBE_TARGETS` 示例：

```bash
PROBE_TARGETS='[{"name":"gstatic","url":"https://www.gstatic.com/generate_204","expected_status":[204]},{"name":"x","url":"https://x.com/","expected_status":[200]}]' python collect.py
```

GitHub 加速通道也可以自定义或关闭：

```bash
# 只用自己的镜像模板
GITHUB_MIRRORS='https://gh-proxy.com/{url},https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}' python collect.py

# 完全关闭镜像，只走 GitHub 直连
GITHUB_MIRRORS=off python collect.py
```

镜像只作用于 GitHub raw / API 请求；普通订阅 URL 仍然直连，不会把订阅地址或凭据发给第三方镜像。

## 可选：按单个目标分别输出

`run_targets.py` 保留为按单目标分别探测的诊断入口，结果写入 `logs/run_targets/<target>/`，不会覆盖主 `data/`：

```bash
python run_targets.py
```

会依次以 `https://x.com/` 和 `https://www.google.com/generate_204` 为单目标，分别写入 `logs/run_targets/x_com/data/` 和 `logs/run_targets/google_204/data/`；仍然只把端到端通过该目标的节点写入各自 `verified_nodes.txt`。主流程推荐直接使用 `python collect.py`。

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
   - 每次把最新结果提交回 `data/`、`history/` 下的每日归档与 `logs/` 下的摘要日志
   - 已加并发控制 + push 前 rebase，避免多次运行互相冲突
   - 当前 `schedule` 保持注释状态（仅手动 `workflow_dispatch`）；需要恢复每日自动运行时取消注释即可

改运行时间：编辑 `daily.yml` 里的 `cron`（注意是 UTC，北京时间 = UTC+8）。

> 提示：GitHub Actions 的定时任务在仓库一段时间无活动后可能被暂停，手动点一次 Run workflow 即可恢复。

## 免责声明

本项目仅聚合公开网络上他人自行分享的节点，不做任何节点托管，也不保证可用性或稳定性。节点随时可能失效，请自行验证。请勿用于任何违反法律法规的用途。
