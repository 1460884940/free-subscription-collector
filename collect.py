#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
免费 V2Ray/Clash 订阅地址采集器

功能：
  1. 定时抓取若干 GitHub 仓库 README 与常见数据文件
  2. 从文本中提取出"看起来像订阅地址"的 URL
  3. 逐个验证（确认返回内容是订阅：base64 节点串 / Clash YAML / 明文节点行）
  4. 去重后输出到 output/ 目录（txt / md / json）

仅使用 Python 标准库，无需 pip install。
运行：python collect.py
"""

from __future__ import annotations

import base64
import binascii
import concurrent.futures
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta

# ---------------------------------------------------------------------------
# 配置区
# ---------------------------------------------------------------------------

# 要采集的仓库（owner/repo）。脚本会尝试 main / master 两个分支的 README。
REPOS = [
    "chengaopan/AutoMergePublicNodes",
    "shaoyouvip/free",
    "Pawdroid/Free-servers",
    "free-nodes/v2rayfree",
    "v2raynodes/v2raynodes.github.io",
    "kooker/FreeSubsCheck",
    "clashfreenodecom/clashfreenode.com",
    "zhuhaiuk/free-nodes",
]

BRANCHES = ["main", "master"]

# README 之外额外探测的数据文件名（这些通常是订阅本体或订阅列表）
EXTRA_FILES = [
    "sub", "sub.txt", "list.txt", "nodes.txt", "base64.txt",
    "all.yaml", "mihomo.yaml", "clash_config.yaml",
    "byxiaoxi.txt", "kooker.jp.txt", "feed",
]

UA = "Mozilla/5.0 (compatible; FreeSubCollector/1.0; +https://github.com)"

TIMEOUT = 15           # 单个请求超时秒数
MAX_WORKERS = 12       # 并发验证线程数
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")

# 抓取 README 时，正文中出现这些词的文件名才会被当作"额外数据文件"继续抓
# （留空表示 EXTRA_FILES 全部都试）

# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def fetch(url: str, timeout: int = TIMEOUT) -> str | None:
    """GET 一个 URL 返回文本；失败返回 None。"""
    if not url or not url.lower().startswith(("http://", "https://")):
        return None
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024)  # 最多读 2MB，防止异常大文件
        # 先按 utf-8，失败退回 latin-1（订阅文本一般都能解）
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")
    except Exception:
        return None


def raw_url(repo: str, branch: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"


# ---------------------------------------------------------------------------
# 动态发现：用 GitHub API 列出目录里的文件（用于按日期归档的仓库）
# ---------------------------------------------------------------------------

def api_json(url: str) -> object | None:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def discover_latest_files(repo: str, branch: str, directory: str,
                          extensions: tuple[str, ...], limit: int = 12) -> list[str]:
    """列出 directory 下指定扩展名的文件，按名字（日期）倒序取最新 limit 个，
    返回 GitHub API 的 download_url。"""
    api = f"https://api.github.com/repos/{repo}/contents/{directory}?ref={branch}"
    data = api_json(api)
    if not isinstance(data, list):
        return []
    files = [d for d in data
             if d.get("type") == "file" and d.get("name", "").lower().endswith(extensions)]
    # 文件名通常形如 0-20261213.yaml，按名字倒序即最新在前
    files.sort(key=lambda d: d.get("name", ""), reverse=True)
    urls = []
    for d in files[:limit]:
        du = d.get("download_url")
        if du:
            urls.append(du)
    return urls


def find_readme(repo: str) -> tuple[str, str] | None:
    """返回 (branch, readme_text)。"""
    for branch in BRANCHES:
        for name in ("README.md", "README.MD", "readme.md", "README.rst"):
            text = fetch(raw_url(repo, branch, name))
            if text and len(text) > 40:
                return branch, text
    return None


# ---------------------------------------------------------------------------
# URL 提取
# ---------------------------------------------------------------------------

URL_RE = re.compile(r"https?://[^\s<>\"'`)\]}，。；]+", re.IGNORECASE)

# 明显不是订阅、直接排除的域名/关键词
SKIP_DOMAINS = (
    "img.shields.io", "star-history.com", "visitor-badge", "shields.io",
    "t.me", "telegram.me", "greasyfork.org", "github.com/",  # github 普通页面
)
SKIP_KEYWORDS = (
    "register", "code=", "#/register", "path=register", "download",
    "release", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    "blog.", "wiki", "tutorial", "client", "guide",
)

# 订阅候选关键词（命中其一即保留做验证）
SUB_KEYWORDS = (
    "sub", "node", "v2ray", "clash", "yaml", "yml", "feed", "share",
    "free", "pool", "mihomo", "singbox", "base64", "list.txt",
    "raw.githubusercontent.com",
)


def extract_urls(text: str, source: str) -> list[dict]:
    """从文本里抽出订阅候选 URL，附带来源。"""
    found: dict[str, dict] = {}
    for m in URL_RE.finditer(text or ""):
        url = m.group(0).rstrip(".,;:!?)]}）】》")
        low = url.lower()

        # 排除非订阅
        if any(d in low for d in SKIP_DOMAINS):
            # raw.githubusercontent.com 例外单独放行（它在下面 SUB_KEYWORDS 里）
            if "raw.githubusercontent.com" not in low:
                continue
        if any(k in low for k in SKIP_KEYWORDS) and "raw.githubusercontent.com" not in low:
            continue
        # 必须像订阅
        if not any(k in low for k in SUB_KEYWORDS):
            continue
        # 去掉常见 markdown 尾巴
        if url.endswith(")"):
            url = url[:-1]

        found.setdefault(url, {"url": url, "source": source})
    return list(found.values())


# ---------------------------------------------------------------------------
# 订阅验证
# ---------------------------------------------------------------------------

NODE_SCHEMES = ("ss://", "vmess://", "vless://", "trojan://", "hysteria://",
                "hysteria2://", "hy2://", "tuic://", "ssr://")


def looks_like_subscription(text: str) -> str | None:
    """判断文本是否是订阅内容，返回格式标识或 None。"""
    if not text:
        return None
    head = text[:800]

    # 1) Clash / Mihomo YAML
    if "proxies:" in text and ("proxy-groups:" in text or "rules:" in text):
        return "clash-yaml"

    # 2) 明文节点行
    for line in text.splitlines()[:50]:
        ls = line.strip().lower()
        if any(ls.startswith(s) for s in NODE_SCHEMES):
            return "plain-nodes"

    # 3) base64 订阅（整段解码后是节点行）
    compact = re.sub(r"\s+", "", head)
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{40,}", compact):
        for candidate in (compact,):
            for pad in ("", "=", "==", "==="):
                try:
                    dec = base64.b64decode(candidate + pad, validate=True).decode("utf-8", "ignore")
                except (binascii.Error, ValueError):
                    # 试 url-safe base64
                    try:
                        dec = base64.urlsafe_b64decode(candidate + pad).decode("utf-8", "ignore")
                    except Exception:
                        continue
                if any(s in dec.lower() for s in NODE_SCHEMES):
                    return "base64"

    return None


def validate(item: dict) -> dict | None:
    """抓取并验证一个候选订阅，成功返回带 format 的 dict。"""
    url = item["url"]
    content = fetch(url)
    fmt = looks_like_subscription(content) if content else None
    if fmt:
        return {
            "url": url,
            "source": item.get("source", ""),
            "format": fmt,
            "status": "ok",
        }
    return None


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def collect() -> list[dict]:
    candidates: dict[str, dict] = {}

    for repo in REPOS:
        log(f"采集仓库: {repo}")
        found = find_readme(repo)
        if not found:
            log(f"  ! 未取到 README，跳过")
            continue
        branch, readme = found

        # 1) README 里出现的订阅 URL
        for it in extract_urls(readme, repo):
            candidates.setdefault(it["url"], it)

        # 2) 额外数据文件（预设清单）
        for fname in EXTRA_FILES:
            u = raw_url(repo, branch, fname)
            candidates.setdefault(u, {"url": u, "source": repo})

        # 3) 对按日期归档的仓库，动态发现最新文件（避免README里写死日期过期）
        date_archives = {
            "v2raynodes/v2raynodes.github.io": [
                "uploads/2026/12",  # 兜底：本月目录；下面会尝试从README推断
            ],
        }
        if repo in date_archives:
            # 从 README 里出现的 uploads/YYYY/MM 路径自动推断目录
            dirs = set(re.findall(r"uploads/(\d{4}/\d{1,2})", readme))
            target_dirs = [f"uploads/{d}" for d in dirs] or date_archives[repo]
            for directory in target_dirs:
                for u in discover_latest_files(repo, branch, directory,
                                               (".yaml", ".txt", ".json"), limit=12):
                    candidates.setdefault(u, {"url": u, "source": repo})

        log(f"  累计候选 {len(candidates)} 条")

    log(f"共发现 {len(candidates)} 条候选订阅，开始并发验证…")

    valid: list[dict] = []
    items = list(candidates.values())
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {ex.submit(validate, it): it for it in items}
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            try:
                r = fut.result()
                if r:
                    valid.append(r)
            except Exception:
                pass
            if i % 20 == 0:
                log(f"  已验证 {i}/{len(items)}，有效 {len(valid)}")

    # 按 URL 去重（验证阶段已按候选去重，这里保险）
    seen = set()
    unique = []
    for r in valid:
        if r["url"] in seen:
            continue
        seen.add(r["url"])
        unique.append(r)

    unique.sort(key=lambda x: (x["source"], x["url"]))
    return unique


def write_outputs(results: list[dict]) -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    ts = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S (UTC+8)")

    # 1) 纯文本（可直接导入）
    txt_path = os.path.join(OUT_DIR, "subscriptions.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(r["url"] for r in results) + ("\n" if results else ""))

    # 2) Markdown 表格（带来源、格式）
    md_path = os.path.join(OUT_DIR, "subscriptions.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("# 免费 V2Ray / Clash 订阅地址列表\n\n")
        f.write(f"> 自动采集时间：{ts}\n")
        f.write(f"> 共 **{len(results)}** 条经校验有效的订阅地址。\n\n")
        f.write("| # | 订阅地址 | 格式 | 来源仓库 |\n")
        f.write("|---|----------|------|----------|\n")
        for i, r in enumerate(results, 1):
            url = r["url"].replace("|", "\\|")
            f.write(f"| {i} | {url} | {r['format']} | {r['source']} |\n")

    # 3) JSON（结构化，方便程序消费）
    json_path = os.path.join(OUT_DIR, "result.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "updated_at": ts,
            "count": len(results),
            "subscriptions": results,
        }, f, ensure_ascii=False, indent=2)

    log(f"输出完成：{txt_path} / {md_path} / {json_path}")


def main() -> int:
    log("=== 免费订阅地址采集开始 ===")
    results = collect()
    log(f"有效订阅共 {len(results)} 条")
    write_outputs(results)
    log("=== 完成 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
