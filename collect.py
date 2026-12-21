#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
免费 V2Ray/Clash 订阅采集器 —— 输出【可用节点】

流程：
  1. 从若干 GitHub 仓库发现并校验"订阅地址"
  2. 逐个拉取订阅内容，解析出里面的每一条节点 URI
     - 明文节点行：ss:// vmess:// vless:// trojan:// hysteria2:// ...
     - base64 订阅：解码后再按明文解析（支持多层 base64）
     - Clash / Mihomo YAML：解析 proxies: 列表并转换成节点 URI
     - sing-box / JSON：解析 outbounds / proxies 数组
  3. 结构化校验、去重，输出到 output/nodes.txt（一行一个节点 URI）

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

UA = "Mozilla/5.0 (compatible; FreeSubCollector/2.0; +https://github.com)"

TIMEOUT = 15           # 单个请求超时秒数
MAX_WORKERS = 12       # 并发验证线程数
# 输出目录可通过 OUTPUT_DIR 切换，便于对不同探测目标分别出一套结果。
OUT_DIR = os.environ.get("OUTPUT_DIR", "").strip() or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "output")
if not os.path.isabs(OUT_DIR):
    OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), OUT_DIR)

# 节点探测开关：默认开启，只保留连通且可用的节点。
# 如需临时关闭（例如只做订阅发现），设置环境变量 DISABLE_NODE_PROBE=1。
ENABLE_NODE_PROBE = os.environ.get("DISABLE_NODE_PROBE", "").strip() != "1"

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
            raw = resp.read(4 * 1024 * 1024)  # 最多读 4MB
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")
    except Exception:
        return None


def raw_url(repo: str, branch: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"


def b64decode_loose(s: str) -> str | None:
    """宽松 base64 解码：自动补 padding，兼容 urlsafe 变体。"""
    compact = re.sub(r"\s+", "", s or "")
    if len(compact) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return None
    for candidate in (compact, compact.replace("-", "+").replace("_", "/")):
        for pad in ("", "=", "==", "==="):
            try:
                dec = base64.b64decode(candidate + pad, validate=True).decode("utf-8", "ignore")
                if dec.strip():
                    return dec
            except (binascii.Error, ValueError):
                continue
    return None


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
    """列出 directory 下指定扩展名的文件，按名字（日期）倒序取最新 limit 个。"""
    api = f"https://api.github.com/repos/{repo}/contents/{directory}?ref={branch}"
    data = api_json(api)
    if not isinstance(data, list):
        return []
    files = [d for d in data
             if d.get("type") == "file" and d.get("name", "").lower().endswith(extensions)]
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
# 订阅地址发现
# ---------------------------------------------------------------------------

URL_RE = re.compile(r"https?://[^\s<>\"'`)\]}，。；]+", re.IGNORECASE)

SKIP_DOMAINS = (
    "img.shields.io", "star-history.com", "visitor-badge", "shields.io",
    "t.me", "telegram.me", "greasyfork.org", "github.com/",
)
SKIP_KEYWORDS = (
    "register", "code=", "#/register", "path=register", "download",
    "release", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    "blog.", "wiki", "tutorial", "client", "guide",
)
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
        if any(d in low for d in SKIP_DOMAINS):
            if "raw.githubusercontent.com" not in low:
                continue
        if any(k in low for k in SKIP_KEYWORDS) and "raw.githubusercontent.com" not in low:
            continue
        if not any(k in low for k in SUB_KEYWORDS):
            continue
        found.setdefault(url, {"url": url, "source": source})
    return list(found.values())


# ---------------------------------------------------------------------------
# 节点解析（核心改造）
# ---------------------------------------------------------------------------

# 真正的节点协议（不含 http/https，避免把普通 URL 当节点）
NODE_SCHEMES = (
    "ss://", "ssr://", "vmess://", "vless://", "trojan://",
    "hysteria://", "hysteria2://", "hy2://", "tuic://",
    "socks5://", "socks4://",
)

# 明显无效的占位主机 / 文档示例网段（RFC 5737 / 3849）
BAD_HOSTS = (
    "127.0.0.1", "0.0.0.0", "localhost", "example.com", "example.org",
    "1.2.3.4", "8.8.8.8", "your.server", "server.com", "0.0.0.0:0",
    "192.0.2.", "198.51.100.", "203.0.113.", "2001:db8",
    "127.0.0.", "10.0.0.1:1", "node.example", "xxx.xxx.xxx",
)


def normalize_fragment(s: str) -> str:
    """把 URI 的 #fragment（节点名）统一成可安全导入的百分号编码形式。

    很多客户端（shadowrocket / sing-box / v2rayN 等）要求 fragment 必须是
    ASCII；节点名里直接放中文/emoji/空格会导致导入失败。这里的行为与用户在
    Pawdroid/Free-servers 订阅里看到的一致：非 ASCII 与空格都变成 %XX/+。
    """
    if "#" not in s:
        return s
    head, frag = s.split("#", 1)
    # 先解码一次再统一编码，避免二次编码。
    # 用 unquote_plus：订阅传统上 fragment 里的 '+' 就是空格，
    # 这样再 quote_plus 时空格仍变回 '+'，与用户示例
    # "#%E6%97%A5%E6%9C%AC+%E4%B8%9C..." 完全一致。
    try:
        frag = urllib.parse.unquote_plus(frag)
    except (ValueError, UnicodeDecodeError):
        pass
    frag = urllib.parse.quote_plus(frag, safe="!$&'()*,-.:;=@_~")
    return head + "#" + frag


def clean_uri(line: str) -> str | None:
    """清洗一条节点 URI，修 base64 padding，统一 fragment 编码，剔除明显垃圾。"""
    s = line.strip().lstrip("\ufeff").strip()
    s = s.rstrip(",;）。】》`")
    if not s.startswith(NODE_SCHEMES):
        return None
    # 给 vmess/ssr 的 base64 主体补 padding
    scheme, sep, body = s.partition("://")
    if sep and scheme in ("vmess", "ssr"):
        # 片段可能带 ? 或 #，base64 只取到第一个 # 之前（vmess 通常整段就是 base64）
        core = body.split("#", 1)[0]
        compact = re.sub(r"\s+", "", core)
        for pad in ("", "=", "==", "==="):
            try:
                base64.b64decode(compact + pad, validate=True)
                s = scheme + "://" + compact + pad + ("#" + body.split("#", 1)[1] if "#" in body else "")
                break
            except (binascii.Error, ValueError):
                continue
    low = s.lower()
    if any(h in low for h in BAD_HOSTS):
        return None
    if len(s) < 15:
        return None
    # 统一把节点名编码成百分号形式，保证客户端可导入
    s = normalize_fragment(s)
    return s


def _unquote(v: str) -> str:
    v = (v or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if " #" in v:
        v = v.split(" #", 1)[0].strip()
    return v


def parse_yaml_proxies(text: str) -> list[dict]:
    """用缩进解析 Clash/Mihomo YAML 的 proxies: 列表（不依赖 PyYAML）。"""
    out: list[dict] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)proxies:\s*(#.*)?$", lines[i])
        if not m:
            i += 1
            continue
        base_indent = len(m.group(1))
        i += 1
        current: dict | None = None
        item_indent = -1
        while i < len(lines):
            ln = lines[i]
            if not ln.strip() or ln.lstrip().startswith("#"):
                i += 1
                continue
            indent = len(ln) - len(ln.lstrip(" "))
            if indent <= base_indent:
                break
            stripped = ln.strip()
            if stripped.startswith("- "):
                if current:
                    out.append(current)
                current = {}
                item_indent = indent
                rest = stripped[2:].strip()
                if rest:
                    k, _, v = rest.partition(":")
                    current[k.strip()] = _unquote(v)
            elif stripped == "-":
                if current:
                    out.append(current)
                current = {}
                item_indent = indent
            elif current is not None and indent > item_indent:
                k, _, v = stripped.partition(":")
                if k.strip():
                    current[k.strip()] = _unquote(v)
            i += 1
        if current:
            out.append(current)
    return out


def _frag(name: str) -> str:
    """节点名片段：保留可读文字（emoji/中文/空格/竖线），只去掉换行和 #。"""
    return re.sub(r"[\r\n\t#]+", " ", (name or "").strip())


def _port(p: dict) -> str | None:
    v = p.get("port")
    try:
        n = int(str(v).strip())
        return str(n) if 0 < n < 65536 else None
    except (ValueError, TypeError):
        return None


def proxy_to_uri(p: dict) -> str | None:
    """把一个 Clash/sing-box 代理对象转换成节点 URI。"""
    typ = str(p.get("type") or "").strip().lower()
    server = str(p.get("server") or p.get("address") or p.get("add") or "").strip()
    port = _port(p)
    if not server or not port or not typ:
        return None
    name = str(p.get("name") or p.get("remarks") or p.get("tag") or "").strip()
    frag = _frag(name)

    # Shadowsocks
    if typ in ("ss", "shadowsocks"):
        method = str(p.get("cipher") or p.get("method") or "aes-256-gcm").strip()
        password = str(p.get("password") or "").strip()
        userinfo = base64.b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        uri = f"ss://{userinfo}@{server}:{port}"
        plugin = p.get("plugin")
        if plugin:
            uri += "?plugin=" + urllib.parse.quote(str(plugin), safe="")
        if frag:
            uri += "#" + urllib.parse.quote_plus(frag, safe="!$&'()*,-.:;=@_~")
        return uri

    # VMess（v2rayN 风格 base64 JSON）
    if typ == "vmess":
        obj = {
            "v": "2",
            "ps": name,
            "add": server,
            "port": int(port),
            "id": str(p.get("uuid") or p.get("id") or "").strip(),
            "aid": int(p.get("alterId") or p.get("aid") or 0),
            "net": str(p.get("network") or p.get("net") or "tcp").strip(),
            "type": str(p.get("cipher") or p.get("scy") or "auto").strip(),
            "host": str(p.get("host") or p.get("Host") or "").strip(),
            "path": str(p.get("path") or "").strip(),
            "tls": "tls" if str(p.get("tls", "")).lower() in ("true", "tls", "1") else "",
            "sni": str(p.get("sni") or p.get("servername") or "").strip(),
        }
        if not obj["id"]:
            return None
        blob = base64.b64encode(
            json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).decode()
        return "vmess://" + blob

    # VLESS
    if typ == "vless":
        uid = str(p.get("uuid") or p.get("id") or "").strip()
        if not uid:
            return None
        q = {
            "encryption": str(p.get("encryption") or "none").strip(),
            "security": "tls" if str(p.get("tls", "")).lower() in ("true", "tls", "1")
                        else str(p.get("security") or "none").strip(),
            "type": str(p.get("network") or p.get("net") or "tcp").strip(),
        }
        for src, dst in (("host", "host"), ("Host", "host"), ("path", "path"),
                         ("sni", "sni"), ("servername", "sni"), ("flow", "flow")):
            if p.get(src):
                q[dst] = str(p[src]).strip()
        query = urllib.parse.urlencode(q)
        return f"vless://{uid}@{server}:{port}?{query}" + (f"#{frag}" if frag else "")

    # Trojan
    if typ == "trojan":
        password = str(p.get("password") or "").strip()
        if not password:
            return None
        q = {}
        for src, dst in (("sni", "sni"), ("servername", "sni"), ("host", "host"),
                         ("alpn", "alpn"), ("path", "path")):
            if p.get(src):
                q[dst] = str(p[src]).strip()
        query = urllib.parse.urlencode(q)
        return (f"trojan://{urllib.parse.quote(password, safe='')}@{server}:{port}"
                + (f"?{query}" if query else "") + (f"#{frag}" if frag else ""))

    # Hysteria / Hysteria2
    if typ in ("hysteria", "hysteria2", "hy2"):
        password = str(p.get("password") or p.get("auth") or "").strip()
        q = {}
        for src, dst in (("sni", "sni"), ("servername", "sni"), ("alpn", "alpn"),
                         ("obfs", "obfs"), ("up", "up"), ("down", "down")):
            if p.get(src):
                q[dst] = str(p[src]).strip()
        scheme = "hysteria2" if typ in ("hysteria2", "hy2") else "hysteria"
        query = urllib.parse.urlencode(q)
        return (f"{scheme}://{urllib.parse.quote(password, safe='')}@{server}:{port}"
                + (f"?{query}" if query else "") + (f"#{frag}" if frag else ""))

    # TUIC
    if typ == "tuic":
        uid = str(p.get("uuid") or p.get("id") or "").strip()
        password = str(p.get("password") or p.get("token") or "").strip()
        if not uid or not password:
            return None
        q = {}
        for src, dst in (("sni", "sni"), ("servername", "sni"), ("alpn", "alpn")):
            if p.get(src):
                q[dst] = str(p[src]).strip()
        query = urllib.parse.urlencode(q)
        return (f"tuic://{uid}:{urllib.parse.quote(password, safe='')}@{server}:{port}"
                + (f"?{query}" if query else "") + (f"#{frag}" if frag else ""))

    # SSR
    if typ == "ssr":
        method = str(p.get("cipher") or p.get("method") or "aes-256-cfb").strip()
        protocol = str(p.get("protocol") or "auth_sha1_v4").strip()
        obfs = str(p.get("obfs") or "tls1.2_ticket_auth").strip()
        password = str(p.get("password") or "").strip()
        core = f"{server}:{port}:{protocol}:{method}:{obfs}:{base64.b64encode(password.encode()).decode().rstrip('=')}"
        extra = ""
        if name:
            extra = "/?remarks=" + base64.b64encode(name.encode()).decode().rstrip("=")
        return "ssr://" + base64.b64encode((core + extra).encode()).decode().rstrip("=")

    return None


def extract_nodes(text: str, depth: int = 0) -> list[str]:
    """从任意订阅内容中解析出节点 URI 列表。"""
    if not text or depth > 2:
        return []
    found: list[str] = []
    seen: set[str] = set()

    def add(uri: str | None) -> None:
        if uri and uri not in seen:
            seen.add(uri)
            found.append(uri)

    # 1) 明文节点行
    for line in text.splitlines():
        add(clean_uri(line))

    # 2) Clash / Mihomo YAML
    #    有些订阅把整段 YAML 再 base64 一次（开头 'proxies:' 看不到），
    #    这里在任何分支都先扫一遍 YAML proxies，不从属于顶层 if。
    for p in parse_yaml_proxies(text):
        add(clean_uri(proxy_to_uri(p) or ""))

    # 3) JSON（sing-box / 自定义）
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
            objs: list[dict] = []
            if isinstance(data, dict):
                for key in ("outbounds", "proxies", "nodes", "list"):
                    v = data.get(key)
                    if isinstance(v, list):
                        objs += [x for x in v if isinstance(x, dict)]
            elif isinstance(data, list):
                objs = [x for x in data if isinstance(x, dict)]
            for p in objs:
                # sing-box 的 outbounds 用 type+server+server_port
                if "server_port" in p and "port" not in p:
                    p = dict(p, port=p["server_port"])
                add(clean_uri(proxy_to_uri(p) or ""))
        except (ValueError, TypeError):
            pass

    # 4) base64 订阅：即使已经解析出明文节点，也可能还藏着一份 base64 YAML
    #    （例如 Pawdroid 订阅：顶部明文 ss:// + 末尾 base64 的完整 Clash YAML）。
    #    因此对任意 base64 行/整段都解码再扫，收集所有节点。
    def from_base64(blob: str, nesting: int) -> list[str]:
        if nesting > 2:
            return []
        decoded = b64decode_loose(blob)
        if not decoded:
            return []
        got: list[str] = []
        for line in decoded.splitlines():
            u = clean_uri(line.strip())
            if u:
                got.append(u)
        for p in parse_yaml_proxies(decoded):
            u = clean_uri(proxy_to_uri(p) or "")
            if u:
                got.append(u)
        if not got:
            # 可能是多层 base64 / 或 base64 里还是订阅文本
            for line in decoded.splitlines():
                got.extend(from_base64(line.strip(), nesting + 1))
        return got

    # 4a) 先看逐行的 base64 块（长串）
    for line in text.splitlines():
        compact = re.sub(r"\s+", "", line)
        if len(compact) >= 40 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
            for u in from_base64(compact, 0):
                add(u)
    # 4b) 整段 base64（纯 base64 订阅）
    if not found:
        for u in from_base64(re.sub(r"\s+", "", text), 0):
            add(u)

    return found


def node_key(uri: str) -> str:
    """节点去重键：忽略节点名，只看协议+认证+地址+端口。"""
    if uri.startswith("vmess://"):
        dec = b64decode_loose(uri[len("vmess://"):].split("#", 1)[0])
        if dec:
            try:
                o = json.loads(dec)
                return f"vmess:{o.get('add')}:{o.get('port')}:{o.get('id')}"
            except (ValueError, TypeError):
                pass
    if uri.startswith("ssr://"):
        return uri
    return uri.split("#", 1)[0]


def detect_format(text: str) -> str:
    if "proxies:" in text and ("proxy-groups:" in text or "rules:" in text):
        return "clash-yaml"
    head = text[:800]
    compact = re.sub(r"\s+", "", head)
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{40,}", compact):
        return "base64"
    return "plain-nodes"


def validate(item: dict) -> dict | None:
    """抓取并解析一个订阅，返回其中的节点列表。"""
    url = item["url"]
    content = fetch(url)
    if not content:
        return None
    nodes = extract_nodes(content)
    if not nodes:
        return None
    return {
        "url": url,
        "source": item.get("source", ""),
        "format": detect_format(content),
        "status": "ok",
        "nodes": nodes,
    }


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def collect() -> tuple[list[dict], list[dict]]:
    candidates: dict[str, dict] = {}

    for repo in REPOS:
        log(f"采集仓库: {repo}")
        found = find_readme(repo)
        if not found:
            log("  ! 未取到 README，跳过")
            continue
        branch, readme = found

        for it in extract_urls(readme, repo):
            candidates.setdefault(it["url"], it)

        for fname in EXTRA_FILES:
            u = raw_url(repo, branch, fname)
            candidates.setdefault(u, {"url": u, "source": repo})

        date_archives = {
            "v2raynodes/v2raynodes.github.io": ["uploads/2026/12"],
        }
        if repo in date_archives:
            dirs = set(re.findall(r"uploads/(\d{4}/\d{1,2})", readme))
            target_dirs = [f"uploads/{d}" for d in dirs] or date_archives[repo]
            for directory in target_dirs:
                for u in discover_latest_files(repo, branch, directory,
                                               (".yaml", ".txt", ".json"), limit=12):
                    candidates.setdefault(u, {"url": u, "source": repo})

        log(f"  累计候选 {len(candidates)} 条")

    log(f"共发现 {len(candidates)} 条候选订阅，开始并发拉取并解析节点…")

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
                log(f"  已验证 {i}/{len(items)}，有效订阅 {len(valid)}")

    valid.sort(key=lambda x: (x["source"], x["url"]))

    # 汇总节点并按"协议+认证+地址+端口"去重（保留带名字的第一次出现）
    all_nodes: list[dict] = []
    for sub in valid:
        for uri in sub["nodes"]:
            all_nodes.append({
                "uri": uri,
                "subscription": sub["url"],
                "source": sub["source"],
                "format": sub["format"],
            })

    seen: set[str] = set()
    unique_nodes: list[dict] = []
    for n in all_nodes:
        key = node_key(n["uri"])
        if key in seen:
            continue
        seen.add(key)
        unique_nodes.append(n)

    log(f"解析出节点 {len(all_nodes)} 条，去重后 {len(unique_nodes)} 条")

    # 节点探测：逐一测试连通性与实际可用性，只保留通过的节点。
    deleted_nodes: list[dict] = []
    if ENABLE_NODE_PROBE and unique_nodes:
        try:
            import node_probe
            log(f"开始探测 {len(unique_nodes)} 个节点（连通性 + 可用性，目标 {node_probe.PROBE_TARGET_LABEL}）…")
            unique_nodes, deleted_nodes = node_probe.probe_nodes(unique_nodes)
            log(f"探测完成：保留 {len(unique_nodes)} 个，删除 {len(deleted_nodes)} 个")
        except Exception as e:
            # 探测模块异常时不应丢弃节点，保留原结果并如实记录
            log(f"! 节点探测模块异常，保留全部去重节点: {type(e).__name__}: {e}")
            deleted_nodes = []
    return valid, unique_nodes, deleted_nodes


def write_outputs(subs: list[dict], nodes: list[dict], deleted_nodes: list[dict] | None = None) -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    ts = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S (UTC+8)")
    try:
        import node_probe
        probe_target = node_probe.PROBE_TARGET_LABEL if ENABLE_NODE_PROBE else "（探测已关闭）"
    except Exception:
        probe_target = "（未知）"

    # 1) 主交付物：节点 URI，一行一个，可直接导入客户端
    nodes_path = os.path.join(OUT_DIR, "nodes.txt")
    with open(nodes_path, "w", encoding="utf-8") as f:
        f.write("\n".join(n["uri"] for n in nodes) + ("\n" if nodes else ""))

    # 2) 节点明细表
    md_path = os.path.join(OUT_DIR, "nodes.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("# 可用节点列表\n\n")
        f.write(f"> 更新时间：{ts}　共 **{len(nodes)}** 个去重节点　（来源订阅 {len(subs)} 个）\n")
        f.write(f"> 探测目标：{probe_target}\n\n")
        f.write("| # | 节点 URI | 来源订阅 |\n|---|----------|----------|\n")
        for i, n in enumerate(nodes, 1):
            uri = n["uri"].replace("|", "\\|")
            src = n["subscription"].replace("|", "\\|")
            f.write(f"| {i} | `{uri}` | {src} |\n")

    # 3) 订阅地址列表（保留，方便追溯）
    txt_path = os.path.join(OUT_DIR, "subscriptions.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(s["url"] for s in subs) + ("\n" if subs else ""))

    # 4) 结构化 JSON
    json_path = os.path.join(OUT_DIR, "result.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "updated_at": ts,
            "probe_target": probe_target,
            "node_count": len(nodes),
            "nodes": nodes,
            "probe_deleted_count": len(deleted_nodes or []),
            "subscription_count": len(subs),
            "subscriptions": [
                {k: v for k, v in s.items() if k != "nodes"}
                | {"node_count": len(s.get("nodes", [])) or s.get("node_count", 0)}
                for s in subs
            ],
        }, f, ensure_ascii=False, indent=2)

    log(f"输出完成：{nodes_path} / {md_path} / {txt_path} / {json_path}")

    # 5) 节点探测报告：保留数 / 删除数 / 每个被删节点的具体失败原因
    deleted_nodes = deleted_nodes or []
    report_path = os.path.join(OUT_DIR, "probe_report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("# 节点探测报告\n\n")
        f.write(f"> 更新时间：{ts}　探测目标：{probe_target}\n\n")
        f.write(f"- 探测前节点数：**{len(nodes) + len(deleted_nodes)}**\n")
        f.write(f"- 保留（连通且可用）：**{len(nodes)}**\n")
        f.write(f"- 删除（超时/连接失败/格式无效/不可用）：**{len(deleted_nodes)}**\n\n")
        reason_counts: dict[str, int] = {}
        for d in deleted_nodes:
            key = (d.get("failure_reason") or "未知原因").split(" (")[0]
            reason_counts[key] = reason_counts.get(key, 0) + 1
        if reason_counts:
            f.write("## 失败原因统计\n\n| 失败原因 | 数量 |\n|---|---|\n")
            for reason, cnt in sorted(reason_counts.items(), key=lambda x: -x[1]):
                safe_reason = reason.replace("|", "\\|")  # 不能在 f-string 表达式内写反斜杠（Python < 3.12）
                f.write(f"| {safe_reason} | {cnt} |\n")
            f.write("\n")
        f.write("## 被删除节点明细\n\n| # | 节点 URI | 失败原因 |\n|---|---|---|\n")
        for i, d in enumerate(deleted_nodes, 1):
            uri = d.get("uri", "").replace("|", "\\|")
            reason = (d.get("failure_reason") or "").replace("|", "\\|")
            f.write(f"| {i} | `{uri}` | {reason} |\n")

    json_report_path = os.path.join(OUT_DIR, "probe_report.json")
    with open(json_report_path, "w", encoding="utf-8") as f:
        json.dump({
            "updated_at": ts,
            "probe_target": probe_target,
            "before": len(nodes) + len(deleted_nodes),
            "kept": len(nodes),
            "deleted": len(deleted_nodes),
            "deleted_nodes": [
                {"uri": d.get("uri"), "reason": d.get("failure_reason")}
                for d in deleted_nodes
            ],
        }, f, ensure_ascii=False, indent=2)
    log(f"探测报告：{report_path} / {json_report_path}")


def main() -> int:
    log("=== 免费节点采集开始 ===")
    subs, nodes, deleted_nodes = collect()
    log(f"有效订阅 {len(subs)} 个，可用节点 {len(nodes)} 个（探测删除 {len(deleted_nodes)} 个）")
    write_outputs(subs, nodes, deleted_nodes)
    log("=== 完成 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
