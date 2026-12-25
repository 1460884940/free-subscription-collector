#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Collect public subscriptions and keep only core-verified nodes.

Pipeline:
  1. Discover subscription URLs from a small set of public GitHub repositories.
  2. Fetch each subscription and parse plain URIs, base64, Clash/Mihomo YAML,
     and sing-box/JSON payloads into one canonical ``NodeConfig`` model.
  3. Deduplicate by the full connectivity identity (not by display name).
   4. Probe each unique node through a real local sing-box/Xray process against
      several independent HTTPS targets.  Only ``verified`` nodes are written to
      ``data/verified_nodes.txt``; ``data/discovered_nodes.txt`` holds all
      deduplicated candidates and ``data/subscriptions.txt`` holds valid
      subscription URLs.  Compact diagnostics go to ``logs/``.

Only Python's standard library is required.  The probe needs at least one of
the sing-box or Xray binaries (see README for discovery paths).
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import core_probe
from node_model import NodeConfig, NodeFormatError, dedup_nodes
from parsing import extract_nodes


ROOT = Path(__file__).resolve().parent

# Repositories whose README/data files list public subscription URLs.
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
EXTRA_FILES = [
    "sub", "sub.txt", "list.txt", "nodes.txt", "base64.txt",
    "all.yaml", "mihomo.yaml", "clash_config.yaml",
    "byxiaoxi.txt", "kooker.jp.txt", "feed",
]
UA = "Mozilla/5.0 (compatible; FreeSubCollector/2.0; +https://github.com)"
TIMEOUT = 15
GITHUB_TIMEOUT = 6.0
GITHUB_MIRROR_TIMEOUT = 8.0
# Public GitHub accelerators used only when the direct GitHub request fails.
# ``{url}`` templates proxy the full original URL; ``{repo}/{branch}/{path}``
# templates build CDN URLs (e.g. jsDelivr).  Set GITHUB_MIRRORS=off to disable.
DEFAULT_GITHUB_MIRRORS = (
    "https://gh-proxy.com/{url}",
    "https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}",
)

# URI schemes accepted by v2rayNG's subscription parser
# (AngConfigManager.configFmtParsers).  Schemes such as https://,
# hysteria:// (v1) and anytls:// are not node share links for v2rayNG.
V2RAYNG_URI_SCHEMES = (
    "vmess",
    "ss",
    "socks",
    "socks4",
    "socks5",
    "trojan",
    "vless",
    "wireguard",
    "hysteria2",
    "hy2",
    "masque",
)


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    try:
        return max(minimum, float(raw))
    except ValueError:
        return default


MAX_WORKERS = _env_int("FETCH_WORKERS", 24)
MAX_SUBSCRIPTION_BYTES = 4 * 1024 * 1024

def _resolve_dir(env_names: tuple[str, ...], default: str) -> str:
    for name in env_names:
        value = os.environ.get(name, "").strip()
        if value:
            return value if os.path.isabs(value) else str(ROOT / value)
    return str(ROOT / default)


DATA_DIR = _resolve_dir(("DATA_DIR", "OUTPUT_DIR"), "data")
LOG_DIR = _resolve_dir(("LOG_DIR",), "logs")
HISTORY_DIR = _resolve_dir(("HISTORY_DIR",), "history")
OUT_DIR = DATA_DIR  # Backward-compatible alias.

_RUN_LOG_PATH: Path | None = None
_LOG_LOCK = threading.Lock()


def prepare_run_log() -> None:
    """Create the compact run log, truncating the previous run's log."""
    global _RUN_LOG_PATH
    path = Path(LOG_DIR) / "run.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")
    _RUN_LOG_PATH = path


def log(message: str) -> None:
    line = f"[{datetime.now(timezone(timedelta(hours=8))).strftime('%H:%M:%S')}] {message}"
    with _LOG_LOCK:
        print(line, flush=True)
        if _RUN_LOG_PATH is not None:
            with _RUN_LOG_PATH.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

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


def _is_safe_fetch_url(url: str) -> bool:
    """Allow only public http(s) destinations (blocks SSRF/metadata hosts)."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in {"localhost", "metadata.google.internal"} or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        if not ipaddress.ip_address(host).is_global:
            return False
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except OSError:
            return False
        if not infos:
            return False
        for info in infos:
            address = str(info[4][0]).split("%", 1)[0]
            try:
                if not ipaddress.ip_address(address).is_global:
                    return False
            except ValueError:
                return False
    return True


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if not _is_safe_fetch_url(newurl):
            raise ValueError(f"拒绝重定向到非公网地址: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


def _canonical_url(url: str) -> str:
    """Canonical key for de-duplicating subscription URLs."""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return url.strip()
    scheme = parsed.scheme.lower()
    try:
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return url.strip()
    if not scheme or not host:
        return url.strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    netloc = host
    if port and port != default_port:
        netloc += f":{port}"
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    pairs.sort()
    query = urllib.parse.urlencode(pairs)
    path = parsed.path or "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


_FETCH_CACHE: dict[str, tuple[float, str]] = {}
_FETCH_CACHE_LOCK = threading.Lock()
_MIRROR_LOGGED: set[str] = set()
_GITHUB_DIRECT_DOWN_UNTIL = 0.0
_FETCH_CACHE_MAX_ENTRIES = 256


def clear_fetch_cache() -> None:
    """Drop in-memory fetch cache (used between runs/tests)."""
    global _GITHUB_DIRECT_DOWN_UNTIL
    with _FETCH_CACHE_LOCK:
        _FETCH_CACHE.clear()
        _MIRROR_LOGGED.clear()
        _GITHUB_DIRECT_DOWN_UNTIL = 0.0


def _cache_get(url: str) -> str | None:
    ttl = _env_float("FETCH_CACHE_TTL", 300.0)
    if ttl <= 0:
        return None
    now = time.monotonic()
    with _FETCH_CACHE_LOCK:
        item = _FETCH_CACHE.get(url)
        if item is None:
            return None
        if item[0] <= now:
            _FETCH_CACHE.pop(url, None)
            return None
        return item[1]


def _cache_put(url: str, text: str) -> None:
    ttl = _env_float("FETCH_CACHE_TTL", 300.0)
    if ttl <= 0:
        return
    with _FETCH_CACHE_LOCK:
        if len(_FETCH_CACHE) >= _FETCH_CACHE_MAX_ENTRIES and url not in _FETCH_CACHE:
            _FETCH_CACHE.pop(next(iter(_FETCH_CACHE)), None)
        _FETCH_CACHE[url] = (time.monotonic() + ttl, text)


def _github_host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_github_url(url: str) -> bool:
    return _github_host(url) in {"raw.githubusercontent.com", "api.github.com"}


def _github_mirror_templates() -> list[str]:
    raw = os.getenv("GITHUB_MIRRORS")
    if raw is None:
        return list(DEFAULT_GITHUB_MIRRORS)
    text = raw.strip()
    if text.lower() in {"", "off", "none", "direct", "0", "false", "no"}:
        return []
    return [piece.strip() for piece in re.split(r"[,\n]+", text) if piece.strip()]


def _github_raw_parts(url: str) -> tuple[str, str, str] | None:
    """Split raw.githubusercontent.com/owner/repo/branch/path (common case)."""
    if _github_host(url) != "raw.githubusercontent.com":
        return None
    parts = [piece for piece in urllib.parse.urlsplit(url).path.split("/") if piece]
    if len(parts) < 4:
        return None
    return f"{parts[0]}/{parts[1]}", parts[2], "/".join(parts[3:])


def _expand_mirror(template: str, url: str) -> str | None:
    """Build a mirror URL from a ``{url}`` or jsDelivr-style template."""
    if "{url}" in template:
        return template.replace("{url}", url)
    has_fields = any(token in template for token in ("{repo}", "{branch}", "{path}"))
    if not has_fields:
        # Bare prefix such as ``https://mirror.example/``.
        return template.rstrip("/") + "/" + url
    parts = _github_raw_parts(url)
    if parts is None:
        return None
    repo, branch, path = parts
    try:
        return (
            template.replace("{repo}", repo)
            .replace("{branch}", urllib.parse.quote(urllib.parse.unquote(branch), safe=""))
            .replace("{path}", urllib.parse.quote(urllib.parse.unquote(path), safe="/"))
        )
    except Exception:
        return None


def _candidate_urls(url: str) -> list[str]:
    """Return [original, mirror...]; mirrors only apply to GitHub raw/API URLs."""
    candidates = [url]
    if not _is_github_url(url):
        return candidates
    for template in _github_mirror_templates():
        candidate = _expand_mirror(template, url)
        if candidate and candidate != url and candidate not in candidates:
            candidates.append(candidate)
    return candidates


def _mark_direct_failure(url: str) -> None:
    global _GITHUB_DIRECT_DOWN_UNTIL
    if not _is_github_url(url):
        return
    cooldown = _env_float("GITHUB_DIRECT_COOLDOWN", 120.0)
    if cooldown <= 0:
        return
    with _FETCH_CACHE_LOCK:
        _GITHUB_DIRECT_DOWN_UNTIL = max(_GITHUB_DIRECT_DOWN_UNTIL, time.monotonic() + cooldown)


def _channel_timeout(original: str, candidate: str, explicit: float | None) -> float:
    if candidate == original:
        if explicit is not None:
            return explicit
        if _is_github_url(original):
            return _env_float("GITHUB_TIMEOUT", GITHUB_TIMEOUT, 0.5)
        return TIMEOUT
    return _env_float("GITHUB_MIRROR_TIMEOUT", GITHUB_MIRROR_TIMEOUT, 0.5)


def _notify_mirror_once(candidate: str) -> None:
    host = _github_host(candidate) or candidate
    with _FETCH_CACHE_LOCK:
        if host in _MIRROR_LOGGED:
            return
        _MIRROR_LOGGED.add(host)
    log(f"GitHub 直连失败或超时，切换加速通道: {host}")


def _read_url(url: str, timeout: float, headers: dict[str, str]) -> tuple[str | None, bool]:
    """Fetch one channel; return (text, may_retry_other_channel)."""
    request = urllib.request.Request(url, headers=headers)
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            raw = response.read(MAX_SUBSCRIPTION_BYTES + 1)
        if len(raw) > MAX_SUBSCRIPTION_BYTES:
            return None, False
        try:
            return raw.decode("utf-8-sig"), True
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace"), True
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        try:
            exc.close()
        except Exception:
            pass
        # 404 is a definitive answer from the origin; do not ask mirrors.
        return None, code != 404
    except Exception:
        return None, True


def _valid_json_text(text: str) -> bool:
    try:
        json.loads(text)
    except (TypeError, ValueError):
        return False
    return True


def _race_read(
    url: str,
    headers: dict[str, str],
    *,
    timeout: float | None = None,
    validator: Any = None,
) -> str | None:
    """Race GitHub direct and mirror channels; first usable body wins.

    urllib applies its timeout to each resolved address separately, so a
    blocked GitHub host can stall for 4 x timeout.  Racing the direct request
    against mirrors bounds the wait to GITHUB_RACE_TIMEOUT and lets whichever
    channel actually works deliver the file.  After a mirror wins, direct is
    skipped for a cooldown to avoid spawning slow background attempts.
    """
    candidates = _candidate_urls(url)
    if len(candidates) == 1:
        text, retryable = _read_url(url, _channel_timeout(url, url, timeout), headers)
        if text is None and retryable:
            text, _ = _read_url(url, _channel_timeout(url, url, timeout), headers)
        return text
    direct_down = time.monotonic() < _GITHUB_DIRECT_DOWN_UNTIL
    channels = candidates[1:] if direct_down else candidates
    channels = [candidate for candidate in channels if _is_safe_fetch_url(candidate)]
    if not channels:
        return None
    budget = timeout if timeout is not None else _env_float("GITHUB_RACE_TIMEOUT", 10.0, 0.5)
    deadline = time.monotonic() + budget
    results: queue.Queue[tuple[str, str | None, bool]] = queue.Queue()

    def run_channel(candidate: str) -> None:
        try:
            text, retryable = _read_url(candidate, _channel_timeout(url, candidate, timeout), headers)
        except Exception:
            text, retryable = None, True
        results.put((candidate, text, retryable))

    # Daemon workers: a channel that ignores its timeout (for example urllib
    # walking several blocked addresses) must never delay process shutdown.
    for index, candidate in enumerate(channels):
        threading.Thread(
            target=run_channel,
            args=(candidate,),
            name=f"gh-fetch-{index}",
            daemon=True,
        ).start()

    remaining_channels = len(channels)
    while remaining_channels > 0:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            candidate, text, retryable = results.get(timeout=remaining)
        except queue.Empty:
            break
        remaining_channels -= 1
        if text is not None and (validator is None or validator(text)):
            if candidate != url:
                _notify_mirror_once(candidate)
                if not direct_down:
                    _mark_direct_failure(url)
            return text
        if candidate == url and text is None:
            if not retryable:
                return None
            _mark_direct_failure(url)
    return None


def fetch(url: str, timeout: float | None = None) -> str | None:
    if not url:
        return None
    cached = _cache_get(url)
    if cached is not None:
        return cached
    headers = {"User-Agent": UA, "Accept": "*/*"}
    text: str | None = None
    if _is_github_url(url):
        text = _race_read(url, headers, timeout=timeout)
    else:
        # Ordinary subscription URLs: one retry, no third-party mirror.
        for _ in range(2):
            if not _is_safe_fetch_url(url):
                break
            text, retryable = _read_url(url, timeout if timeout is not None else TIMEOUT, headers)
            if text is not None or not retryable:
                break
    if text is None:
        return None
    _cache_put(url, text)
    return text


def raw_url(repo: str, branch: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"


def api_json(url: str) -> object | None:
    headers = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    if _is_github_url(url):
        text = _race_read(url, headers, validator=_valid_json_text)
    else:
        if not _is_safe_fetch_url(url):
            return None
        text, _ = _read_url(url, TIMEOUT, headers)
    if text is None:
        return None
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def discover_latest_files(repo: str, branch: str, directory: str, extensions: tuple[str, ...], limit: int = 12) -> list[str]:
    data = api_json(f"https://api.github.com/repos/{repo}/contents/{directory}?ref={branch}")
    if not isinstance(data, list):
        return []
    files = [item for item in data if item.get("type") == "file" and str(item.get("name", "")).lower().endswith(extensions)]
    files.sort(key=lambda item: str(item.get("name", "")), reverse=True)
    return [str(item["download_url"]) for item in files[:limit] if item.get("download_url")]


README_NAMES = ("README.md", "README.MD", "readme.md", "README.rst")


def _fetch_first_readme(repo: str, candidates: list[tuple[str, str]]) -> tuple[str, str] | None:
    if not candidates:
        return None
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(candidates))
    try:
        futures = {
            pool.submit(fetch, raw_url(repo, branch, name)): (branch, name)
            for branch, name in candidates
        }
        for future in concurrent.futures.as_completed(futures):
            try:
                text = future.result()
            except Exception:
                continue
            if text and len(text) > 40:
                return futures[future][0], text
    finally:
        # Do not wait for slower sibling attempts once one README is in hand.
        pool.shutdown(wait=False, cancel_futures=True)
    return None


def find_readme(repo: str) -> tuple[str, str] | None:
    # The vast majority of repositories use README.md on main/master; race
    # those two first and only try the other spellings if both are missing.
    primary = [("main", "README.md"), ("master", "README.md")]
    found = _fetch_first_readme(repo, primary)
    if found:
        return found
    rest = [(branch, name) for branch in BRANCHES for name in README_NAMES if (branch, name) not in primary]
    return _fetch_first_readme(repo, rest)


def extract_urls(text: str, source: str) -> list[dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    for match in URL_RE.finditer(text or ""):
        url = match.group(0).rstrip(".,;:!?)]}）】》")
        canonical = _canonical_url(url)
        low = url.lower()
        if any(domain in low for domain in SKIP_DOMAINS) and "raw.githubusercontent.com" not in low:
            continue
        if any(keyword in low for keyword in SKIP_KEYWORDS) and "raw.githubusercontent.com" not in low:
            continue
        if not any(keyword in low for keyword in SUB_KEYWORDS):
            continue
        found.setdefault(canonical, {"url": url, "source": source})
    return list(found.values())


def detect_format(content: str) -> str:
    stripped = (content or "").lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if "proxies:" in content:
        return "clash-yaml"
    if "://" in content:
        return "uri-list"
    return "base64-or-other"


def validate_subscription(item: dict[str, str]) -> dict[str, Any] | None:
    url = item["url"]
    content = fetch(url)
    if not content:
        return None
    errors: list[dict[str, Any]] = []
    try:
        nodes = extract_nodes(content, source=url, errors=errors)
    except Exception as exc:
        nodes = []
        errors.append({"raw": url, "reason": f"订阅解析异常: {type(exc).__name__}: {exc}"})
    if not nodes:
        return None
    return {
        "url": url,
        "source": item.get("source", ""),
        "format": detect_format(content),
        "status": "ok",
        "node_count": len(nodes),
        "fetched_at": _now_iso(),
        "_nodes": nodes,
        "_errors": errors,
    }


def _discover_repo(repo: str) -> list[dict[str, str]]:
    found = find_readme(repo)
    if not found:
        return []
    branch, readme = found
    items: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(url: str) -> None:
        key = _canonical_url(url)
        if key not in seen:
            seen.add(key)
            items.append({"url": url, "source": repo})

    for item in extract_urls(readme, repo):
        add(item["url"])

    # Only keep EXTRA_FILES that really exist.  Previously every repository
    # queued all names blindly, so most validation workers spent their time on
    # 404s (and each 404 is slow when GitHub is unreachable).  Fetch them in
    # parallel here; successful bodies are cached for validate_subscription().
    extra_urls = [raw_url(repo, branch, filename) for filename in EXTRA_FILES]
    if extra_urls:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(extra_urls))) as pool:
            fetched = list(pool.map(fetch, extra_urls))
        for url, text in zip(extra_urls, fetched):
            if text and text.strip():
                add(url)

    if repo == "v2raynodes/v2raynodes.github.io":
        current_archive = f"uploads/{datetime.now().strftime('%Y/%m')}"
        directories = sorted(set(re.findall(r"uploads/(\d{4}/\d{1,2})", readme)))
        for directory in directories or [current_archive]:
            for url in discover_latest_files(repo, branch, directory, (".yaml", ".txt", ".json"), limit=12):
                add(url)
    return items


def _candidate_sources() -> dict[str, dict[str, str]]:
    candidates: dict[str, dict[str, str]] = {}
    repos = list(REPOS)
    if not repos:
        return candidates
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(repos), 8)) as pool:
        future_map = {pool.submit(_discover_repo, repo): repo for repo in repos}
        for future in concurrent.futures.as_completed(future_map):
            repo = future_map[future]
            try:
                items = future.result()
            except Exception as exc:
                log(f"采集仓库: {repo} 失败: {type(exc).__name__}: {exc}")
                continue
            if not items:
                log(f"采集仓库: {repo} → 未取到 README 或有效数据，跳过")
                continue
            for item in items:
                candidates.setdefault(_canonical_url(item["url"]), item)
            log(f"采集仓库: {repo} → 候选 {len(items)} 条（累计 {len(candidates)}）")
    return candidates


def _unverified_results(nodes: list[NodeConfig], targets: list[dict[str, Any]], reason: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for node in nodes:
        try:
            uri = node.to_uri()
        except Exception:
            uri = node.raw_uri
        results.append(
            {
                "status": "unchecked",
                "failure_stage": "unchecked",
                "protocol": node.protocol,
                "name": node.name,
                "server": node.server,
                "port": node.port,
                "uri": uri,
                "core": "",
                "core_version": "",
                "passed_targets": 0,
                "total_targets": len(targets),
                "success_rate": 0.0,
                "latency_ms": None,
                "median_latency_ms": None,
                "checks": [],
                "reason": reason,
                "sources": node.sources,
                "checked_at": _now_iso(),
                "last_verified_at": None,
            }
        )
    return results


def collect(*, do_probe: bool | None = None) -> dict[str, Any]:
    """Discover, parse, deduplicate and (by default) probe all nodes.

    Returns a dict with ``subscriptions`` (without private ``_nodes``),
    ``nodes`` (canonical configs), ``results`` (probe result per node),
    ``duplicates``, ``targets`` and ``probe_enabled``.
    """
    settings = core_probe.settings_from_env()
    if do_probe is None:
        do_probe = os.getenv("DISABLE_NODE_PROBE", "").strip() != "1"
    # Discovery-only mode does not send traffic, so it must not depend on
    # resolving probe targets.  Real probing keeps the strict public-target
    # validation (unless the operator explicitly opted into private targets).
    targets = core_probe.normalize_targets(None, allow_private=settings.allow_private if do_probe else True)

    candidates = _candidate_sources()
    log(f"共发现 {len(candidates)} 条候选订阅，开始并发拉取并解析节点…")
    valid: list[dict[str, Any]] = []
    items = list(candidates.values())
    if items:
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {pool.submit(validate_subscription, item): item for item in items}
            for index, future in enumerate(concurrent.futures.as_completed(futures), 1):
                try:
                    result = future.result()
                    if result:
                        valid.append(result)
                except Exception:
                    pass
                if index % 20 == 0:
                    log(f"  已验证 {index}/{len(items)}，有效订阅 {len(valid)}")
    valid.sort(key=lambda item: (item["source"], item["url"]))

    all_nodes: list[NodeConfig] = []
    parse_errors: list[dict[str, Any]] = []
    for subscription in valid:
        all_nodes.extend(subscription.pop("_nodes", []))
        for error in subscription.pop("_errors", []):
            parse_errors.append({**error, "source": subscription["url"]})
    unique_nodes, duplicates = dedup_nodes(all_nodes)
    log(f"解析出节点 {len(all_nodes)} 条，按完整连接配置去重后 {len(unique_nodes)} 条（合并重复 {len(duplicates)} 条）")

    if not do_probe:
        results = _unverified_results(unique_nodes, targets, "探测已关闭（DISABLE_NODE_PROBE=1），未验证节点不会进入可用列表")
        log("节点探测已关闭：所有节点标记为 unchecked，不写入 data/verified_nodes.txt")
        return {
            "subscriptions": valid,
            "nodes": unique_nodes,
            "results": results,
            "duplicates": duplicates,
            "targets": targets,
            "probe_enabled": False,
            "parse_errors": parse_errors,
        }

    if not unique_nodes:
        return {
            "subscriptions": valid,
            "nodes": unique_nodes,
            "results": [],
            "duplicates": duplicates,
            "targets": targets,
            "probe_enabled": True,
            "parse_errors": parse_errors,
        }

    cores = core_probe.discover_cores()
    if not cores:
        log("! 未找到 sing-box 或 Xray 内核：不会把任何节点当作可用节点；请按 README 安装并设置 SING_BOX_BIN/XRAY_BIN")
    else:
        log(f"使用代理内核: {', '.join(sorted(cores))}")
    log(f"开始端到端探测 {len(unique_nodes)} 个节点（{len(targets)} 个目标 × 最多 {settings.rounds} 轮，并发 {settings.workers}）…")
    try:
        results = core_probe.probe_nodes(unique_nodes, targets=targets, settings=settings, cores=cores)
    except Exception as exc:
        log(f"! 探测模块异常，按不可用处理: {type(exc).__name__}: {exc}")
        results = _unverified_results(unique_nodes, targets, f"探测异常: {type(exc).__name__}: {exc}")
        for result in results:
            result["status"] = "error"
            result["failure_stage"] = "internal"

    counts = count_statuses(results)
    log(
        "探测完成：" + "，".join(f"{status}={counts.get(status, 0)}" for status in ("verified", "degraded", "dead", "unsupported", "error"))
    )
    return {
        "subscriptions": valid,
        "nodes": unique_nodes,
        "results": results,
        "duplicates": duplicates,
        "targets": targets,
        "probe_enabled": True,
        "parse_errors": parse_errors,
    }


def count_statuses(results: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in results:
        status = str(result.get("status") or "unknown")
        counts[status] = counts.get(status, 0) + 1
    return counts


def _markdown_escape(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _probe_label(targets: list[dict[str, Any]]) -> str:
    return "；".join(f"{target['name']}={target['url']} (期望 {target['expected_status']})" for target in targets)


def _failure_stage_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        stage = str(item.get("failure_stage") or "unknown")
        counts[stage] = counts.get(stage, 0) + 1
    return counts


def _uri_text(items: list[dict[str, Any]]) -> str:
    uris = [str(item.get("uri") or "") for item in items if item.get("uri")]
    return "\n".join(uris) + ("\n" if uris else "")


def _v2rayng_uris(items: list[dict[str, Any]]) -> list[str]:
    """Return URIs whose scheme can be parsed by v2rayNG subscriptions."""
    uris: list[str] = []
    for item in items:
        uri = str(item.get("uri") or "")
        if uri and uri.split("://", 1)[0].lower() in V2RAYNG_URI_SCHEMES:
            uris.append(uri)
    return uris


def write_outputs(
    subscriptions: list[dict[str, Any]],
    nodes: list[NodeConfig],
    results: list[dict[str, Any]],
    *,
    targets: list[dict[str, Any]],
    duplicates: list[dict[str, Any]] | None = None,
    probe_enabled: bool = True,
    parse_errors: list[dict[str, Any]] | None = None,
    settings: core_probe.ProbeSettings | None = None,
) -> None:
    """Write clean deliverables to DATA_DIR and compact diagnostics to LOG_DIR.

    DATA_DIR (default ``data/``) contains the three requested lists plus a
    human-readable verified table, a v2rayNG-compatible subset and a summary:
      subscriptions.txt / discovered_nodes.txt / verified_nodes.txt /
      verified_nodes_v2rayng.txt / verified_nodes.md / summary.json
    The same six files are also saved to HISTORY_DIR/YYYY-MM-DD/ (UTC+8).
    LOG_DIR (default ``logs/``) gets a compact summary report and run log,
    never a multi-megabyte per-node dump.
    """
    data_dir = Path(DATA_DIR)
    log_dir = Path(LOG_DIR)
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone(timedelta(hours=8)))
    timestamp = now.strftime("%Y-%m-%d %H:%M:%S (UTC+8)")
    archive_date = now.strftime("%Y-%m-%d")
    duplicates = duplicates or []
    parse_errors = parse_errors or []
    settings = settings or core_probe.settings_from_env()
    merged: list[dict[str, Any]] = []
    for index, result in enumerate(results):
        node = nodes[index] if index < len(nodes) else None
        item = dict(result)
        if node is not None:
            item.setdefault("name", node.name)
            item.setdefault("protocol", node.protocol)
            item.setdefault("server", node.server)
            item.setdefault("port", node.port)
            item.setdefault("sources", node.sources)
            item.setdefault("identity", node.dedup_key())
            if not item.get("uri"):
                try:
                    item["uri"] = node.to_uri()
                except Exception:
                    item["uri"] = node.raw_uri
        merged.append(item)
    counts = count_statuses(merged)
    verified = [item for item in merged if item.get("status") == "verified"]
    not_verified = [item for item in merged if item.get("status") != "verified"]
    stage_counts = _failure_stage_counts(not_verified)
    probe_label = _probe_label(targets) if probe_enabled else "（探测已关闭）"

    # Collect the canonical URIs of all deduplicated candidates (before probing).
    discovered_uris: list[str] = []
    for index, node in enumerate(nodes):
        result_item = merged[index] if index < len(merged) else {}
        uri = str(result_item.get("uri") or "")
        if not uri:
            try:
                uri = node.to_uri()
            except Exception:
                uri = node.raw_uri
        if uri:
            discovered_uris.append(uri)

    # ---- Clean deliverables in DATA_DIR ----------------------------------
    subs_path = data_dir / "subscriptions.txt"
    subs_path.write_text(
        "\n".join(str(sub["url"]) for sub in subscriptions) + ("\n" if subscriptions else ""),
        encoding="utf-8",
    )
    discovered_path = data_dir / "discovered_nodes.txt"
    discovered_path.write_text("\n".join(discovered_uris) + ("\n" if discovered_uris else ""), encoding="utf-8")
    verified_path = data_dir / "verified_nodes.txt"
    verified_path.write_text(_uri_text(verified), encoding="utf-8")
    v2rayng_uris = _v2rayng_uris(verified)
    v2rayng_path = data_dir / "verified_nodes_v2rayng.txt"
    v2rayng_path.write_text("\n".join(v2rayng_uris) + ("\n" if v2rayng_uris else ""), encoding="utf-8")

    md_path = data_dir / "verified_nodes.md"
    with md_path.open("w", encoding="utf-8") as handle:
        handle.write("# 可用节点列表（仅端到端验证通过）\n\n")
        handle.write(f"> 更新时间：{timestamp}　共 **{len(verified)}** 个可用节点（去重后候选 {len(discovered_uris)} 个，有效订阅 {len(subscriptions)} 个）\n")
        handle.write(f"> 判定标准：至少通过 {min(settings.min_targets, len(targets))} 个独立目标，且总成功率 ≥ {settings.min_success_rate:.0%}\n")
        handle.write(f"> 探测目标：{probe_label}\n\n")
        handle.write("| # | 名称 | 协议 | 内核 | 通过目标 | 成功率 | 延迟(ms) | 节点 URI |\n|---|------|------|------|----------|--------|----------|----------|\n")
        for index, item in enumerate(verified, 1):
            uri = _markdown_escape(item.get("uri")).replace("`", "\\`")
            handle.write(
                f"| {index} | {_markdown_escape(item.get('name'))} | {_markdown_escape(item.get('protocol'))} | "
                f"{_markdown_escape(item.get('core'))} | {item.get('passed_targets', 0)}/{item.get('total_targets', len(targets))} | "
                f"{float(item.get('success_rate') or 0):.0%} | {item.get('latency_ms') if item.get('latency_ms') is not None else '-'} | `{uri}` |\n"
            )

    reason_counts: dict[str, int] = {}
    for item in not_verified:
        reason = str(item.get("reason") or "无原因").strip()[:160]
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
    top_reasons = sorted(reason_counts.items(), key=lambda pair: -pair[1])[:15]
    protocol_counts: dict[str, dict[str, int]] = {}
    for item in merged:
        protocol = str(item.get("protocol") or "unknown")
        bucket = protocol_counts.setdefault(protocol, {})
        status = str(item.get("status") or "unknown")
        bucket[status] = bucket.get(status, 0) + 1

    summary: dict[str, Any] = {
        "updated_at": timestamp,
        "probe_enabled": probe_enabled,
        "probe_target": probe_label,
        "probe_targets": targets,
        "subscription_count": len(subscriptions),
        "discovered_node_count": len(discovered_uris),
        "duplicates_merged": len(duplicates),
        "parse_error_count": len(parse_errors),
        "status_counts": counts,
        "verified_node_count": len(verified),
        "failure_stage_counts": stage_counts,
    }
    summary_path = data_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # ---- Daily archive: same six deliverables as the current data/ ----------
    archive_dir = Path(HISTORY_DIR) / archive_date
    archive_dir.mkdir(parents=True, exist_ok=True)
    data_files = (
        "subscriptions.txt",
        "discovered_nodes.txt",
        "verified_nodes.txt",
        "verified_nodes_v2rayng.txt",
        "verified_nodes.md",
        "summary.json",
    )
    if archive_dir.resolve() != data_dir.resolve():
        for filename in data_files:
            shutil.copy2(data_dir / filename, archive_dir / filename)

    # ---- Compact diagnostics in LOG_DIR (no per-node mega dumps) ----------
    log_payload: dict[str, Any] = {
        **summary,
        "protocol_counts": protocol_counts,
        "top_failure_reasons": [{"reason": reason, "count": count} for reason, count in top_reasons],
        "parse_errors_sample": parse_errors[:15],
    }
    log_json_path = log_dir / "probe_summary.json"
    log_json_path.write_text(json.dumps(log_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    log_md_path = log_dir / "probe_summary.md"
    with log_md_path.open("w", encoding="utf-8") as handle:
        handle.write("# 探测摘要日志\n\n")
        handle.write(f"> 更新时间：{timestamp}　探测目标：{probe_label}\n\n")
        handle.write(f"- 有效订阅：**{len(subscriptions)}** 条；去重后候选节点：**{len(discovered_uris)}** 个\n")
        handle.write(f"- 可用节点（写入 `data/verified_nodes.txt`）：**{len(verified)}** 个\n")
        handle.write(f"- 合并重复节点：**{len(duplicates)}** 个；格式解析失败条目：**{len(parse_errors)}** 条\n\n")
        handle.write("## 状态统计\n\n| 状态 | 数量 |\n|---|---|\n")
        for status in ("verified", "degraded", "dead", "unsupported", "unchecked", "error"):
            if counts.get(status):
                handle.write(f"| {status} | {counts[status]} |\n")
        handle.write("\n## 协议分布\n\n| 协议 | verified | 其他 | 合计 |\n|---|---|---|---|\n")
        for protocol in sorted(protocol_counts):
            bucket = protocol_counts[protocol]
            handle.write(f"| {_markdown_escape(protocol)} | {bucket.get('verified', 0)} | {sum(v for k, v in bucket.items() if k != 'verified')} | {sum(bucket.values())} |\n")
        handle.write("\n## 失败阶段统计\n\n| 阶段 | 数量 |\n|---|---|\n")
        for stage, count in sorted(stage_counts.items()):
            handle.write(f"| {_markdown_escape(stage)} | {count} |\n")
        handle.write("\n## 常见失败原因（前 15）\n\n| 数量 | 原因 |\n|---|---|\n")
        for reason, count in top_reasons:
            handle.write(f"| {count} | {_markdown_escape(reason)} |\n")
        if parse_errors:
            handle.write("\n## 格式解析失败样例（前 15）\n\n| 来源 | 原始片段 | 原因 |\n|---|---|---|\n")
            for error in parse_errors[:15]:
                raw = _markdown_escape(error.get("raw")).replace("`", chr(92) + "`")
                handle.write(
                    f"| {_markdown_escape(error.get('source'))} | `{raw}` | {_markdown_escape(error.get('reason'))} |\n"
                )
        handle.write("\n> 完整逐节点明细不再写入仓库；如需排查单个节点，可在本地运行时加 `KEEP_DETAILED_LOG=1`。\n")

    if os.getenv("KEEP_DETAILED_LOG", "").strip() in {"1", "true", "yes", "on"}:
        detail_path = log_dir / "probe_details.json"
        detail_path.write_text(
            json.dumps({"updated_at": timestamp, "results": merged}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    log(f"结果已写入 {data_dir}：subscriptions.txt / discovered_nodes.txt / verified_nodes.txt / verified_nodes_v2rayng.txt / verified_nodes.md / summary.json")
    log(f"历史归档已写入 {archive_dir}：同上 6 个文件")
    log(f"摘要日志已写入 {log_dir}：probe_summary.md / probe_summary.json / run.log")


def main() -> int:
    prepare_run_log()
    log("=== 免费节点采集开始 ===")
    data = collect()
    write_outputs(
        data["subscriptions"],
        data["nodes"],
        data["results"],
        targets=data["targets"],
        duplicates=data["duplicates"],
        probe_enabled=data["probe_enabled"],
        parse_errors=data.get("parse_errors", []),
    )
    counts = count_statuses(data["results"])
    log(f"有效订阅 {len(data['subscriptions'])} 个，可用节点 {counts.get('verified', 0)} 个")
    log("=== 完成 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
