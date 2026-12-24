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
     ``nodes.txt``/``nodes.md``; ``degraded``/``dead``/``unsupported`` nodes are
     retained in the structured report with their concrete checks.

Only Python's standard library is required.  The probe needs at least one of
the sing-box or Xray binaries (see README for discovery paths).
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import sys
import time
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
MAX_WORKERS = 12
MAX_SUBSCRIPTION_BYTES = 4 * 1024 * 1024

OUT_DIR = os.environ.get("OUTPUT_DIR", "").strip() or str(ROOT / "output")
if not os.path.isabs(OUT_DIR):
    OUT_DIR = str(ROOT / OUT_DIR)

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


def log(message: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {message}", flush=True)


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


def fetch(url: str, timeout: float = TIMEOUT) -> str | None:
    if not url or not _is_safe_fetch_url(url):
        return None
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    for attempt in range(2):
        try:
            with _OPENER.open(request, timeout=timeout) as response:
                raw = response.read(MAX_SUBSCRIPTION_BYTES + 1)
            if len(raw) > MAX_SUBSCRIPTION_BYTES:
                return None
            try:
                return raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                return raw.decode("latin-1", errors="replace")
        except Exception:
            if attempt == 0:
                time.sleep(0.4)
                continue
            return None
    return None


def raw_url(repo: str, branch: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"


def api_json(url: str) -> object | None:
    if not _is_safe_fetch_url(url):
        return None
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    try:
        with _OPENER.open(request, timeout=TIMEOUT) as response:
            raw = response.read(MAX_SUBSCRIPTION_BYTES + 1)
        if len(raw) > MAX_SUBSCRIPTION_BYTES:
            return None
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def discover_latest_files(repo: str, branch: str, directory: str, extensions: tuple[str, ...], limit: int = 12) -> list[str]:
    data = api_json(f"https://api.github.com/repos/{repo}/contents/{directory}?ref={branch}")
    if not isinstance(data, list):
        return []
    files = [item for item in data if item.get("type") == "file" and str(item.get("name", "")).lower().endswith(extensions)]
    files.sort(key=lambda item: str(item.get("name", "")), reverse=True)
    return [str(item["download_url"]) for item in files[:limit] if item.get("download_url")]


def find_readme(repo: str) -> tuple[str, str] | None:
    for branch in BRANCHES:
        for name in ("README.md", "README.MD", "readme.md", "README.rst"):
            text = fetch(raw_url(repo, branch, name))
            if text and len(text) > 40:
                return branch, text
    return None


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


def _candidate_sources() -> dict[str, dict[str, str]]:
    candidates: dict[str, dict[str, str]] = {}
    current_archive = f"uploads/{datetime.now().strftime('%Y/%m')}"
    for repo in REPOS:
        log(f"采集仓库: {repo}")
        found = find_readme(repo)
        if not found:
            log("  ! 未取到 README，跳过")
            continue
        branch, readme = found
        for item in extract_urls(readme, repo):
            candidates.setdefault(_canonical_url(item["url"]), item)
        for filename in EXTRA_FILES:
            url = raw_url(repo, branch, filename)
            candidates.setdefault(_canonical_url(url), {"url": url, "source": repo})
        if repo == "v2raynodes/v2raynodes.github.io":
            directories = sorted(set(re.findall(r"uploads/(\d{4}/\d{1,2})", readme)))
            for directory in directories or [current_archive]:
                for url in discover_latest_files(repo, branch, directory, (".yaml", ".txt", ".json"), limit=12):
                    candidates.setdefault(_canonical_url(url), {"url": url, "source": repo})
        log(f"  累计候选 {len(candidates)} 条")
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
        log("节点探测已关闭：所有节点标记为 unchecked，不写入 nodes.txt")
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
    out_dir = Path(OUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S (UTC+8)")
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
    degraded = [item for item in merged if item.get("status") == "degraded"]
    unsupported = [item for item in merged if item.get("status") == "unsupported"]
    not_verified = [item for item in merged if item.get("status") != "verified"]
    stage_counts = _failure_stage_counts(not_verified)
    probe_label = _probe_label(targets) if probe_enabled else "（探测已关闭）"

    # 1) Primary deliverable: only end-to-end verified URIs.
    nodes_path = out_dir / "nodes.txt"
    nodes_path.write_text(_uri_text(verified), encoding="utf-8")

    # 2) Human-readable verified list.
    md_path = out_dir / "nodes.md"
    with md_path.open("w", encoding="utf-8") as handle:
        handle.write("# 可用节点列表（仅端到端验证通过）\n\n")
        handle.write(f"> 更新时间：{timestamp}　共 **{len(verified)}** 个可用节点（去重后候选 {len(merged)} 个，来源订阅 {len(subscriptions)} 个）\n")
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

    # 3) Valid subscription URLs for traceability.
    txt_path = out_dir / "subscriptions.txt"
    txt_path.write_text("\n".join(str(sub["url"]) for sub in subscriptions) + ("\n" if subscriptions else ""), encoding="utf-8")

    # 4) Structured result (all candidates + checks, not only verified).
    json_path = out_dir / "result.json"
    with json_path.open("w", encoding="utf-8") as handle:
        json.dump(
            {
                "updated_at": timestamp,
                "probe_targets": targets,
                "probe_target": probe_label,
                "probe_enabled": probe_enabled,
                "status_counts": counts,
                "failure_stage_counts": stage_counts,
                "discovered_nodes": len(nodes),
                "verified_nodes": len(verified),
                "node_count": len(verified),
                "nodes": merged,
                "parse_error_count": len(parse_errors),
                "parse_errors": parse_errors[:500],
                "duplicates_merged": len(duplicates),
                "duplicates": duplicates[:500],
                "subscription_count": len(subscriptions),
                "subscriptions": [
                    {key: value for key, value in sub.items() if key != "_nodes"}
                    | {"node_count": sub.get("node_count", 0)}
                    for sub in subscriptions
                ],
            },
            handle,
            ensure_ascii=False,
            indent=2,
        )

    # 5) Probe report with concrete reasons for everything that was not verified.
    report_path = out_dir / "probe_report.md"
    with report_path.open("w", encoding="utf-8") as handle:
        handle.write("# 节点探测报告\n\n")
        handle.write(f"> 更新时间：{timestamp}　探测目标：{probe_label}\n\n")
        handle.write(f"- 去重后候选节点：**{len(merged)}**\n")
        handle.write(f"- 可用（verified，写入 nodes.txt）：**{counts.get('verified', 0)}**\n")
        handle.write(f"- 降级（部分目标/成功率不足）：**{counts.get('degraded', 0)}**\n")
        handle.write(f"- 不可用（全部目标失败）：**{counts.get('dead', 0)}**\n")
        handle.write(f"- 暂不支持/内核拒绝配置：**{counts.get('unsupported', 0)}**\n")
        if counts.get("unchecked"):
            handle.write(f"- 未探测：**{counts.get('unchecked', 0)}**\n")
        if counts.get("error"):
            handle.write(f"- 探测异常：**{counts.get('error', 0)}**\n")
        handle.write(f"- 订阅格式解析失败条目：**{len(parse_errors)}**\n")
        handle.write(f"- 合并的重复节点：**{len(duplicates)}**\n\n")
        handle.write("## 状态统计\n\n| 状态 | 数量 |\n|---|---|\n")
        for status in ("verified", "degraded", "dead", "unsupported", "unchecked", "error"):
            if counts.get(status):
                handle.write(f"| {status} | {counts[status]} |\n")
        handle.write("\n## 协议分布（按状态）\n\n| 协议 | verified | degraded | dead | unsupported | 合计 |\n|---|---|---|---|---|---|\n")
        protocols = sorted({str(item.get("protocol") or "") for item in merged})
        for protocol in protocols:
            subset = [item for item in merged if str(item.get("protocol") or "") == protocol]
            sub_counts = count_statuses(subset)
            handle.write(
                f"| {_markdown_escape(protocol)} | {sub_counts.get('verified', 0)} | {sub_counts.get('degraded', 0)} | "
                f"{sub_counts.get('dead', 0)} | {sub_counts.get('unsupported', 0)} | {len(subset)} |\n"
            )
        handle.write("\n## 失败阶段统计\n\n| 阶段 | 数量 |\n|---|---|\n")
        for stage, count in sorted(stage_counts.items()):
            handle.write(f"| {_markdown_escape(stage)} | {count} |\n")
        handle.write("\n## 非 verified 节点明细\n\n| # | 状态 | 阶段 | 协议 | 名称 | URI | 原因 |\n|---|---|---|---|---|---|---|\n")
        for index, item in enumerate(not_verified, 1):
            uri = _markdown_escape(item.get("uri")).replace("`", "\\`")
            handle.write(
                f"| {index} | {_markdown_escape(item.get('status'))} | {_markdown_escape(item.get('failure_stage') or '-')} | "
                f"{_markdown_escape(item.get('protocol'))} | "
                f"{_markdown_escape(item.get('name'))} | `{uri}` | {_markdown_escape(item.get('reason'))} |\n"
            )
        if parse_errors:
            handle.write("\n## 格式解析失败条目\n\n| # | 来源 | 原始片段 | 原因 |\n|---|---|---|---|\n")
            for index, error in enumerate(parse_errors[:500], 1):
                handle.write(
                    f"| {index} | {_markdown_escape(error.get('source'))} | `{_markdown_escape(error.get('raw')).replace('`', chr(92) + '`')}` | "
                    f"{_markdown_escape(error.get('reason'))} |\n"
                )

    json_report_path = out_dir / "probe_report.json"
    with json_report_path.open("w", encoding="utf-8") as handle:
        json.dump(
            {
                "updated_at": timestamp,
                "probe_targets": targets,
                "probe_target": probe_label,
                "probe_enabled": probe_enabled,
                "before": len(merged),
                "kept": len(verified),
                "status_counts": counts,
                "failure_stage_counts": stage_counts,
                "results": merged,
                "parse_errors": parse_errors[:500],
            },
            handle,
            ensure_ascii=False,
            indent=2,
        )
    # 6) Machine-readable verified list and separated failure buckets.
    verified_path = out_dir / "verified.json"
    with verified_path.open("w", encoding="utf-8") as handle:
        json.dump({"updated_at": timestamp, "count": len(verified), "nodes": verified}, handle, ensure_ascii=False, indent=2)
    degraded_path = out_dir / "degraded.txt"
    degraded_path.write_text(_uri_text(degraded), encoding="utf-8")
    unsupported_path = out_dir / "unsupported.txt"
    unsupported_path.write_text(_uri_text(unsupported), encoding="utf-8")
    dead_report_path = out_dir / "dead_report.json"
    with dead_report_path.open("w", encoding="utf-8") as handle:
        json.dump(
            {
                "updated_at": timestamp,
                "status_counts": counts,
                "failure_stage_counts": stage_counts,
                "count": len(not_verified),
                "nodes": not_verified,
                "parse_errors": parse_errors[:500],
            },
            handle,
            ensure_ascii=False,
            indent=2,
        )
    log(f"输出完成：{nodes_path} / {md_path} / {verified_path} / {txt_path} / {json_path}")
    log(f"探测报告：{report_path} / {json_report_path} / {dead_report_path} / {degraded_path} / {unsupported_path}")


def main() -> int:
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
