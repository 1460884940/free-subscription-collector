#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Backward-compatible probe facade.

The old implementation in this module only checked TCP/TLS reachability and
kept many untested nodes.  That behavior has been removed.  All probing now
goes through :mod:`core_probe`, which starts a real local sing-box/Xray core
and requires HTTPS responses through the node.

Prefer importing ``core_probe`` directly in new code.  This facade exists so
existing scripts that call ``probe_node(uri)`` or
``probe_nodes([{"uri": ...}])`` keep working with the stricter semantics:
only end-to-end ``verified`` nodes are reported as usable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import core_probe
from node_model import NodeConfig, NodeFormatError, parse_uri


@dataclass
class ProbeResult:
    uri: str
    ok: bool
    reason: str
    protocol: str = ""
    endpoint: str = ""
    latency_ms: int = -1
    status: str = "dead"
    failure_stage: str = ""
    core: str = ""
    passed_targets: int = 0
    total_targets: int = 0
    success_rate: float = 0.0


def probe_node(uri: str, *, settings: core_probe.ProbeSettings | None = None, cores: dict[str, str] | None = None) -> ProbeResult:
    """Probe one URI with the real-core verifier."""
    try:
        node = parse_uri(uri)
    except NodeFormatError as exc:
        return ProbeResult(uri=uri, ok=False, reason=f"格式无效: {exc}", status="dead", failure_stage="config")
    except Exception as exc:
        return ProbeResult(uri=uri, ok=False, reason=f"格式无效: {type(exc).__name__}: {exc}", status="dead", failure_stage="config")

    result = core_probe.probe_nodes([node], settings=settings, cores=cores)[0]
    latency = result.get("latency_ms")
    return ProbeResult(
        uri=uri,
        ok=result.get("status") == "verified",
        reason=str(result.get("reason") or ""),
        protocol=str(result.get("protocol") or ""),
        endpoint=f"{result.get('server', '')}:{result.get('port', '')}",
        latency_ms=int(latency) if latency is not None else -1,
        status=str(result.get("status") or "dead"),
        failure_stage=str(result.get("failure_stage") or ""),
        core=str(result.get("core") or ""),
        passed_targets=int(result.get("passed_targets") or 0),
        total_targets=int(result.get("total_targets") or 0),
        success_rate=float(result.get("success_rate") or 0.0),
    )


def probe_nodes(nodes: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Legacy list-in/list-out API with fail-closed behavior.

    Returns ``(kept, deleted)`` where ``kept`` contains only end-to-end
    verified nodes.  Input items need a ``uri`` (or ``raw_uri``) field.
    """
    parsed: list[NodeConfig] = []
    indexed: list[tuple[int, dict[str, Any]]] = []
    deleted: list[dict[str, Any]] = []
    for index, item in enumerate(nodes):
        uri = str(item.get("uri") or item.get("raw_uri") or "")
        try:
            parsed.append(parse_uri(uri))
            indexed.append((index, item))
        except Exception as exc:
            record = dict(item)
            record["failure_reason"] = f"格式无效: {exc}"
            record["probe_failure_stage"] = "config"
            deleted.append(record)
    if not parsed:
        return [], deleted

    results = core_probe.probe_nodes(parsed)
    kept: list[dict[str, Any]] = []
    for (_, original), node_result in zip(indexed, results):
        item = dict(original)
        item["probe_status"] = node_result.get("status")
        item["probe_failure_stage"] = node_result.get("failure_stage", "")
        item["probe_reason"] = node_result.get("reason", "")
        item["probe_core"] = node_result.get("core", "")
        item["probe_passed_targets"] = node_result.get("passed_targets", 0)
        item["probe_total_targets"] = node_result.get("total_targets", 0)
        item["probe_success_rate"] = node_result.get("success_rate", 0.0)
        item["probe_latency_ms"] = node_result.get("latency_ms")
        item["probe_checks"] = node_result.get("checks", [])
        if node_result.get("status") == "verified":
            item["probe_ok"] = True
            kept.append(item)
        else:
            item["failure_reason"] = node_result.get("reason", "")
            deleted.append(item)
    return kept, deleted
