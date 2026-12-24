#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Optional diagnostic runner: probe the same node set per HTTPS target.

The primary entry point is ``collect.py``, which writes one combined report
using three independent HTTPS targets.  This script is kept for compatibility
with the old per-target output layout:

  output/x_com/       https://x.com/
  output/google_204/  https://www.google.com/generate_204

Each directory is still fail-closed: only end-to-end verified nodes appear in
``nodes.txt``.  A single target is used here, so the threshold is one target
with at least the configured success rate.

Environment:
  NODES_CACHE=<result.json path>  reuse nodes from a previous run instead of
                                   discovering subscriptions again.
"""
from __future__ import annotations

import json
import os
import sys

import collect
import core_probe
from node_model import parse_uri


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TARGETS = [
    {"name": "x_com", "url": "https://x.com/", "expected_status": [200]},
    {"name": "google_204", "url": "https://www.google.com/generate_204", "expected_status": [204]},
]


def load_nodes_and_subs():
    """Return (subscriptions, nodes), using cache when NODES_CACHE is set."""
    cache = os.environ.get("NODES_CACHE", "").strip()
    if cache:
        with open(cache, encoding="utf-8") as handle:
            data = json.load(handle)
        subs = data.get("subscriptions", [])
        nodes = []
        for item in data.get("nodes", []):
            uri = item.get("uri") or item.get("raw_uri") or ""
            try:
                nodes.append(parse_uri(uri))
            except Exception:
                continue
        return subs, nodes

    data = collect.collect(do_probe=False)
    return data["subscriptions"], data["nodes"]


def main() -> int:
    subs, nodes = load_nodes_and_subs()
    print(f"[run_targets] 待探测节点 {len(nodes)} 个，目标 {len(TARGETS)} 个", flush=True)
    cores = core_probe.discover_cores()
    if not cores:
        print("[run_targets] ! 未找到 sing-box/Xray，所有节点将被标记为 unsupported", flush=True)

    for target in TARGETS:
        settings = core_probe.settings_from_env()
        settings.min_targets = 1
        print(f"[run_targets] 开始探测 {target['url']}", flush=True)
        results = core_probe.probe_nodes(nodes, targets=[target], settings=settings, cores=cores)
        collect.OUT_DIR = os.path.join(BASE_DIR, "output", target["name"])
        collect.write_outputs(
            subs,
            nodes,
            results,
            targets=[target],
            duplicates=[],
            probe_enabled=True,
        )
        counts = collect.count_statuses(results)
        print(
            f"[run_targets] {target['url']} 完成：verified {counts.get('verified', 0)}，"
            f"degraded {counts.get('degraded', 0)}，dead {counts.get('dead', 0)}，"
            f"unsupported {counts.get('unsupported', 0)} -> {collect.OUT_DIR}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
