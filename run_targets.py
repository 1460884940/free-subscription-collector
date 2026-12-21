#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对同一批节点分别按两个 HTTPS 目标做连通性/可用性测试，结果写入不同目录。

目标一：https://x.com/
目标二：https://www.google.com/generate_204

速度（带宽）测试暂不启用。每个目标独立输出：
  output/x_com/          nodes.txt / nodes.md / result.json / probe_report.md / probe_report.json
  output/google_204/     同上

环境变量：
  NODES_CACHE=<result.json 路径>   复用已有去重节点（本地复现用，跳过联网采集）
"""
from __future__ import annotations

import importlib
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TARGETS = [
    {"name": "x_com", "scheme": "https", "host": "x.com", "port": "443", "path": "/"},
    {"name": "google_204", "scheme": "https", "host": "www.google.com",
     "port": "443", "path": "/generate_204"},
]


def load_nodes_and_subs():
    """返回 (subscriptions, nodes)。优先复用缓存，否则联网采集一次。"""
    cache = os.environ.get("NODES_CACHE", "").strip()
    if cache:
        with open(cache, encoding="utf-8") as f:
            data = json.load(f)
        subs = data["subscriptions"]
        for s in subs:
            s.setdefault("nodes", [])  # write_outputs 按 len(s["nodes"]) 记 node_count
        return subs, data["nodes"]

    import collect
    collect.ENABLE_NODE_PROBE = False  # 采集与去重只做一次，探测放到各目标循环里
    subs, nodes, _ = collect.collect()
    return subs, nodes


def main() -> int:
    subs, nodes = load_nodes_and_subs()
    print(f"[run_targets] 待探测节点 {len(nodes)} 个，目标 {len(TARGETS)} 个", flush=True)

    import collect
    import node_probe
    collect.ENABLE_NODE_PROBE = True  # 让 write_outputs 写入 probe_target

    for t in TARGETS:
        os.environ["PROBE_TARGET_SCHEME"] = t["scheme"]
        os.environ["PROBE_TARGET_HOST"] = t["host"]
        os.environ["PROBE_TARGET_PORT"] = t["port"]
        os.environ["PROBE_TARGET_PATH"] = t["path"]
        node_probe = importlib.reload(node_probe)

        print(f"[run_targets] 开始探测 {node_probe.PROBE_TARGET_LABEL}", flush=True)
        kept, deleted = node_probe.probe_nodes(nodes)
        collect.OUT_DIR = os.path.join(BASE_DIR, "output", t["name"])
        collect.write_outputs(subs, kept, deleted)
        print(f"[run_targets] {node_probe.PROBE_TARGET_LABEL} 完成："
              f"保留 {len(kept)}，删除 {len(deleted)} -> {collect.OUT_DIR}", flush=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
