#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对已有输出做 fragment 百分号编码规范化（本地网络受限时的应急修复）。

把 output/ 下 nodes.txt、result.json、nodes.md 里的 raw 中文/emoji 节点名
统一改成 %XX / '+' 形式，与用户给的 Pawdroid/Free-servers 可导入示例一致。
datetime/来源等信息保持原样。

用法：python normalize_existing.py
"""
import json
import os
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")
NODES_TXT = os.path.join(OUT, "nodes.txt")
RESULT_JSON = os.path.join(OUT, "result.json")
NODES_MD = os.path.join(OUT, "nodes.md")

SAFE = "!$&'()*,-.:;=@_~"


def normalize_fragment(uri: str) -> str:
    if "#" not in uri:
        return uri
    head, frag = uri.split("#", 1)
    # '+' 在订阅 fragment 传统上代表空格，解码后再 quote_plus 还原成 '+'，
    # 与用户示例 "#%E6%97%A5%E6%9C%AC+%E4%B8%9C..." 完全一致。
    try:
        frag = urllib.parse.unquote_plus(frag)
    except (ValueError, UnicodeDecodeError):
        pass
    return head + "#" + urllib.parse.quote_plus(frag, safe=SAFE)


def raw_count(uris) -> int:
    return sum(
        1 for u in uris
        if "#" in u and any(ord(c) > 127 for c in u.split("#", 1)[1])
    )


def main() -> int:
    # 1) result.json —— 权威数据源
    if not os.path.exists(RESULT_JSON):
        print(f"找不到 {RESULT_JSON}", file=sys.stderr)
        return 1
    with open(RESULT_JSON, encoding="utf-8") as f:
        data = json.load(f)
    nodes = data.get("nodes", [])
    for n in nodes:
        n["uri"] = normalize_fragment(n.get("uri", ""))
    with open(RESULT_JSON, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    # 2) nodes.txt —— 从规范化后的 result.json 重建，保证一致
    uris = [n["uri"] for n in nodes]
    with open(NODES_TXT, "w", encoding="utf-8") as f:
        f.write("\n".join(uris) + ("\n" if uris else ""))

    # 3) nodes.md —— 从规范化后的 result.json 按原格式重建（uri 列已规范化）
    ts = data.get("updated_at", "")
    sub_count = data.get("subscription_count", 0)
    with open(NODES_MD, "w", encoding="utf-8") as f:
        f.write("# 可用节点列表\n\n")
        f.write(f"> 更新时间：{ts}　共 **{len(nodes)}** 个去重节点　（来源订阅 {sub_count} 个）\n\n")
        f.write("| # | 节点 URI | 来源订阅 |\n|---|----------|----------|\n")
        for i, n in enumerate(nodes, 1):
            uri = n["uri"].replace("|", "\\|")
            src = n.get("subscription", "").replace("|", "\\|")
            f.write(f"| {i} | `{uri}` | {src} |\n")

    print(f"规范化 {len(uris)} 条节点；剩余 raw 非 ASCII fragment: {raw_count(uris)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
