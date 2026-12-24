"""Extract canonical proxy nodes from heterogeneous subscription payloads."""

from __future__ import annotations

import json
import re
from typing import Any, Iterable

from node_model import (
    NodeConfig,
    NodeFormatError,
    SUPPORTED_URI_SCHEMES,
    attach_source,
    b64decode_text,
    dedup_nodes,
    from_proxy_dict,
    parse_uri,
)


_URI_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>]+")


def _record_parse_error(errors: list[dict[str, Any]] | None, raw: Any, reason: Any) -> None:
    if errors is None or len(errors) >= 500:
        return
    errors.append({"raw": str(raw)[:240], "reason": str(reason)[:300]})


def _scalar(value: str) -> Any:
    value = value.strip()
    if not value:
        return ""
    if value[0:1] in {"'", '"'} and value[-1:] == value[0]:
        inner = value[1:-1]
        if value[0] == '"':
            try:
                return json.loads(value)
            except Exception:
                return inner
        return inner.replace("''", "'")
    lower = value.lower()
    if lower in {"true", "yes", "on"}:
        return True
    if lower in {"false", "no", "off"}:
        return False
    if lower in {"null", "~"}:
        return None
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_scalar(item) for item in inner.split(",")]
    if re.fullmatch(r"-?\d+", value):
        try:
            return int(value)
        except ValueError:
            pass
    return value


def _strip_inline_comment(value: str) -> str:
    quote_char = ""
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote_char:
            escaped = True
            continue
        if char in {"'", '"'}:
            if not quote_char:
                quote_char = char
            elif quote_char == char:
                quote_char = ""
            continue
        if char == "#" and not quote_char and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.rstrip()


def _parse_mapping(lines: list[str], indent: int) -> dict[str, Any]:
    result: dict[str, Any] = {}
    index = 0
    while index < len(lines):
        raw = lines[index]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        current_indent = len(raw) - len(raw.lstrip(" "))
        if current_indent < indent:
            break
        if current_indent > indent:
            index += 1
            continue
        if stripped.startswith("- "):
            break
        key, separator, value = stripped.partition(":")
        if not separator:
            index += 1
            continue
        key = key.strip().strip("'\"")
        value = _strip_inline_comment(value.strip())
        index += 1
        if value:
            result[key] = _scalar(value)
            continue
        children: list[str] = []
        while index < len(lines):
            child = lines[index]
            child_stripped = child.strip()
            if not child_stripped or child_stripped.startswith("#"):
                index += 1
                continue
            child_indent = len(child) - len(child.lstrip(" "))
            if child_indent <= current_indent:
                break
            children.append(child)
            index += 1
        if not children:
            result[key] = None
            continue
        child_indent = len(children[0]) - len(children[0].lstrip(" "))
        if children[0].strip().startswith("-"):
            result[key] = _parse_list(children, child_indent)
        else:
            result[key] = _parse_mapping(children, child_indent)
    return result


def _parse_list(lines: list[str], indent: int) -> list[Any]:
    result: list[Any] = []
    index = 0
    while index < len(lines):
        raw = lines[index]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        current_indent = len(raw) - len(raw.lstrip(" "))
        if current_indent < indent:
            break
        if current_indent == indent and stripped.startswith("-"):
            content = stripped[1:].strip()
            index += 1
            if content:
                result.append(_scalar(_strip_inline_comment(content)))
                continue
            children: list[str] = []
            while index < len(lines):
                child = lines[index]
                child_stripped = child.strip()
                if not child_stripped or child_stripped.startswith("#"):
                    index += 1
                    continue
                child_indent = len(child) - len(child.lstrip(" "))
                if child_indent <= indent:
                    break
                children.append(child)
                index += 1
            if children:
                child_indent = len(children[0]) - len(children[0].lstrip(" "))
                if children[0].strip().startswith("-"):
                    result.append(_parse_list(children, child_indent))
                else:
                    result.append(_parse_mapping(children, child_indent))
            continue
        index += 1
    return result


def _yaml_proxy_objects(text: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    objects: list[dict[str, Any]] = []
    for line_index, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped.startswith("proxies:"):
            continue
        base_indent = len(raw) - len(raw.lstrip(" "))
        inline = stripped[len("proxies:") :].strip()
        if inline.startswith("["):
            try:
                parsed = json.loads(inline)
                if isinstance(parsed, list):
                    return [item for item in parsed if isinstance(item, dict)]
            except Exception:
                pass
        index = line_index + 1
        while index < len(lines):
            current = lines[index]
            current_stripped = current.strip()
            if not current_stripped or current_stripped.startswith("#"):
                index += 1
                continue
            current_indent = len(current) - len(current.lstrip(" "))
            if current_indent <= base_indent:
                break
            if not current_stripped.startswith("-"):
                index += 1
                continue
            item_indent = current_indent
            first = current_stripped[1:].strip()
            chunk: list[str] = [(" " * (item_indent + 2)) + first] if first else []
            index += 1
            while index < len(lines):
                child = lines[index]
                child_stripped = child.strip()
                if not child_stripped or child_stripped.startswith("#"):
                    index += 1
                    continue
                child_indent = len(child) - len(child.lstrip(" "))
                if child_indent <= item_indent:
                    break
                chunk.append(child)
                index += 1
            if chunk:
                item = _parse_mapping(chunk, item_indent + 2)
                if item:
                    objects.append(item)
    return objects


def _json_nodes(payload: Any, errors: list[dict[str, Any]] | None = None) -> Iterable[NodeConfig]:
    if isinstance(payload, list):
        for item in payload:
            yield from _json_nodes(item, errors)
        return
    if not isinstance(payload, dict):
        return
    if "proxies" in payload and isinstance(payload["proxies"], list):
        for item in payload["proxies"]:
            if isinstance(item, dict):
                try:
                    yield from_proxy_dict(item)
                except NodeFormatError as exc:
                    _record_parse_error(errors, item, exc)
                    continue
            elif isinstance(item, str):
                try:
                    yield parse_uri(item)
                except NodeFormatError as exc:
                    _record_parse_error(errors, item, exc)
                    continue
            elif item is not None:
                _record_parse_error(errors, item, "代理列表项不是对象或 URI 字符串")
        return
    if "outbounds" in payload and isinstance(payload["outbounds"], list):
        for item in payload["outbounds"]:
            if isinstance(item, dict) and item.get("server") and (item.get("server_port") or item.get("port")):
                try:
                    yield from_proxy_dict(item)
                except NodeFormatError as exc:
                    _record_parse_error(errors, item, exc)
                    continue
        return
    if "nodes" in payload and isinstance(payload["nodes"], list):
        for item in payload["nodes"]:
            if isinstance(item, str):
                try:
                    yield parse_uri(item)
                except NodeFormatError as exc:
                    _record_parse_error(errors, item, exc)
                    continue
            elif isinstance(item, dict):
                try:
                    yield from_proxy_dict(item)
                except NodeFormatError as exc:
                    _record_parse_error(errors, item, exc)
                    continue
        return
    if payload.get("type") and (payload.get("server") or payload.get("address")):
        try:
            yield from_proxy_dict(payload)
        except NodeFormatError as exc:
            _record_parse_error(errors, payload, exc)
            return


def _is_base64_payload(text: str) -> bool:
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 16 or "://" in text:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact))


def _decode_possible_base64(text: str) -> str | None:
    if not _is_base64_payload(text):
        return None
    try:
        decoded = b64decode_text(text)
    except Exception:
        return None
    if not decoded:
        return None
    printable = sum(1 for char in decoded if char.isprintable() or char in "\r\n\t")
    if printable / max(1, len(decoded)) < 0.85:
        return None
    if "://" not in decoded and not any(marker in decoded for marker in ("proxies:", "outbounds", "nodes", "{", "[")):
        return None
    return decoded


def extract_nodes(
    text: str,
    *,
    source: str = "",
    _depth: int = 0,
    errors: list[dict[str, Any]] | None = None,
) -> list[NodeConfig]:
    """Extract all parseable nodes from a payload and merge exact duplicates."""
    if not text or _depth > 2:
        return []
    stripped = text.strip()
    if not stripped:
        return []

    parsed: list[NodeConfig] = []

    def add(node: NodeConfig) -> None:
        attach_source(node, source)
        parsed.append(node)

    if stripped.startswith("{") or stripped.startswith("["):
        try:
            payload = json.loads(stripped)
        except Exception as exc:
            payload = None
            _record_parse_error(errors, stripped[:160], f"JSON 解析失败: {exc}")
        if payload is not None:
            for node in _json_nodes(payload, errors):
                add(node)
            if parsed:
                unique, _ = dedup_nodes(parsed)
                return unique

    if "proxies:" in stripped:
        for item in _yaml_proxy_objects(text):
            try:
                add(from_proxy_dict(item))
            except NodeFormatError as exc:
                _record_parse_error(errors, item, exc)
                continue
        if parsed:
            unique, _ = dedup_nodes(parsed)
            return unique

    decoded = _decode_possible_base64(stripped)
    if decoded is not None:
        nested = extract_nodes(decoded, source=source, _depth=_depth + 1, errors=errors)
        if nested:
            unique, _ = dedup_nodes(nested)
            return unique

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("- "):
            line = line[2:].strip()
        line = line.strip("\"'")
        scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", line)
        if scheme_match:
            scheme = scheme_match.group(1).lower()
            if scheme in SUPPORTED_URI_SCHEMES:
                try:
                    add(parse_uri(line))
                    continue
                except NodeFormatError as exc:
                    _record_parse_error(errors, line, exc)
                    continue
        for candidate in _URI_RE.findall(line):
            candidate = candidate.rstrip(",;")
            scheme = candidate.split("://", 1)[0].lower()
            if scheme not in SUPPORTED_URI_SCHEMES:
                continue
            try:
                add(parse_uri(candidate))
            except NodeFormatError as exc:
                _record_parse_error(errors, candidate, exc)
                continue

    unique, _ = dedup_nodes(parsed)
    return unique


def extract_proxy_dicts(text: str) -> list[dict[str, Any]]:
    """Expose YAML/JSON proxy objects for tests and tooling."""
    result: list[dict[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            payload = json.loads(stripped)
        except Exception:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("proxies"), list):
            return [item for item in payload["proxies"] if isinstance(item, dict)]
    if "proxies:" in text:
        result.extend(_yaml_proxy_objects(text))
    return result
