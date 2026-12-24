"""Canonical proxy-node model and URI/proxy-dict conversion.

The collector accepts many input formats (plain URIs, base64 subscriptions,
Clash YAML objects and sing-box JSON objects).  Everything is converted to
``NodeConfig`` before it is deduplicated or handed to a proxy core, so two
subscriptions describing the same endpoint through different input formats
collapse to one identity.

Only fields that affect connectivity are part of ``dedup_key``.  A node's
display name and the source subscriptions it was seen in are metadata.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import uuid as uuid_module
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit


class NodeFormatError(ValueError):
    """The input looked like a node but could not be parsed safely."""


class UnsupportedProtocolError(NodeFormatError):
    """A syntactically valid protocol that this collector cannot drive."""


SUPPORTED_URI_SCHEMES = {
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "socks",
    "socks5",
    "socks4",
    "http",
    "https",
    "anytls",
}


def b64decode_loose(value: str) -> bytes:
    """Decode standard or URL-safe base64, tolerating missing padding."""
    value = (value or "").strip().replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    return base64.b64decode(value, validate=False)


def b64decode_text(value: str) -> str:
    return b64decode_loose(value).decode("utf-8", "replace").strip()


def b64encode_text(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def normalize_host(host: str) -> str:
    host = (host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or any(ch.isspace() for ch in host):
        raise NodeFormatError("节点缺少合法服务器地址")
    if any(ch in host for ch in "/\\?#@"):
        raise NodeFormatError(f"服务器地址包含非法字符: {host!r}")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host.rstrip(".").lower()


def _split_host_port(value: str, *, default_port: int | None = None) -> tuple[str, int]:
    value = value.strip()
    if not value:
        raise NodeFormatError("节点缺少地址")
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise NodeFormatError("IPv6 地址缺少右括号")
        host = value[1:end]
        remainder = value[end + 1 :]
        if remainder.startswith(":"):
            port_text = remainder[1:]
        elif remainder:
            raise NodeFormatError("IPv6 地址后的端口格式错误")
        else:
            if default_port is None:
                raise NodeFormatError("节点缺少端口")
            port_text = str(default_port)
    else:
        if ":" not in value:
            if default_port is None:
                raise NodeFormatError("节点缺少端口")
            host, port_text = value, str(default_port)
        else:
            host, port_text = value.rsplit(":", 1)
    try:
        port = int(port_text)
    except (TypeError, ValueError) as exc:
        raise NodeFormatError(f"端口不是数字: {port_text!r}") from exc
    if not 1 <= port <= 65535:
        raise NodeFormatError(f"端口超出范围: {port}")
    return normalize_host(host), port


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "y"}


def _alpn_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, Iterable):
        items = [str(item) for item in value]
    else:
        items = [str(value)]
    return [item.strip() for item in items if item and item.strip()]


def _normalize_network(value: Any) -> str:
    value = str(value or "tcp").strip().lower()
    return {
        "raw": "tcp",
        "h2": "http",
        "http2": "http",
        "websocket": "ws",
        "gun": "grpc",
        "splithttp": "xhttp",
    }.get(value, value or "tcp")


def _normalize_security(value: Any) -> str:
    value = str(value or "none").strip().lower()
    if value in {"", "0", "false", "off", "no"}:
        return "none"
    if value in {"1", "true", "on", "yes"}:
        return "tls"
    if value == "xtls":
        return "tls"
    return value


def _normalize_uuid(value: Any) -> str:
    text = str(value or "").strip().lower()
    try:
        return str(uuid_module.UUID(text))
    except (ValueError, AttributeError) as exc:
        raise NodeFormatError(f"无效的 UUID: {text!r}") from exc


def _first_string(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else ""
    return str(value or "")


def _query_dict(query: str) -> dict[str, str]:
    parsed = parse_qs(query, keep_blank_values=True)
    result: dict[str, str] = {}
    for key, values in parsed.items():
        result[key.lower()] = values[-1] if values else ""
    return result


def _split_fragment(value: str) -> tuple[str, str]:
    if "#" not in value:
        return value, ""
    body, fragment = value.split("#", 1)
    return body, unquote(fragment)


@dataclass
class NodeConfig:
    protocol: str
    server: str
    port: int
    name: str = ""
    uuid: str = ""
    password: str = ""
    method: str = ""
    alter_id: int = 0
    cipher: str = ""
    network: str = "tcp"
    security: str = "none"
    sni: str = ""
    host: str = ""
    path: str = ""
    service_name: str = ""
    flow: str = ""
    encryption: str = "none"
    plugin: str = ""
    plugin_opts: str = ""
    alpn: list[str] = field(default_factory=list)
    fingerprint: str = ""
    allow_insecure: bool = False
    public_key: str = ""
    short_id: str = ""
    spider_x: str = ""
    header_type: str = ""
    params: dict[str, str] = field(default_factory=dict)
    raw_uri: str = ""
    sources: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.protocol = str(self.protocol or "").strip().lower()
        self.protocol = {
            "hy2": "hysteria2",
            "shadowsocks": "ss",
            "shadowsocksr": "ssr",
            "socks": "socks5",
            "socks5h": "socks5",
        }.get(self.protocol, self.protocol)
        self.server = normalize_host(self.server)
        self.port = int(self.port)
        if not 1 <= self.port <= 65535:
            raise NodeFormatError(f"端口超出范围: {self.port}")
        self.name = str(self.name or "").strip()
        self.uuid = str(self.uuid or "").strip().lower()
        if self.uuid and self.protocol in {"vmess", "vless", "tuic"}:
            self.uuid = _normalize_uuid(self.uuid)
        self.password = str(self.password or "")
        self.method = str(self.method or "").strip().lower()
        self.cipher = str(self.cipher or "").strip().lower()
        if self.protocol == "vmess" and not self.cipher:
            self.cipher = "auto"
        self.alter_id = int(self.alter_id or 0)
        self.network = _normalize_network(self.network)
        self.security = _normalize_security(self.security)
        if self.protocol in {"hysteria", "hysteria2", "tuic", "anytls"} and self.security == "none":
            self.security = "tls"
        self.sni = str(self.sni or "").strip().lower()
        self.host = str(self.host or "").strip().lower()
        self.path = str(self.path or "").strip()
        self.service_name = str(self.service_name or "").strip()
        self.flow = str(self.flow or "").strip()
        self.encryption = str(self.encryption or "none").strip() or "none"
        self.plugin = str(self.plugin or "").strip()
        self.plugin_opts = str(self.plugin_opts or "").strip()
        self.alpn = _alpn_list(self.alpn)
        self.fingerprint = str(self.fingerprint or "").strip()
        self.allow_insecure = bool(self.allow_insecure)
        self.public_key = str(self.public_key or "").strip()
        self.short_id = str(self.short_id or "").strip()
        self.spider_x = str(self.spider_x or "").strip()
        self.header_type = str(self.header_type or "").strip().lower()
        self.params = {str(k): str(v) for k, v in (self.params or {}).items() if v not in (None, "")}
        self.sources = list(self.sources or [])

    def canonical_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("name", "raw_uri", "sources"):
            data.pop(key, None)
        data["alpn"] = sorted(data.get("alpn") or [])
        data["params"] = {k: data["params"][k] for k in sorted(data.get("params") or {})}
        return data

    def dedup_key(self) -> str:
        canonical = json.dumps(self.canonical_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_uri(self) -> str:
        """Render a standards-oriented URI from the canonical config."""
        host = f"[{self.server}]" if ":" in self.server else self.server
        authority = f"{host}:{self.port}"
        fragment = f"#{quote(self.name, safe='')}" if self.name else ""

        if self.protocol == "vmess":
            payload = {
                "v": "2",
                "ps": self.name,
                "add": self.server,
                "port": str(self.port),
                "id": self.uuid,
                "aid": str(self.alter_id),
                "scy": self.cipher or "auto",
                "net": self.network,
                "type": self.header_type or "none",
                "host": self.host,
                "path": self.path,
                "tls": "tls" if self.security in {"tls", "reality"} else "",
                "sni": self.sni,
                "alpn": ",".join(self.alpn),
                "fp": self.fingerprint,
            }
            if self.security == "reality":
                payload.update({"pbk": self.public_key, "sid": self.short_id, "spx": self.spider_x})
            raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return "vmess://" + base64.b64encode(raw).decode("ascii")

        if self.protocol == "vless":
            query: dict[str, str] = {
                "encryption": self.encryption or "none",
                "security": self.security,
                "type": self.network,
            }
            optional = {
                "sni": self.sni,
                "fp": self.fingerprint,
                "flow": self.flow,
                "host": self.host,
                "path": self.path,
                "serviceName": self.service_name,
                "headerType": self.header_type,
                "pbk": self.public_key,
                "sid": self.short_id,
                "spx": self.spider_x,
            }
            query.update({k: v for k, v in optional.items() if v})
            if self.alpn:
                query["alpn"] = ",".join(self.alpn)
            if self.allow_insecure:
                query["allowInsecure"] = "1"
            query.update(self.params)
            return f"vless://{quote(self.uuid, safe='')}@{authority}?{urlencode(query)}{fragment}"

        if self.protocol == "trojan":
            query = {"security": self.security or "tls", "type": self.network}
            optional = {
                "sni": self.sni,
                "fp": self.fingerprint,
                "host": self.host,
                "path": self.path,
                "serviceName": self.service_name,
                "headerType": self.header_type,
                "alpn": ",".join(self.alpn),
            }
            query.update({k: v for k, v in optional.items() if v})
            if self.allow_insecure:
                query["allowInsecure"] = "1"
            query.update(self.params)
            return f"trojan://{quote(self.password, safe='')}@{authority}?{urlencode(query)}{fragment}"

        if self.protocol == "ss":
            userinfo = b64encode_text(f"{self.method}:{self.password}")
            query = ""
            if self.plugin:
                plugin = self.plugin + (f";{self.plugin_opts}" if self.plugin_opts else "")
                query = "?" + urlencode({"plugin": plugin})
            return f"ss://{userinfo}@{authority}{query}{fragment}"

        if self.protocol == "ssr":
            password = b64encode_text(self.password)
            body = (
                f"{self.server}:{self.port}:{self.params.get('protocol', 'origin')}:"
                f"{self.method}:{self.params.get('obfs', 'plain')}:{password}/"
            )
            query = {
                "remarks": b64encode_text(self.name),
                "protoparam": b64encode_text(self.params.get("protocol_param", "")),
                "obfsparam": b64encode_text(self.params.get("obfs_param", "")),
            }
            return "ssr://" + b64encode_text(body + "?" + urlencode(query))

        if self.protocol == "hysteria2":
            query: dict[str, str] = {}
            optional = {
                "sni": self.sni,
                "obfs": self.params.get("obfs", ""),
                "obfs-password": self.params.get("obfs_password", ""),
                "upmbps": self.params.get("up_mbps", ""),
                "downmbps": self.params.get("down_mbps", ""),
                "pinSHA256": self.params.get("pin_sha256", ""),
            }
            query.update({k: v for k, v in optional.items() if v})
            if self.alpn:
                query["alpn"] = ",".join(self.alpn)
            if self.allow_insecure:
                query["insecure"] = "1"
            suffix = ("?" + urlencode(query)) if query else ""
            return f"hysteria2://{quote(self.password, safe='')}@{authority}{suffix}{fragment}"

        if self.protocol == "hysteria":
            query = {}
            optional = {
                "auth": self.password,
                "peer": self.sni,
                "upmbps": self.params.get("up_mbps", ""),
                "downmbps": self.params.get("down_mbps", ""),
                "obfs": self.params.get("obfs", ""),
                "obfsParam": self.params.get("obfs_param", ""),
                "protocol": self.params.get("protocol", ""),
            }
            query.update({k: v for k, v in optional.items() if v})
            if self.alpn:
                query["alpn"] = ",".join(self.alpn)
            if self.allow_insecure:
                query["insecure"] = "1"
            suffix = ("?" + urlencode(query)) if query else ""
            return f"hysteria://{authority}{suffix}{fragment}"

        if self.protocol == "tuic":
            query = {}
            optional = {
                "congestion_control": self.params.get("congestion_control", ""),
                "udp_relay_mode": self.params.get("udp_relay_mode", ""),
                "sni": self.sni,
            }
            query.update({k: v for k, v in optional.items() if v})
            if self.alpn:
                query["alpn"] = ",".join(self.alpn)
            if self.allow_insecure:
                query["allow_insecure"] = "1"
            suffix = ("?" + urlencode(query)) if query else ""
            return f"tuic://{quote(self.uuid, safe='')}:{quote(self.password, safe='')}@{authority}{suffix}{fragment}"

        if self.protocol in {"socks5", "socks4", "http"}:
            scheme = "https" if self.protocol == "http" and self.security == "tls" else self.protocol
            userinfo = ""
            if self.uuid or self.password:
                user = self.uuid or self.params.get("username", "")
                userinfo = quote(user, safe="")
                if self.password:
                    userinfo += ":" + quote(self.password, safe="")
                userinfo += "@"
            query = ""
            if self.protocol == "http" and self.security == "tls" and self.sni:
                query = "?" + urlencode({"sni": self.sni})
            return f"{scheme}://{userinfo}{authority}{query}{fragment}"

        if self.protocol == "anytls":
            query = {}
            if self.sni:
                query["sni"] = self.sni
            if self.alpn:
                query["alpn"] = ",".join(self.alpn)
            if self.fingerprint:
                query["fp"] = self.fingerprint
            if self.allow_insecure:
                query["insecure"] = "1"
            suffix = ("?" + urlencode(query)) if query else ""
            return f"anytls://{quote(self.password, safe='')}@{authority}{suffix}{fragment}"

        raise UnsupportedProtocolError(f"不支持生成 URI 的协议: {self.protocol}")

    def public_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("raw_uri", None)
        return data


def parse_uri(uri: str) -> NodeConfig:
    """Parse one proxy URI into a canonical ``NodeConfig``."""
    uri = (uri or "").strip()
    if "://" not in uri:
        raise NodeFormatError("不是完整的节点 URI")
    scheme, rest = uri.split("://", 1)
    scheme = scheme.lower()
    if scheme not in SUPPORTED_URI_SCHEMES:
        raise UnsupportedProtocolError(f"不支持的节点协议: {scheme}")
    if not rest:
        raise NodeFormatError("节点 URI 为空")

    if scheme == "vmess":
        return _parse_vmess(uri, rest)
    if scheme == "ss":
        return _parse_ss(uri, rest)
    if scheme == "ssr":
        return _parse_ssr(uri, rest)

    parts = urlsplit(uri)
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise NodeFormatError(f"节点地址或端口无效: {exc}") from exc
    if not hostname or port is None:
        raise NodeFormatError("节点缺少服务器地址或端口")
    server = normalize_host(hostname)
    q = _query_dict(parts.query)
    username = unquote(parts.username or "")
    url_password = unquote(parts.password or "")
    name = unquote(parts.fragment or "")

    if scheme == "vless":
        uuid = username
        if not uuid:
            raise NodeFormatError("VLESS 节点缺少 UUID")
        security = _normalize_security(q.get("security") or ("tls" if _truthy(q.get("tls")) else "none"))
        network = _normalize_network(q.get("type") or q.get("net") or "tcp")
        alpn = _alpn_list(q.get("alpn"))
        params: dict[str, str] = {}
        if q.get("mode"):
            params["mode"] = q["mode"]
        if q.get("extra"):
            params["extra"] = q["extra"]
        return NodeConfig(
            protocol="vless",
            server=server,
            port=port,
            name=name,
            uuid=uuid,
            network=network,
            security=security,
            sni=q.get("sni") or q.get("peer") or q.get("servername") or "",
            host=q.get("host") or "",
            path=q.get("path") or "",
            service_name=q.get("servicename") or q.get("service_name") or "",
            flow=q.get("flow") or "",
            encryption=q.get("encryption") or "none",
            alpn=alpn,
            fingerprint=q.get("fp") or q.get("fingerprint") or "",
            allow_insecure=_truthy(q.get("allowinsecure")) or _truthy(q.get("insecure")),
            public_key=q.get("pbk") or q.get("publickey") or q.get("public_key") or "",
            short_id=q.get("sid") or q.get("shortid") or q.get("short_id") or "",
            spider_x=q.get("spx") or q.get("spiderx") or q.get("spider_x") or "",
            header_type=q.get("headertype") or q.get("header_type") or "",
            params=params,
            raw_uri=uri,
        )

    if scheme == "trojan":
        if not username:
            raise NodeFormatError("Trojan 节点缺少密码")
        security = _normalize_security(q.get("security") or "tls")
        network = _normalize_network(q.get("type") or q.get("net") or "tcp")
        return NodeConfig(
            protocol="trojan",
            server=server,
            port=port,
            name=name,
            password=username,
            network=network,
            security=security,
            sni=q.get("sni") or q.get("peer") or q.get("servername") or "",
            host=q.get("host") or "",
            path=q.get("path") or "",
            service_name=q.get("servicename") or q.get("service_name") or "",
            alpn=_alpn_list(q.get("alpn")),
            fingerprint=q.get("fp") or q.get("fingerprint") or "",
            allow_insecure=_truthy(q.get("allowinsecure")) or _truthy(q.get("insecure")),
            header_type=q.get("headertype") or q.get("header_type") or "",
            params={k: v for k, v in {"mode": q.get("mode", "")}.items() if v},
            raw_uri=uri,
        )

    if scheme in {"hysteria2", "hy2"}:
        # Hysteria2 uses the entire "user:pass" userinfo as the auth string;
        # urlsplit separates it into username/password, so join both parts.
        auth = f"{username}:{url_password}" if username and url_password else (username or url_password)
        if not auth:
            raise NodeFormatError("Hysteria2 节点缺少认证密码")
        params = {}
        if q.get("obfs"):
            params["obfs"] = q["obfs"]
        if q.get("obfs-password") or q.get("obfs_password"):
            params["obfs_password"] = q.get("obfs-password") or q.get("obfs_password") or ""
        for key in ("upmbps", "downmbps", "pinSHA256", "pin_sha256"):
            if q.get(key.lower()):
                target = {"upmbps": "up_mbps", "downmbps": "down_mbps", "pinsha256": "pin_sha256", "pin_sha256": "pin_sha256"}.get(key.lower())
                if target:
                    params[target] = q[key.lower()]
        return NodeConfig(
            protocol="hysteria2",
            server=server,
            port=port,
            name=name,
            password=auth,
            security="tls",
            sni=q.get("sni") or q.get("peer") or "",
            alpn=_alpn_list(q.get("alpn")),
            allow_insecure=_truthy(q.get("insecure")) or _truthy(q.get("allowinsecure")),
            fingerprint=q.get("fp") or "",
            params=params,
            raw_uri=uri,
        )

    if scheme == "hysteria":
        password = q.get("auth") or username or q.get("auth_str") or ""
        params = {}
        for key, target in (
            ("upmbps", "up_mbps"),
            ("downmbps", "down_mbps"),
            ("obfs", "obfs"),
            ("obfsparam", "obfs_param"),
            ("protocol", "protocol"),
        ):
            if q.get(key):
                params[target] = q[key]
        return NodeConfig(
            protocol="hysteria",
            server=server,
            port=port,
            name=name,
            password=password,
            security="tls",
            sni=q.get("peer") or q.get("sni") or "",
            alpn=_alpn_list(q.get("alpn")),
            allow_insecure=_truthy(q.get("insecure")) or _truthy(q.get("allowinsecure")),
            params=params,
            raw_uri=uri,
        )

    if scheme == "tuic":
        if not username or not url_password:
            raise NodeFormatError("TUIC 节点缺少 UUID 或密码")
        params = {}
        if q.get("congestion_control"):
            params["congestion_control"] = q["congestion_control"]
        if q.get("udp_relay_mode"):
            params["udp_relay_mode"] = q["udp_relay_mode"]
        if q.get("disable_sni"):
            params["disable_sni"] = q["disable_sni"]
        return NodeConfig(
            protocol="tuic",
            server=server,
            port=port,
            name=name,
            uuid=username,
            password=url_password,
            security="tls",
            sni=q.get("sni") or "",
            alpn=_alpn_list(q.get("alpn")),
            allow_insecure=_truthy(q.get("allow_insecure")) or _truthy(q.get("insecure")),
            params=params,
            raw_uri=uri,
        )

    if scheme in {"socks5", "socks", "socks4", "http", "https"}:
        protocol = "socks5" if scheme in {"socks5", "socks"} else ("socks4" if scheme == "socks4" else "http")
        security = "tls" if scheme == "https" else _normalize_security(q.get("security") or "none")
        return NodeConfig(
            protocol=protocol,
            server=server,
            port=port,
            name=name,
            uuid=username if scheme not in {"http", "https"} else "",
            password=url_password,
            security=security,
            sni=q.get("sni") or q.get("peer") or "",
            alpn=_alpn_list(q.get("alpn")),
            allow_insecure=_truthy(q.get("insecure")) or _truthy(q.get("allowinsecure")),
            params={"username": username} if scheme in {"http", "https"} and username else {},
            raw_uri=uri,
        )

    if scheme == "anytls":
        if not username:
            raise NodeFormatError("AnyTLS 节点缺少密码")
        return NodeConfig(
            protocol="anytls",
            server=server,
            port=port,
            name=name,
            password=username,
            security="tls",
            sni=q.get("sni") or q.get("peer") or "",
            alpn=_alpn_list(q.get("alpn")),
            fingerprint=q.get("fp") or "",
            allow_insecure=_truthy(q.get("insecure")) or _truthy(q.get("allowinsecure")),
            raw_uri=uri,
        )

    raise UnsupportedProtocolError(f"不支持的节点协议: {scheme}")


def _parse_vmess(uri: str, rest: str) -> NodeConfig:
    body, fragment = _split_fragment(rest)
    try:
        data = json.loads(b64decode_text(body))
    except Exception as exc:
        raise NodeFormatError(f"VMess 内容不是有效的 Base64 JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise NodeFormatError("VMess JSON 顶层不是对象")
    server = normalize_host(str(data.get("add") or data.get("server") or ""))
    port_raw = data.get("port") or data.get("server_port")
    try:
        port = int(port_raw)
    except (TypeError, ValueError) as exc:
        raise NodeFormatError("VMess 端口无效") from exc
    uuid = str(data.get("id") or data.get("uuid") or "").strip()
    if not uuid:
        raise NodeFormatError("VMess 节点缺少 UUID")
    tls_raw = str(data.get("tls") or "").strip().lower()
    security = "reality" if tls_raw == "reality" else ("tls" if tls_raw in {"tls", "1", "true"} else "none")
    header_type = str(data.get("type") or data.get("headerType") or "").strip()
    if header_type.lower() in {"none", "null"}:
        header_type = ""
    network = _normalize_network(data.get("net") or "tcp")
    return NodeConfig(
        protocol="vmess",
        server=server,
        port=port,
        name=str(data.get("ps") or data.get("name") or fragment or ""),
        uuid=uuid,
        alter_id=int(data.get("aid") or data.get("alterId") or data.get("alter_id") or 0),
        cipher=str(data.get("scy") or data.get("cipher") or data.get("security") or "auto"),
        network=network,
        security=security,
        sni=str(data.get("sni") or data.get("serverName") or ""),
        host=str(data.get("host") or ""),
        path=str(data.get("path") or ""),
        service_name=str(data.get("serviceName") or data.get("service_name") or ""),
        alpn=_alpn_list(data.get("alpn")),
        fingerprint=str(data.get("fp") or data.get("fingerprint") or ""),
        allow_insecure=_truthy(data.get("allowInsecure")) or _truthy(data.get("skip-cert-verify")),
        public_key=str(data.get("pbk") or ""),
        short_id=str(data.get("sid") or ""),
        spider_x=str(data.get("spx") or ""),
        header_type=header_type,
        raw_uri=uri,
    )


def _parse_ss(uri: str, rest: str) -> NodeConfig:
    body, fragment = _split_fragment(rest)
    body, _, query = body.partition("?")
    if "@" in body:
        userinfo, hostpart = body.rsplit("@", 1)
        plain = unquote(userinfo)
        if ":" not in plain:
            try:
                plain = b64decode_text(plain)
            except Exception as exc:
                raise NodeFormatError(f"Shadowsocks 用户信息无法解码: {exc}") from exc
        if ":" not in plain:
            raise NodeFormatError("Shadowsocks 用户信息缺少 method:password")
        method, password = plain.split(":", 1)
    else:
        try:
            decoded = b64decode_text(body)
        except Exception as exc:
            raise NodeFormatError(f"Shadowsocks 旧格式无法解码: {exc}") from exc
        if "@" not in decoded or ":" not in decoded.split("@", 1)[0]:
            raise NodeFormatError("Shadowsocks 旧格式缺少 method:password@host:port")
        credentials, hostpart = decoded.rsplit("@", 1)
        method, password = credentials.split(":", 1)
    server, port = _split_host_port(hostpart)
    q = _query_dict(query)
    plugin_raw = q.get("plugin", "")
    plugin, plugin_opts = "", ""
    if plugin_raw:
        pieces = plugin_raw.split(";")
        plugin, plugin_opts = pieces[0], ";".join(pieces[1:])
    return NodeConfig(
        protocol="ss",
        server=server,
        port=port,
        name=fragment,
        method=method,
        password=password,
        plugin=plugin,
        plugin_opts=plugin_opts,
        raw_uri=uri,
    )


def _parse_ssr(uri: str, rest: str) -> NodeConfig:
    body, fragment = _split_fragment(rest)
    try:
        decoded = b64decode_text(body)
    except Exception as exc:
        raise NodeFormatError(f"SSR 内容无法解码: {exc}") from exc
    main, _, query = decoded.partition("/?")
    fields = main.rsplit(":", 5)
    if len(fields) != 6:
        raise NodeFormatError("SSR 内容字段数量不足")
    host, port_text, protocol, method, obfs, password_b64 = fields
    server, port = _split_host_port(f"{host}:{port_text}")
    try:
        password = b64decode_text(password_b64)
    except Exception as exc:
        raise NodeFormatError(f"SSR 密码无法解码: {exc}") from exc
    q = _query_dict(query)
    name = fragment
    if q.get("remarks"):
        try:
            name = b64decode_text(q["remarks"])
        except Exception:
            pass
    params = {"protocol": protocol.lower(), "obfs": obfs.lower()}
    for source, target in (("protoparam", "protocol_param"), ("obfsparam", "obfs_param")):
        if q.get(source):
            try:
                params[target] = b64decode_text(q[source])
            except Exception:
                params[target] = q[source]
    return NodeConfig(
        protocol="ssr",
        server=server,
        port=port,
        name=name,
        method=method,
        password=password,
        params=params,
        raw_uri=uri,
    )


def _proxy_type(proxy: dict[str, Any]) -> str:
    value = str(proxy.get("type") or proxy.get("protocol") or "").strip().lower()
    return {
        "shadowsocks": "ss",
        "shadowsocksr": "ssr",
        "hy2": "hysteria2",
        "socks": "socks5",
        "socks5": "socks5",
        "https": "http",
    }.get(value, value)


def _clash_plugin_opts(plugin: str, opts: Any) -> tuple[str, str]:
    if not isinstance(opts, dict):
        return plugin, str(opts or "")
    pieces = []
    for key, value in opts.items():
        if value is None or value is False:
            continue
        if value is True:
            pieces.append(str(key))
        else:
            pieces.append(f"{key}={value}")
    return plugin, ";".join(pieces)


def from_proxy_dict(proxy: dict[str, Any], *, source: str = "") -> NodeConfig:
    """Convert a Clash/sing-box style proxy object into ``NodeConfig``."""
    if not isinstance(proxy, dict):
        raise NodeFormatError("代理对象不是字典")
    protocol = _proxy_type(proxy)
    if protocol not in {
        "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2",
        "tuic", "socks5", "socks4", "http", "anytls",
    }:
        raise UnsupportedProtocolError(f"不支持的代理类型: {protocol or '(空)'}")
    server = normalize_host(str(proxy.get("server") or proxy.get("address") or ""))
    port_raw = proxy.get("port") or proxy.get("server_port") or proxy.get("serverPort")
    try:
        port = int(port_raw)
    except (TypeError, ValueError) as exc:
        raise NodeFormatError("代理对象缺少合法端口") from exc
    name = str(proxy.get("name") or proxy.get("tag") or proxy.get("ps") or "")
    uuid = str(proxy.get("uuid") or proxy.get("id") or "")
    password = str(proxy.get("password") or proxy.get("auth_str") or proxy.get("auth") or "")
    method = str(proxy.get("method") or proxy.get("cipher") or "")
    alter_id = int(proxy.get("alterId") or proxy.get("alter_id") or proxy.get("aid") or 0)
    network = _normalize_network(proxy.get("network") or proxy.get("net") or "tcp")
    host = str(proxy.get("host") or "")
    path = str(proxy.get("path") or "")
    service_name = str(proxy.get("serviceName") or proxy.get("service_name") or "")
    header_type = str(proxy.get("headerType") or proxy.get("header_type") or "")
    flow = str(proxy.get("flow") or "")
    encryption = str(proxy.get("encryption") or "none")
    fingerprint = str(proxy.get("client-fingerprint") or proxy.get("fingerprint") or proxy.get("fp") or "")
    alpn = _alpn_list(proxy.get("alpn"))
    allow_insecure = _truthy(proxy.get("skip-cert-verify")) or _truthy(proxy.get("allowInsecure")) or _truthy(proxy.get("allow_insecure"))
    security_raw = str(proxy.get("security") or "none").strip().lower()
    vmess_ciphers = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"}
    cipher_value = str(proxy.get("cipher") or proxy.get("scy") or "")
    if protocol == "vmess" and security_raw in vmess_ciphers:
        # In sing-box VMess JSON, "security" is the encryption cipher
        # (auto/aes-128-gcm/...), not the TLS mode.  The TLS mode lives in
        # the separate "tls" object.
        cipher_value = cipher_value or security_raw
        security = "none"
    else:
        security = _normalize_security(security_raw)
    sni = str(proxy.get("sni") or proxy.get("servername") or proxy.get("server_name") or "")
    public_key = str(proxy.get("public-key") or proxy.get("pbk") or "")
    short_id = str(proxy.get("short-id") or proxy.get("shortId") or proxy.get("sid") or "")
    spider_x = str(proxy.get("spider-x") or proxy.get("spx") or "")

    # sing-box style transport object.
    transport = proxy.get("transport")
    if isinstance(transport, dict):
        network = _normalize_network(transport.get("type") or network)
        path = str(transport.get("path") or path)
        service_name = str(transport.get("service_name") or transport.get("serviceName") or service_name)
        headers = transport.get("headers")
        if isinstance(headers, dict):
            host = _first_string(headers.get("Host") or headers.get("host") or host)
        host = str(transport.get("host") or host)
        header_type = str(transport.get("method") or header_type)

    # Clash style per-transport options.
    ws_opts = proxy.get("ws-opts")
    if isinstance(ws_opts, dict):
        network = "ws"
        path = str(ws_opts.get("path") or path)
        headers = ws_opts.get("headers")
        if isinstance(headers, dict):
            host = _first_string(headers.get("Host") or headers.get("host") or host)
    grpc_opts = proxy.get("grpc-opts")
    if isinstance(grpc_opts, dict):
        network = "grpc"
        service_name = str(grpc_opts.get("grpc-service-name") or service_name)
    h2_opts = proxy.get("h2-opts")
    if isinstance(h2_opts, dict):
        network = "http"
        path = str(h2_opts.get("path") or path)
        h2_host = h2_opts.get("host")
        if isinstance(h2_host, list) and h2_host:
            host = str(h2_host[0])
        elif h2_host:
            host = str(h2_host)
    http_opts = proxy.get("http-opts")
    if isinstance(http_opts, dict):
        network = "http"
        path_value = http_opts.get("path")
        if isinstance(path_value, list) and path_value:
            path = str(path_value[0])
        elif path_value:
            path = str(path_value)
        http_host = http_opts.get("host")
        if isinstance(http_host, list) and http_host:
            host = str(http_host[0])
        elif http_host:
            host = str(http_host)
    xhttp_opts = proxy.get("xhttp-opts")
    if isinstance(xhttp_opts, dict):
        network = "xhttp"
        path = str(xhttp_opts.get("path") or path)
        if xhttp_opts.get("host"):
            host = str(xhttp_opts["host"])

    tls_value = proxy.get("tls")
    if isinstance(tls_value, dict):
        if _truthy(tls_value.get("enabled", True)):
            security = "reality" if _truthy((tls_value.get("reality") or {}).get("enabled")) else "tls"
        sni = str(tls_value.get("server_name") or sni)
        allow_insecure = allow_insecure or _truthy(tls_value.get("insecure"))
        alpn = alpn or _alpn_list(tls_value.get("alpn"))
        utls = tls_value.get("utls")
        if isinstance(utls, dict) and utls.get("fingerprint"):
            fingerprint = str(utls["fingerprint"])
        reality = tls_value.get("reality")
        if isinstance(reality, dict):
            public_key = str(reality.get("public_key") or public_key)
            short_id = str(reality.get("short_id") or short_id)
    elif tls_value is True or _truthy(tls_value):
        security = "tls"
    reality_opts = proxy.get("reality-opts")
    if isinstance(reality_opts, dict):
        security = "reality"
        public_key = str(reality_opts.get("public-key") or reality_opts.get("public_key") or public_key)
        short_id = str(reality_opts.get("short-id") or reality_opts.get("short_id") or short_id)
    if security == "reality":
        sni = sni or host
    if protocol in {"trojan", "hysteria", "hysteria2", "tuic", "anytls"} and security == "none":
        security = "tls"

    params: dict[str, str] = {}
    plugin = str(proxy.get("plugin") or "")
    plugin_opts = str(
        proxy.get("plugin-opts")
        if isinstance(proxy.get("plugin-opts"), str)
        else proxy.get("plugin_opts") or ""
    )
    if isinstance(proxy.get("plugin-opts"), dict):
        plugin, plugin_opts = _clash_plugin_opts(plugin, proxy["plugin-opts"])
    if protocol == "ssr":
        params["protocol"] = str(proxy.get("protocol") or "origin").lower()
        params["obfs"] = str(proxy.get("obfs") or "plain").lower()
        for src, dst in (("protocol-param", "protocol_param"), ("protocol_param", "protocol_param"), ("obfs-param", "obfs_param"), ("obfs_param", "obfs_param")):
            if proxy.get(src):
                params[dst] = str(proxy[src])
    if protocol == "hysteria2":
        obfs = proxy.get("obfs")
        if isinstance(obfs, dict):
            if obfs.get("type"):
                params["obfs"] = str(obfs["type"])
            if obfs.get("password"):
                params["obfs_password"] = str(obfs["password"])
        elif obfs:
            params["obfs"] = str(obfs)
        for src, dst in (("obfs-password", "obfs_password"), ("obfs_password", "obfs_password"), ("up", "up_mbps"), ("down", "down_mbps"), ("up_mbps", "up_mbps"), ("down_mbps", "down_mbps"), ("pinSHA256", "pin_sha256")):
            if proxy.get(src):
                params[dst] = str(proxy[src])
    if protocol == "hysteria":
        for src, dst in (("up", "up_mbps"), ("down", "down_mbps"), ("upmbps", "up_mbps"), ("downmbps", "down_mbps"), ("obfs", "obfs"), ("obfsParam", "obfs_param"), ("protocol", "protocol")):
            if proxy.get(src):
                params[dst] = str(proxy[src])
    if protocol == "tuic":
        for key in ("congestion_control", "congestion-controller", "udp_relay_mode", "udp-relay-mode", "disable_sni", "disable-sni"):
            if proxy.get(key) not in (None, ""):
                params[key.replace("-", "_")] = str(proxy[key])
    if protocol in {"socks5", "socks4", "http"}:
        username = proxy.get("username")
        if username:
            params["username"] = str(username)
        if protocol == "http":
            uuid = str(username or "")
    if proxy.get("packet_encoding"):
        params["packet_encoding"] = str(proxy["packet_encoding"])

    return NodeConfig(
        protocol=protocol,
        server=server,
        port=port,
        name=name,
        uuid=uuid,
        password=password,
        method=method,
        alter_id=alter_id,
        cipher=cipher_value,
        network=network,
        security=security,
        sni=sni,
        host=host,
        path=path,
        service_name=service_name,
        flow=flow,
        encryption=encryption,
        plugin=plugin,
        plugin_opts=plugin_opts,
        alpn=alpn,
        fingerprint=fingerprint,
        allow_insecure=allow_insecure,
        public_key=public_key,
        short_id=short_id,
        spider_x=spider_x,
        header_type=header_type,
        params=params,
        sources=[{"source": source}] if source else [],
    )


def attach_source(node: NodeConfig, source: str) -> None:
    if source and not any(item.get("source") == source for item in node.sources):
        node.sources.append({"source": source})


def dedup_nodes(nodes: Iterable[NodeConfig]) -> tuple[list[NodeConfig], list[dict[str, Any]]]:
    """Merge nodes with the same connectivity identity.

    Returns ``(unique_nodes, duplicate_records)``.  The first display name wins;
    every distinct source is retained on the surviving node.
    """
    unique: dict[str, NodeConfig] = {}
    duplicates: list[dict[str, Any]] = []
    for node in nodes:
        key = node.dedup_key()
        if key not in unique:
            unique[key] = node
            continue
        kept = unique[key]
        for source in node.sources:
            attach_source(kept, str(source.get("source") or ""))
        try:
            duplicate_uri = node.to_uri()
        except Exception:
            duplicate_uri = ""
        duplicates.append(
            {
                "key": key,
                "kept_name": kept.name,
                "duplicate_name": node.name,
                "uri": duplicate_uri,
                "sources": node.sources,
            }
        )
    return list(unique.values()), duplicates


def is_supported_uri(value: str) -> bool:
    match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", value.strip())
    return bool(match and match.group(1).lower() in SUPPORTED_URI_SCHEMES)
