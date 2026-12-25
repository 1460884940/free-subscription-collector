"""Real end-to-end probing through mature proxy cores.

Each candidate node gets a private loopback HTTP inbound and a single outbound
built for that node.  A node is only "verified" after real requests to several
independent targets succeed through the core.  No target traffic is allowed to
fall back to a direct connection.
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import signal
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from node_model import NodeConfig


ROOT = Path(__file__).resolve().parent


def _progress(message: str) -> None:
    """Print a live progress line and mirror it into the compact run log."""
    line = f"[{datetime.now().strftime('%H:%M:%S')}] {message}"
    print(line, flush=True)
    collect_mod = sys.modules.get("collect")
    if collect_mod is not None:
        run_log = getattr(collect_mod, "_RUN_LOG_PATH", None)
        if run_log is not None:
            try:
                with run_log.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except Exception:
                pass


class UnsupportedNode(ValueError):
    """The selected cores cannot build a safe config for this node."""


class CoreStartError(RuntimeError):
    """A core exited or never opened its local loopback port."""


@dataclass
class ProbeSettings:
    request_timeout: float = 6.0
    start_timeout: float = 5.0
    rounds: int = 2
    workers: int = 16
    min_targets: int = 2
    min_success_rate: float = 0.75
    allow_private: bool = False
    max_core_log_chars: int = 1200
    tcp_precheck: bool = True
    tcp_timeout: float = 2.0


DEFAULT_TARGETS: list[dict[str, Any]] = [
    {"name": "gstatic_204", "url": "https://www.gstatic.com/generate_204", "expected_status": [204]},
    {"name": "cloudflare_204", "url": "https://cp.cloudflare.com/generate_204", "expected_status": [204]},
    {"name": "x_com", "url": "https://x.com/", "expected_status": [200]},
]


def settings_from_env() -> ProbeSettings:
    def number(name: str, default: float, cast: type = float) -> Any:
        raw = os.getenv(name)
        if raw in (None, ""):
            return default
        try:
            return cast(raw)
        except ValueError:
            return default

    return ProbeSettings(
        request_timeout=max(0.5, number("PROBE_REQUEST_TIMEOUT", 6.0)),
        start_timeout=max(0.5, number("PROBE_START_TIMEOUT", 5.0)),
        rounds=max(1, number("PROBE_ROUNDS", 2, int)),
        workers=max(1, number("PROBE_WORKERS", 64, int)),
        min_targets=max(1, number("PROBE_MIN_TARGETS", 2, int)),
        min_success_rate=min(1.0, max(0.0, number("PROBE_MIN_SUCCESS_RATE", 0.75))),
        allow_private=os.getenv("PROBE_ALLOW_PRIVATE", "").strip().lower() in {"1", "true", "yes", "on"},
        max_core_log_chars=max(200, number("PROBE_MAX_CORE_LOG_CHARS", 1200, int)),
        tcp_precheck=os.getenv("PROBE_TCP_PRECHECK", "").strip().lower() not in {"0", "false", "no", "off"},
        tcp_timeout=max(0.2, number("PROBE_TCP_TIMEOUT", 2.0)),
    )


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _is_public_ip(address: str) -> bool:
    import ipaddress

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return bool(ip.is_global)


def _validate_target_url(url: str, *, allow_private: bool) -> None:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"探测目标必须是 http/https URL: {url!r}")
    if allow_private:
        return
    host = parsed.hostname.rstrip(".").lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".localhost")):
        raise ValueError(f"探测目标禁止使用本地/内网地址: {url!r}")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise ValueError(f"探测目标无法解析: {url!r}: {exc}") from exc
    if not addresses or any(not _is_public_ip(address) for address in addresses):
        raise ValueError(f"探测目标解析到非公网地址: {url!r} -> {sorted(addresses)}")


def normalize_targets(raw: Any = None, *, allow_private: bool = False) -> list[dict[str, Any]]:
    """Normalize and validate target definitions.

    ``raw`` may be a list of strings/dicts, a JSON string, or newline/comma
    separated URLs.  Status codes are always compared with the HTTP response
    after the request has passed through the node's core.
    """
    if raw is None:
        raw = os.getenv("PROBE_TARGETS", "").strip()
    if raw in (None, "", []):
        items: Any = DEFAULT_TARGETS
    elif isinstance(raw, str):
        text = raw.strip()
        if text.startswith("[") or text.startswith("{"):
            try:
                items = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"PROBE_TARGETS 不是有效 JSON: {exc}") from exc
        else:
            items = [piece.strip() for piece in re_split_targets(text) if piece.strip()]
    else:
        items = raw
    if isinstance(items, (str, dict)):
        items = [items]
    if not isinstance(items, list) or not items:
        raise ValueError("至少需要一个探测目标")

    result: list[dict[str, Any]] = []
    names: set[str] = set()
    for index, item in enumerate(items, 1):
        if isinstance(item, str):
            definition: dict[str, Any] = {"url": item}
        elif isinstance(item, dict):
            definition = dict(item)
        else:
            raise ValueError(f"无效的探测目标: {item!r}")
        url = str(definition.get("url") or definition.get("target") or "").strip()
        if not url:
            raise ValueError(f"第 {index} 个探测目标缺少 url")
        _validate_target_url(url, allow_private=allow_private)
        parsed = urlsplit(url)
        default_name = f"{parsed.hostname}_{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
        name = str(definition.get("name") or default_name).strip()
        if not name or name in names:
            name = f"{name or 'target'}_{index}"
        names.add(name)
        status_raw = definition.get("expected_status", definition.get("ok_status", definition.get("expected", [200, 204])))
        if isinstance(status_raw, int):
            expected = [status_raw]
        elif isinstance(status_raw, str):
            expected = [int(piece.strip()) for piece in status_raw.split(",") if piece.strip()]
        else:
            expected = [int(piece) for piece in status_raw]
        if not expected:
            raise ValueError(f"探测目标 {name} 没有可接受的状态码")
        result.append({"name": name, "url": url, "expected_status": expected})
    return result


def re_split_targets(text: str) -> list[str]:
    return [piece for piece in (part.strip() for line in text.splitlines() for part in line.split(",")) if piece]


def _candidate_core_paths(name: str) -> list[Path]:
    env_names = {"sing-box": ["SING_BOX_BIN", "SINGBOX_BIN"], "xray": ["XRAY_BIN"]}[name]
    paths: list[Path] = []
    for env_name in env_names:
        value = os.getenv(env_name, "").strip().strip('"')
        if value:
            paths.append(Path(value))
    executable_names = {
        "sing-box": ["sing-box.exe", "sing-box"],
        "xray": ["xray.exe", "Xray.exe", "xray"],
    }[name]
    for executable in executable_names:
        found = shutil.which(executable)
        if found:
            paths.append(Path(found))
    for directory in (ROOT / "bin", ROOT / ".tools", ROOT / "tools", ROOT / "cores", ROOT / "dlnh", Path.cwd() / "bin", Path.cwd() / ".tools"):
        for executable in executable_names:
            paths.append(directory / executable)
    core_dir = os.getenv("CORE_BIN_DIR", "").strip().strip('"')
    if core_dir:
        for executable in executable_names:
            paths.append(Path(core_dir) / executable)
    return paths


def _binary_works(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        completed = subprocess.run(
            [str(path), "version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=8,
            creationflags=_creation_flags(),
        )
        return completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@lru_cache(maxsize=32)
def _core_version(binary: str) -> str:
    """Best-effort short version string for reports; never used for probing."""
    try:
        completed = subprocess.run(
            [binary, "version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=8,
            creationflags=_creation_flags(),
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if completed.returncode != 0:
        return ""
    text = completed.stdout.decode("utf-8", "replace")
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    return first[:160]


def _creation_flags() -> int:
    if os.name == "nt":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return 0


def discover_cores() -> dict[str, str]:
    """Return available verified core binaries keyed by ``sing-box``/``xray``."""
    result: dict[str, str] = {}
    for name in ("sing-box", "xray"):
        seen: set[str] = set()
        for path in _candidate_core_paths(name):
            key = str(path.resolve()) if path.exists() else str(path)
            if key in seen:
                continue
            seen.add(key)
            if _binary_works(path):
                result[name] = str(path)
                break
    return result


def _tls_singbox(node: NodeConfig) -> dict[str, Any] | None:
    if node.security not in {"tls", "reality"}:
        return None
    tls: dict[str, Any] = {
        "enabled": True,
        "server_name": node.sni or node.host or node.server,
        "insecure": bool(node.allow_insecure),
    }
    if node.alpn:
        tls["alpn"] = list(node.alpn)
    if node.fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": node.fingerprint}
    if node.security == "reality":
        if not node.public_key:
            raise UnsupportedNode("Reality 节点缺少 public_key")
        tls["reality"] = {
            "enabled": True,
            "public_key": node.public_key,
            "short_id": node.short_id,
        }
    return tls


def _transport_singbox(node: NodeConfig) -> dict[str, Any] | None:
    network = node.network
    if network in {"", "tcp"}:
        return None
    if network == "ws":
        transport: dict[str, Any] = {"type": "ws", "path": node.path or "/"}
        if node.host:
            transport["headers"] = {"Host": node.host}
        return transport
    if network == "grpc":
        return {"type": "grpc", "service_name": node.service_name}
    if network == "http":
        transport = {"type": "http", "path": node.path or "/"}
        if node.host:
            transport["host"] = [node.host]
        return transport
    if network == "httpupgrade":
        transport = {"type": "httpupgrade", "path": node.path or "/"}
        if node.host:
            transport["host"] = node.host
        return transport
    raise UnsupportedNode(f"sing-box 不支持该传输方式: {network}")


def _int_param(node: NodeConfig, key: str, default: int | None = None) -> int | None:
    raw = node.params.get(key)
    if raw in (None, ""):
        return default
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return default


def build_singbox_outbound(node: NodeConfig) -> dict[str, Any]:
    protocol = node.protocol
    if protocol == "ss":
        if not node.method or not node.password:
            raise UnsupportedNode("Shadowsocks 缺少 method/password")
        outbound: dict[str, Any] = {
            "type": "shadowsocks",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "method": node.method,
            "password": node.password,
        }
        if node.plugin:
            outbound["plugin"] = node.plugin
            if node.plugin_opts:
                outbound["plugin_opts"] = node.plugin_opts
        return outbound
    if protocol == "vmess":
        if not node.uuid:
            raise UnsupportedNode("VMess 缺少 UUID")
        outbound = {
            "type": "vmess",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "uuid": node.uuid,
            "security": node.cipher or "auto",
            "alter_id": node.alter_id,
        }
    elif protocol == "vless":
        if not node.uuid:
            raise UnsupportedNode("VLESS 缺少 UUID")
        if node.encryption not in {"", "none"}:
            raise UnsupportedNode(f"sing-box 不支持 VLESS encryption={node.encryption}")
        outbound = {
            "type": "vless",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "uuid": node.uuid,
        }
        if node.flow:
            outbound["flow"] = node.flow
    elif protocol == "trojan":
        if not node.password:
            raise UnsupportedNode("Trojan 缺少密码")
        outbound = {
            "type": "trojan",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "password": node.password,
        }
    elif protocol == "hysteria2":
        if not node.password:
            raise UnsupportedNode("Hysteria2 缺少密码")
        outbound = {
            "type": "hysteria2",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "password": node.password,
        }
        if node.params.get("obfs"):
            obfs: dict[str, Any] = {"type": node.params["obfs"]}
            if node.params.get("obfs_password"):
                obfs["password"] = node.params["obfs_password"]
            outbound["obfs"] = obfs
        up = _int_param(node, "up_mbps")
        down = _int_param(node, "down_mbps")
        if up:
            outbound["up_mbps"] = up
        if down:
            outbound["down_mbps"] = down
    elif protocol == "hysteria":
        if not node.password:
            raise UnsupportedNode("Hysteria 缺少认证密码")
        outbound = {
            "type": "hysteria",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "auth_str": node.password,
            "up_mbps": _int_param(node, "up_mbps", 10) or 10,
            "down_mbps": _int_param(node, "down_mbps", 50) or 50,
        }
        if node.params.get("obfs"):
            outbound["obfs"] = node.params["obfs"]
    elif protocol == "tuic":
        if not node.uuid or not node.password:
            raise UnsupportedNode("TUIC 缺少 UUID 或密码")
        outbound = {
            "type": "tuic",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "uuid": node.uuid,
            "password": node.password,
        }
        if node.params.get("congestion_control"):
            outbound["congestion_control"] = node.params["congestion_control"]
        if node.params.get("udp_relay_mode"):
            outbound["udp_relay_mode"] = node.params["udp_relay_mode"]
    elif protocol in {"socks5", "socks4"}:
        if protocol == "socks4":
            raise UnsupportedNode("sing-box 不走 SOCKS4 探测")
        outbound = {
            "type": "socks",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "version": "5",
        }
        username = node.uuid or node.params.get("username", "")
        if username:
            outbound["username"] = username
        if node.password:
            outbound["password"] = node.password
    elif protocol == "http":
        outbound = {
            "type": "http",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
        }
        username = node.uuid or node.params.get("username", "")
        if username:
            outbound["username"] = username
        if node.password:
            outbound["password"] = node.password
    elif protocol == "anytls":
        if not node.password:
            raise UnsupportedNode("AnyTLS 缺少密码")
        outbound = {
            "type": "anytls",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port,
            "password": node.password,
        }
    else:
        raise UnsupportedNode(f"sing-box 不支持协议 {protocol}")

    tls = _tls_singbox(node)
    if tls:
        outbound["tls"] = tls
    transport = _transport_singbox(node)
    if transport:
        outbound["transport"] = transport
    return outbound


def build_singbox_config(node: NodeConfig, local_port: int) -> dict[str, Any]:
    outbound = build_singbox_outbound(node)
    return {
        "log": {"level": "error", "timestamp": False},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": int(local_port),
            }
        ],
        "outbounds": [outbound],
        "route": {
            "rules": [{"inbound": ["in"], "outbound": "proxy"}],
            "final": "proxy",
            "auto_detect_interface": False,
        },
    }


def _xray_stream_settings(node: NodeConfig) -> dict[str, Any]:
    network = node.network
    stream: dict[str, Any] = {}
    if network in {"", "tcp"}:
        stream["network"] = "tcp"
        if node.header_type == "http":
            stream["tcpSettings"] = {
                "header": {
                    "type": "http",
                    "request": {
                        "path": [node.path or "/"],
                        "headers": {"Host": [node.host or node.server]},
                    },
                }
            }
    elif network == "ws":
        stream["network"] = "ws"
        ws_settings: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            ws_settings["headers"] = {"Host": node.host}
        stream["wsSettings"] = ws_settings
    elif network == "grpc":
        stream["network"] = "grpc"
        stream["grpcSettings"] = {"serviceName": node.service_name}
    elif network == "http":
        stream["network"] = "http"
        http_settings: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            http_settings["host"] = [node.host]
        stream["httpSettings"] = http_settings
    elif network == "httpupgrade":
        stream["network"] = "httpupgrade"
        settings: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            settings["host"] = node.host
        stream["httpupgradeSettings"] = settings
    elif network == "xhttp":
        stream["network"] = "xhttp"
        settings = {"path": node.path or "/", "mode": node.params.get("mode", "auto")}
        if node.host:
            settings["host"] = node.host
        stream["xhttpSettings"] = settings
    elif network == "kcp":
        stream["network"] = "kcp"
        stream["kcpSettings"] = {"header": {"type": node.header_type or "none"}}
    elif network == "quic":
        stream["network"] = "quic"
        stream["quicSettings"] = {"security": "none", "key": "", "header": {"type": node.header_type or "none"}}
    else:
        raise UnsupportedNode(f"Xray 不支持该传输方式: {network}")

    if node.security == "none":
        stream["security"] = "none"
    elif node.security == "tls":
        stream["security"] = "tls"
        tls_settings: dict[str, Any] = {
            "serverName": node.sni or node.host or node.server,
            "allowInsecure": bool(node.allow_insecure),
        }
        if node.alpn:
            tls_settings["alpn"] = list(node.alpn)
        if node.fingerprint:
            tls_settings["fingerprint"] = node.fingerprint
        stream["tlsSettings"] = tls_settings
    elif node.security == "reality":
        if not node.public_key:
            raise UnsupportedNode("Reality 节点缺少 public_key")
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "show": False,
            "serverName": node.sni or node.host or node.server,
            "publicKey": node.public_key,
            "shortId": node.short_id,
            "fingerprint": node.fingerprint or "chrome",
            "spiderX": node.spider_x or "/",
        }
    else:
        raise UnsupportedNode(f"Xray 不支持该安全层: {node.security}")
    return stream


def build_xray_outbound(node: NodeConfig) -> dict[str, Any]:
    protocol = node.protocol
    if protocol == "vless":
        if not node.uuid:
            raise UnsupportedNode("VLESS 缺少 UUID")
        user = {"id": node.uuid, "encryption": node.encryption or "none"}
        if node.flow:
            user["flow"] = node.flow
        outbound = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": node.server, "port": node.port, "users": [user]}]},
        }
    elif protocol == "vmess":
        if not node.uuid:
            raise UnsupportedNode("VMess 缺少 UUID")
        outbound = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": node.server,
                        "port": node.port,
                        "users": [{"id": node.uuid, "alterId": node.alter_id, "security": node.cipher or "auto"}],
                    }
                ]
            },
        }
    elif protocol == "trojan":
        if not node.password:
            raise UnsupportedNode("Trojan 缺少密码")
        outbound = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {"servers": [{"address": node.server, "port": node.port, "password": node.password}]},
        }
    elif protocol == "ss":
        if node.plugin:
            raise UnsupportedNode("Xray 不处理 Shadowsocks 插件")
        if not node.method or not node.password:
            raise UnsupportedNode("Shadowsocks 缺少 method/password")
        outbound = {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": node.server, "port": node.port, "method": node.method, "password": node.password}]},
        }
    elif protocol in {"socks5", "socks4", "http"}:
        username = node.uuid or node.params.get("username", "")
        user: dict[str, str] = {}
        if username:
            user["user"] = username
        if node.password:
            user["pass"] = node.password
        server: dict[str, Any] = {"address": node.server, "port": node.port}
        if user:
            server["users"] = [user]
        outbound = {
            "tag": "proxy",
            "protocol": "socks" if protocol in {"socks5", "socks4"} else "http",
            "settings": {"servers": [server]},
        }
    else:
        raise UnsupportedNode(f"Xray 不支持协议 {protocol}")
    # streamSettings belongs on Xray proxy protocols that carry a transport;
    # plain SS/SOCKS/HTTP outbounds use their native protocol directly.
    if protocol in {"vless", "vmess", "trojan"}:
        outbound["streamSettings"] = _xray_stream_settings(node)
    return outbound


def build_xray_config(node: NodeConfig, local_port: int) -> dict[str, Any]:
    outbound = build_xray_outbound(node)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": int(local_port),
                "protocol": "http",
                "settings": {},
            }
        ],
        "outbounds": [outbound],
        "routing": {"domainStrategy": "AsIs", "rules": []},
    }


def _choose_core(node: NodeConfig, cores: dict[str, str]) -> tuple[str, Any]:
    errors: list[str] = []
    if "sing-box" in cores:
        try:
            build_singbox_outbound(node)
            return "sing-box", build_singbox_config
        except UnsupportedNode as exc:
            errors.append(f"sing-box: {exc}")
    if "xray" in cores:
        try:
            build_xray_outbound(node)
            return "xray", build_xray_config
        except UnsupportedNode as exc:
            errors.append(f"xray: {exc}")
    if not cores:
        raise UnsupportedNode("未找到可用的 sing-box 或 Xray 内核")
    raise UnsupportedNode("；".join(errors) if errors else "当前内核不支持该节点")


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _read_log_tail(log_path: Path, limit: int) -> str:
    try:
        data = log_path.read_bytes()
    except OSError:
        return ""
    text = data.decode("utf-8", "replace").strip()
    return text[-limit:]


def _redact(text: str, node: NodeConfig) -> str:
    for secret in (node.password, node.uuid, node.public_key):
        if secret and len(secret) >= 4:
            text = text.replace(secret, "***")
    return text


def _stop_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if os.name != "nt":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
    else:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=1.5)
    except Exception:
        pass
    if proc.poll() is None:
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except Exception:
                pass
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def _wait_for_port(port: int, proc: subprocess.Popen[bytes], timeout: float, log_path: Path) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise CoreStartError(f"内核提前退出（exit={proc.returncode}）: {_read_log_tail(log_path, 600)}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise CoreStartError(f"内核在 {timeout:g}s 内没有打开本地端口: {_read_log_tail(log_path, 600)}")


def _start_core(core_name: str, binary: str, config: dict[str, Any], temp_dir: Path, settings: ProbeSettings) -> tuple[subprocess.Popen[bytes], int, Path, Any]:
    local_port = int(config["inbounds"][0]["listen_port"] if core_name == "sing-box" else config["inbounds"][0]["port"])
    config_path = temp_dir / "config.json"
    config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    log_path = temp_dir / "core.log"
    log_file = open(log_path, "wb")
    try:
        proc = subprocess.Popen(
            [binary, "run", "-c", str(config_path)],
            cwd=str(temp_dir),
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            creationflags=_creation_flags(),
            start_new_session=(os.name != "nt"),
        )
    except Exception:
        log_file.close()
        raise
    return proc, local_port, log_path, log_file


def _http_error_stage(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLError):
        return "handshake"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, (ConnectionError, OSError)):
        return "connect"
    return "request"


def _http_via_proxy(proxy_port: int, target: dict[str, Any], timeout: float) -> tuple[bool, float | None, str, str]:
    url = target["url"]
    parsed = urlsplit(url)
    expected = set(target["expected_status"])
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    host_header = host if not ((":" in host) and not host.startswith("[")) else f"[{host}]"
    if parsed.port:
        host_header += f":{parsed.port}"
    started = time.perf_counter()
    connection: http.client.HTTPConnection | None = None
    try:
        connection = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
        if parsed.scheme == "https":
            connection.set_tunnel(host, port)
            connection.connect()
            context = ssl.create_default_context()
            connection.sock = context.wrap_socket(connection.sock, server_hostname=host)
        request_path = url if parsed.scheme == "http" else path
        connection.request(
            "GET",
            request_path,
            headers={
                "Host": host_header,
                "User-Agent": "free-subscription-collector/2.0",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        status = int(response.status)
        try:
            response.read(1024)
        except Exception:
            pass
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        if status in expected:
            return True, elapsed_ms, "", ""
        return False, elapsed_ms, f"HTTP {status} 不在期望状态 {sorted(expected)} 内", "request"
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        message = f"{type(exc).__name__}: {exc}".strip()
        return False, None, message[:300], _http_error_stage(exc)
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _base_result(node: NodeConfig, targets: list[dict[str, Any]]) -> dict[str, Any]:
    try:
        uri = node.to_uri()
    except Exception:
        uri = node.raw_uri
    return {
        "status": "dead",
        "failure_stage": "",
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
        "reason": "",
        "sources": node.sources,
        "checked_at": _now_iso(),
        "last_verified_at": None,
    }


# Only TCP-based protocols can be cheaply screened with a TCP connect.
# QUIC/UDP protocols (hysteria/hysteria2/tuic) must go straight to the core.
_TCP_PRECHECK_PROTOCOLS = {"ss", "vmess", "vless", "trojan", "socks5", "socks4", "http", "anytls"}


def _tcp_precheck_applicable(node: NodeConfig) -> bool:
    return node.protocol in _TCP_PRECHECK_PROTOCOLS


def _tcp_precheck(node: NodeConfig, timeout: float) -> tuple[bool, str]:
    """Cheap reject-only screen; success never implies the node is usable."""
    try:
        with socket.create_connection((node.server, node.port), timeout=timeout):
            return True, ""
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"[:200]


def _probe_one(node: NodeConfig, targets: list[dict[str, Any]], settings: ProbeSettings, cores: dict[str, str]) -> dict[str, Any]:
    result = _base_result(node, targets)
    try:
        core_name, builder = _choose_core(node, cores)
    except UnsupportedNode as exc:
        result["status"] = "unsupported"
        result["failure_stage"] = "config"
        result["reason"] = str(exc)
        return result
    result["core"] = core_name
    # Skip launching a core process for endpoints that cannot even accept a
    # TCP connection.  This is only a pre-filter: passing it still requires the
    # full end-to-end HTTP probe below before a node can become verified.
    if settings.tcp_precheck and _tcp_precheck_applicable(node):
        reachable, error = _tcp_precheck(node, settings.tcp_timeout)
        if not reachable:
            result["status"] = "dead"
            result["failure_stage"] = "connect"
            result["reason"] = f"TCP 预检失败: {error}"
            return result
    # Always create private core configs under logs/.tmp (ignored by git),
    # never in the project root even when an IDE overrides TMP/TEMP.
    temp_root = ROOT / "logs" / ".tmp"
    temp_root.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix=f"fsc-{core_name}-", dir=temp_root))
    proc: subprocess.Popen[bytes] | None = None
    log_file: Any = None
    try:
        local_port = _free_loopback_port()
        try:
            config = builder(node, local_port)
        except UnsupportedNode as exc:
            result["status"] = "unsupported"
            result["failure_stage"] = "config"
            result["reason"] = str(exc)
            return result
        try:
            proc, local_port, log_path, log_file = _start_core(core_name, cores[core_name], config, temp_dir, settings)
            _wait_for_port(local_port, proc, settings.start_timeout, log_path)
        except Exception as exc:
            result["status"] = "dead"
            result["failure_stage"] = "startup"
            result["reason"] = f"{core_name} 启动失败: {_redact(str(exc), node)}"
            return result
        result["core_version"] = _core_version(cores[core_name])

        checks: list[dict[str, Any]] = []
        for target in targets:
            checks.append(
                {
                    "target": target["name"],
                    "url": target["url"],
                    "expected_status": list(target["expected_status"]),
                    "rounds": [],
                    "ok": False,
                    "successes": 0,
                    "attempts": 0,
                    "latency_ms": None,
                }
            )
        latencies: list[float] = []
        total_rounds = max(1, int(settings.rounds))
        effective_min_targets = min(max(1, settings.min_targets), len(targets))
        for round_index in range(total_rounds):
            if round_index > 0 and not any(item["successes"] for item in checks):
                break
            round_results: dict[str, tuple[bool, float | None, str, str]] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(targets), 4)) as pool:
                future_map = {
                    pool.submit(_http_via_proxy, local_port, target, settings.request_timeout): target
                    for target in targets
                }
                for future in concurrent.futures.as_completed(future_map):
                    target = future_map[future]
                    try:
                        round_results[target["name"]] = future.result()
                    except Exception as exc:
                        round_results[target["name"]] = (False, None, f"{type(exc).__name__}: {exc}", "internal")
            for target, check in zip(targets, checks):
                ok, latency_ms, error, error_stage = round_results.get(target["name"], (False, None, "未执行", "internal"))
                check["rounds"].append(
                    {
                        "round": round_index + 1,
                        "ok": bool(ok),
                        "latency_ms": latency_ms,
                        "error": error,
                        "error_stage": error_stage,
                    }
                )
                check["attempts"] += 1
                if ok:
                    check["successes"] += 1
                    if latency_ms is not None:
                        latencies.append(latency_ms)
            # If the core died mid-probe, stop early rather than reporting timeouts as network failures.
            if proc.poll() is not None:
                break
            # Stop as soon as the verdict is already decided: either the node
            # already meets the verified thresholds, or even perfect remaining
            # rounds could not reach them.  Saves most of round two for fast
            # verified nodes and for nodes that clearly cannot qualify.
            remaining_rounds = total_rounds - round_index - 1
            if remaining_rounds > 0:
                passed_now = sum(1 for item in checks if item["successes"] > 0)
                attempts_now = sum(item["attempts"] for item in checks)
                successes_now = sum(item["successes"] for item in checks)
                rate_now = successes_now / attempts_now if attempts_now else 0.0
                if passed_now >= effective_min_targets and rate_now >= settings.min_success_rate:
                    break
                remaining_attempts = remaining_rounds * len(targets)
                max_rate = (successes_now + remaining_attempts) / (attempts_now + remaining_attempts)
                if max_rate < settings.min_success_rate:
                    break

        for check in checks:
            ok_latencies = [item["latency_ms"] for item in check["rounds"] if item["ok"] and item["latency_ms"] is not None]
            check["ok"] = check["successes"] > 0
            if ok_latencies:
                check["latency_ms"] = round(statistics.median(ok_latencies), 1)
            elif check["rounds"]:
                check["latency_ms"] = None
            check["error"] = next((item["error"] for item in reversed(check["rounds"]) if not item["ok"] and item["error"]), "")
            check["error_stage"] = next(
                (item.get("error_stage", "") for item in reversed(check["rounds"]) if not item["ok"] and item.get("error_stage")),
                "",
            )

        passed_targets = sum(1 for item in checks if item["ok"])
        attempts = sum(item["attempts"] for item in checks)
        successes = sum(item["successes"] for item in checks)
        success_rate = round(successes / attempts, 4) if attempts else 0.0
        median_latency = round(statistics.median(latencies), 1) if latencies else None
        result.update(
            {
                "passed_targets": passed_targets,
                "total_targets": len(targets),
                "success_rate": success_rate,
                "latency_ms": median_latency,
                "median_latency_ms": median_latency,
                "checks": checks,
            }
        )
        if passed_targets >= effective_min_targets and success_rate >= settings.min_success_rate:
            result["status"] = "verified"
            result["last_verified_at"] = _now_iso()
            result["reason"] = f"端到端通过 {passed_targets}/{len(targets)} 个目标，成功率 {success_rate:.0%}"
        elif successes > 0:
            result["status"] = "degraded"
            result["failure_stage"] = "request"
            result["reason"] = f"仅部分通过：{passed_targets}/{len(targets)} 个目标，成功率 {success_rate:.0%}"
        else:
            result["status"] = "dead"
            result["failure_stage"] = next((check.get("error_stage", "") for check in checks if check.get("error_stage")), "request")
            errors = []
            for check in checks:
                if check.get("error") and check["error"] not in errors:
                    errors.append(check["error"])
            result["reason"] = "所有目标均未通过: " + "；".join(errors[:2]) if errors else "所有目标均未通过"
            if proc.poll() is not None:
                tail = _redact(_read_log_tail(log_path, settings.max_core_log_chars), node)
                if tail:
                    result["reason"] += f"；内核日志: {tail[-500:]}"
        return result
    finally:
        if proc is not None:
            _stop_process(proc)
        if log_file is not None:
            try:
                log_file.close()
            except Exception:
                pass
        shutil.rmtree(temp_dir, ignore_errors=True)


def probe_nodes(
    nodes: Iterable[NodeConfig],
    *,
    targets: Any = None,
    settings: ProbeSettings | None = None,
    cores: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    settings = settings or settings_from_env()
    normalized_targets = normalize_targets(targets, allow_private=settings.allow_private)
    available = discover_cores() if cores is None else dict(cores)
    node_list = list(nodes)
    if not node_list:
        return []
    results: list[dict[str, Any] | None] = [None] * len(node_list)
    total = len(node_list)
    step = max(50, min(200, total // 40))
    started = time.monotonic()
    last_report = started
    done = 0
    status_counts: dict[str, int] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, settings.workers)) as pool:
        future_map = {
            pool.submit(_probe_one, node, normalized_targets, settings, available): index
            for index, node in enumerate(node_list)
        }
        for future in concurrent.futures.as_completed(future_map):
            index = future_map[future]
            try:
                results[index] = future.result()
            except Exception as exc:
                node = node_list[index]
                fallback = _base_result(node, normalized_targets)
                fallback["status"] = "dead"
                fallback["failure_stage"] = "internal"
                fallback["reason"] = f"探测异常: {type(exc).__name__}: {exc}"
                results[index] = fallback
            status = str(results[index].get("status") or "unknown")
            status_counts[status] = status_counts.get(status, 0) + 1
            done += 1
            now = time.monotonic()
            if done == total or done % step == 0 or now - last_report >= 10:
                elapsed = now - started
                rate = done / elapsed if elapsed > 0 else 0
                eta = (total - done) / rate if rate > 0 else 0
                detail = "，".join(
                    f"{key}={status_counts[key]}"
                    for key in ("verified", "degraded", "dead", "unsupported", "error")
                    if status_counts.get(key)
                )
                _progress(
                    f"探测进度 {done}/{total}（{done / total:.0%}，{detail}，"
                    f"已用 {elapsed:.0f}s，预计剩余 {eta:.0f}s）"
                )
                last_report = now
    return [item for item in results if item is not None]
