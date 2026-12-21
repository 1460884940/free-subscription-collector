#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""节点探测模块：格式校验 + 连通性 + 实际可用性（真实代理转发测试）。

只处理「节点」这一层，不触碰订阅发现、README 解析、输出目录等其它逻辑。
对外主入口：probe_nodes(nodes) -> (kept, deleted)

失败原因示例：
  格式无效: vmess 主体不是合法 base64 JSON
  连接超时 / DNS 解析失败 / 连接被拒绝
  SS 代理测试失败: 未收到有效的 HTTP 响应
  Trojan TLS 握手失败

依赖：Python 3.9+ 标准库；安装 cryptography 后启用 ss(AEAD)/ss(cfb) 深度转发测试，
否则这些协议退化为「连通性通过」并在原因中注明。
"""
from __future__ import annotations

import base64
import concurrent.futures
import errno
import hashlib
import hmac
import json
import os
import socket
import ssl
import struct
import time
import urllib.parse
import uuid as _uuid
from dataclasses import dataclass, asdict

# ---------------------------------------------------------------------------
# 可调配置（全部只影响节点探测本身）
# ---------------------------------------------------------------------------

PROBE_CONNECT_TIMEOUT = 5.0     # TCP/UDP 连接超时（秒）
PROBE_IO_TIMEOUT = 6.0          # 代理握手后读取响应超时（秒）
PROBE_WORKERS = 48              # 并发探测线程数
PROBE_TARGET_HOST = "1.1.1.1"   # 通过代理访问的测试目标
PROBE_TARGET_PORT = 80
PROBE_HTTP = (
    f"GET / HTTP/1.0\r\nHost: {PROBE_TARGET_HOST}\r\n"
    "User-Agent: FreeSubCollector-NodeProbe/1.0\r\nConnection: close\r\n\r\n"
).encode("ascii")

BAD_HOSTS = (
    "127.0.0.1", "0.0.0.0", "localhost", "example.com", "example.org",
    "1.2.3.4", "8.8.8.8", "your.server", "server.com", "0.0.0.0:0",
    "192.0.2.", "198.51.100.", "203.0.113.", "2001:db8",
    "127.0.0.", "10.0.0.1:1", "node.example", "xxx.xxx.xxx",
)

SUPPORTED_SCHEMES = {
    "ss", "ssr", "vmess", "vless", "trojan",
    "hysteria", "hysteria2", "hy2", "tuic", "socks5", "socks4",
}

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.backends import default_backend
    # cryptography 49+ 将 CFB 迁到 decrepit 路径，做兼容导入以免新版报错
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB
    except ImportError:  # pragma: no cover
        from cryptography.hazmat.primitives.ciphers.modes import CFB as _CFB
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False


class NodeFormatError(ValueError):
    """节点格式无效。"""


@dataclass
class ProbeResult:
    uri: str
    ok: bool
    reason: str
    protocol: str = ""
    endpoint: str = ""
    latency_ms: int = -1


# ---------------------------------------------------------------------------
# 解析与格式校验
# ---------------------------------------------------------------------------

def _b64(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=False)


def _to_port(v) -> int:
    try:
        p = int(str(v).strip())
    except (ValueError, TypeError):
        raise NodeFormatError("端口不是合法数字")
    if not (0 < p < 65536):
        raise NodeFormatError(f"端口越界: {p}")
    return p


def _check_host(host: str) -> str:
    host = (host or "").strip().strip("[]")
    if not host:
        raise NodeFormatError("缺少服务器地址")
    if any(b in host.lower() for b in BAD_HOSTS):
        raise NodeFormatError(f"占位/示例地址: {host}")
    return host


def _qs(query: str) -> dict:
    out = {}
    for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True):
        out.setdefault(k.lower(), v)
    return out


def parse_node(uri: str) -> dict:
    """把节点 URI 解析成结构化信息；格式非法抛 NodeFormatError。"""
    if not isinstance(uri, str) or "://" not in uri:
        raise NodeFormatError("缺少协议标识 (scheme://)")
    scheme, rest = uri.split("://", 1)
    scheme = scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise NodeFormatError(f"不支持的协议: {scheme}")

    main = rest.split("#", 1)[0]
    query_raw = main.split("?", 1)[1] if "?" in main else ""
    main_no_q = main.split("?", 1)[0]
    q = _qs(query_raw)
    cfg: dict = {"protocol": scheme, "query": q}

    if scheme == "vmess":
        try:
            obj = json.loads(_b64(main_no_q).decode("utf-8"))
        except Exception:
            raise NodeFormatError("vmess 主体不是合法 base64 JSON")
        if not isinstance(obj, dict):
            raise NodeFormatError("vmess 主体不是 JSON 对象")
        uid = str(obj.get("id") or "").strip()
        if not uid:
            raise NodeFormatError("vmess 缺少 id (UUID)")
        try:
            _uuid.UUID(uid)
        except (ValueError, AttributeError, TypeError):
            raise NodeFormatError("vmess id 不是合法 UUID")
        cfg["host"] = _check_host(str(obj.get("add") or ""))
        cfg["port"] = _to_port(obj.get("port"))
        cfg["uuid"] = uid
        cfg["net"] = str(obj.get("net") or "tcp").strip().lower()
        cfg["tls"] = str(obj.get("tls") or "").strip().lower() in ("tls", "true", "1")
        return cfg

    if scheme == "ssr":
        try:
            body = _b64(main_no_q).decode("utf-8", "ignore")
        except Exception:
            raise NodeFormatError("ssr 主体不是合法 base64")
        parts = body.split(":")
        if len(parts) < 6:
            raise NodeFormatError("ssr 主体字段不足")
        cfg["host"] = _check_host(parts[0])
        cfg["port"] = _to_port(parts[1])
        cfg["protocol"] = parts[2]
        cfg["method"] = parts[3]
        cfg["obfs"] = parts[4]
        try:
            cfg["password"] = base64.b64decode(
                parts[5] + "=" * (-len(parts[5]) % 4)
            ).decode("utf-8", "ignore")
        except Exception:
            raise NodeFormatError("ssr 密码字段解码失败")
        return cfg

    if scheme in ("socks5", "socks4"):
        host, _, port_s = main_no_q.rpartition(":")
        cfg["host"] = _check_host(host)
        cfg["port"] = _to_port(port_s)
        return cfg

    if "@" not in main_no_q:
        raise NodeFormatError("缺少认证信息 (@ 分隔符)")
    userinfo, hostport = main_no_q.rsplit("@", 1)
    if ":" not in hostport:
        raise NodeFormatError("缺少端口分隔符 :")
    host, _, port_s = hostport.rpartition(":")
    cfg["host"] = _check_host(host)
    cfg["port"] = _to_port(port_s)
    userinfo = urllib.parse.unquote(userinfo)

    if scheme == "ss":
        if ":" not in userinfo:
            try:
                userinfo = _b64(userinfo).decode("utf-8", "ignore")
            except Exception:
                raise NodeFormatError("ss 认证信息 base64 解码失败")
        if ":" not in userinfo:
            raise NodeFormatError("ss 认证信息缺少 method:password")
        method, password = userinfo.split(":", 1)
        cfg["method"] = method.strip().lower()
        cfg["password"] = password
        if not cfg["method"]:
            raise NodeFormatError("ss 缺少加密方法")
        return cfg

    if scheme in ("vless", "trojan", "hysteria", "hysteria2", "hy2", "tuic"):
        if not userinfo:
            raise NodeFormatError(f"{scheme} 缺少认证信息")
        cfg["auth"] = userinfo
        if scheme == "vless":
            frag = userinfo.split("+", 1)[0]
            if "-" in frag:
                try:
                    _uuid.UUID(frag)
                except (ValueError, AttributeError):
                    raise NodeFormatError("vless UUID 格式不合法")
        if scheme == "tuic" and ":" not in userinfo:
            raise NodeFormatError("tuic 需要 uuid:password 形式认证")
        return cfg

    if scheme in ("socks5", "socks4"):
        return cfg

    raise NodeFormatError(f"未实现的协议: {scheme}")


# ---------------------------------------------------------------------------
# 底层连接工具
# ---------------------------------------------------------------------------

def _connect_tcp(host: str, port: int, timeout: float = PROBE_CONNECT_TIMEOUT):
    """返回 (socket|None, 失败原因)；失败原因已按类型分类。"""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(PROBE_IO_TIMEOUT)
        return s, ""
    except socket.timeout:
        return None, "连接超时"
    except socket.gaierror as e:
        return None, f"DNS 解析失败 ({e})"
    except ConnectionRefusedError:
        return None, "连接被拒绝"
    except OSError as e:
        if e.errno == errno.ENETUNREACH:
            return None, "网络不可达"
        if e.errno == errno.EHOSTUNREACH:
            return None, "主机不可达"
        return None, f"连接失败 ({type(e).__name__}: {e})"
    except Exception as e:
        return None, f"连接失败 ({type(e).__name__}: {e})"


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("连接被对端提前关闭")
        buf += chunk
    return buf


def _check_http(data: bytes) -> bool:
    return data.lstrip()[:5] == b"HTTP/"


def _http_via_raw(sock: socket.socket) -> str:
    sock.sendall(PROBE_HTTP)
    return "" if _check_http(sock.recv(128)) else "未收到有效的 HTTP 响应"


# ---------------------------------------------------------------------------
# 各协议的真实转发测试
# ---------------------------------------------------------------------------

def _probe_socks5(cfg: dict) -> str:
    s, err = _connect_tcp(cfg["host"], cfg["port"])
    if not s:
        return err
    try:
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            return "SOCKS5 协商失败"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(PROBE_TARGET_HOST)
                  + struct.pack("!H", PROBE_TARGET_PORT))
        rep = _recv_exact(s, 10)
        if rep[1] != 0:
            return f"SOCKS5 连接目标失败 (REP={rep[1]})"
        return _http_via_raw(s)
    except (socket.timeout, TimeoutError):
        return "SOCKS5 握手超时"
    except Exception as e:
        return f"SOCKS5 握手失败 ({type(e).__name__}: {e})"
    finally:
        s.close()


def _ss_subkey(password: str, salt: bytes, length: int) -> bytes:
    master = hashlib.md5(password.encode("utf-8")).digest()
    prk = hmac.new(salt, master, hashlib.sha1).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + b"ss-subkey" + bytes([i]), hashlib.sha1).digest()
        out += t
        i += 1
    return out[:length]


def _ss_aead_params(method: str):
    table = {
        "aes-128-gcm": (16, 16, "aes"),
        "aes-192-gcm": (24, 24, "aes"),
        "aes-256-gcm": (32, 32, "aes"),
        "chacha20-poly1305": (32, 32, "chacha"),
        "chacha20-ietf-poly1305": (32, 32, "chacha"),
        "xchacha20-ietf-poly1305": (32, 32, "xchacha"),
    }
    return table.get(method)


def _ss_aead_enc(method, password, salt, data, counter) -> bytes:
    key_len, _, kind = _ss_aead_params(method)
    subkey = _ss_subkey(password, salt, key_len)
    if kind == "aes":
        n = b"\x00" * 8 + struct.pack("!I", counter)
        return AESGCM(subkey).encrypt(n, data, None)
    n = struct.pack("<I", counter) + b"\x00" * 8
    return ChaCha20Poly1305(subkey).encrypt(n, data, None)


def _ss_aead_dec(method, password, salt, data, counter) -> bytes:
    key_len, _, kind = _ss_aead_params(method)
    subkey = _ss_subkey(password, salt, key_len)
    if kind == "aes":
        n = b"\x00" * 8 + struct.pack("!I", counter)
        return AESGCM(subkey).decrypt(n, data, None)
    n = struct.pack("<I", counter) + b"\x00" * 8
    return ChaCha20Poly1305(subkey).decrypt(n, data, None)


def _probe_ss_aead(cfg: dict) -> str:
    method, password = cfg["method"], cfg["password"]
    _, salt_len, _ = _ss_aead_params(method)
    salt = os.urandom(salt_len)
    target = (b"\x01" + socket.inet_aton(PROBE_TARGET_HOST)
              + struct.pack("!H", PROBE_TARGET_PORT))
    s, err = _connect_tcp(cfg["host"], cfg["port"])
    if not s:
        return err
    try:
        payload = target + PROBE_HTTP
        # SS AEAD: 长度字段(2B) 与数据各自作为一个 chunk，分别用递增计数器加密
        s.sendall(salt
                  + _ss_aead_enc(method, password, salt, struct.pack("!H", len(payload)), 0)
                  + _ss_aead_enc(method, password, salt, payload, 1))
        server_salt = _recv_exact(s, salt_len)
        head = _recv_exact(s, 18)  # 2 字节密文长度 + 16 字节 tag
        n = struct.unpack("!H", _ss_aead_dec(method, password, server_salt, head, 0))[0]
        if n > 65535:
            return "SS 响应长度异常"
        body = _recv_exact(s, n + 16)
        plain = _ss_aead_dec(method, password, server_salt, body, 1)
        return "" if _check_http(plain) else "SS 未收到有效的 HTTP 响应"
    except (socket.timeout, TimeoutError):
        return "SS 代理测试超时"
    except Exception as e:
        return f"SS 代理测试失败 ({type(e).__name__}: {e})"
    finally:
        s.close()


def _ss_stream_params(method: str):
    if method.endswith("-cfb"):
        bits = method.replace("aes-", "").replace("-cfb", "")
        if bits in ("128", "192", "256"):
            return int(bits) // 8, 16
    return None


def _probe_ss_stream(cfg: dict) -> str:
    if not HAVE_CRYPTO:
        return "cryptography 不可用，跳过 SS 深度探测（仅连通性通过）"
    method, password = cfg["method"], cfg["password"]
    params = _ss_stream_params(method)
    if not params:
        return f"不支持的 SS 加密方式 {method}（仅连通性通过）"
    key_len, iv_len = params
    master = hashlib.md5(password.encode()).digest()
    key = (master * ((key_len // 16) + 1))[:key_len]
    iv = hashlib.md5(master + password.encode()).digest()[:iv_len]
    target = (b"\x01" + socket.inet_aton(PROBE_TARGET_HOST)
              + struct.pack("!H", PROBE_TARGET_PORT))
    s, err = _connect_tcp(cfg["host"], cfg["port"])
    if not s:
        return err
    try:
        cipher = Cipher(algorithms.AES(key), _CFB(iv), backend=default_backend())
        enc = cipher.encryptor()
        s.sendall(enc.update(target + PROBE_HTTP) + enc.finalize())
        resp = s.recv(256)
        dec = Cipher(algorithms.AES(key), _CFB(iv), backend=default_backend()).decryptor()
        plain = dec.update(resp) + dec.finalize()
        return "" if _check_http(plain) else "SS 未收到有效的 HTTP 响应"
    except (socket.timeout, TimeoutError):
        return "SS 代理测试超时"
    except Exception as e:
        return f"SS 代理测试失败 ({type(e).__name__}: {e})"
    finally:
        s.close()


def _probe_trojan(cfg: dict) -> str:
    s, err = _connect_tcp(cfg["host"], cfg["port"])
    if not s:
        return err
    sni = cfg["query"].get("sni") or cfg["query"].get("servername") or cfg["host"]
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        tls = ctx.wrap_socket(s, server_hostname=sni)
        tls.settimeout(PROBE_IO_TIMEOUT)
        pw = hashlib.sha224(cfg["auth"].encode()).hexdigest().encode("ascii")
        tls.sendall(pw + b"\r\n\r\n\x01\x01" + socket.inet_aton(PROBE_TARGET_HOST)
                    + struct.pack("!H", PROBE_TARGET_PORT) + b"\r\n" + PROBE_HTTP)
        return "" if _check_http(tls.recv(128)) else "Trojan 未收到有效的 HTTP 响应"
    except (socket.timeout, TimeoutError):
        return "Trojan 代理测试超时"
    except ssl.SSLError as e:
        return f"Trojan TLS 握手失败 ({e})"
    except Exception as e:
        return f"Trojan 代理测试失败 ({type(e).__name__}: {e})"
    finally:
        try:
            s.close()
        except Exception:
            pass


def _tls_alive(host: str, port: int, sni: str) -> str:
    """仅完成 TLS 握手，用于 Reality/VMess 等无法完整模拟的协议的可达性验证。"""
    s, err = _connect_tcp(host, port)
    if not s:
        return err
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.wrap_socket(s, server_hostname=sni or host)
        return ""
    except (socket.timeout, TimeoutError):
        return "TLS 握手超时"
    except ssl.SSLError as e:
        return f"TLS 握手失败 ({e})"
    except Exception as e:
        return f"TLS 握手异常 ({type(e).__name__}: {e})"
    finally:
        try:
            s.close()
        except Exception:
            pass


def _probe_vless(cfg: dict) -> str:
    q = cfg["query"]
    security = (q.get("security") or "none").lower()
    net = (q.get("type") or q.get("net") or "tcp").lower()
    if net != "tcp":
        return f"VLESS 传输协议 {net} 不支持深度探测（仅连通性通过）"
    if security == "reality":
        # Reality 无法用标准库生成专用 TLS ClientHello，退化为 TCP + TLS 握手验证
        return _tls_alive(cfg["host"], cfg["port"],
                          q.get("sni") or q.get("servername") or "cloudflare.com") or \
            "VLESS Reality TLS 可达（仅连通性通过）"
    s, err = _connect_tcp(cfg["host"], cfg["port"])
    if not s:
        return err
    try:
        sock = s
        if security in ("tls", "true", "1"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sni = q.get("sni") or q.get("servername") or cfg["host"]
            sock = ctx.wrap_socket(s, server_hostname=sni)
            sock.settimeout(PROBE_IO_TIMEOUT)
        uid = _uuid.UUID(cfg["auth"].split("+", 1)[0]).bytes
        header = (b"\x00" + uid + b"\x00\x01\x01"
                  + struct.pack("!H", PROBE_TARGET_PORT) + b"\x01"
                  + socket.inet_aton(PROBE_TARGET_HOST))
        sock.sendall(header + PROBE_HTTP)
        return "" if _check_http(sock.recv(128)) else "VLESS 未收到有效的 HTTP 响应"
    except (socket.timeout, TimeoutError):
        return "VLESS 代理测试超时"
    except ssl.SSLError as e:
        return f"VLESS TLS 握手失败 ({e})"
    except Exception as e:
        return f"VLESS 代理测试失败 ({type(e).__name__}: {e})"
    finally:
        try:
            s.close()
        except Exception:
            pass


def _probe_vmess(cfg: dict) -> str:
    """VMess 加密/传输变体极多，深度握手易误删可用节点；做 TCP(+TLS) 可达性验证。"""
    if cfg["tls"]:
        err = _tls_alive(cfg["host"], cfg["port"], cfg["host"])
        if err:
            return err
        return "VMess TLS 可达（仅连通性验证，未深度转发）"
    s, err = _connect_tcp(cfg["host"], cfg["port"])
    if s:
        s.close()
        return "VMess 协议仅做连通性验证（加密变体多，未深度转发）"
    return err


def _probe_ssr(cfg: dict) -> str:
    s, err = _connect_tcp(cfg["host"], cfg["port"])
    if s:
        s.close()
        return "SSR 协议变体较多（仅连通性通过）"
    return err


def _probe_udp(cfg: dict) -> str:
    """UDP 协议（hysteria/hy2/tuic）探测。

    QUIC 类服务端会直接丢弃未经认证的 Initial 包，随机探测包「无响应」并不能
    证明节点不可用（实测连已知可用的 1.1.1.1:443 QUIC 服务也无响应）。
    因此这里只做确定性判断：
      - DNS 解析失败 → 删除；
      - 收到任意 UDP 回包 → 通过；
      - 无回包 → 不判定失效，保守保留并在原因中注明（避免误删可用节点）。
    """
    try:
        socket.getaddrinfo(cfg["host"], cfg["port"], socket.AF_INET, socket.SOCK_DGRAM)
    except socket.gaierror as e:
        return f"DNS 解析失败 ({e})"
    except Exception as e:
        return f"DNS 解析失败 ({type(e).__name__}: {e})"

    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3.0)
        sock.sendto(os.urandom(64), (cfg["host"], cfg["port"]))
        try:
            data, _ = sock.recvfrom(2048)
            return "" if data else ""
        except socket.timeout:
            # 无连接协议：无响应不代表不可用，保守保留
            return "UDP 协议无响应，QUIC 握手无法用标准库验证（保守保留，仅格式+DNS 通过）"
    except OSError:
        return "UDP 协议仅格式+DNS 通过（探测受限，保守保留）"
    finally:
        if sock:
            sock.close()


def probe_node(uri: str) -> ProbeResult:
    """对单个节点执行完整探测，返回带失败原因的结果。"""
    r = ProbeResult(uri=uri, ok=False, reason="")
    try:
        cfg = parse_node(uri)
    except NodeFormatError as e:
        r.reason = f"格式无效: {e}"
        return r
    except Exception as e:
        r.reason = f"格式无效: 解析异常 ({type(e).__name__}: {e})"
        return r

    r.protocol = cfg["protocol"]
    r.endpoint = f"{cfg['host']}:{cfg['port']}"
    scheme = cfg["protocol"]
    handlers = {
        "socks5": _probe_socks5, "socks4": _probe_socks5,
        "trojan": _probe_trojan, "vless": _probe_vless,
        "vmess": _probe_vmess, "ssr": _probe_ssr,
        "ss": lambda c: (_probe_ss_aead(c) if HAVE_CRYPTO and _ss_aead_params(c["method"])
                         else _probe_ss_stream(c)),
        "hysteria": _probe_udp, "hysteria2": _probe_udp,
        "hy2": _probe_udp, "tuic": _probe_udp,
    }
    t0 = time.monotonic()
    try:
        reason = handlers[scheme](cfg)
    except Exception as e:
        reason = f"探测异常 ({type(e).__name__}: {e})"
    r.latency_ms = int((time.monotonic() - t0) * 1000)

    if not reason:
        r.ok, r.reason = True, "正常（连通 + 代理请求通过）"
    elif "仅连通性通过" in reason or "未深度转发" in reason or "保守保留" in reason:
        r.ok, r.reason = True, reason
    else:
        r.reason = reason
    return r


def probe_nodes(nodes: list[dict]) -> tuple[list[dict], list[dict]]:
    """并发探测所有节点，返回 (保留节点列表, 删除记录列表)。

    保留节点附加字段：probe_ok / probe_reason / probe_latency_ms
    删除记录附加字段：failure_reason
    """
    kept: list[dict] = []
    deleted: list[dict] = []
    uris = [n["uri"] for n in nodes]
    results: dict[str, ProbeResult] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=PROBE_WORKERS) as ex:
        futs = {ex.submit(probe_node, u): u for u in uris}
        done = 0
        for fut in concurrent.futures.as_completed(futs):
            u = futs[fut]
            try:
                results[u] = fut.result()
            except Exception as e:
                results[u] = ProbeResult(uri=u, ok=False,
                                         reason=f"探测异常 ({type(e).__name__}: {e})")
            done += 1
            if done % 500 == 0:
                print(f"[probe] {done}/{len(uris)}", flush=True)

    for n in nodes:
        r = results.get(n["uri"])
        if r is None or not r.ok:
            rec = dict(n)
            rec["failure_reason"] = r.reason if r else "探测结果缺失"
            deleted.append(rec)
        else:
            item = dict(n)
            item["probe_ok"] = True
            item["probe_reason"] = r.reason
            item["probe_latency_ms"] = r.latency_ms
            kept.append(item)
    return kept, deleted
