"""Offline regression tests for node parsing, normalization and identity."""
from __future__ import annotations

import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core_probe import UnsupportedNode, build_singbox_outbound
from node_model import NodeConfig, NodeFormatError, dedup_nodes, from_proxy_dict, parse_uri
from parsing import extract_nodes


UUID = "11111111-1111-4111-8111-111111111111"
VLESS_URI = (
    f"vless://{UUID}@example.com:443?encryption=none&security=tls&sni=example.com"
    "&type=ws&host=cdn.example.com&path=%2Fws#demo"
)


def vmess_uri(cipher: str = "auto", tls: str = "tls") -> str:
    payload = {
        "v": "2",
        "ps": "vm",
        "add": "example.com",
        "port": "443",
        "id": UUID,
        "aid": "0",
        "scy": cipher,
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/vm",
        "tls": tls,
        "sni": "example.com",
    }
    encoded = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
    return "vmess://" + encoded


class ParsingAndModelTests(unittest.TestCase):
    def test_vless_uri_round_trip_fields(self) -> None:
        node = parse_uri(VLESS_URI)
        self.assertEqual(node.protocol, "vless")
        self.assertEqual(node.uuid, UUID)
        self.assertEqual(node.server, "example.com")
        self.assertEqual(node.port, 443)
        self.assertEqual(node.security, "tls")
        self.assertEqual(node.network, "ws")
        self.assertEqual(node.host, "cdn.example.com")
        self.assertEqual(node.path, "/ws")

    def test_invalid_uuid_is_rejected(self) -> None:
        with self.assertRaises(NodeFormatError):
            parse_uri("vless://not-a-uuid@example.com:443?security=tls#bad")

    def test_hysteria2_keeps_full_userinfo_as_password(self) -> None:
        node = parse_uri("hysteria2://user:pass@example.com:8443?sni=example.com#hy2")
        self.assertEqual(node.protocol, "hysteria2")
        self.assertEqual(node.password, "user:pass")
        self.assertEqual(node.security, "tls")

    def test_plain_and_base64_uri_lists(self) -> None:
        plain = "\n".join([VLESS_URI, "trojan://secret@example.org:443?sni=example.org#t"])
        nodes = extract_nodes(plain)
        self.assertEqual({node.protocol for node in nodes}, {"vless", "trojan"})
        encoded = base64.b64encode(plain.encode()).decode()
        self.assertEqual(len(extract_nodes(encoded)), 2)

    def test_singbox_vmess_security_is_cipher_not_tls(self) -> None:
        payload = {
            "outbounds": [
                {
                    "type": "vmess",
                    "tag": "vm",
                    "server": "example.com",
                    "server_port": 443,
                    "uuid": UUID,
                    "security": "auto",
                    "alter_id": 0,
                    "transport": {
                        "type": "ws",
                        "path": "/vm",
                        "headers": {"Host": ["cdn.example.com"]},
                    },
                    "tls": {"enabled": True, "server_name": "example.com"},
                }
            ]
        }
        nodes = extract_nodes(json.dumps(payload))
        self.assertEqual(len(nodes), 1)
        node = nodes[0]
        self.assertEqual(node.protocol, "vmess")
        self.assertEqual(node.security, "tls")
        self.assertEqual(node.cipher, "auto")
        self.assertEqual(node.network, "ws")
        self.assertEqual(node.host, "cdn.example.com")
        self.assertEqual(node.path, "/vm")
        outbound = build_singbox_outbound(node)
        self.assertEqual(outbound["security"], "auto")
        self.assertEqual(outbound["tls"]["server_name"], "example.com")

    def test_singbox_vmess_without_tls_stays_plain(self) -> None:
        node = from_proxy_dict(
            {
                "type": "vmess",
                "tag": "vm",
                "server": "example.com",
                "server_port": 443,
                "uuid": UUID,
                "security": "aes-128-gcm",
            }
        )
        self.assertEqual(node.security, "none")
        self.assertEqual(node.cipher, "aes-128-gcm")
        self.assertNotIn("tls", build_singbox_outbound(node))

    def test_dedup_across_uri_and_singbox_json(self) -> None:
        payload = {
            "outbounds": [
                {
                    "type": "vmess",
                    "tag": "different-name",
                    "server": "example.com",
                    "server_port": 443,
                    "uuid": UUID,
                    "security": "auto",
                    "alter_id": 0,
                    "transport": {"type": "ws", "path": "/vm", "headers": {"Host": "cdn.example.com"}},
                    "tls": {"enabled": True, "server_name": "example.com"},
                }
            ]
        }
        nodes = extract_nodes(vmess_uri() + "\n" + json.dumps(payload))
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].protocol, "vmess")
        self.assertEqual(nodes[0].name, "vm")

        a = parse_uri(vmess_uri())
        b = from_proxy_dict(payload["outbounds"][0])
        unique, duplicates = dedup_nodes([a, b])
        self.assertEqual(len(unique), 1)
        self.assertEqual(len(duplicates), 1)

    def test_clash_yaml_and_uri_share_identity(self) -> None:
        yaml_text = f"""proxies:
  - name: "clash-vless"
    type: vless
    server: example.com
    port: 443
    uuid: {UUID}
    network: ws
    tls: true
    servername: example.com
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
"""
        nodes = extract_nodes(yaml_text + "\n" + VLESS_URI)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].protocol, "vless")
        self.assertEqual(nodes[0].name, "clash-vless")
        self.assertEqual(nodes[0].security, "tls")
        self.assertEqual(nodes[0].host, "cdn.example.com")

    def test_parse_errors_are_reported_without_losing_valid_nodes(self) -> None:
        errors: list[dict[str, str]] = []
        nodes = extract_nodes(
            VLESS_URI + "\nvless://not-a-uuid@example.com:443?security=tls#bad\n",
            errors=errors,
        )
        self.assertEqual(len(nodes), 1)
        self.assertEqual(len(errors), 1)
        self.assertIn("UUID", errors[0]["reason"])

    def test_json_invalid_proxy_object_is_reported(self) -> None:
        payload = {
            "proxies": [
                {
                    "name": "bad-port",
                    "type": "vless",
                    "server": "example.com",
                    "port": 70000,
                    "uuid": UUID,
                }
            ]
        }
        errors: list[dict[str, str]] = []
        self.assertEqual(extract_nodes(json.dumps(payload), errors=errors), [])
        self.assertEqual(len(errors), 1)
        self.assertIn("端口", errors[0]["reason"])

    def test_unsupported_socks4_is_not_claimed_as_supported(self) -> None:
        node = parse_uri("socks4://example.com:1080#s4")
        with self.assertRaises(UnsupportedNode):
            build_singbox_outbound(node)


if __name__ == "__main__":
    unittest.main()
