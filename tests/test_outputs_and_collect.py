"""Offline tests for collection safety and output separation."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import collect
import core_probe
from node_model import parse_uri


UUID = "11111111-1111-4111-8111-111111111111"
VLESS_URI = f"vless://{UUID}@example.com:443?encryption=none&security=tls&sni=example.com#demo"
TARGETS = [
    {"name": "t1", "url": "https://www.gstatic.com/generate_204", "expected_status": [204]},
    {"name": "t2", "url": "https://x.com/", "expected_status": [200]},
]


class OutputAndCollectTests(unittest.TestCase):
    def test_safe_fetch_url_rejects_private_and_metadata_targets(self) -> None:
        for url in (
            "http://127.0.0.1/secret",
            "http://localhost/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/secret",
            "http://10.0.0.5/sub",
            "http://192.168.1.1/sub",
            "file:///etc/passwd",
            "http://user:pass@example.com/sub",
            "http://example.com.internal/sub",
            "https://metadata.google.internal/computeMetadata/v1/",
        ):
            with self.subTest(url=url):
                self.assertFalse(collect._is_safe_fetch_url(url))

    def test_fetch_refuses_unsafe_url_before_opening_socket(self) -> None:
        with mock.patch.object(collect, "_OPENER") as opener:
            self.assertIsNone(collect.fetch("http://127.0.0.1:9/secret"))
            opener.open.assert_not_called()

    def test_canonical_url_normalizes_query_port_and_fragment(self) -> None:
        self.assertEqual(
            collect._canonical_url("HTTPS://Example.COM:443/sub?b=2&a=1#frag"),
            "https://example.com/sub?a=1&b=2",
        )
        self.assertEqual(
            collect._canonical_url("https://example.com:8443/sub?a=1"),
            "https://example.com:8443/sub?a=1",
        )

    def test_extract_urls_dedups_canonical_subscription_links(self) -> None:
        text = "\n".join(
            [
                "https://sub.example.com/api?b=2&a=1#frag",
                "https://sub.example.com:443/api?a=1&b=2",
            ]
        )
        found = collect.extract_urls(text, "owner/repo")
        self.assertEqual(len(found), 1)
        self.assertEqual(collect._canonical_url(found[0]["url"]), "https://sub.example.com/api?a=1&b=2")

    def test_validate_subscription_collects_parse_errors(self) -> None:
        payload = VLESS_URI + "\nvless://not-a-uuid@example.com:443#bad\n"
        with mock.patch.object(collect, "fetch", return_value=payload):
            result = collect.validate_subscription({"url": "https://sub.example.com/list", "source": "owner/repo"})
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result["node_count"], 1)
        self.assertIn("fetched_at", result)
        self.assertEqual(len(result["_errors"]), 1)
        self.assertIn("UUID", result["_errors"][0]["reason"])

        with mock.patch.object(collect, "fetch", return_value="vless://not-a-uuid@example.com:443#bad"):
            self.assertIsNone(collect.validate_subscription({"url": "https://sub.example.com/list"}))

    def test_collect_without_probe_never_marks_any_node_verified(self) -> None:
        payload = VLESS_URI + "\nvless://not-a-uuid@example.com:443#bad\n"
        candidate = {"url": "https://sub.example.com/list", "source": "owner/repo"}
        with (
            mock.patch.object(collect, "_candidate_sources", return_value={candidate["url"]: candidate}),
            mock.patch.object(collect, "fetch", return_value=payload),
        ):
            data = collect.collect(do_probe=False)
        self.assertFalse(data["probe_enabled"])
        self.assertEqual(len(data["nodes"]), 1)
        self.assertEqual(len(data["parse_errors"]), 1)
        self.assertEqual(len(data["results"]), 1)
        self.assertEqual(data["results"][0]["status"], "unchecked")
        self.assertEqual(data["results"][0]["failure_stage"], "unchecked")
        self.assertIsNotNone(data["results"][0]["checked_at"])
        self.assertIsNone(data["results"][0]["last_verified_at"])

        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(collect, "OUT_DIR", temp):
                collect.write_outputs(
                    data["subscriptions"],
                    data["nodes"],
                    data["results"],
                    targets=data["targets"],
                    duplicates=data["duplicates"],
                    probe_enabled=False,
                    parse_errors=data["parse_errors"],
                )
            self.assertEqual((Path(temp) / "nodes.txt").read_text(encoding="utf-8"), "")
            report = json.loads((Path(temp) / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(report["parse_error_count"], 1)
            self.assertEqual(report["status_counts"], {"unchecked": 1})
            self.assertFalse(report["probe_enabled"])

    def test_write_outputs_separates_verified_degraded_unsupported_and_dead(self) -> None:
        def make(name: str, status: str, stage: str = "") -> tuple[object, dict[str, object]]:
            node = parse_uri(f"vless://{UUID}@example.com:443?encryption=none&security=tls#{name}")
            item: dict[str, object] = {
                "status": status,
                "failure_stage": stage,
                "protocol": node.protocol,
                "name": node.name,
                "server": node.server,
                "port": node.port,
                "uri": node.to_uri(),
                "core": "fake",
                "core_version": "fake 1.0",
                "passed_targets": 2 if status == "verified" else 0,
                "total_targets": 2,
                "success_rate": 1.0 if status == "verified" else 0.0,
                "checks": [],
                "reason": f"test {status}",
                "checked_at": "2026-12-24T00:00:00Z",
                "last_verified_at": "2026-12-24T00:00:00Z" if status == "verified" else None,
            }
            return node, item

        verified, verified_item = make("v", "verified")
        degraded, degraded_item = make("d", "degraded", "request")
        dead, dead_item = make("x", "dead", "startup")
        unsupported, unsupported_item = make("u", "unsupported", "config")
        nodes = [verified, degraded, dead, unsupported]
        results = [verified_item, degraded_item, dead_item, unsupported_item]
        parse_errors = [{"raw": "bad-line", "reason": "无效的 UUID", "source": "https://sub.example.com/list"}]
        settings = core_probe.ProbeSettings(min_targets=2, min_success_rate=0.75)
        subs = [{"url": "https://sub.example.com/list", "source": "owner/repo", "node_count": 4}]

        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(collect, "OUT_DIR", temp):
                collect.write_outputs(
                    subs,
                    nodes,  # type: ignore[arg-type]
                    results,  # type: ignore[arg-type]
                    targets=TARGETS,
                    duplicates=[{"uri": "dup"}],
                    parse_errors=parse_errors,
                    settings=settings,
                )
            out = Path(temp)
            self.assertEqual((out / "nodes.txt").read_text(encoding="utf-8"), str(verified_item["uri"]) + "\n")
            self.assertEqual((out / "degraded.txt").read_text(encoding="utf-8"), str(degraded_item["uri"]) + "\n")
            self.assertEqual((out / "unsupported.txt").read_text(encoding="utf-8"), str(unsupported_item["uri"]) + "\n")

            verified_json = json.loads((out / "verified.json").read_text(encoding="utf-8"))
            self.assertEqual(verified_json["count"], 1)
            self.assertEqual(verified_json["nodes"][0]["uri"], verified_item["uri"])

            dead_report = json.loads((out / "dead_report.json").read_text(encoding="utf-8"))
            self.assertEqual(dead_report["count"], 3)
            self.assertEqual({item["status"] for item in dead_report["nodes"]}, {"degraded", "dead", "unsupported"})
            self.assertEqual(dead_report["failure_stage_counts"], {"request": 1, "startup": 1, "config": 1})
            self.assertEqual(dead_report["parse_errors"], parse_errors)

            result_json = json.loads((out / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result_json["node_count"], 1)
            self.assertEqual(result_json["parse_error_count"], 1)
            self.assertEqual(result_json["failure_stage_counts"], {"request": 1, "startup": 1, "config": 1})
            self.assertEqual(len(result_json["nodes"]), 4)

            report_md = (out / "probe_report.md").read_text(encoding="utf-8")
            self.assertIn("失败阶段统计", report_md)
            self.assertIn("格式解析失败条目", report_md)
            self.assertIn("startup", report_md)
            self.assertIn("bad-line", report_md)

            report_json = json.loads((out / "probe_report.json").read_text(encoding="utf-8"))
            self.assertEqual(report_json["kept"], 1)
            self.assertEqual(report_json["failure_stage_counts"], {"request": 1, "startup": 1, "config": 1})
            self.assertEqual(report_json["parse_errors"], parse_errors)


if __name__ == "__main__":
    unittest.main()
