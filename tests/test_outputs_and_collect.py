"""Offline tests for collection safety and clean output separation."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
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


def _call_write_outputs(data: dict, temp: str, **kwargs) -> tuple[Path, Path]:
    with (
        mock.patch.object(collect, "DATA_DIR", str(Path(temp) / "data")),
        mock.patch.object(collect, "LOG_DIR", str(Path(temp) / "logs")),
        mock.patch.object(collect, "HISTORY_DIR", str(Path(temp) / "history")),
    ):
        collect.write_outputs(
            data["subscriptions"],
            data["nodes"],
            data["results"],
            targets=data["targets"],
            duplicates=data["duplicates"],
            probe_enabled=data["probe_enabled"],
            parse_errors=data.get("parse_errors", []),
            **kwargs,
        )
    return Path(temp) / "data", Path(temp) / "logs"


class OutputAndCollectTests(unittest.TestCase):
    def setUp(self) -> None:
        collect.clear_fetch_cache()

    def tearDown(self) -> None:
        collect.clear_fetch_cache()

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

    def test_github_fetch_falls_back_to_mirror_after_direct_failure(self) -> None:
        url = "https://raw.githubusercontent.com/owner/repo/main/nodes.txt"
        mirror = "https://mirror.example/" + url
        calls: list[str] = []

        def fake_read(candidate: str, timeout: float, headers: dict[str, str]) -> tuple[str | None, bool]:
            calls.append(candidate)
            if candidate == url:
                return None, True
            return "mirror-payload", True

        with (
            mock.patch.dict(os.environ, {"GITHUB_MIRRORS": "https://mirror.example/{url}"}),
            mock.patch.object(collect, "_is_safe_fetch_url", return_value=True),
            mock.patch.object(collect, "_read_url", side_effect=fake_read),
            mock.patch.object(collect, "_notify_mirror_once"),
        ):
            self.assertEqual(collect.fetch(url), "mirror-payload")
        # Direct and mirror are raced concurrently; scheduling order is not fixed.
        self.assertEqual(set(calls), {url, mirror})

    def test_github_fetch_does_not_mirror_definitive_404(self) -> None:
        url = "https://raw.githubusercontent.com/owner/repo/main/missing.txt"
        calls: list[str] = []

        def fake_read(candidate: str, timeout: float, headers: dict[str, str]) -> tuple[str | None, bool]:
            calls.append(candidate)
            if candidate == url:
                return None, False
            # A slow mirror must not turn an authoritative origin 404 into data.
            time.sleep(0.2)
            return "mirror-payload", True

        with (
            mock.patch.dict(os.environ, {"GITHUB_MIRRORS": "https://mirror.example/{url}"}),
            mock.patch.object(collect, "_is_safe_fetch_url", return_value=True),
            mock.patch.object(collect, "_read_url", side_effect=fake_read),
            mock.patch.object(collect, "_notify_mirror_once"),
        ):
            self.assertIsNone(collect.fetch(url))
        self.assertIn(url, calls)

    def test_github_fetch_remembers_direct_failure_for_later_urls(self) -> None:
        first = "https://raw.githubusercontent.com/owner/repo/main/a.txt"
        second = "https://raw.githubusercontent.com/owner/repo/main/b.txt"
        first_mirror = "https://mirror.example/" + first
        second_mirror = "https://mirror.example/" + second
        calls: list[str] = []

        def fake_read(candidate: str, timeout: float, headers: dict[str, str]) -> tuple[str | None, bool]:
            calls.append(candidate)
            if candidate == first:
                return None, True
            return "payload:" + candidate, True

        env = {
            "GITHUB_MIRRORS": "https://mirror.example/{url}",
            "GITHUB_DIRECT_COOLDOWN": "60",
        }
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(collect, "_is_safe_fetch_url", return_value=True),
            mock.patch.object(collect, "_read_url", side_effect=fake_read),
            mock.patch.object(collect, "_notify_mirror_once"),
        ):
            self.assertEqual(collect.fetch(first), "payload:" + first_mirror)
            self.assertEqual(collect.fetch(second), "payload:" + second_mirror)
        # The mirror won the first race, so the breaker sent the second URL
        # straight to the mirror without another hanging direct attempt.
        self.assertEqual(calls.count(first), 1)
        self.assertEqual(calls.count(first_mirror), 1)
        self.assertEqual(calls.count(second_mirror), 1)
        self.assertNotIn(second, calls)

    def test_github_fetch_returns_fast_mirror_while_direct_stalls(self) -> None:
        url = "https://raw.githubusercontent.com/owner/repo/main/slow.txt"

        def fake_read(candidate: str, timeout: float, headers: dict[str, str]) -> tuple[str | None, bool]:
            if candidate == url:
                time.sleep(1.0)
                return "direct-late", True
            return "mirror-payload", True

        with (
            mock.patch.dict(os.environ, {"GITHUB_MIRRORS": "https://mirror.example/{url}"}),
            mock.patch.object(collect, "_is_safe_fetch_url", return_value=True),
            mock.patch.object(collect, "_read_url", side_effect=fake_read),
            mock.patch.object(collect, "_notify_mirror_once"),
        ):
            started = time.monotonic()
            self.assertEqual(collect.fetch(url), "mirror-payload")
            self.assertLess(time.monotonic() - started, 0.5)

    def test_github_fetch_respects_total_race_deadline(self) -> None:
        url = "https://raw.githubusercontent.com/owner/repo/main/hang.txt"

        def fake_read(candidate: str, timeout: float, headers: dict[str, str]) -> tuple[str | None, bool]:
            time.sleep(1.0)
            return "too-late", True

        env = {
            "GITHUB_MIRRORS": "https://mirror.example/{url}",
            "GITHUB_RACE_TIMEOUT": "0.15",
        }
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(collect, "_is_safe_fetch_url", return_value=True),
            mock.patch.object(collect, "_read_url", side_effect=fake_read),
            mock.patch.object(collect, "_notify_mirror_once"),
        ):
            started = time.monotonic()
            self.assertIsNone(collect.fetch(url))
            self.assertLess(time.monotonic() - started, 0.7)

    def test_jsdelivr_template_builds_raw_mirror_url(self) -> None:
        url = "https://raw.githubusercontent.com/owner/repo/main/dir/list.txt"
        with mock.patch.dict(
            os.environ, {"GITHUB_MIRRORS": "https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}"}
        ):
            candidates = collect._candidate_urls(url)
        self.assertEqual(candidates[0], url)
        self.assertIn("https://cdn.jsdelivr.net/gh/owner/repo@main/dir/list.txt", candidates)

    def test_api_json_falls_back_to_mirror(self) -> None:
        url = "https://api.github.com/repos/owner/repo/contents?ref=main"
        mirror = "https://gh-proxy.example/" + url
        calls: list[str] = []

        def fake_read(candidate: str, timeout: float, headers: dict[str, str]) -> tuple[str | None, bool]:
            calls.append(candidate)
            if candidate == url:
                return None, True
            return '{"ok": true}', True

        with (
            mock.patch.dict(os.environ, {"GITHUB_MIRRORS": "https://gh-proxy.example/{url}"}),
            mock.patch.object(collect, "_is_safe_fetch_url", return_value=True),
            mock.patch.object(collect, "_read_url", side_effect=fake_read),
            mock.patch.object(collect, "_notify_mirror_once"),
        ):
            self.assertEqual(collect.api_json(url), {"ok": True})
        self.assertEqual(set(calls), {url, mirror})

    def test_discover_repo_keeps_only_existing_extra_files(self) -> None:
        readme = "https://sub.example.com/list\n"

        def fake_fetch(url: str, timeout: float | None = None) -> str | None:
            if url.endswith("/sub"):
                return VLESS_URI
            return None

        with (
            mock.patch.object(collect, "find_readme", return_value=("main", readme)),
            mock.patch.object(collect, "fetch", side_effect=fake_fetch),
        ):
            items = collect._discover_repo("owner/repo")
        urls = [item["url"] for item in items]
        self.assertIn("https://sub.example.com/list", urls)
        self.assertIn("https://raw.githubusercontent.com/owner/repo/main/sub", urls)
        self.assertNotIn("https://raw.githubusercontent.com/owner/repo/main/all.yaml", urls)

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
            data_dir, log_dir = _call_write_outputs(data, temp)
            self.assertEqual((data_dir / "subscriptions.txt").read_text(encoding="utf-8"), candidate["url"] + "\n")
            self.assertEqual((data_dir / "discovered_nodes.txt").read_text(encoding="utf-8"), data["nodes"][0].to_uri() + "\n")
            self.assertEqual((data_dir / "verified_nodes.txt").read_text(encoding="utf-8"), "")
            summary = json.loads((data_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["parse_error_count"], 1)
            self.assertEqual(summary["status_counts"], {"unchecked": 1})
            self.assertFalse(summary["probe_enabled"])
            log_summary = json.loads((log_dir / "probe_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(log_summary["verified_node_count"], 0)

    def test_write_outputs_separates_three_lists_and_keeps_logs_compact(self) -> None:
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
        data = {
            "subscriptions": [{"url": "https://sub.example.com/list", "source": "owner/repo", "node_count": 4}],
            "nodes": nodes,
            "results": results,
            "targets": TARGETS,
            "duplicates": [{"uri": "dup"}],
            "probe_enabled": True,
            "parse_errors": parse_errors,
        }

        with tempfile.TemporaryDirectory() as temp:
            data_dir, log_dir = _call_write_outputs(data, temp, settings=settings)
            self.assertEqual(
                (data_dir / "subscriptions.txt").read_text(encoding="utf-8"),
                "https://sub.example.com/list\n",
            )
            self.assertEqual(
                (data_dir / "discovered_nodes.txt").read_text(encoding="utf-8"),
                "\n".join(str(item["uri"]) for item in results) + "\n",
            )
            self.assertEqual(
                (data_dir / "verified_nodes.txt").read_text(encoding="utf-8"),
                str(verified_item["uri"]) + "\n",
            )
            self.assertEqual(
                (data_dir / "verified_nodes_v2rayng.txt").read_text(encoding="utf-8"),
                str(verified_item["uri"]) + "\n",
            )
            self.assertIn("verified_nodes.md", {p.name for p in data_dir.iterdir()})
            self.assertEqual(
                {p.name for p in data_dir.iterdir()},
                {
                    "subscriptions.txt",
                    "discovered_nodes.txt",
                    "verified_nodes.txt",
                    "verified_nodes_v2rayng.txt",
                    "verified_nodes.md",
                    "summary.json",
                },
            )
            summary = json.loads((data_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["subscription_count"], 1)
            self.assertEqual(summary["discovered_node_count"], 4)
            self.assertEqual(summary["verified_node_count"], 1)
            self.assertEqual(summary["status_counts"]["verified"], 1)
            self.assertEqual(summary["failure_stage_counts"], {"request": 1, "startup": 1, "config": 1})

            self.assertEqual(
                {p.name for p in log_dir.iterdir()},
                {"probe_summary.md", "probe_summary.json"},
            )
            log_json = json.loads((log_dir / "probe_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(log_json["kept"] if "kept" in log_json else log_json["verified_node_count"], 1)
            self.assertEqual(log_json["failure_stage_counts"], {"request": 1, "startup": 1, "config": 1})
            self.assertEqual(log_json["parse_errors_sample"], parse_errors)
            self.assertNotIn("results", log_json)

            report_md = (log_dir / "probe_summary.md").read_text(encoding="utf-8")
            self.assertIn("失败阶段统计", report_md)
            self.assertIn("格式解析失败样例", report_md)
            self.assertIn("startup", report_md)
            self.assertIn("bad-line", report_md)
            self.assertNotIn(str(dead_item["uri"]), report_md)

            archive_date = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")
            archive_dir = Path(temp) / "history" / archive_date
            self.assertTrue(archive_dir.is_dir())
            expected_files = {
                "subscriptions.txt",
                "discovered_nodes.txt",
                "verified_nodes.txt",
                "verified_nodes_v2rayng.txt",
                "verified_nodes.md",
                "summary.json",
            }
            self.assertEqual({p.name for p in archive_dir.iterdir()}, expected_files)
            for name in expected_files:
                self.assertEqual(
                    (archive_dir / name).read_bytes(),
                    (data_dir / name).read_bytes(),
                    f"archive mismatch: {name}",
                )

    def test_v2rayng_output_is_filtered_subset_and_full_output_is_unchanged(self) -> None:
        sample_uris = [
            VLESS_URI,
            "trojan://secret@example.org:443?sni=example.org#t",
            "hysteria2://secret@example.com:443?sni=example.com#hy2",
            "socks5://user:pass@example.com:1080#s",
            "https://user:pass@example.com:443?sni=example.com#h",
            "hysteria://example.com:443?auth=secret&upmbps=10&downmbps=10#hy",
            "anytls://secret@example.com:443?sni=example.com#a",
        ]
        nodes = [parse_uri(uri) for uri in sample_uris]
        results = [
            {
                "status": "verified",
                "failure_stage": "",
                "protocol": node.protocol,
                "name": node.name,
                "server": node.server,
                "port": node.port,
                "uri": node.to_uri(),
                "core": "fake",
                "passed_targets": 2,
                "total_targets": 2,
                "success_rate": 1.0,
                "checks": [],
                "reason": "",
            }
            for node in nodes
        ]
        data = {
            "subscriptions": [{"url": "https://sub.example.com/list", "source": "owner/repo", "node_count": len(nodes)}],
            "nodes": nodes,
            "results": results,
            "targets": TARGETS,
            "duplicates": [],
            "probe_enabled": True,
            "parse_errors": [],
        }
        full_uris = [node.to_uri() for node in nodes]
        expected_filtered = [
            uri
            for uri, node in zip(full_uris, nodes)
            if node.protocol in {"vless", "trojan", "hysteria2", "socks5"}
        ]
        self.assertEqual(len(expected_filtered), 4)

        with tempfile.TemporaryDirectory() as temp:
            data_dir, _ = _call_write_outputs(data, temp)
            self.assertEqual((data_dir / "verified_nodes.txt").read_text(encoding="utf-8"), "\n".join(full_uris) + "\n")
            self.assertEqual(
                (data_dir / "verified_nodes_v2rayng.txt").read_text(encoding="utf-8"),
                "\n".join(expected_filtered) + "\n",
            )
            filtered = set((data_dir / "verified_nodes_v2rayng.txt").read_text(encoding="utf-8").splitlines())
            self.assertFalse(any(uri.startswith(("https://", "hysteria://", "anytls://")) for uri in filtered))
            archive_date = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")
            archive_dir = Path(temp) / "history" / archive_date
            self.assertEqual(
                (archive_dir / "verified_nodes_v2rayng.txt").read_bytes(),
                (data_dir / "verified_nodes_v2rayng.txt").read_bytes(),
            )

    def test_history_archive_keeps_latest_run_for_same_day(self) -> None:
        def payload(url: str) -> dict:
            return {
                "subscriptions": [{"url": url, "source": "owner/repo", "node_count": 0}],
                "nodes": [],
                "results": [],
                "targets": TARGETS,
                "duplicates": [],
                "probe_enabled": False,
                "parse_errors": [],
            }

        with tempfile.TemporaryDirectory() as temp:
            _call_write_outputs(payload("https://first.example/sub"), temp)
            _call_write_outputs(payload("https://second.example/sub"), temp)
            archive_date = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")
            archive_dir = Path(temp) / "history" / archive_date
            self.assertEqual(
                (archive_dir / "subscriptions.txt").read_text(encoding="utf-8"),
                "https://second.example/sub\n",
            )
            self.assertEqual(
                (Path(temp) / "data" / "subscriptions.txt").read_text(encoding="utf-8"),
                "https://second.example/sub\n",
            )


if __name__ == "__main__":
    unittest.main()
