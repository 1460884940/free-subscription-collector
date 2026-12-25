"""Offline end-to-end tests for core probe using a local fake HTTP proxy."""
from __future__ import annotations

import io
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import core_probe
from core_probe import CoreStartError, ProbeSettings, UnsupportedNode
from node_model import parse_uri


UUID = "11111111-1111-4111-8111-111111111111"
VLESS_URI = f"vless://{UUID}@example.com:443?encryption=none&security=tls#probe"


class _ProxyHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        status = int(self.server.routes.get(path, 404))
        body = b"ok"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - BaseHTTPRequestHandler API
        return


class _FakeProc:
    def __init__(self) -> None:
        self.pid = 999999
        self.returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.returncode = 0

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = 0
        return 0


class ProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
        self.server.daemon_threads = True
        self.server.routes: dict[str, int] = {}
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.proxy_port = int(self.server.server_address[1])

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def _settings(self, **overrides: object) -> ProbeSettings:
        values: dict[str, object] = {
            "request_timeout": 1.5,
            "start_timeout": 2.0,
            "rounds": 2,
            "workers": 1,
            "min_targets": 2,
            "min_success_rate": 0.75,
            "allow_private": True,
            "tcp_precheck": False,
        }
        values.update(overrides)
        return ProbeSettings(**values)  # type: ignore[arg-type]

    def _targets(self, *paths: str) -> list[dict[str, object]]:
        return [
            {"name": f"t{index}", "url": f"http://127.0.0.1:9{path}", "expected_status": [200, 204]}
            for index, path in enumerate(paths, 1)
        ]

    def _run_probe(
        self,
        routes: dict[str, int],
        targets: list[dict[str, object]],
        *,
        settings: ProbeSettings | None = None,
        cores: dict[str, str] | None = None,
        start_error: Exception | None = None,
        choose_error: Exception | None = None,
    ) -> dict[str, object]:
        self.server.routes = routes
        settings = settings or self._settings()
        node = parse_uri(VLESS_URI)

        def fake_builder(value: object, port: int) -> dict[str, object]:
            return {"inbounds": [{"type": "http", "listen_port": port}], "outbounds": []}

        def fake_start(
            core_name: str,
            binary: str,
            config: dict[str, object],
            temp_dir: Path,
            probe_settings: ProbeSettings,
        ) -> tuple[_FakeProc, int, Path, io.BytesIO]:
            if start_error is not None:
                raise start_error
            log_path = temp_dir / "core.log"
            log_path.write_text("fake core started\n", encoding="utf-8")
            return _FakeProc(), self.proxy_port, log_path, io.BytesIO()

        def fake_choose(value: object, available: dict[str, str]) -> tuple[str, object]:
            if choose_error is not None:
                raise choose_error
            return "fake", fake_builder

        with (
            mock.patch.object(core_probe, "_choose_core", fake_choose),
            mock.patch.object(core_probe, "_start_core", fake_start),
            mock.patch.object(core_probe, "_core_version", lambda binary: "fake-core 1.0"),
        ):
            results = core_probe.probe_nodes(
                [node], targets=targets, settings=settings, cores=cores if cores is not None else {"fake": "fake"}
            )
        return results[0]

    def test_http_via_proxy_reports_status_and_stage(self) -> None:
        self.server.routes = {"/ok": 200, "/bad": 503}
        ok, latency_ms, error, stage = core_probe._http_via_proxy(
            self.proxy_port, {"name": "ok", "url": "http://127.0.0.1:9/ok", "expected_status": [200]}, 1.5
        )
        self.assertTrue(ok)
        self.assertIsNotNone(latency_ms)
        self.assertEqual(error, "")
        self.assertEqual(stage, "")

        ok, latency_ms, error, stage = core_probe._http_via_proxy(
            self.proxy_port, {"name": "bad", "url": "http://127.0.0.1:9/bad", "expected_status": [200]}, 1.5
        )
        self.assertFalse(ok)
        self.assertIsNotNone(latency_ms)
        self.assertIn("HTTP 503", error)
        self.assertEqual(stage, "request")

    def test_all_targets_pass_is_verified(self) -> None:
        result = self._run_probe({"/ok1": 200, "/ok2": 204}, self._targets("/ok1", "/ok2"))
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["failure_stage"], "")
        self.assertEqual(result["core"], "fake")
        self.assertEqual(result["core_version"], "fake-core 1.0")
        self.assertEqual(result["passed_targets"], 2)
        self.assertEqual(result["success_rate"], 1.0)
        self.assertIsNotNone(result["median_latency_ms"])
        self.assertIsNotNone(result["last_verified_at"])
        self.assertTrue(all(check["ok"] for check in result["checks"]))
        # Already verified after round one: do not spend a second round.
        self.assertTrue(all(check["attempts"] == 1 for check in result["checks"]))

    def test_partial_targets_pass_is_degraded(self) -> None:
        result = self._run_probe({"/ok": 200, "/bad": 503}, self._targets("/ok", "/bad"))
        self.assertEqual(result["status"], "degraded")
        self.assertEqual(result["failure_stage"], "request")
        self.assertEqual(result["passed_targets"], 1)
        self.assertEqual(result["success_rate"], 0.5)
        self.assertIsNone(result["last_verified_at"])
        # Two targets with 1/2 passing can still reach 75% overall, so round two must run.
        self.assertTrue(all(check["attempts"] == 2 for check in result["checks"]))

    def test_impossible_second_round_is_skipped(self) -> None:
        result = self._run_probe(
            {"/ok": 200, "/bad1": 503, "/bad2": 503},
            self._targets("/ok", "/bad1", "/bad2"),
        )
        self.assertEqual(result["status"], "degraded")
        self.assertEqual(result["passed_targets"], 1)
        # 1/3 now, even 4/6 after a perfect round two is below 0.75.
        self.assertTrue(all(check["attempts"] == 1 for check in result["checks"]))
        self.assertEqual(result["success_rate"], 0.3333)

    def test_tcp_precheck_failure_skips_core_start(self) -> None:
        with mock.patch.object(
            core_probe, "_tcp_precheck", return_value=(False, "ConnectionRefusedError: refused")
        ) as precheck:
            result = self._run_probe(
                {},
                self._targets("/ok"),
                settings=self._settings(tcp_precheck=True, min_targets=1),
            )
        precheck.assert_called_once()
        self.assertEqual(result["status"], "dead")
        self.assertEqual(result["failure_stage"], "connect")
        self.assertIn("TCP 预检失败", result["reason"])
        self.assertEqual(result["checks"], [])

    def test_tcp_precheck_only_applies_to_tcp_protocols(self) -> None:
        self.assertTrue(core_probe._tcp_precheck_applicable(parse_uri(VLESS_URI)))
        hy2 = parse_uri("hysteria2://secret@example.com:443?sni=example.com#hy2")
        self.assertFalse(core_probe._tcp_precheck_applicable(hy2))

    def test_all_targets_fail_is_dead_with_request_stage(self) -> None:
        result = self._run_probe({"/bad1": 503, "/bad2": 404}, self._targets("/bad1", "/bad2"))
        self.assertEqual(result["status"], "dead")
        self.assertEqual(result["failure_stage"], "request")
        self.assertEqual(result["passed_targets"], 0)
        self.assertEqual(result["core_version"], "fake-core 1.0")
        self.assertIn("所有目标均未通过", result["reason"])

    def test_startup_failure_is_dead_with_startup_stage(self) -> None:
        result = self._run_probe(
            {},
            self._targets("/ok"),
            settings=self._settings(min_targets=1),
            start_error=CoreStartError("内核提前退出（exit=1）: bad config"),
        )
        self.assertEqual(result["status"], "dead")
        self.assertEqual(result["failure_stage"], "startup")
        self.assertIn("fake 启动失败", result["reason"])
        self.assertIn("bad config", result["reason"])

    def test_config_unsupported_is_unsupported_with_config_stage(self) -> None:
        result = self._run_probe(
            {},
            self._targets("/ok"),
            choose_error=UnsupportedNode("当前内核不支持该节点"),
        )
        self.assertEqual(result["status"], "unsupported")
        self.assertEqual(result["failure_stage"], "config")
        self.assertEqual(result["core"], "")

    def test_missing_core_never_reports_verified(self) -> None:
        node = parse_uri(VLESS_URI)
        targets = core_probe.normalize_targets(self._targets("/ok"), allow_private=True)
        result = core_probe._probe_one(node, targets, self._settings(), {})
        self.assertEqual(result["status"], "unsupported")
        self.assertEqual(result["failure_stage"], "config")
        self.assertIn("未找到可用", result["reason"])


if __name__ == "__main__":
    unittest.main()
