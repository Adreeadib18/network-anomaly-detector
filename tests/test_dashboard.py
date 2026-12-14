"""Tests for the live dashboard server and 'nad watch --dashboard'. Local loopback only."""

from __future__ import annotations

import http.client
import json
import re
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from network_anomaly_detector.dashboard import Snapshot, start_dashboard
from network_anomaly_detector.report import build_live_page, build_report
from test_cli import BURST, TEST_CONFIG, run_cli
from test_report import embedded


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(port: int, method: str = "GET", path: str = "/", host: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, headers={"Host": host or f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


class ServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = Snapshot()
        self.snapshot.set({"status": {"records": 1}, "document": {"alerts": []}})
        self.server = start_dashboard(self.snapshot, build_live_page(), 0)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def test_binds_to_loopback_only(self) -> None:
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_page_and_api(self) -> None:
        status, headers, body = request(self.port)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertIn(b"connect-src 'self'", body)
        status, headers, body = request(self.port, path="/api/alerts?t=1")
        self.assertEqual((status, headers["Content-Type"]), (200, "application/json"))
        self.assertEqual(json.loads(body), {"status": {"records": 1}, "document": {"alerts": []}})

    def test_snapshot_updates_are_served(self) -> None:
        self.snapshot.set({"status": {"records": 2}, "document": {"alerts": [{"alert_id": "x"}]}})
        self.assertEqual(json.loads(request(self.port, path="/api/alerts")[2])["status"]["records"], 2)

    def test_security_headers_on_every_response(self) -> None:
        for path in ("/", "/api/alerts", "/nope"):
            with self.subTest(path):
                _, headers, _ = request(self.port, path=path)
                self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
                self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual(headers["Referrer-Policy"], "no-referrer")
                self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_refusals(self) -> None:
        cases = {
            "unknown path": (("GET", "/etc/passwd", None), 404),
            "other host (DNS rebinding)": (("GET", "/api/alerts", f"evil.example:{self.port}"), 403),
            "right host, wrong port": (("GET", "/api/alerts", "127.0.0.1:1"), 403),
            "POST": (("POST", "/api/alerts", None), 405),
            "DELETE": (("DELETE", "/", None), 405),
        }
        for name, ((method, path, host), expected) in cases.items():
            with self.subTest(name):
                status, headers, body = request(self.port, method, path, host)
                self.assertEqual(status, expected)
                self.assertNotIn(b"alerts", body)
        self.assertEqual(request(self.port, "POST", "/")[1]["Allow"], "GET, HEAD")

    def test_localhost_name_and_head_are_allowed(self) -> None:
        self.assertEqual(request(self.port, host=f"localhost:{self.port}")[0], 200)
        status, _, body = request(self.port, "HEAD", "/api/alerts")
        self.assertEqual((status, body), (200, b""))


class LivePageTests(unittest.TestCase):
    def test_live_page_has_no_data_and_may_only_fetch_its_own_origin(self) -> None:
        html = build_live_page()
        self.assertIsNone(embedded(html, "alerts-data"))
        csp = re.search(r'Content-Security-Policy" content="([^"]+)"', html).group(1)
        self.assertEqual(csp, "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; "
                              "script-src 'unsafe-inline'; img-src data:")
        self.assertEqual(set(re.findall(r"https?://[^\s\"')]+", html)), {"http://www.w3.org/2000/svg"})

    def test_static_report_still_makes_no_requests(self) -> None:
        doc = {"tool": {}, "input": {}, "config": {}, "alerts": []}
        self.assertNotIn("connect-src", build_report(doc))


class WatchDashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.log = self.dir / "conn.log"

    def test_api_follows_the_log_and_ends_equal_to_detect(self) -> None:
        data = Path(BURST).read_bytes()
        step = len(data) // 5 + 1
        chunks = [data[i:i + step] for i in range(0, len(data), step)]
        self.log.write_bytes(chunks.pop(0))
        port, seen = free_port(), []

        def fake_sleep(_seconds: float) -> None:
            seen.append(json.loads(request(port, path="/api/alerts")[2]))
            if not chunks:
                raise KeyboardInterrupt
            with self.log.open("ab") as handle:
                handle.write(chunks.pop(0))

        out_file = self.dir / "watch.json"
        with mock.patch("network_anomaly_detector.cli.time.sleep", fake_sleep):
            code, out, err = run_cli(["watch", str(self.log), "--config", TEST_CONFIG, "--dashboard",
                                      "--port", str(port), "--alerts-out", str(out_file)])
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"Dashboard: http://127.0.0.1:{port}", out)
        records = [s["status"]["records"] for s in seen]
        self.assertEqual(records, sorted(records))
        self.assertLess(records[0], records[-1])
        self.assertEqual(seen[-1]["document"], json.loads(out_file.read_text(encoding="utf-8")))
        self.assertEqual(seen[-1]["document"]["alert_count"], 3)
        self.assertIsNone(seen[-1]["status"]["read_error"])
        with self.assertRaises(OSError):  # the server stops with watch
            request(port, path="/api/alerts")

    def test_port_in_use_is_a_clean_error(self) -> None:
        self.log.write_bytes(b"")
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            code, out, err = run_cli(["watch", str(self.log), "--config", TEST_CONFIG, "--dashboard", "--port", str(port)])
        self.assertEqual((code, out), (2, ""))
        self.assertIn("cannot start the dashboard", err)
        self.assertNotIn("Traceback", err)

    def test_unreadable_log_stops_the_server_too(self) -> None:
        port = free_port()
        code, _, err = run_cli(["watch", str(self.dir / "nope.log"), "--config", TEST_CONFIG,
                                "--dashboard", "--port", str(port)])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)
        with self.assertRaises(OSError):
            request(port)

    def test_bad_port_values_are_rejected(self) -> None:
        for value in ("0", "65536", "abc", "-1"):
            with self.subTest(value):
                code, _, err = run_cli(["watch", str(self.log), "--dashboard", "--port", value])
                self.assertEqual(code, 2)
                self.assertIn("--port", err)


if __name__ == "__main__":
    unittest.main()
