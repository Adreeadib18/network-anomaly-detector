"""Tests for the nad command-line interface."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from network_anomaly_detector.cli import main

FIXTURES = Path(__file__).resolve().parent / "fixtures"
VALID = str(FIXTURES / "valid_small.jsonl")


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exc:  # argparse exits for --help, --version and usage errors
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def temp_file(self, content: bytes) -> str:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "conn.jsonl"
        path.write_bytes(content)
        return str(path)

    def test_no_arguments_prints_help(self) -> None:
        code, out, _ = run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("summary", out)

    def test_version(self) -> None:
        code, out, _ = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "nad 0.8.0")

    def test_unknown_option_is_rejected(self) -> None:
        code, _, _ = run_cli(["--not-a-real-option"])
        self.assertEqual(code, 2)

    def test_summary_text(self) -> None:
        code, out, err = run_cli(["summary", VALID])
        self.assertEqual(code, 0)
        self.assertRegex(out, r"Usable records:\s+8\b")
        self.assertIn("192.0.2.20 -> 203.0.113.5", out)
        self.assertEqual(err, "")

    def test_summary_json(self) -> None:
        code, out, _ = run_cli(["summary", VALID, "--json", "--top", "2"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["input"]["usable_records"], 8)
        self.assertEqual(len(data["top_originators_by_connections"]), 2)

    def test_top_must_be_positive(self) -> None:
        for bad in ("0", "-3", "ten"):
            with self.subTest(top=bad):
                code, _, err = run_cli(["summary", VALID, "--top", bad])
                self.assertEqual(code, 2)
                self.assertIn("--top", err)

    def test_missing_file_is_a_clean_error(self) -> None:
        code, out, err = run_cli(["summary", str(FIXTURES / "nope.jsonl")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("cannot read", err)
        self.assertNotIn("Traceback", err)

    def test_tsv_file_is_a_clean_error(self) -> None:
        code, _, err = run_cli(["summary", self.temp_file(b"#separator \\x09\n#fields\tts\n")])
        self.assertEqual(code, 2)
        self.assertIn("use_json", err)

    def test_empty_file_succeeds_with_message(self) -> None:
        code, out, _ = run_cli(["summary", self.temp_file(b"")])
        self.assertEqual(code, 0)
        self.assertIn("No usable records found.", out)

    def test_skipped_lines_produce_a_warning(self) -> None:
        code, out, err = run_cli(["summary", str(FIXTURES / "mixed_bad.jsonl")])
        self.assertEqual(code, 0)
        self.assertRegex(out, r"Skipped lines:\s+9\b")
        self.assertTrue(re.search(r"skipped 9 unusable line", err))


SCAN = str(FIXTURES / "port_scan_small.jsonl")
TEST_CONFIG = str(FIXTURES / "config_test.json")
BURST = str(FIXTURES / "burst_transfer_small.jsonl")


class DetectCliTests(unittest.TestCase):
    def tmpdir(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_help_lists_detect(self) -> None:
        _, out, _ = run_cli([])
        self.assertIn("detect", out)

    def test_detect_text(self) -> None:
        code, out, err = run_cli(["detect", SCAN, "--config", TEST_CONFIG])
        self.assertEqual(code, 0)
        self.assertIn("1 alert(s):", out)
        self.assertIn("Possible port scan", out)
        self.assertIn("Originator: 192.0.2.66 (internal)", out)
        self.assertIn("Target:     203.0.113.5 (external)", out)
        self.assertIn("not proof", out)
        self.assertEqual(err, "")

    def test_detect_json(self) -> None:
        code, out, _ = run_cli(["detect", SCAN, "--config", TEST_CONFIG, "--json"])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["alert_count"], 1)
        self.assertEqual(doc["input"]["usable_records"], 17)
        self.assertEqual(doc["config"]["rules"]["port_scan"]["distinct_ports_threshold"], 10)
        alert = doc["alerts"][0]
        self.assertEqual(alert["evidence"]["uid_count"], 12)
        self.assertEqual(len(alert["evidence"]["uids"]), 5)  # max_evidence_uids in config_test.json

    def test_json_output_is_deterministic(self) -> None:
        _, first, _ = run_cli(["detect", SCAN, "--config", TEST_CONFIG, "--json"])
        _, second, _ = run_cli(["detect", SCAN, "--config", TEST_CONFIG, "--json"])
        self.assertEqual(first, second)

    def test_alerts_out_writes_file(self) -> None:
        target = self.tmpdir() / "alerts.json"
        code, out, _ = run_cli(["detect", SCAN, "--config", TEST_CONFIG, "--alerts-out", str(target)])
        self.assertEqual(code, 0)
        self.assertIn("JSON alerts written to", out)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["alert_count"], 1)

    def test_no_alerts_message(self) -> None:
        code, out, _ = run_cli(["detect", VALID, "--config", TEST_CONFIG])
        self.assertEqual(code, 0)
        self.assertIn("No alerts.", out)

    def test_empty_log_no_alerts(self) -> None:
        empty = self.tmpdir() / "empty.jsonl"
        empty.write_bytes(b"")
        code, out, _ = run_cli(["detect", str(empty), "--config", TEST_CONFIG, "--json"])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["alert_count"], 0)
        self.assertIsNone(doc["input"]["first_ts_utc"])

    def test_bad_config_is_a_clean_error(self) -> None:
        bad = self.tmpdir() / "bad.json"
        bad.write_text('{"schema_version": 1, "rules": {"port_scan": {"window_seconds": 60}}}', encoding="utf-8")
        code, out, err = run_cli(["detect", SCAN, "--config", str(bad)])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("nad: error: config:", err)
        self.assertIn("distinct_ports_threshold", err)
        self.assertNotIn("Traceback", err)

    def test_missing_config_is_a_clean_error(self) -> None:
        code, _, err = run_cli(["detect", SCAN, "--config", str(self.tmpdir() / "none.json")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read config", err)

    def test_missing_log_is_a_clean_error(self) -> None:
        code, _, err = run_cli(["detect", str(FIXTURES / "nope.jsonl"), "--config", TEST_CONFIG])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_unwritable_alerts_out_is_a_clean_error(self) -> None:
        target = self.tmpdir() / "no-such-dir" / "alerts.json"
        code, _, err = run_cli(["detect", SCAN, "--config", TEST_CONFIG, "--alerts-out", str(target)])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)

    def test_burst_and_transfer_text(self) -> None:
        code, out, err = run_cli(["detect", BURST, "--config", TEST_CONFIG])
        self.assertEqual(code, 0)
        self.assertIn("3 alert(s): connection_burst=1, outbound_transfer=2", out)
        self.assertIn("Connection burst", out)
        self.assertIn("Large outbound transfer", out)
        self.assertIn("Internal host: 192.0.2.40", out)
        self.assertIn("WARNING:", out)
        self.assertIn("missed_bytes", out)
        self.assertEqual(err, "")

    def test_burst_and_transfer_json(self) -> None:
        code, out, _ = run_cli(["detect", BURST, "--config", TEST_CONFIG, "--json"])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["alert_count"], 3)
        self.assertEqual(doc["config"]["rules"]["outbound_transfer"]["bytes_threshold"], 1_000_000)
        self.assertEqual(doc["config"]["rules"]["connection_burst"]["connections_threshold"], 20)
        self.assertEqual([a["rule"] for a in doc["alerts"]],
                         ["connection_burst", "outbound_transfer", "outbound_transfer"])

    def test_skipped_lines_warning(self) -> None:
        code, _, err = run_cli(["detect", str(FIXTURES / "mixed_bad.jsonl"), "--config", TEST_CONFIG])
        self.assertEqual(code, 0)
        self.assertIn("skipped 9 unusable line", err)


if __name__ == "__main__":
    unittest.main()
