"""Tests for nad report (offline HTML dashboard). Synthetic data only."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from network_anomaly_detector.cli import main
from network_anomaly_detector.report import ReportError, build_report

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SCAN = str(FIXTURES / "port_scan_small.jsonl")
TEST_CONFIG = str(FIXTURES / "config_test.json")
GT = (
    "phase\tsource\tstart_epoch\tend_epoch\tdetail\ttarget\tcategory\n"
    "scan\t192.0.2.66\t1700000000\t1700000030\tsynthetic scan\t203.0.113.5\tpositive\n"
)


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def embedded(html: str, element_id: str):
    m = re.search(rf'<script type="application/json" id="{element_id}">(.*?)</script>', html, re.S)
    return json.loads(m.group(1))


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.alerts = str(self.dir / "alerts.json")
        code, _, _ = run_cli(["detect", SCAN, "--config", TEST_CONFIG, "--alerts-out", self.alerts])
        self.assertEqual(code, 0)
        self.doc = json.loads(Path(self.alerts).read_text(encoding="utf-8"))
        self.assertGreater(len(self.doc["alerts"]), 0)

    def write(self, name: str, content: str) -> str:
        path = self.dir / name
        path.write_text(content, encoding="utf-8")
        return str(path)

    def evaluation_file(self) -> str:
        out = str(self.dir / "evaluation.json")
        code, _, _ = run_cli(["evaluate", self.alerts, self.write("gt.tsv", GT), "--out", out])
        self.assertEqual(code, 0)
        return out

    def test_report_embeds_alerts_and_evaluation(self) -> None:
        ev_path, html_path = self.evaluation_file(), self.dir / "report.html"
        code, out, err = run_cli(["report", self.alerts, "--evaluation", ev_path, "--out", str(html_path)])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("with evaluation", out)
        self.assertIn("keep it out of public repositories", out)
        html = html_path.read_text(encoding="utf-8")
        self.assertEqual(embedded(html, "alerts-data"), self.doc)
        self.assertEqual(embedded(html, "eval-data"), json.loads(Path(ev_path).read_text(encoding="utf-8")))
        self.assertNotIn("__ALERTS__", html)

    def test_report_without_evaluation(self) -> None:
        html_path = self.dir / "report.html"
        code, out, _ = run_cli(["report", self.alerts, "--out", str(html_path)])
        self.assertEqual(code, 0)
        self.assertNotIn("with evaluation", out)
        self.assertIsNone(embedded(html_path.read_text(encoding="utf-8"), "eval-data"))

    def test_page_is_offline(self) -> None:
        html = build_report(self.doc)
        self.assertIn("default-src 'none'", html)
        urls = set(re.findall(r"https?://[^\s\"')]+", html))
        self.assertEqual(urls, {"http://www.w3.org/2000/svg"})  # an XML namespace name, never fetched

    def test_output_is_deterministic(self) -> None:
        self.assertEqual(build_report(self.doc), build_report(self.doc))

    def test_log_data_cannot_break_out_of_the_json_block(self) -> None:
        hostile = "</script><script>alert(1)</script><!-- & __EVALUATION__"
        self.doc["alerts"][0]["summary"] = hostile
        html = build_report(self.doc)
        self.assertNotIn("<script>alert(1)", html)
        self.assertEqual(html.count("</script>"), build_report({**self.doc, "alerts": []}).count("</script>"))
        self.assertEqual(embedded(html, "alerts-data")["alerts"][0]["summary"], hostile)
        self.assertIsNone(embedded(html, "eval-data"))

    def test_empty_alert_list_is_fine(self) -> None:
        self.doc["alerts"], self.doc["input"]["first_ts_utc"], self.doc["input"]["last_ts_utc"] = [], None, None
        html_path = self.dir / "report.html"
        code, out, _ = run_cli(["report", self.write("empty.json", json.dumps(self.doc)), "--out", str(html_path)])
        self.assertEqual(code, 0)
        self.assertIn("(0 alert(s)", out)

    def test_nan_is_rejected(self) -> None:
        self.doc["alerts"][0]["duration_seconds"] = float("nan")
        with self.assertRaises(ReportError):
            build_report(self.doc)

    def test_mismatched_evaluation_warns(self) -> None:
        ev = json.loads(Path(self.evaluation_file()).read_text(encoding="utf-8"))
        ev["phases"][0]["alerts"] = [{"alert_id": "port_scan-000000000000", "rule": "port_scan"}]
        code, _, err = run_cli(["report", self.alerts, "--evaluation", self.write("ev2.json", json.dumps(ev)),
                                "--out", str(self.dir / "r.html")])
        self.assertEqual(code, 0)
        self.assertIn("port_scan-000000000000", err)
        self.assertIn("same run", err)

    def test_bad_inputs_are_clean_errors(self) -> None:
        no_summary = json.loads(json.dumps(self.doc))
        del no_summary["alerts"][0]["summary"]
        cases = {
            "missing alerts file": ([str(self.dir / "nope.json")], "cannot read"),
            "not json": ([self.write("a.json", "{nope")], "not valid JSON"),
            "not an alert doc": ([self.write("b.json", "[]")], "not an nad alert document"),
            "no tool/input/config": ([self.write("c.json", '{"alerts": []}')], "missing tool, input, config"),
            "alert missing field": ([self.write("d.json", json.dumps(no_summary))], "alert 1: missing summary"),
            "evaluation not json": ([self.alerts, "--evaluation", self.write("e.json", "x")], "not valid JSON"),
            "evaluation wrong shape": ([self.alerts, "--evaluation", self.write("f.json", '{"phases": []}')], "missing"),
            "evaluation bad phase": ([self.alerts, "--evaluation", self.write("g.json", json.dumps(
                {"tolerance_seconds": 1, "note": "", "totals": {"should_alert": {}, "should_be_quiet": {}},
                 "phases": [{"alerts": []}]}))], "phase 1: missing phase"),
        }
        for name, (args, message) in cases.items():
            with self.subTest(name):
                code, out, err = run_cli(["report", *args, "--out", str(self.dir / "r.html")])
                self.assertEqual(code, 2)
                self.assertIn(message, err)
                self.assertNotIn("Traceback", err)
                self.assertEqual(out, "")

    def test_unwritable_output_is_a_clean_error(self) -> None:
        code, _, err = run_cli(["report", self.alerts, "--out", str(self.dir / "no-such-dir" / "r.html")])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)

    def test_out_is_required(self) -> None:
        code, _, err = run_cli(["report", self.alerts])
        self.assertEqual(code, 2)
        self.assertIn("--out", err)


if __name__ == "__main__":
    unittest.main()
