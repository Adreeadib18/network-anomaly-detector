"""Tests for nad evaluate (alerts vs lab ground truth). Synthetic data only."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from network_anomaly_detector.cli import main
from network_anomaly_detector.evaluation import (
    EvaluationError,
    evaluate,
    load_alerts,
    load_ground_truth,
)

T0 = 1_800_000_000  # synthetic epoch
WS, SCANNER, POLLER, LAPTOP, BACKUP, FILESERVER, TARGET = (
    "10.0.0.10", "10.0.0.20", "10.0.0.40", "10.0.0.30", "10.0.0.31", "10.0.0.50", "198.51.100.100",
)
HEADER7 = "phase\tsource\tstart_epoch\tend_epoch\tdetail\ttarget\tcategory"
HEADER5 = "phase\tsource\tstart_epoch\tend_epoch\tdetail"


def gt7(*rows: tuple) -> str:
    """rows: (phase, source, start, end, target, category)"""
    lines = [HEADER7]
    for phase, source, start, end, target, category in rows:
        lines.append(f"{phase}\t{source}\t{start}\t{end}\tdetail of {phase}\t{target}\t{category}")
    return "\n".join(lines) + "\n"


def alert(alert_id: str, rule: str, host: str, first: float, last: float | None = None) -> dict:
    key = "internal_host" if rule == "outbound_transfer" else "originator"
    return {
        "alert_id": alert_id, "rule": rule, "first_seen": first,
        "last_seen": first if last is None else last, "hosts": {key: host},
    }


def doc(*alerts: dict) -> dict:
    return {"alerts": list(alerts), "config": {"rules": {"port_scan": {"enabled": True, "distinct_ports_threshold": 100}}}}


class Files:
    def __init__(self, case: unittest.TestCase) -> None:
        tmp = tempfile.TemporaryDirectory()
        case.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, name: str, content: str | bytes) -> str:
        path = self.dir / name
        if isinstance(content, str):
            content = content.encode("utf-8")
        path.write_bytes(content)
        return str(path)


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def outcomes(ev: dict) -> dict[str, str]:
    return {f"{r['phase']}@{r['line']}": r["outcome"] for r in ev["phases"]}


class GroundTruthLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = Files(self)

    def test_seven_column_format(self) -> None:
        path = self.files.write("gt.tsv", gt7(("burst", WS, T0, T0 + 3, TARGET, "positive")))
        truth = load_ground_truth(path)
        self.assertEqual(truth.columns, 7)
        p = truth.phases[0]
        self.assertEqual((p.name, p.source, p.target, p.category), ("burst", WS, TARGET, "positive"))
        self.assertTrue(p.category_from_file)
        self.assertEqual(p.hosts, {WS, TARGET})

    def test_five_column_format_uses_default_categories(self) -> None:
        text = HEADER5 + f"\nnormal\t{WS}\t{T0}\t{T0+15}\tx\nscan\t{SCANNER}\t{T0+100}\t{T0+100}\tx\nmystery\t{WS}\t{T0+200}\t{T0+201}\tx\n"
        truth = load_ground_truth(self.files.write("gt.tsv", text))
        self.assertEqual([p.category for p in truth.phases], ["benign", "positive", "unlabelled"])
        self.assertFalse(truth.phases[0].category_from_file)
        self.assertEqual(truth.phases[0].hosts, {WS})

    def test_windows_line_endings_and_bom(self) -> None:
        text = gt7(("burst", WS, T0, T0 + 3, TARGET, "positive")).replace("\n", "\r\n")
        truth = load_ground_truth(self.files.write("gt.tsv", b"\xef\xbb\xbf" + text.encode()))
        self.assertEqual(truth.phases[0].category, "positive")

    def test_bad_rows_are_reported_and_skipped(self) -> None:
        text = gt7(("burst", WS, T0, T0 + 3, TARGET, "positive")) + "short\trow\n" + \
            f"burst\t{WS}\tx\t{T0}\td\t{TARGET}\tpositive\n" + \
            f"burst\t{WS}\t{T0+9}\t{T0}\td\t{TARGET}\tpositive\n" + \
            f"burst\t{WS}\t{T0}\t{T0}\td\t{TARGET}\tweird\n"
        truth = load_ground_truth(self.files.write("gt.tsv", text))
        self.assertEqual(len(truth.phases), 2)  # the good row and the unknown-category row
        self.assertEqual(len(truth.problems), 4)
        self.assertTrue(any("line 3" in p and "column" in p for p in truth.problems))
        self.assertTrue(any("unknown category" in p for p in truth.problems))

    def test_unusable_files_raise(self) -> None:
        cases = {
            "empty": "",
            "header only": HEADER7 + "\n",
            "comma separated": "phase,source,start_epoch,end_epoch,detail\n",
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(EvaluationError):
                load_ground_truth(self.files.write("gt.tsv", text))
        with self.assertRaises(EvaluationError):
            load_ground_truth(self.files.dir / "missing.tsv")


class AlertLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = Files(self)

    def test_valid_document(self) -> None:
        path = self.files.write("a.json", json.dumps(doc(alert("a1", "port_scan", SCANNER, T0))))
        self.assertEqual(len(load_alerts(path)["alerts"]), 1)

    def test_invalid_documents_raise(self) -> None:
        bad_alert = alert("a1", "port_scan", SCANNER, T0)
        cases = {
            "not json": "{nope",
            "a list": "[]",
            "no alerts": "{}",
            "alert not object": json.dumps({"alerts": [1]}),
            "no id": json.dumps({"alerts": [{**bad_alert, "alert_id": None}]}),
            "bool time": json.dumps({"alerts": [{**bad_alert, "first_seen": True}]}),
            "no host": json.dumps({"alerts": [{**bad_alert, "hosts": {}}]}),
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(EvaluationError):
                load_alerts(self.files.write("a.json", text))


class MatchingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = Files(self)

    def run_eval(self, gt_text: str, *alerts: dict, tolerance: float = 1.0) -> dict:
        truth = load_ground_truth(self.files.write("gt.tsv", gt_text))
        return evaluate(doc(*alerts), truth, tolerance=tolerance)

    def test_positive_detected_by_intended_rule(self) -> None:
        ev = self.run_eval(gt7(("burst", WS, T0, T0 + 3, TARGET, "positive")),
                           alert("b1", "connection_burst", WS, T0 + 0.8, T0 + 3.4))
        self.assertEqual(ev["phases"][0]["outcome"], "detected")
        self.assertEqual(ev["alerts"][0]["phase"], "burst")
        self.assertEqual(ev["totals"]["should_alert"], {"phases": 1, "detected": 1})

    def test_positive_detected_only_by_another_rule(self) -> None:
        ev = self.run_eval(gt7(("scan", SCANNER, T0, T0, TARGET, "positive")),
                           alert("b1", "connection_burst", SCANNER, T0 + 0.2))
        self.assertEqual(ev["phases"][0]["outcome"], "detected_other_rule")

    def test_positive_missed_and_slow_missed(self) -> None:
        ev = self.run_eval(gt7(("scan", SCANNER, T0, T0, TARGET, "positive"),
                               ("scan_slow", SCANNER, T0 + 100, T0 + 300, TARGET, "slow")))
        self.assertEqual([r["outcome"] for r in ev["phases"]], ["missed", "missed"])
        self.assertEqual(ev["totals"]["should_alert"], {"phases": 2, "missed": 2})

    def test_target_host_matches_external_pull(self) -> None:
        # The external host runs the phase; the alert is about the internal server.
        ev = self.run_eval(gt7(("external_pull", TARGET, T0, T0 + 6, FILESERVER, "positive")),
                           alert("o1", "outbound_transfer", FILESERVER, T0 + 0.5))
        self.assertEqual(ev["phases"][0]["outcome"], "detected")

    def test_other_host_does_not_match(self) -> None:
        ev = self.run_eval(gt7(("burst", WS, T0, T0 + 3, TARGET, "positive")),
                           alert("b1", "connection_burst", POLLER, T0 + 1))
        self.assertEqual(ev["phases"][0]["outcome"], "missed")
        self.assertIsNone(ev["alerts"][0]["phase"])
        self.assertEqual(ev["totals"]["alerts_not_matched"], 1)

    def test_time_edges_with_tolerance(self) -> None:
        text = gt7(("burst", WS, T0, T0 + 3, TARGET, "positive"))
        cases = [
            (T0 - 1.0, 1.0, "burst"),     # start - tolerance: included
            (T0 - 1.001, 1.0, None),      # just before
            (T0 + 4.999, 1.0, "burst"),   # end + 1 + tolerance is exclusive
            (T0 + 5.0, 1.0, None),
            (T0 + 3.999, 0.0, "burst"),   # whole-second end: the rest of that second counts
            (T0 + 4.0, 0.0, None),
        ]
        for first, tol, expected in cases:
            with self.subTest(first=first - T0, tol=tol):
                ev = self.run_eval(text, alert("b1", "connection_burst", WS, first), tolerance=tol)
                self.assertEqual(ev["alerts"][0]["phase"], expected)

    def test_back_to_back_phases_prefer_the_containing_phase(self) -> None:
        # With 1 s tolerance, T0+4.5 is in range of both phases; it lies inside the second.
        text = gt7(("burst_near", WS, T0, T0 + 3, TARGET, "near_miss"),
                   ("burst", WS, T0 + 4, T0 + 6, TARGET, "positive"))
        ev = self.run_eval(text, alert("b1", "connection_burst", WS, T0 + 4.5, T0 + 6.5))
        self.assertEqual(ev["alerts"][0]["phase"], "burst")
        self.assertTrue(ev["alerts"][0]["ambiguous"])
        self.assertEqual([r["outcome"] for r in ev["phases"]], ["quiet", "detected"])
        self.assertEqual(ev["totals"]["alerts_ambiguous"], 1)
        # In the first phase's last (whole) second: that phase wins.
        ev = self.run_eval(text, alert("b1", "connection_burst", WS, T0 + 4.0 - 0.1))
        self.assertEqual(ev["alerts"][0]["phase"], "burst_near")

    def test_quiet_phase_alerted_is_reported(self) -> None:
        ev = self.run_eval(gt7(("upload_near", LAPTOP, T0, T0 + 4, TARGET, "near_miss"),
                               ("burst_near", WS, T0 + 100, T0 + 103, TARGET, "near_miss")),
                           alert("o1", "outbound_transfer", LAPTOP, T0 + 0.9))
        self.assertEqual([r["outcome"] for r in ev["phases"]], ["alerted", "quiet"])
        self.assertEqual(ev["totals"]["should_be_quiet"], {"phases": 2, "alerted": 1, "quiet": 1})

    def test_later_phase_overlapped_by_earlier_alert(self) -> None:
        # lab1 shape: two uploads 62 s apart give one outbound alert.
        text = HEADER5 + f"\ntransfer\t{WS}\t{T0}\t{T0+1}\tx\ntransfer\t{WS}\t{T0+62}\t{T0+63}\tx\n"
        ev = self.run_eval(text, alert("o1", "outbound_transfer", WS, T0 + 0.04, T0 + 62.5))
        self.assertEqual([r["outcome"] for r in ev["phases"]], ["detected", "covered"])
        self.assertEqual(ev["phases"][1]["overlapped_by"], [{"alert_id": "o1", "rule": "outbound_transfer"}])

    def test_quiet_phase_inside_earlier_alert_stays_quiet(self) -> None:
        # lab2 shape: the upload alert absorbs the download's request bytes.
        ev = self.run_eval(gt7(("upload", WS, T0, T0 + 6, TARGET, "positive"),
                               ("download", WS, T0 + 76, T0 + 82, TARGET, "benign")),
                           alert("o1", "outbound_transfer", WS, T0 + 0.9, T0 + 77.2))
        rows = ev["phases"]
        self.assertEqual([r["outcome"] for r in rows], ["detected", "quiet"])
        self.assertEqual(rows[1]["alerts"], [])
        self.assertEqual(rows[1]["overlapped_by"][0]["alert_id"], "o1")

    def test_covered_by_intended_rule_beats_own_other_rule_alert(self) -> None:
        # Long port-scan window: the slow scan's port_scan alert runs on into
        # the fast scan, whose own alert is only a connection burst.
        text = gt7(("scan_slow", SCANNER, T0, T0 + 200, TARGET, "slow"),
                   ("scan", SCANNER, T0 + 271, T0 + 271, TARGET, "positive"))
        ev = self.run_eval(text,
                           alert("p1", "port_scan", SCANNER, T0 + 90, T0 + 271.04),
                           alert("b1", "connection_burst", SCANNER, T0 + 271.0, T0 + 271.04))
        self.assertEqual([r["outcome"] for r in ev["phases"]], ["detected", "covered"])
        self.assertEqual(ev["phases"][1]["alerts"], [{"alert_id": "b1", "rule": "connection_burst"}])

    def test_covered_needs_the_intended_rule(self) -> None:
        text = HEADER5 + f"\nburst\t{WS}\t{T0}\t{T0+3}\tx\ntransfer\t{WS}\t{T0+5}\t{T0+6}\tx\n"
        ev = self.run_eval(text, alert("b1", "connection_burst", WS, T0 + 0.5, T0 + 5.5))
        self.assertEqual([r["outcome"] for r in ev["phases"]], ["detected", "missed"])

    def test_unlabelled_phase_not_scored(self) -> None:
        text = HEADER5 + f"\nmystery\t{WS}\t{T0}\t{T0+3}\tx\n"
        ev = self.run_eval(text, alert("b1", "connection_burst", WS, T0 + 1))
        self.assertEqual(ev["phases"][0]["outcome"], "unlabelled")
        self.assertEqual(ev["totals"]["unlabelled_phases"], 1)
        self.assertEqual(ev["totals"]["should_alert"], {"phases": 0})

    def test_input_order_does_not_matter(self) -> None:
        rows = [("burst", WS, T0, T0 + 3, TARGET, "positive"),
                ("scan", SCANNER, T0 + 100, T0 + 100, TARGET, "positive")]
        alerts = [alert("s1", "port_scan", SCANNER, T0 + 100.1), alert("b1", "connection_burst", WS, T0 + 1)]
        a = self.run_eval(gt7(*rows), *alerts)
        b = self.run_eval(gt7(*reversed(rows)), *reversed(alerts))
        self.assertEqual(sorted(outcomes(a).values()), sorted(outcomes(b).values()))
        self.assertEqual(a["totals"], b["totals"])

    def test_lab2_shaped_run(self) -> None:
        """Synthetic times; same structure and outcomes as the lab2 run in lab/lab2-notes.md."""
        gap = 100
        names = [
            ("normal", WS, TARGET, "benign", 15), ("burst_near", WS, TARGET, "near_miss", 3),
            ("burst", WS, TARGET, "positive", 3), ("polling", POLLER, TARGET, "benign", 29),
            ("upload", WS, TARGET, "positive", 6), ("download", WS, TARGET, "benign", 6),
            ("internal_copy", WS, FILESERVER, "benign", 6), ("upload_near", LAPTOP, TARGET, "near_miss", 4),
            ("upload_split", BACKUP, TARGET, "positive", 84), ("external_pull", TARGET, FILESERVER, "positive", 6),
            ("scan_small", SCANNER, TARGET, "near_miss", 0), ("scan_slow", SCANNER, TARGET, "slow", 200),
            ("scan", SCANNER, TARGET, "positive", 0),
        ]
        rows, start = [], {}
        t = T0
        for name, src, dst, cat, dur in names:
            rows.append((name, src, t, t + dur, dst, cat))
            start[name] = t
            t += dur + gap
        alerts = [
            alert("burst-1", "connection_burst", WS, start["burst"] + 0.2, start["burst"] + 3.1),
            alert("burst-2", "connection_burst", POLLER, start["polling"] + 0.5, start["polling"] + 29.5),
            alert("out-1", "outbound_transfer", WS, start["upload"] + 0.9, start["download"] + 0.2),
            alert("out-2", "outbound_transfer", LAPTOP, start["upload_near"] + 0.9),
            alert("out-3", "outbound_transfer", BACKUP, start["upload_split"] + 0.3, start["upload_split"] + 84.3),
            alert("out-4", "outbound_transfer", FILESERVER, start["external_pull"] + 0.8),
            alert("burst-3", "connection_burst", SCANNER, start["scan"] + 0.05, start["scan"] + 0.09),
            alert("scan-1", "port_scan", SCANNER, start["scan"] + 0.05, start["scan"] + 0.09),
        ]
        ev = self.run_eval(gt7(*rows), *alerts)
        got = {r["phase"]: r["outcome"] for r in ev["phases"]}
        self.assertEqual(got, {
            "normal": "quiet", "burst_near": "quiet", "burst": "detected", "polling": "alerted",
            "upload": "detected", "download": "quiet", "internal_copy": "quiet", "upload_near": "alerted",
            "upload_split": "detected", "external_pull": "detected", "scan_small": "quiet",
            "scan_slow": "missed", "scan": "detected",
        })
        t = ev["totals"]
        self.assertEqual(t["should_alert"], {"phases": 6, "detected": 5, "missed": 1})
        self.assertEqual(t["should_be_quiet"], {"phases": 7, "quiet": 5, "alerted": 2})
        self.assertEqual((t["alerts"], t["alerts_not_matched"], t["alerts_ambiguous"]), (8, 0, 0))


class EvaluateCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = Files(self)
        self.gt = self.files.write("gt.tsv", gt7(
            ("burst", WS, T0, T0 + 3, TARGET, "positive"),
            ("polling", POLLER, T0 + 100, T0 + 129, TARGET, "benign"),
            ("scan_slow", SCANNER, T0 + 200, T0 + 400, TARGET, "slow"),
        ))
        self.alerts = self.files.write("alerts.json", json.dumps(doc(
            alert("connection_burst-aaa", "connection_burst", WS, T0 + 0.5, T0 + 3.2),
            alert("connection_burst-bbb", "connection_burst", POLLER, T0 + 100.5, T0 + 129.0),
            alert("port_scan-ccc", "port_scan", "10.9.9.9", T0 + 999),
        )))

    def test_text_report(self) -> None:
        code, out, err = run_cli(["evaluate", self.alerts, self.gt])
        self.assertEqual(code, 0, err)
        self.assertIn("Alerts: 3   Phases: 3   Time tolerance: 1 s", out)
        self.assertRegex(out, r"burst\s+positive\s+10\.0\.0\.10\s+connection_burst\s+detected\s+connection_burst-aaa")
        self.assertRegex(out, r"polling\s+benign\s+10\.0\.0\.40\s+connection_burst\s+ALERTED\s+connection_burst-bbb")
        self.assertRegex(out, r"scan_slow\s+slow\s+10\.0\.0\.20\s+port_scan\s+MISSED\s+-")
        self.assertIn("1 detected, 0 detected_other_rule, 0 covered, 1 missed (of 2)", out)
        self.assertIn("0 quiet, 1 alerted (of 1)", out)
        self.assertIn("Alerts not matched to any phase: 1", out)
        self.assertIn("unmatched: port_scan-ccc", out)
        self.assertIn("not detection or false-positive rates", out)

    def test_json_and_out_file(self) -> None:
        out_path = str(self.files.dir / "eval.json")
        code, out, _ = run_cli(["evaluate", self.alerts, self.gt, "--json", "--out", out_path])
        self.assertEqual(code, 0)
        printed = json.loads(out)
        self.assertEqual(printed, json.loads(Path(out_path).read_text(encoding="utf-8")))
        self.assertEqual(printed["thresholds"], {"port_scan": {"distinct_ports_threshold": 100}})
        self.assertEqual(printed["totals"]["alerts_not_matched"], 1)

    def test_tolerance_option(self) -> None:
        code, out, _ = run_cli(["evaluate", self.alerts, self.gt, "--tolerance", "0", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["tolerance_seconds"], 0.0)
        for bad in ("-1", "abc", "nan", "inf"):
            with self.subTest(bad):
                code, _, _ = run_cli(["evaluate", self.alerts, self.gt, "--tolerance", bad])
                self.assertEqual(code, 2)

    def test_bad_inputs_exit_2(self) -> None:
        bad_json = self.files.write("bad.json", "{nope")
        empty_gt = self.files.write("empty.tsv", "")
        for argv in (
            ["evaluate", str(self.files.dir / "missing.json"), self.gt],
            ["evaluate", bad_json, self.gt],
            ["evaluate", self.alerts, empty_gt],
        ):
            with self.subTest(argv=argv[1:]):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 2)
                self.assertIn("nad: error:", err)
                self.assertEqual(out, "")

    def test_ground_truth_problems_are_shown(self) -> None:
        gt = self.files.write("gt2.tsv", Path(self.gt).read_text() + "broken\trow\n")
        code, out, _ = run_cli(["evaluate", self.alerts, gt])
        self.assertEqual(code, 0)
        self.assertIn("WARNING: ground truth line 5: 2 column(s), header has 7; skipped", out)

    def test_unwritable_out_file_exit_2(self) -> None:
        code, _, err = run_cli(["evaluate", self.alerts, self.gt, "--out", str(self.files.dir / "no" / "x.json")])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)


if __name__ == "__main__":
    unittest.main()
