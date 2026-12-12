"""Tests for lab/sweep.py (threshold sweep helper). Synthetic data only."""

from __future__ import annotations

import importlib.util
import io
import json
import random
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

from network_anomaly_detector.detectors.windowing import CountStat, DistinctStat, find_episodes

_SPEC = importlib.util.spec_from_file_location(
    "nad_lab_sweep", Path(__file__).resolve().parent.parent / "lab" / "sweep.py")
sweep = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(sweep)

T0 = 1_800_000_000.0
WS, OTHER, SCANNER, TARGET = "192.0.2.10", "192.0.2.40", "192.0.2.20", "198.51.100.5"
BYSTANDER = "192.0.2.99"  # internal host that is in no phase
CONFIG = {
    "schema_version": 1,
    "internal_networks": ["192.0.2.0/24"],
    "rules": {
        "port_scan": {"distinct_ports_threshold": 30, "window_seconds": 60},
        "connection_burst": {"connections_threshold": 20, "window_seconds": 10},
        "outbound_transfer": {"bytes_threshold": 1_000_000, "window_seconds": 300},
    },
}


def item(ts: float, uid: str, port: int = 80) -> SimpleNamespace:
    return SimpleNamespace(ts=ts, uid=uid, proto="tcp", resp_p=port)


class PeakTests(unittest.TestCase):
    def test_window_is_inclusive_at_both_ends(self) -> None:
        items = [item(0, "a"), item(10, "b"), item(10.001, "c")]
        self.assertEqual(sweep.peak(items, 10, CountStat), 2)   # [0.001, 10.001] drops a
        self.assertEqual(sweep.peak(items[:2], 10, CountStat), 2)  # [0, 10] keeps both

    def test_matches_the_detector_peak_when_one_episode(self) -> None:
        rng = random.Random(3)
        for trial in range(30):
            with self.subTest(trial=trial):
                items = [item(rng.uniform(0, 50), f"u{i}", rng.randint(1, 40)) for i in range(60)]
                p = sweep.peak(items, 100, lambda: DistinctStat(sweep._port))
                eps = find_episodes(items, 100, lambda: DistinctStat(sweep._port), 1)
                self.assertEqual(len(eps), 1)  # one episode: its peak is the global peak
                self.assertEqual(p, eps[0].peak)

    def test_empty(self) -> None:
        self.assertEqual(sweep.peak([], 10, CountStat), 0)


def row(phase: str, category: str, rule: str | None, value: int) -> dict:
    return {"phase": phase, "category": category, "intended_rule": rule, "value": value}


class SeparationTests(unittest.TestCase):
    def test_range_between_highest_quiet_and_lowest_positive(self) -> None:
        sep = sweep.separation("connection_burst", [
            row("burst", "positive", "connection_burst", 150),
            row("burst_near", "near_miss", "connection_burst", 90),
            row("polling", "benign", "connection_burst", 143),
            row("normal", "benign", None, 4),
            row("scan", "positive", "port_scan", 1024),  # another rule's positive: ignored
        ])
        self.assertEqual(sep["range_positive"], [144, 150])
        self.assertEqual(sep["highest_quiet"], {"phase": "polling", "value": 143})
        self.assertEqual(sep["lowest_positive"], {"phase": "burst", "value": 150})

    def test_quiet_phase_of_another_rule_still_counts(self) -> None:
        sep = sweep.separation("connection_burst", [
            row("burst", "positive", "connection_burst", 150),
            row("scan_small", "near_miss", "port_scan", 160),
        ])
        self.assertIsNone(sep["range_positive"])

    def test_slow_only_affects_the_inclusive_range(self) -> None:
        sep = sweep.separation("port_scan", [
            row("scan", "positive", "port_scan", 1024),
            row("scan_slow", "slow", "port_scan", 61),
            row("scan_small", "near_miss", "port_scan", 80),
        ])
        self.assertEqual(sep["range_positive"], [81, 1024])
        self.assertIsNone(sep["range_all"])
        self.assertEqual(sep["lowest_should_alert"], {"phase": "scan_slow", "value": 61})

    def test_equal_values_do_not_separate(self) -> None:
        sep = sweep.separation("port_scan", [row("a", "positive", "port_scan", 80),
                                             row("b", "near_miss", "port_scan", 80)])
        self.assertIsNone(sep["range_positive"])

    def test_floor_respects_config_minimum(self) -> None:
        sep = sweep.separation("port_scan", [row("a", "positive", "port_scan", 5)])
        self.assertEqual(sep["range_positive"], [2, 5])

    def test_candidates_include_both_edges_and_one_step_outside(self) -> None:
        sep = {"range_positive": [144, 150], "range_all": [144, 150],
               "lowest_positive": None, "highest_quiet": None}
        self.assertEqual(sweep.candidate_thresholds("connection_burst", sep, 100, [500]),
                         [100, 143, 144, 150, 151, 500])


def conn(ts: float, uid: str, orig: str, resp: str, port: int, ob: int = 50, state: str = "SF") -> dict:
    return {"ts": ts, "uid": uid, "id.orig_h": orig, "id.orig_p": 40000, "id.resp_h": resp,
            "id.resp_p": port, "proto": "tcp", "conn_state": state, "orig_bytes": ob, "resp_bytes": 60,
            "orig_ip_bytes": ob + 40, "resp_ip_bytes": 100, "missed_bytes": 0}


class EndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        records, gt = [], ["phase\tsource\tstart_epoch\tend_epoch\tdetail\ttarget\tcategory"]
        # Steps are exact binary fractions so window edges are not blurred by float rounding.
        # burst_near: 15 conns over 1.75 s; burst: 25 conns over 3 s; polling: 40 conns over 19.5 s
        plan = [("burst_near", WS, 15, 0.125, "near_miss"), ("burst", WS, 25, 0.125, "positive"),
                ("polling", OTHER, 40, 0.5, "benign")]
        start = T0
        for name, host, count, step, cat in plan:
            for i in range(count):
                records.append(conn(start + i * step, f"{name}{i}", host, TARGET, 8080))
            if name == "burst":  # an unrelated host active at the same time: must not count
                for i in range(10):
                    records.append(conn(start + i * 0.125, f"bg{i}", BYSTANDER, TARGET, 8080))
            end = int(start + (count - 1) * step)
            gt.append(f"{name}\t{host}\t{int(start)}\t{end}\tx\t{TARGET}\t{cat}")
            start = end + 1 + 100.0
        # upload: 2,000,000 bytes (plus a bystander's 3,000,000 at the same time), then scan of 40 ports
        records.append(conn(start, "up", WS, TARGET, 5201, ob=2_000_000))
        records.append(conn(start, "bgup", BYSTANDER, TARGET, 5201, ob=3_000_000))
        gt.append(f"upload\t{WS}\t{int(start)}\t{int(start)}\tx\t{TARGET}\tpositive")
        start += 400
        for p in range(1, 41):
            records.append(conn(start + p * 0.001, f"s{p}", SCANNER, TARGET, p, ob=0, state="REJ"))
        gt.append(f"scan\t{SCANNER}\t{int(start)}\t{int(start)}\tx\t{TARGET}\tpositive")
        self.log = d / "conn.log"
        self.log.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        self.gt = d / "gt.tsv"
        self.gt.write_text("\n".join(gt) + "\n", encoding="utf-8")
        self.cfg = d / "config.json"
        self.cfg.write_text(json.dumps(CONFIG), encoding="utf-8")
        self.dir = d

    def run_sweep(self, *extra: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = sweep.main([str(self.log), str(self.gt), "--config", str(self.cfg), *extra])
        return code, out.getvalue(), err.getvalue()

    def test_signals_separation_and_detector_runs(self) -> None:
        out_json = self.dir / "s.json"
        code, text, err = self.run_sweep("--window", "connection_burst=2,10", "--json", str(out_json),
                                         "--out", str(self.dir / "s.md"))
        self.assertEqual((code, err), (0, ""))
        s = json.loads(out_json.read_text(encoding="utf-8"))
        signals = {x["phase"]: x["values"] for x in s["signals"]}
        self.assertEqual(signals["burst"]["connection_burst"], 25)  # the bystander's 10 not counted
        self.assertEqual(signals["burst_near"]["connection_burst"], 15)
        self.assertEqual(signals["polling"]["connection_burst"], 21)  # 21 conns in [t-10, t] at 0.5 s steps
        self.assertEqual(signals["upload"]["outbound_transfer"], 2_000_000)  # not the bystander's 3,000,000
        self.assertEqual(signals["scan"]["port_scan"], 40)

        burst = s["rules"]["connection_burst"]["windows"]
        self.assertEqual([w["window_seconds"] for w in burst], [2.0, 10.0])
        sep = burst[1]["separation"]
        self.assertEqual(sep["range_positive"], [22, 25])  # above polling (21), at most burst (25)
        runs = {r["threshold"]: r for r in burst[1]["detector_runs"]}
        self.assertEqual(sorted(runs), [20, 21, 22, 25, 26])
        self.assertTrue(runs[20]["configured"])
        self.assertIn("polling ALERTED (connection_burst)", runs[21]["notes"])
        self.assertEqual(runs[22]["notes"], [])
        self.assertEqual(runs[25]["notes"], [])
        self.assertIn("burst MISSED", runs[26]["notes"])
        self.assertIn("| 10 s | 22 | ", text)
        # Every run has the bystander's upload as an alert outside any phase.
        self.assertEqual({r["alerts_not_matched"] for r in burst[1]["detector_runs"]}, {1})

        # 2 s window: polling has only 5 conns per window, burst 17 (one every 0.125 s), burst_near 15.
        sep2 = burst[0]["separation"]
        self.assertEqual(sep2["range_positive"], [16, 17])
        runs2 = {r["threshold"]: r for r in burst[0]["detector_runs"]}
        self.assertEqual(sorted(runs2), [15, 16, 17, 18])  # no configured threshold at this window
        self.assertEqual(runs2[16]["notes"], [])  # at 10 s, 16 would alert on polling
        self.assertIn("burst MISSED", runs2[18]["notes"])
        self.assertIn("burst_near ALERTED (connection_burst)", runs2[15]["notes"])
        self.assertTrue((self.dir / "s.md").read_text(encoding="utf-8").startswith("# Threshold sweep"))

    def test_bad_options_and_inputs_exit_2(self) -> None:
        for args in (["--window", "nonsense"], ["--window", "port_scan=0"], ["--threshold", "port_scan=x"],
                     ["--tolerance", "-1"]):
            with self.subTest(args=args):
                code, _, err = self.run_sweep(*args)
                self.assertEqual(code, 2)
                self.assertIn("sweep: error", err)
        self.gt.write_text("", encoding="utf-8")
        code, _, err = self.run_sweep()
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
