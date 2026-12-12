"""Tests for LogFollower and 'nad watch'. No real waiting: time.sleep is replaced."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from network_anomaly_detector.reader import LogFollower, LogFormatError, read_conn_log
from test_cli import BURST, SCAN, TEST_CONFIG, run_cli

REC = '{{"ts": {ts}, "uid": "C{n}", "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2"}}\n'


def rec(n: int) -> bytes:
    return REC.format(ts=1000 + n, n=n).encode()


class Base(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.log = self.dir / "conn.log"

    def append(self, data: bytes) -> None:
        with self.log.open("ab") as handle:
            handle.write(data)


class LogFollowerTests(Base):
    def test_reads_only_new_lines(self) -> None:
        self.log.write_bytes(rec(1) + rec(2))
        follower = LogFollower(self.log)
        self.assertEqual(follower.poll(), 2)
        self.assertEqual(follower.poll(), 0)
        self.append(rec(3))
        self.assertEqual(follower.poll(), 1)
        self.assertEqual([r.uid for r in follower.result.records], ["C1", "C2", "C3"])
        self.assertEqual([r.line_number for r in follower.result.records], [1, 2, 3])

    def test_partial_line_waits_for_its_newline(self) -> None:
        line = rec(1)
        self.log.write_bytes(line[:20])
        follower = LogFollower(self.log)
        self.assertEqual(follower.poll(), 0)
        self.assertEqual(follower.result.skipped_total, 0)  # not counted as invalid JSON
        self.append(line[20:])
        self.assertEqual(follower.poll(), 1)

    def test_shorter_file_restarts_from_the_start(self) -> None:
        self.log.write_bytes(rec(1) + rec(2))
        follower = LogFollower(self.log)
        follower.poll()
        self.log.write_bytes(rec(9))
        self.assertEqual(follower.poll(), 1)
        self.assertEqual(follower.restarts, 1)
        self.assertEqual([r.uid for r in follower.result.records], ["C9"])

    def test_bom_crlf_and_bad_lines_match_batch_reader(self) -> None:
        self.log.write_bytes(b"\xef\xbb\xbf" + rec(1).replace(b"\n", b"\r\n") + b"\n{bad\n" + rec(0) + b"\xff\n")
        follower = LogFollower(self.log)
        follower.poll()
        batch = read_conn_log(self.log)
        self.assertEqual(follower.result, batch)
        self.assertEqual(batch.skipped_total, 2)
        self.assertEqual(batch.out_of_order, 1)

    def test_tsv_raises(self) -> None:
        self.log.write_bytes(b"#separator \\x09\n")
        with self.assertRaises(LogFormatError):
            LogFollower(self.log).poll()

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(OSError):
            LogFollower(self.dir / "nope.log").poll()


class WatchCliTests(Base):
    def watch(self, chunks: list[bytes], *extra: str) -> tuple[int, str, str]:
        """Run 'nad watch'; each sleep appends the next chunk, then Ctrl+C."""
        self.log.write_bytes(chunks[0])
        pending = list(chunks[1:])

        def fake_sleep(_seconds: float) -> None:
            if not pending:
                raise KeyboardInterrupt
            self.append(pending.pop(0))

        with mock.patch("network_anomaly_detector.cli.time.sleep", fake_sleep):
            return run_cli(["watch", str(self.log), "--config", TEST_CONFIG, *extra])

    def split(self, source: str, parts: int) -> list[bytes]:
        data = Path(source).read_bytes()
        step = len(data) // parts + 1  # cuts land mid-line on purpose
        return [data[i:i + step] for i in range(0, len(data), step)]

    def test_final_document_equals_detect(self) -> None:
        for source in (SCAN, BURST):
            with self.subTest(source=Path(source).name):
                out_file = self.dir / "watch.json"
                self.log.unlink(missing_ok=True)
                code, out, err = self.watch(self.split(source, 7), "--alerts-out", str(out_file))
                self.assertEqual(code, 0, err)
                _, batch, _ = run_cli(["detect", str(self.log), "--config", TEST_CONFIG, "--json"])
                self.assertEqual(json.loads(out_file.read_text(encoding="utf-8")), json.loads(batch))
                self.assertIn("Stopped.", out)

    def test_each_alert_printed_once(self) -> None:
        code, out, _ = self.watch(self.split(BURST, 10))
        self.assertEqual(code, 0)
        ids = [line.split("id: ")[1].rstrip(")") for line in out.splitlines() if line.startswith("[")]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("Alerts printed live: 3", out)
        self.assertIn("Alerts in final result: 3", out)

    def test_no_alerts_still_stops_cleanly(self) -> None:
        code, out, err = self.watch([rec(1), rec(2)])
        self.assertEqual(code, 0)
        self.assertIn("Usable records: 2", out)
        self.assertEqual(err, "")

    def test_truncation_warns(self) -> None:
        self.log.write_bytes(rec(1) + rec(2))
        steps = [lambda: self.log.write_bytes(rec(3))]

        def fake_sleep(_seconds: float) -> None:
            if not steps:
                raise KeyboardInterrupt
            steps.pop(0)()

        with mock.patch("network_anomaly_detector.cli.time.sleep", fake_sleep):
            code, out, err = run_cli(["watch", str(self.log), "--config", TEST_CONFIG])
        self.assertEqual(code, 0)
        self.assertIn("got shorter", err)
        self.assertIn("Usable records: 1", out)

    def test_file_vanishing_mid_run_warns_and_continues(self) -> None:
        self.log.write_bytes(rec(1))
        steps = [self.log.unlink, lambda: None, lambda: self.log.write_bytes(rec(1) + rec(2))]

        def fake_sleep(_seconds: float) -> None:
            if not steps:
                raise KeyboardInterrupt
            steps.pop(0)()

        with mock.patch("network_anomaly_detector.cli.time.sleep", fake_sleep):
            code, out, err = run_cli(["watch", str(self.log), "--config", TEST_CONFIG])
        self.assertEqual(code, 0)
        self.assertEqual(err.count("retrying"), 1)
        self.assertIn("Usable records: 2", out)

    def test_missing_log_is_a_clean_error(self) -> None:
        code, _, err = run_cli(["watch", str(self.dir / "nope.log"), "--config", TEST_CONFIG])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_tsv_is_a_clean_error(self) -> None:
        code, _, err = self.watch([b"#fields\tts\n"])
        self.assertEqual(code, 2)
        self.assertIn("use_json", err)

    def test_bad_config_is_a_clean_error(self) -> None:
        self.log.write_bytes(rec(1))
        code, _, err = run_cli(["watch", str(self.log), "--config", str(self.dir / "none.json")])
        self.assertEqual(code, 2)
        self.assertIn("nad: error: config:", err)

    def test_alerts_out_folder_checked_before_watching(self) -> None:
        self.log.write_bytes(rec(1))
        target = self.dir / "no-such-dir" / "a.json"
        code, out, err = run_cli(["watch", str(self.log), "--config", TEST_CONFIG, "--alerts-out", str(target)])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("cannot write", err)

    def test_interval_must_be_positive(self) -> None:
        for bad in ("0", "-1", "abc"):
            with self.subTest(interval=bad):
                code, _, err = run_cli(["watch", str(self.log), "--interval", bad])
                self.assertEqual(code, 2)
                self.assertIn("--interval", err)


if __name__ == "__main__":
    unittest.main()
