"""Tests for the conn.log reader: valid data, malformed data, and file-level edge cases."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from network_anomaly_detector.reader import LogFormatError, parse_record, read_conn_log

FIXTURES = Path(__file__).resolve().parent / "fixtures"
VALID_LINE = b'{"ts":1.0,"uid":"C1","id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2"}'


class TempFileMixin:
    def write_temp(self, content: bytes) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "conn.jsonl"
        path.write_bytes(content)
        return path


class ValidFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = read_conn_log(FIXTURES / "valid_small.jsonl")

    def test_every_line_is_a_usable_record(self) -> None:
        self.assertEqual(self.result.total_lines, 8)
        self.assertEqual(len(self.result.records), 8)
        self.assertEqual(self.result.skipped_total, 0)
        self.assertEqual(self.result.blank_lines, 0)

    def test_fields_are_mapped_and_typed(self) -> None:
        r = self.result.records[0]
        self.assertEqual(r.line_number, 1)
        self.assertEqual(r.ts, 1000.0)
        self.assertEqual(r.uid, "CVAL001")
        self.assertEqual((r.orig_h, r.orig_p, r.resp_h, r.resp_p), ("192.0.2.10", 50001, "203.0.113.5", 80))
        self.assertEqual((r.proto, r.conn_state, r.duration), ("tcp", "SF", 0.5))
        self.assertEqual((r.orig_bytes, r.resp_bytes), (100, 2000))
        self.assertEqual((r.orig_ip_bytes, r.resp_ip_bytes, r.missed_bytes), (300, 2300, 0))

    def test_absent_optional_fields_become_none_without_an_issue(self) -> None:
        r = self.result.records[3]
        self.assertEqual(r.uid, "CVAL004")
        self.assertIsNone(r.orig_bytes)
        self.assertIsNone(r.missed_bytes)
        self.assertIsNone(r.duration)
        self.assertEqual(sum(self.result.field_issues.values()), 0)

    def test_ipv6_addresses_are_accepted(self) -> None:
        r = self.result.records[6]
        self.assertEqual((r.orig_h, r.resp_h), ("2001:db8::1", "2001:db8::2"))

    def test_file_order_is_kept_and_out_of_order_ts_is_counted(self) -> None:
        self.assertEqual([r.uid for r in self.result.records], [f"CVAL00{i}" for i in range(1, 9)])
        self.assertEqual(self.result.out_of_order, 1)  # CVAL003 (1000.5) follows CVAL002 (1001.5)


class MalformedFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = read_conn_log(FIXTURES / "mixed_bad.jsonl")

    def test_every_line_is_accounted_for(self) -> None:
        r = self.result
        self.assertEqual(r.total_lines, 13)
        self.assertEqual(r.blank_lines, 2)
        self.assertEqual(len(r.records), 2)
        self.assertEqual(r.skipped_total, 9)
        self.assertEqual(r.blank_lines + len(r.records) + r.skipped_total, r.total_lines)

    def test_skip_reasons(self) -> None:
        self.assertEqual(
            dict(self.result.skipped),
            {
                "invalid_json": 2,
                "not_an_object": 1,
                "missing:uid": 1,
                "invalid:ts": 3,
                "invalid:id.orig_h": 1,
                "missing:ts": 1,
            },
        )

    def test_skipped_examples_keep_line_numbers(self) -> None:
        self.assertEqual(
            [(s.line_number, s.reason) for s in self.result.skipped_examples],
            [
                (3, "invalid_json"),
                (4, "not_an_object"),
                (5, "missing:uid"),
                (6, "invalid:ts"),  # ts as a string
                (7, "invalid:ts"),  # ts as a boolean
                (8, "invalid:id.orig_h"),
                (9, "invalid:ts"),  # NaN
                (10, "missing:ts"),
                (12, "invalid_json"),  # truncated line
            ],
        )

    def test_invalid_optional_values_become_none_and_are_counted(self) -> None:
        r = self.result.records[1]
        self.assertEqual(r.uid, "CBAD011")
        self.assertIsNone(r.resp_p)  # 70000 is not a port
        self.assertIsNone(r.proto)  # 6 is not a string
        self.assertIsNone(r.orig_bytes)  # negative byte count
        self.assertIsNone(r.conn_state)  # JSON null: unknown, not an error
        self.assertEqual(r.resp_bytes, 12)
        self.assertEqual(dict(self.result.field_issues), {"id.resp_p": 1, "proto": 1, "orig_bytes": 1})


class FileEdgeCaseTests(TempFileMixin, unittest.TestCase):
    def test_empty_file(self) -> None:
        result = read_conn_log(self.write_temp(b""))
        self.assertEqual((result.total_lines, len(result.records), result.skipped_total), (0, 0, 0))

    def test_whitespace_only_file(self) -> None:
        result = read_conn_log(self.write_temp(b"\n   \n\t\n"))
        self.assertEqual((result.total_lines, result.blank_lines, len(result.records)), (3, 3, 0))

    def test_utf8_byte_order_mark_is_ignored(self) -> None:
        result = read_conn_log(self.write_temp(b"\xef\xbb\xbf" + VALID_LINE + b"\n"))
        self.assertEqual(len(result.records), 1)

    def test_windows_line_endings(self) -> None:
        result = read_conn_log(self.write_temp(VALID_LINE + b"\r\n" + VALID_LINE + b"\r\n"))
        self.assertEqual(len(result.records), 2)

    def test_last_line_without_newline(self) -> None:
        result = read_conn_log(self.write_temp(VALID_LINE))
        self.assertEqual(len(result.records), 1)

    def test_undecodable_bytes_are_skipped_not_fatal(self) -> None:
        result = read_conn_log(self.write_temp(b"\xff\xfe\x00junk\n" + VALID_LINE + b"\n"))
        self.assertEqual(len(result.records), 1)
        self.assertEqual(dict(result.skipped), {"invalid_json": 1})

    def test_zeek_tsv_format_is_rejected_with_a_hint(self) -> None:
        path = self.write_temp(b"#separator \\x09\n#set_separator\t,\n#fields\tts\tuid\n")
        with self.assertRaises(LogFormatError) as caught:
            read_conn_log(path)
        self.assertIn("LogAscii::use_json=T", str(caught.exception))

    def test_missing_file_raises_oserror(self) -> None:
        with self.assertRaises(OSError):
            read_conn_log(FIXTURES / "does_not_exist.jsonl")


class ParseRecordTests(unittest.TestCase):
    BASE = {"ts": 1.0, "uid": "C1", "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2"}

    def parse(self, **extra):
        return parse_record({**self.BASE, **extra}, line_number=1)

    def test_port_boundaries(self) -> None:
        for port, valid in [(0, True), (65535, True), (65536, False), (-1, False), (True, False), (80.0, False)]:
            with self.subTest(port=port):
                record, reason, issues = parse_record({**self.BASE, "id.resp_p": port}, 1)
                self.assertIsNone(reason)
                self.assertEqual(record.resp_p, port if valid else None)
                self.assertEqual(issues, [] if valid else ["id.resp_p"])

    def test_zero_ts_is_valid_but_negative_is_not(self) -> None:
        self.assertIsNotNone(parse_record({**self.BASE, "ts": 0}, 1)[0])
        self.assertEqual(parse_record({**self.BASE, "ts": -1}, 1)[1], "invalid:ts")

    def test_ip_text_is_normalised(self) -> None:
        record, _, _ = parse_record({**self.BASE, "id.orig_h": " 2001:DB8:0:0::1 "}, 1)
        self.assertEqual(record.orig_h, "2001:db8::1")

    def test_empty_uid_is_invalid(self) -> None:
        self.assertEqual(parse_record({**self.BASE, "uid": "  "}, 1)[1], "invalid:uid")

    def test_missing_responder_is_reported(self) -> None:
        obj = dict(self.BASE)
        del obj["id.resp_h"]
        self.assertEqual(parse_record(obj, 1)[1], "missing:id.resp_h")


if __name__ == "__main__":
    unittest.main()
