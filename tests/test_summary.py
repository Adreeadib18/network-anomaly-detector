"""Tests for the descriptive traffic summary."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from network_anomaly_detector.reader import ReadResult, read_conn_log
from network_anomaly_detector.summary import format_summary_text, summarise, utc_iso

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class SummaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.summary = summarise(read_conn_log(FIXTURES / "valid_small.jsonl"))

    def test_input_counts(self) -> None:
        inp = self.summary["input"]
        self.assertEqual(inp["usable_records"], 8)
        self.assertEqual(inp["skipped_lines"], 0)
        self.assertEqual(inp["records_out_of_ts_order"], 1)

    def test_time_range_uses_min_and_max_not_file_order(self) -> None:
        tr = self.summary["time_range"]
        self.assertEqual((tr["first_ts"], tr["last_ts"], tr["span_seconds"]), (1000.0, 1006.0, 6.0))
        self.assertEqual(tr["first_utc"], "1970-01-01T00:16:40.000Z")

    def test_protocol_and_state_counts(self) -> None:
        self.assertEqual(self.summary["protocols"], {"tcp": 6, "icmp": 1, "udp": 1})
        self.assertEqual(self.summary["conn_states"], {"SF": 4, "REJ": 3, "OTH": 1})

    def test_originators_ranked_with_deterministic_tie_break(self) -> None:
        self.assertEqual(
            self.summary["top_originators_by_connections"],
            [
                {"host": "192.0.2.10", "connections": 3},
                {"host": "192.0.2.20", "connections": 3},
                {"host": "192.0.2.30", "connections": 1},
                {"host": "2001:db8::1", "connections": 1},
            ],
        )

    def test_distinct_ports_grouped_by_pair_and_icmp_excluded(self) -> None:
        self.assertEqual(
            self.summary["top_pairs_by_distinct_ports"],
            [
                {"originator": "192.0.2.20", "responder": "203.0.113.5", "distinct_ports": 3},
                {"originator": "192.0.2.10", "responder": "203.0.113.5", "distinct_ports": 2},
                {"originator": "192.0.2.10", "responder": "198.51.100.7", "distinct_ports": 1},
                {"originator": "2001:db8::1", "responder": "2001:db8::2", "distinct_ports": 1},
            ],
        )

    def test_orig_bytes_totals_skip_unknown_values(self) -> None:
        rows = {row["host"]: row for row in self.summary["top_originators_by_orig_bytes"]}
        self.assertEqual(rows["192.0.2.10"]["orig_bytes"], 440)
        self.assertEqual(rows["192.0.2.20"]["orig_bytes"], 0)
        self.assertEqual(rows["192.0.2.20"]["records_with_orig_bytes"], 2)  # CVAL004 has none
        self.assertEqual(self.summary["top_originators_by_orig_bytes"][0]["host"], "2001:db8::1")

    def test_data_quality(self) -> None:
        self.assertEqual(
            self.summary["data_quality"],
            {"records_with_missed_bytes": 1, "total_missed_bytes": 1200, "records_without_orig_bytes": 1},
        )

    def test_top_limits_every_ranking(self) -> None:
        small = summarise(read_conn_log(FIXTURES / "valid_small.jsonl"), top=1)
        for key in ("top_originators_by_connections", "top_pairs_by_distinct_ports", "top_originators_by_orig_bytes"):
            self.assertEqual(len(small[key]), 1, key)

    def test_summary_is_json_serialisable(self) -> None:
        json.dumps(self.summary)

    def test_text_output_is_ascii_and_says_it_is_descriptive(self) -> None:
        text = format_summary_text(self.summary)
        text.encode("ascii")  # raises if a Windows console might choke
        self.assertIn("Descriptive only", text)
        self.assertIn("192.0.2.20 -> 203.0.113.5", text)


class EmptySummaryTests(unittest.TestCase):
    def test_empty_result(self) -> None:
        summary = summarise(ReadResult(path="empty.jsonl"))
        self.assertIsNone(summary["time_range"])
        self.assertEqual(summary["top_originators_by_connections"], [])
        self.assertIn("No usable records found.", format_summary_text(summary))


class UtcFormatTests(unittest.TestCase):
    def test_lab_timestamp(self) -> None:
        self.assertEqual(utc_iso(1796382949.608), "2026-12-04T11:15:49.608Z")


if __name__ == "__main__":
    unittest.main()
