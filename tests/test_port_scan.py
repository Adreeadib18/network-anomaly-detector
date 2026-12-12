"""Tests for the port-scan detector: thresholds, window edges, grouping, ordering, evidence."""

from __future__ import annotations

import ipaddress
import random
import unittest
from pathlib import Path

from network_anomaly_detector.config import PortScanConfig, parse_config
from network_anomaly_detector.detectors.port_scan import detect_port_scans
from network_anomaly_detector.engine import run_detectors
from network_anomaly_detector.networks import NetworkClassifier
from network_anomaly_detector.reader import ConnRecord, read_conn_log

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SCANNER, TARGET, OTHER = "192.0.2.66", "203.0.113.5", "198.51.100.7"
INTERNAL = NetworkClassifier([ipaddress.ip_network("192.0.2.0/24")])
T0 = 1_700_000_000.0

_counter = 0


def rec(ts: float, port: int | None, orig: str = SCANNER, resp: str = TARGET,
        proto: str | None = "tcp", state: str | None = "REJ") -> ConnRecord:
    global _counter
    _counter += 1
    return ConnRecord(line_number=_counter, ts=T0 + ts, uid=f"C{_counter:06d}", orig_h=orig,
                      resp_h=resp, orig_p=40000, resp_p=port, proto=proto, conn_state=state)


def scan(start: float, ports: range | list[int], step: float = 1.0, **kw) -> list[ConnRecord]:
    return [rec(start + i * step, p, **kw) for i, p in enumerate(ports)]


def detect(records, threshold: int = 10, window: float = 60, max_uids: int = 20, classifier=INTERNAL):
    rule = PortScanConfig(enabled=True, distinct_ports_threshold=threshold, window_seconds=window)
    return detect_port_scans(records, rule, classifier, max_uids)


class ThresholdTests(unittest.TestCase):
    def test_one_below_threshold_no_alert(self) -> None:
        self.assertEqual(detect(scan(0, range(1, 10))), [])

    def test_exactly_threshold_alerts(self) -> None:
        alerts = detect(scan(0, range(1, 11)))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["peak_distinct_ports_in_window"], 10)

    def test_above_threshold_gives_one_alert_not_many(self) -> None:
        alerts = detect(scan(0, range(1, 501), step=0.01))
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a.observed["distinct_ports_total"], 500)
        self.assertEqual(a.observed["connections"], 500)
        self.assertEqual(a.evidence_uid_count, 500)

    def test_many_connections_to_one_port_is_not_a_scan(self) -> None:
        self.assertEqual(detect(scan(0, [443] * 200, step=0.1)), [])


class WindowTests(unittest.TestCase):
    def test_window_edge_is_inclusive(self) -> None:
        # First and last connection exactly W seconds apart: same window.
        self.assertEqual(len(detect([rec(0, 1), rec(30, 2), rec(60, 3)], threshold=3)), 1)

    def test_just_outside_window_no_alert(self) -> None:
        self.assertEqual(detect([rec(0, 1), rec(30, 2), rec(60.001, 3)], threshold=3), [])

    def test_sliding_window_catches_scan_across_a_fixed_bucket_edge(self) -> None:
        # Fixed 0-60 / 60-120 buckets would see 2 ports each; a sliding window sees 4.
        alerts = detect([rec(50, 1), rec(55, 2), rec(65, 3), rec(70, 4)], threshold=4)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].first_seen, T0 + 50)
        self.assertEqual(alerts[0].last_seen, T0 + 70)

    def test_slow_scan_below_rate_is_not_detected(self) -> None:
        # Documented limitation: 1 port every 10 s never puts 10 ports in a 60 s window.
        self.assertEqual(detect(scan(0, range(1, 101), step=10.0)), [])

    def test_episode_starts_at_the_triggering_window(self) -> None:
        # An old connection outside the window is not part of the alert.
        records = [rec(0, 9999)] + scan(100, range(1, 11))
        a = detect(records)[0]
        self.assertEqual(a.first_seen, T0 + 100)
        self.assertEqual(a.evidence_uid_count, 10)

    def test_earlier_unneeded_connection_inside_window_is_not_pulled_in(self) -> None:
        # A normal connection to port 1, 30 s before the scan, is in the window
        # but adds no new port (the scan hits port 1 again), so it is not needed
        # to reach the threshold and the episode starts with the scan.
        records = [rec(0, 1, state="SF")] + scan(30, range(1, 11))
        a = detect(records)[0]
        self.assertEqual(a.first_seen, T0 + 30)
        self.assertEqual(a.observed["conn_states"], {"REJ": 10})
        self.assertEqual(a.evidence_uid_count, 10)

    def test_earlier_connection_that_is_needed_is_included(self) -> None:
        # Here the earlier port 443 is one of the 10 distinct ports at the moment
        # the threshold is reached, so it belongs to the episode.
        records = [rec(0, 443, state="SF")] + scan(30, range(1, 11))
        a = detect(records)[0]
        self.assertEqual(a.first_seen, T0)
        self.assertEqual(a.observed["peak_distinct_ports_in_window"], 11)


class EpisodeTests(unittest.TestCase):
    def test_two_episodes_separated_by_quiet_gap(self) -> None:
        first = scan(0, range(1, 11))                 # last ts = 9
        second = scan(9 + 60.5, range(100, 110))      # gap 60.5 > W
        alerts = detect(first + second)
        self.assertEqual(len(alerts), 2)
        self.assertNotEqual(alerts[0].alert_id, alerts[1].alert_id)
        self.assertEqual([a.evidence_uid_count for a in alerts], [10, 10])

    def test_gap_of_exactly_window_keeps_episode_open(self) -> None:
        first = scan(0, range(1, 11))                 # last ts = 9
        second = scan(9 + 60, range(100, 110))        # gap exactly W
        alerts = detect(first + second)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].evidence_uid_count, 20)
        self.assertEqual(alerts[0].observed["distinct_ports_total"], 20)

    def test_trailing_quiet_traffic_after_gap_is_not_an_alert(self) -> None:
        records = scan(0, range(1, 11)) + [rec(500, 22), rec(501, 80)]
        alerts = detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].evidence_uid_count, 10)


class GroupingTests(unittest.TestCase):
    def test_pairs_are_not_combined(self) -> None:
        records = (scan(0, range(1, 6)) + scan(0, range(6, 11), resp=OTHER)
                   + scan(0, range(1, 6), orig="192.0.2.77"))
        self.assertEqual(detect(records), [])

    def test_two_scanners_two_alerts(self) -> None:
        records = scan(0, range(1, 11)) + scan(0, range(1, 11), orig="192.0.2.77")
        alerts = detect(records)
        self.assertEqual(sorted(a.hosts["originator"] for a in alerts), ["192.0.2.66", "192.0.2.77"])

    def test_tcp_and_udp_same_number_are_distinct(self) -> None:
        records = [rec(0, 53, proto="tcp"), rec(1, 53, proto="udp"), rec(2, 80)]
        alerts = detect(records, threshold=3)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["ports_sample"], ["53/tcp", "53/udp", "80/tcp"])

    def test_icmp_and_missing_fields_are_excluded(self) -> None:
        records = [rec(0, 1), rec(1, 2), rec(2, 3, proto="icmp"), rec(3, None), rec(4, 4, proto=None)]
        self.assertEqual(detect(records, threshold=3), [])


class OrderingTests(unittest.TestCase):
    def test_input_order_does_not_change_result(self) -> None:
        records = scan(0, range(1, 31), step=0.5) + scan(0, range(1, 4), resp=OTHER)
        expected = [a.to_dict() for a in detect(records)]
        shuffled = records[:]
        random.Random(1234).shuffle(shuffled)
        self.assertEqual([a.to_dict() for a in detect(shuffled)], expected)
        self.assertEqual([a.to_dict() for a in detect(list(reversed(records)))], expected)


class EvidenceTests(unittest.TestCase):
    def test_uids_capped_and_truncation_reported(self) -> None:
        a = detect(scan(0, range(1, 13)), max_uids=5)[0]
        d = a.to_dict()
        self.assertEqual(len(d["evidence"]["uids"]), 5)
        self.assertEqual(d["evidence"]["uid_count"], 12)
        self.assertTrue(d["evidence"]["uids_truncated"])

    def test_alert_contents(self) -> None:
        records = scan(0, range(1, 11)) + [rec(10, 11, state="S0")]
        d = detect(records)[0].to_dict()
        self.assertEqual(d["rule"], "port_scan")
        self.assertEqual(d["hosts"], {"originator": SCANNER, "originator_internal": True,
                                      "target": TARGET, "target_internal": False})
        self.assertEqual(d["observed"]["conn_states"], {"REJ": 10, "S0": 1})
        self.assertEqual(d["threshold"], {"distinct_ports_threshold": 10, "window_seconds": 60})
        self.assertEqual(d["first_seen_utc"], "2023-11-14T22:13:20.000Z")
        self.assertIn("not proof", d["note"])

    def test_internal_unknown_without_networks(self) -> None:
        a = detect(scan(0, range(1, 11)), classifier=NetworkClassifier([]))[0]
        self.assertIsNone(a.hosts["originator_internal"])
        self.assertIsNone(a.hosts["target_internal"])

    def test_alert_id_is_deterministic(self) -> None:
        records = scan(0, range(1, 11))
        self.assertEqual(detect(records)[0].alert_id, detect(list(records))[0].alert_id)


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.result = read_conn_log(FIXTURES / "port_scan_small.jsonl")

    def config(self, enabled: bool):
        return parse_config({
            "schema_version": 1, "internal_networks": ["192.0.2.0/24"],
            "rules": {
                "port_scan": {"enabled": enabled, "distinct_ports_threshold": 10, "window_seconds": 60},
                "connection_burst": {"enabled": False, "connections_threshold": 20, "window_seconds": 10},
                "outbound_transfer": {"enabled": False, "bytes_threshold": 1_000_000, "window_seconds": 300},
            },
        })

    def test_fixture_gives_one_alert_for_the_scanner_only(self) -> None:
        alerts = run_detectors(self.result.records, self.config(True))
        self.assertEqual(len(alerts), 1)
        d = alerts[0].to_dict()
        self.assertEqual((d["hosts"]["originator"], d["hosts"]["target"]), (SCANNER, TARGET))
        self.assertEqual(d["observed"]["distinct_ports_total"], 12)  # ICMP record excluded
        self.assertEqual(d["evidence"]["uids"][0], "CSCAN001")

    def test_disabled_rule_produces_nothing(self) -> None:
        self.assertEqual(run_detectors(self.result.records, self.config(False)), [])


if __name__ == "__main__":
    unittest.main()
