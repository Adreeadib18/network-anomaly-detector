"""Tests for the connection-burst detector."""

from __future__ import annotations

import ipaddress
import random
import unittest
from itertools import count

from network_anomaly_detector.config import ConnectionBurstConfig
from network_anomaly_detector.detectors.connection_burst import detect_connection_bursts
from network_anomaly_detector.networks import NetworkClassifier
from network_anomaly_detector.reader import ConnRecord

SRC, OTHER_SRC = "192.0.2.30", "203.0.113.77"
TGT, TGT2 = "203.0.113.5", "198.51.100.7"
INTERNAL = NetworkClassifier([ipaddress.ip_network("192.0.2.0/24")])
T0 = 1_700_000_000.0
STEP = 0.125  # exactly representable in binary, so window-edge arithmetic is exact
_ids = count(1)


def rec(ts: float, orig: str = SRC, resp: str = TGT, port: int | None = 80,
        proto: str | None = "tcp", state: str | None = "SF") -> ConnRecord:
    n = next(_ids)
    return ConnRecord(line_number=n, ts=T0 + ts, uid=f"B{n:06d}", orig_h=orig, resp_h=resp,
                      orig_p=40000, resp_p=port, proto=proto, conn_state=state)


def burst(start: float, n: int, step: float = STEP, **kw) -> list[ConnRecord]:
    return [rec(start + i * step, **kw) for i in range(n)]


def detect(records, threshold: int = 10, window: float = 10, max_uids: int = 20, classifier=INTERNAL):
    rule = ConnectionBurstConfig(enabled=True, connections_threshold=threshold, window_seconds=window)
    return detect_connection_bursts(records, rule, classifier, max_uids)


class ThresholdTests(unittest.TestCase):
    def test_one_below_threshold(self) -> None:
        self.assertEqual(detect(burst(0, 9)), [])

    def test_exactly_threshold(self) -> None:
        alerts = detect(burst(0, 10))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["peak_connections_in_window"], 10)

    def test_above_threshold_one_alert(self) -> None:
        alerts = detect(burst(0, 150, step=0.027))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["connections"], 150)
        self.assertEqual(alerts[0].evidence_uid_count, 150)

    def test_repeated_connections_to_one_port_count(self) -> None:
        # Unlike the port-scan rule, the same port over and over is still a burst.
        a = detect(burst(0, 12, port=8080))[0]
        self.assertEqual(a.observed["top_services"], {"8080/tcp": 12})
        self.assertEqual(a.observed["distinct_targets"], 1)


class WindowTests(unittest.TestCase):
    def test_window_edge_inclusive(self) -> None:
        self.assertEqual(len(detect([rec(0), rec(5), rec(10)], threshold=3)), 1)

    def test_just_outside_window(self) -> None:
        self.assertEqual(detect([rec(0), rec(5), rec(10.001)], threshold=3), [])

    def test_steady_rate_below_threshold_never_alerts(self) -> None:
        # 1 connection per second for 10 minutes: at most 11 in any inclusive 10 s window.
        self.assertEqual(detect(burst(0, 600, step=1.0), threshold=12), [])

    def test_earlier_traffic_outside_window_is_not_included(self) -> None:
        records = [rec(0), rec(1), rec(2)] + burst(15, 10)
        a = detect(records)[0]
        self.assertEqual(a.first_seen, T0 + 15)
        self.assertEqual(a.evidence_uid_count, 10)

    def test_earlier_traffic_inside_window_counts(self) -> None:
        # For a count, every connection in the window is needed to reach the
        # threshold, so the earlier ones are part of the episode.
        records = [rec(0), rec(1), rec(2)] + burst(5, 7)
        a = detect(records)[0]
        self.assertEqual(a.first_seen, T0)
        self.assertEqual(a.evidence_uid_count, 10)


class EpisodeTests(unittest.TestCase):
    def test_two_episodes(self) -> None:
        first = burst(0, 10)                       # last ts 1.125
        second = burst(1.125 + 10.5, 10)           # gap 10.5 > W
        self.assertEqual([a.evidence_uid_count for a in detect(first + second)], [10, 10])

    def test_gap_equal_to_window_is_one_episode(self) -> None:
        first = burst(0, 10)                       # last ts 1.125
        second = burst(1.125 + 10, 10)             # gap exactly W
        alerts = detect(first + second)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].evidence_uid_count, 20)


class GroupingTests(unittest.TestCase):
    def test_counts_across_targets_ports_and_protocols(self) -> None:
        records = ([rec(i * 0.1, resp=TGT, port=80) for i in range(4)]
                   + [rec(1 + i * 0.1, resp=TGT2, port=53, proto="udp") for i in range(4)]
                   + [rec(2 + i * 0.1, resp=TGT2, port=0, proto="icmp") for i in range(2)])
        a = detect(records)[0]
        self.assertEqual(a.observed["distinct_targets"], 2)
        self.assertEqual(a.observed["top_targets"], {TGT2: 6, TGT: 4})
        self.assertEqual(a.observed["top_services"], {"53/udp": 4, "80/tcp": 4, "icmp": 2})
        self.assertEqual(a.observed["protocols"], {"tcp": 4, "udp": 4, "icmp": 2})

    def test_originators_not_combined(self) -> None:
        self.assertEqual(detect(burst(0, 6) + burst(0, 6, orig=OTHER_SRC)), [])

    def test_external_originator_classified(self) -> None:
        a = detect(burst(0, 10, orig=OTHER_SRC, resp="192.0.2.5"))[0]
        self.assertEqual(a.hosts, {"originator": OTHER_SRC, "originator_internal": False})

    def test_missing_optional_fields_still_count(self) -> None:
        a = detect(burst(0, 10, port=None, proto=None, state=None))[0]
        self.assertEqual(a.observed["top_services"], {"unknown": 10})
        self.assertEqual(a.observed["conn_states"], {"unknown": 10})


class OrderingAndEvidenceTests(unittest.TestCase):
    def test_input_order_does_not_matter(self) -> None:
        records = burst(0, 30, step=0.2) + burst(0, 5, orig=OTHER_SRC)
        expected = [a.to_dict() for a in detect(records)]
        shuffled = records[:]
        random.Random(99).shuffle(shuffled)
        self.assertEqual([a.to_dict() for a in detect(shuffled)], expected)

    def test_uid_cap(self) -> None:
        d = detect(burst(0, 30), max_uids=5)[0].to_dict()
        self.assertEqual(len(d["evidence"]["uids"]), 5)
        self.assertEqual(d["evidence"]["uid_count"], 30)
        self.assertTrue(d["evidence"]["uids_truncated"])

    def test_alert_shape(self) -> None:
        d = detect(burst(0, 10))[0].to_dict()
        self.assertEqual(d["rule"], "connection_burst")
        self.assertEqual(d["threshold"], {"connections_threshold": 10, "window_seconds": 10})
        self.assertEqual(d["warnings"], [])
        self.assertIn("not proof", d["note"])


if __name__ == "__main__":
    unittest.main()
