"""Tests for the large outbound transfer detector."""

from __future__ import annotations

import ipaddress
import random
import unittest
from itertools import count

from network_anomaly_detector.config import OutboundTransferConfig
from network_anomaly_detector.detectors.outbound_transfer import detect_outbound_transfers
from network_anomaly_detector.networks import NetworkClassifier
from network_anomaly_detector.reader import ConnRecord

IN1, IN2 = "192.0.2.40", "192.0.2.50"
EXT1, EXT2 = "198.51.100.7", "203.0.113.9"
CLASSIFIER = NetworkClassifier([ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8::/32")])
T0 = 1_700_000_000.0
MB = 1_000_000
_ids = count(1)


def rec(ts: float, orig: str = IN1, resp: str = EXT1, ob: int | None = 0, rb: int | None = 0,
        oib: int | None = None, rib: int | None = None, missed: int | None = 0) -> ConnRecord:
    n = next(_ids)
    return ConnRecord(line_number=n, ts=T0 + ts, uid=f"X{n:06d}", orig_h=orig, resp_h=resp,
                      orig_p=50000, resp_p=443, proto="tcp", conn_state="SF",
                      orig_bytes=ob, resp_bytes=rb, orig_ip_bytes=oib, resp_ip_bytes=rib,
                      missed_bytes=missed)


def detect(records, threshold: int = 50 * MB, window: float = 300, max_uids: int = 20, classifier=CLASSIFIER):
    rule = OutboundTransferConfig(enabled=True, bytes_threshold=threshold, window_seconds=window)
    return detect_outbound_transfers(records, rule, classifier, max_uids)


class ThresholdTests(unittest.TestCase):
    def test_one_byte_below(self) -> None:
        self.assertEqual(detect([rec(0, ob=50 * MB - 1)]), [])

    def test_exactly_threshold_single_connection(self) -> None:
        alerts = detect([rec(0, ob=50 * MB)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].observed["bytes_sent_total"], 50 * MB)

    def test_sum_across_connections_and_destinations(self) -> None:
        records = [rec(0, resp=EXT1, ob=20 * MB), rec(60, resp=EXT2, ob=20 * MB), rec(120, resp=EXT1, ob=15 * MB)]
        a = detect(records)[0]
        self.assertEqual(a.observed["bytes_sent_total"], 55 * MB)
        self.assertEqual(a.observed["bytes_by_destination"], {EXT1: 35 * MB, EXT2: 20 * MB})
        self.assertEqual(a.observed["external_destinations"], 2)
        self.assertEqual(a.hosts, {"internal_host": IN1})


class DirectionTests(unittest.TestCase):
    def test_internal_responder_counts_resp_bytes(self) -> None:
        # External client downloads 60 MB from an internal server.
        a = detect([rec(0, orig=EXT2, resp=IN2, ob=2000, rb=60 * MB)])[0]
        self.assertEqual(a.hosts["internal_host"], IN2)
        self.assertEqual(a.observed["bytes_by_destination"], {EXT2: 60 * MB})
        self.assertEqual(a.observed["connections_by_direction"],
                         {"internal_originated": 0, "external_originated": 1})

    def test_both_directions_add_up_for_one_host(self) -> None:
        records = [rec(0, orig=IN1, resp=EXT1, ob=30 * MB), rec(10, orig=EXT2, resp=IN1, rb=30 * MB)]
        a = detect(records)[0]
        self.assertEqual(a.observed["bytes_sent_total"], 60 * MB)
        self.assertEqual(a.observed["connections_by_direction"],
                         {"internal_originated": 1, "external_originated": 1})

    def test_traffic_that_is_not_outbound_is_ignored(self) -> None:
        records = [
            rec(0, orig=IN1, resp=IN2, ob=500 * MB),               # internal -> internal
            rec(1, orig=EXT1, resp=IN1, ob=500 * MB, rb=100),     # external uploads into the network
            rec(2, orig=EXT1, resp=EXT2, ob=500 * MB),            # external -> external
            rec(3, orig=IN1, resp=EXT1, ob=100, rb=500 * MB),     # internal host downloads (inbound)
        ]
        self.assertEqual(detect(records), [])

    def test_missing_and_zero_bytes_are_ignored(self) -> None:
        records = [rec(0, ob=None), rec(1, ob=0)] + [rec(2, ob=10)]
        self.assertEqual(detect(records, threshold=11), [])

    def test_ipv6_internal_host(self) -> None:
        a = detect([rec(0, orig="2001:db8::1", resp="2001:db9::5", ob=50 * MB)])[0]
        self.assertEqual(a.hosts["internal_host"], "2001:db8::1")

    def test_no_internal_networks_means_no_alerts(self) -> None:
        self.assertEqual(detect([rec(0, ob=500 * MB)], classifier=NetworkClassifier([])), [])


class WindowTests(unittest.TestCase):
    def test_window_edge_inclusive(self) -> None:
        self.assertEqual(len(detect([rec(0, ob=25 * MB), rec(300, ob=25 * MB)])), 1)

    def test_just_outside_window(self) -> None:
        self.assertEqual(detect([rec(0, ob=25 * MB), rec(300.001, ob=25 * MB)]), [])

    def test_lab1_double_upload_is_one_episode(self) -> None:
        # Mirrors lab1: two ~52.4 MB uploads 62 s apart, each with a small control connection.
        records = [rec(0, ob=499), rec(0.01, ob=52_428_837), rec(62, ob=498), rec(62.01, ob=52_428_837)]
        alerts = detect(records)
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a.first_seen, T0 + 0.01)   # starts at the transfer, not the control connection
        self.assertEqual(a.observed["connections"], 3)
        self.assertEqual(a.observed["bytes_sent_total"], 2 * 52_428_837 + 498)

    def test_two_episodes_after_long_gap(self) -> None:
        records = [rec(0, ob=60 * MB), rec(301, ob=60 * MB)]
        self.assertEqual(len(detect(records)), 2)

    def test_earlier_small_traffic_not_pulled_in(self) -> None:
        records = [rec(0, ob=1000), rec(50, ob=1000), rec(100, ob=50 * MB)]
        a = detect(records)[0]
        self.assertEqual(a.first_seen, T0 + 100)
        self.assertEqual(a.observed["peak_bytes_in_window"], 50 * MB + 2000)
        self.assertEqual(a.observed["bytes_sent_total"], 50 * MB)
        self.assertIn("peak is higher than the alert total", a.summary)

    def test_no_peak_explanation_when_peak_is_not_higher(self) -> None:
        a = detect([rec(0, ob=50 * MB)])[0]
        self.assertNotIn("peak is higher", a.summary)


class EvidenceTests(unittest.TestCase):
    def test_capture_loss_is_reported_and_warned(self) -> None:
        records = [rec(0, ob=30 * MB, oib=31 * MB, missed=0),
                   rec(10, ob=30 * MB, oib=2 * MB, missed=28 * MB),
                   rec(20, ob=5 * MB, oib=None, missed=None)]
        d = detect(records)[0].to_dict()
        obs = d["observed"]
        self.assertEqual(obs["ip_bytes_sent_total"], 33 * MB)
        self.assertEqual(obs["connections_without_ip_bytes"], 1)
        self.assertEqual(obs["connections_with_missed_bytes"], 1)
        self.assertEqual(obs["missed_bytes_total"], 28 * MB)
        self.assertEqual(len(d["warnings"]), 1)
        self.assertIn("missed_bytes", d["warnings"][0])

    def test_no_warning_without_loss(self) -> None:
        self.assertEqual(detect([rec(0, ob=60 * MB)])[0].warnings, ())

    def test_evidence_lists_biggest_first_and_is_capped(self) -> None:
        big = rec(0, ob=50 * MB)
        small = [rec(1 + i, ob=1000) for i in range(30)]  # absorbed into the open episode
        records = small + [big]
        d = detect(records, max_uids=5)[0].to_dict()
        self.assertEqual(d["evidence"]["uid_count"], 31)
        self.assertEqual(d["evidence"]["uids"][0], big.uid)
        self.assertEqual(len(d["evidence"]["uids"]), 5)
        self.assertTrue(d["evidence"]["uids_truncated"])

    def test_cap_never_hides_a_later_big_transfer(self) -> None:
        # The episode starts with a 30 MB transfer, then small ones, then 40 MB.
        first = rec(0, ob=30 * MB)
        small = [rec(10 + i, ob=1000) for i in range(5)]
        late_big = rec(100, ob=40 * MB)
        d = detect([first, *small, late_big], max_uids=2)[0].to_dict()
        self.assertEqual(d["evidence"]["uid_count"], 7)
        self.assertEqual(d["evidence"]["uids"], [late_big.uid, first.uid])

    def test_threshold_documents_the_measure(self) -> None:
        t = detect([rec(0, ob=60 * MB)])[0].threshold
        self.assertEqual(t["bytes_threshold"], 50 * MB)
        self.assertIn("orig_bytes", t["measure"])
        self.assertIn("resp_bytes", t["measure"])

    def test_hosts_grouped_separately_and_order_independent(self) -> None:
        records = [rec(i * 10, orig=IN1, ob=10 * MB) for i in range(6)] + \
                  [rec(i * 10, orig=IN2, ob=8 * MB) for i in range(6)]
        expected = [a.to_dict() for a in detect(records)]
        self.assertEqual([a["hosts"]["internal_host"] for a in expected], [IN1])
        shuffled = records[:]
        random.Random(3).shuffle(shuffled)
        self.assertEqual([a.to_dict() for a in detect(shuffled)], expected)


if __name__ == "__main__":
    unittest.main()
