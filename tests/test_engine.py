"""Tests for the engine: all rules together, ordering and related-alert links."""

from __future__ import annotations

import unittest
from pathlib import Path

from network_anomaly_detector.alerts import Alert
from network_anomaly_detector.config import load_config, parse_config
from network_anomaly_detector.engine import link_related, run_detectors
from network_anomaly_detector.reader import ConnRecord, read_conn_log

FIXTURES = Path(__file__).resolve().parent / "fixtures"
T0 = 1_700_000_000.0


def alert(alert_id: str, rule: str, first: float, last: float, **hosts) -> Alert:
    return Alert(alert_id=alert_id, rule=rule, title="t", summary="s", first_seen=first, last_seen=last,
                 hosts=hosts, observed={}, threshold={}, evidence_uids=(), evidence_uid_count=0)


class LinkRelatedTests(unittest.TestCase):
    def test_same_host_overlapping_different_rules_are_linked(self) -> None:
        a = alert("a", "port_scan", 0, 10, originator="h")
        b = alert("b", "connection_burst", 5, 20, originator="h")
        la, lb = link_related([a, b])
        self.assertEqual(la.related_alert_ids, ("b",))
        self.assertEqual(lb.related_alert_ids, ("a",))

    def test_touching_ranges_count_as_overlap(self) -> None:
        a = alert("a", "port_scan", 0, 10, originator="h")
        b = alert("b", "connection_burst", 10, 20, originator="h")
        self.assertEqual(link_related([a, b])[0].related_alert_ids, ("b",))

    def test_no_link_without_overlap_other_host_or_same_rule(self) -> None:
        alerts = [
            alert("a", "port_scan", 0, 10, originator="h"),
            alert("b", "connection_burst", 10.5, 20, originator="h"),   # later
            alert("c", "connection_burst", 0, 10, originator="other"),  # other host
            alert("d", "port_scan", 0, 10, originator="h"),             # same rule
        ]
        self.assertTrue(all(x.related_alert_ids == () for x in link_related(alerts)))

    def test_transfer_links_by_internal_host(self) -> None:
        a = alert("a", "connection_burst", 0, 10, originator="h")
        b = alert("b", "outbound_transfer", 3, 4, internal_host="h")
        self.assertEqual(link_related([a, b])[1].related_alert_ids, ("a",))


class FixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = load_config(FIXTURES / "config_test.json")

    def run_fixture(self, name: str):
        return [a.to_dict() for a in run_detectors(read_conn_log(FIXTURES / name).records, self.config)]

    def test_burst_transfer_fixture(self) -> None:
        alerts = self.run_fixture("burst_transfer_small.jsonl")
        summary = [(a["rule"], a["hosts"].get("originator") or a["hosts"].get("internal_host")) for a in alerts]
        self.assertEqual(summary, [("connection_burst", "192.0.2.30"),
                                   ("outbound_transfer", "192.0.2.40"),
                                   ("outbound_transfer", "192.0.2.50")])
        burst, upload, server = alerts
        self.assertEqual(burst["observed"]["connections"], 25)
        self.assertEqual(upload["observed"]["bytes_sent_total"], 1_100_000)
        self.assertEqual(upload["observed"]["missed_bytes_total"], 400_000)
        self.assertEqual(upload["evidence"]["uids"], ["CUPL001", "CUPL002"])
        self.assertEqual(len(upload["warnings"]), 1)
        self.assertEqual(server["observed"]["connections_by_direction"],
                         {"internal_originated": 0, "external_originated": 1})
        self.assertEqual(server["evidence"]["uids"], ["CDNL001"])
        self.assertTrue(all(a["related_alert_ids"] == [] for a in alerts))

    def test_no_alerts_on_quiet_fixtures(self) -> None:
        for name in ("valid_small.jsonl", "mixed_bad.jsonl"):
            with self.subTest(name):
                self.assertEqual(self.run_fixture(name), [])

    def test_scan_that_is_also_a_burst_gives_two_linked_alerts(self) -> None:
        cfg = parse_config({
            "schema_version": 1, "internal_networks": ["192.0.2.0/24"],
            "rules": {
                "port_scan": {"distinct_ports_threshold": 10, "window_seconds": 60},
                "connection_burst": {"connections_threshold": 10, "window_seconds": 10},
                "outbound_transfer": {"bytes_threshold": 1_000_000, "window_seconds": 300},
            },
        })
        records = [ConnRecord(line_number=i, ts=T0 + i * 0.01, uid=f"S{i:03d}", orig_h="192.0.2.66",
                              resp_h="203.0.113.5", resp_p=1000 + i, proto="tcp", conn_state="REJ")
                   for i in range(20)]
        alerts = run_detectors(records, cfg)
        self.assertEqual(sorted(a.rule for a in alerts), ["connection_burst", "port_scan"])
        by_rule = {a.rule: a for a in alerts}
        self.assertEqual(by_rule["port_scan"].related_alert_ids, (by_rule["connection_burst"].alert_id,))
        self.assertEqual(by_rule["connection_burst"].related_alert_ids, (by_rule["port_scan"].alert_id,))


if __name__ == "__main__":
    unittest.main()
