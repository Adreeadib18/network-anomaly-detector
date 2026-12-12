"""Tests for config loading/validation and internal/external classification."""

from __future__ import annotations

import copy
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from network_anomaly_detector.config import ConfigError, load_config, parse_config
from network_anomaly_detector.networks import NetworkClassifier

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"

VALID = {
    "schema_version": 1,
    "internal_networks": ["192.0.2.0/24"],
    "max_evidence_uids": 5,
    "rules": {
        "port_scan": {"enabled": True, "distinct_ports_threshold": 10, "window_seconds": 60},
        "connection_burst": {"enabled": True, "connections_threshold": 20, "window_seconds": 10},
        "outbound_transfer": {"enabled": True, "bytes_threshold": 1_000_000, "window_seconds": 300},
    },
}


def with_change(path: list[str], value: object) -> dict:
    data = copy.deepcopy(VALID)
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return data


def without(path: list[str]) -> dict:
    data = copy.deepcopy(VALID)
    target = data
    for key in path[:-1]:
        target = target[key]
    del target[path[-1]]
    return data


class ConfigTests(unittest.TestCase):
    def test_valid_config(self) -> None:
        cfg = parse_config(VALID)
        self.assertEqual(cfg.port_scan.distinct_ports_threshold, 10)
        self.assertEqual(cfg.port_scan.window_seconds, 60.0)
        self.assertEqual(cfg.connection_burst.connections_threshold, 20)
        self.assertEqual(cfg.connection_burst.window_seconds, 10.0)
        self.assertEqual(cfg.outbound_transfer.bytes_threshold, 1_000_000)
        self.assertEqual(cfg.outbound_transfer.window_seconds, 300.0)
        self.assertTrue(cfg.port_scan.enabled and cfg.connection_burst.enabled and cfg.outbound_transfer.enabled)
        self.assertEqual(cfg.max_evidence_uids, 5)
        self.assertEqual(cfg.internal_networks, (ipaddress.ip_network("192.0.2.0/24"),))

    def test_defaults(self) -> None:
        data = copy.deepcopy(VALID)
        del data["max_evidence_uids"]
        for rule in data["rules"].values():
            del rule["enabled"]
        cfg = parse_config(data)
        self.assertEqual(cfg.max_evidence_uids, 20)
        self.assertTrue(cfg.port_scan.enabled and cfg.connection_burst.enabled and cfg.outbound_transfer.enabled)

    def test_no_networks_allowed_when_outbound_disabled(self) -> None:
        data = with_change(["rules", "outbound_transfer", "enabled"], False)
        del data["internal_networks"]
        self.assertEqual(parse_config(data).internal_networks, ())

    def test_outbound_requires_networks(self) -> None:
        with self.assertRaisesRegex(ConfigError, "needs internal_networks"):
            parse_config(with_change(["internal_networks"], []))

    def test_shipped_config_files_are_valid(self) -> None:
        for path in (ROOT / "config.json", FIXTURES / "config_test.json"):
            with self.subTest(path=path.name):
                load_config(path)

    def test_invalid_values_are_rejected(self) -> None:
        ps, cb, ot = ["rules", "port_scan"], ["rules", "connection_burst"], ["rules", "outbound_transfer"]
        cases = {
            "unknown top-level key": (["thresholds"], {}),
            "typo in rule key": (ps + ["window_second"], 60),
            "unknown rule": (["rules", "dns_tunnel"], {}),
            "wrong schema version": (["schema_version"], 2),
            "threshold is bool": (ps + ["distinct_ports_threshold"], True),
            "threshold is float": (ps + ["distinct_ports_threshold"], 10.5),
            "threshold is 1": (ps + ["distinct_ports_threshold"], 1),
            "threshold is string": (ps + ["distinct_ports_threshold"], "10"),
            "window is zero": (ps + ["window_seconds"], 0),
            "window is negative": (ps + ["window_seconds"], -5),
            "window is NaN": (ps + ["window_seconds"], float("nan")),
            "window over a day": (ps + ["window_seconds"], 86_401),
            "enabled is string": (ps + ["enabled"], "yes"),
            "burst threshold is 1": (cb + ["connections_threshold"], 1),
            "burst threshold is float": (cb + ["connections_threshold"], 20.0),
            "burst window is zero": (cb + ["window_seconds"], 0),
            "burst typo": (cb + ["connection_threshold"], 20),
            "bytes threshold is zero": (ot + ["bytes_threshold"], 0),
            "bytes threshold is string": (ot + ["bytes_threshold"], "50MB"),
            "bytes threshold is negative": (ot + ["bytes_threshold"], -1),
            "outbound window over a day": (ot + ["window_seconds"], 100_000),
            "outbound enabled is null": (ot + ["enabled"], None),
            "networks not a list": (["internal_networks"], "192.0.2.0/24"),
            "network invalid": (["internal_networks"], ["192.0.2.0/33"]),
            "network has host bits": (["internal_networks"], ["192.0.2.5/24"]),
            "network not a string": (["internal_networks"], [42]),
            "max uids zero": (["max_evidence_uids"], 0),
        }
        for name, (path, value) in cases.items():
            with self.subTest(name):
                with self.assertRaises(ConfigError):
                    parse_config(with_change(path, value))

    def test_missing_required_parts(self) -> None:
        for remove in (["rules"],
                       ["rules", "port_scan"], ["rules", "connection_burst"], ["rules", "outbound_transfer"],
                       ["rules", "port_scan", "window_seconds"],
                       ["rules", "port_scan", "distinct_ports_threshold"],
                       ["rules", "connection_burst", "connections_threshold"],
                       ["rules", "outbound_transfer", "bytes_threshold"],
                       ["rules", "outbound_transfer", "window_seconds"]):
            with self.subTest(remove=".".join(remove)):
                with self.assertRaises(ConfigError):
                    parse_config(without(remove))

    def test_not_an_object(self) -> None:
        with self.assertRaises(ConfigError):
            parse_config([1, 2, 3])

    def test_file_errors(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bad = Path(tmp.name) / "bad.json"
        bad.write_text("{ not json", encoding="utf-8")
        with self.assertRaisesRegex(ConfigError, "not valid JSON"):
            load_config(bad)
        with self.assertRaisesRegex(ConfigError, "cannot read"):
            load_config(Path(tmp.name) / "missing.json")

    def test_file_with_bom_loads(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "bom.json"
        path.write_bytes(b"\xef\xbb\xbf" + json.dumps(VALID).encode("utf-8"))
        self.assertEqual(load_config(path).port_scan.distinct_ports_threshold, 10)


class ClassifierTests(unittest.TestCase):
    def test_ipv4_and_ipv6(self) -> None:
        c = NetworkClassifier([ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8::/32")])
        self.assertTrue(c.is_internal("192.0.2.200"))
        self.assertFalse(c.is_internal("203.0.113.5"))
        self.assertTrue(c.is_internal("2001:db8::1"))
        self.assertFalse(c.is_internal("2001:db9::1"))

    def test_boundaries_of_a_lab_range(self) -> None:
        c = NetworkClassifier([ipaddress.ip_network("172.30.0.0/26")])
        self.assertTrue(c.is_internal("172.30.0.0"))
        self.assertTrue(c.is_internal("172.30.0.63"))
        self.assertFalse(c.is_internal("172.30.0.64"))
        self.assertFalse(c.is_internal("172.30.0.100"))

    def test_unknown_when_nothing_configured(self) -> None:
        c = NetworkClassifier([])
        self.assertFalse(c.configured)
        self.assertIsNone(c.is_internal("10.0.0.1"))


if __name__ == "__main__":
    unittest.main()
