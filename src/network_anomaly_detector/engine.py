"""Runs every enabled detector, links related alerts and returns them in a stable order."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from .alerts import Alert
from .config import Config
from .detectors.connection_burst import detect_connection_bursts
from .detectors.outbound_transfer import detect_outbound_transfers
from .detectors.port_scan import detect_port_scans
from .networks import NetworkClassifier
from .reader import ConnRecord


def _overlap(a: Alert, b: Alert) -> bool:
    return a.first_seen <= b.last_seen and b.first_seen <= a.last_seen


def link_related(alerts: list[Alert]) -> list[Alert]:
    """Alerts from different rules about the same host at overlapping times
    describe the same activity (e.g. a fast port scan is also a connection
    burst). Both are kept, and each lists the other in related_alert_ids."""
    linked = []
    for a in alerts:
        related = tuple(
            b.alert_id for b in alerts
            if b is not a and b.rule != a.rule and b.subject_host == a.subject_host and _overlap(a, b)
        )
        linked.append(replace(a, related_alert_ids=related))
    return linked


def run_detectors(records: Sequence[ConnRecord], config: Config) -> list[Alert]:
    classifier = NetworkClassifier(config.internal_networks)
    uids = config.max_evidence_uids
    alerts: list[Alert] = []
    if config.port_scan.enabled:
        alerts += detect_port_scans(records, config.port_scan, classifier, uids)
    if config.connection_burst.enabled:
        alerts += detect_connection_bursts(records, config.connection_burst, classifier, uids)
    if config.outbound_transfer.enabled:
        alerts += detect_outbound_transfers(records, config.outbound_transfer, classifier, uids)
    alerts.sort(key=lambda a: (a.first_seen, a.rule, a.alert_id))
    return link_related(alerts)
