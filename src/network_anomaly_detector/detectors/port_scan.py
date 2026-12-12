"""Possible port scan: one originator contacts many distinct destination ports
on the same target within a time window.

* Grouping: by (originator, target) pair. Traffic to different targets, or from
  different originators, is never combined.
* Port identity: (protocol, port), so 53/tcp and 53/udp are two distinct ports.
  Only TCP and UDP records with a known responder port are eligible; ICMP is
  excluded because Zeek stores ICMP type/code in the port fields.
* Window, trigger and episode behaviour: see windowing.py.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable

from ..alerts import Alert, make_alert_id
from ..config import PortScanConfig
from ..networks import NetworkClassifier
from ..reader import ConnRecord
from .windowing import DistinctStat, find_episodes, ranked

RULE = "port_scan"
TITLE = "Possible port scan"
PORTS_SAMPLE_SIZE = 20

Port = tuple[str, int]


def _port(record: ConnRecord) -> Port:
    return (record.proto or "", record.resp_p if record.resp_p is not None else -1)


def _eligible(record: ConnRecord) -> bool:
    return record.proto in ("tcp", "udp") and record.resp_p is not None


def detect_port_scans(
    records: Iterable[ConnRecord],
    rule: PortScanConfig,
    classifier: NetworkClassifier,
    max_evidence_uids: int,
) -> list[Alert]:
    groups: dict[tuple[str, str], list[ConnRecord]] = defaultdict(list)
    for record in records:
        if _eligible(record):
            groups[(record.orig_h, record.resp_h)].append(record)

    alerts: list[Alert] = []
    for orig, resp in sorted(groups):
        episodes = find_episodes(
            groups[(orig, resp)], rule.window_seconds, lambda: DistinctStat(_port), rule.distinct_ports_threshold
        )
        for ep in episodes:
            alerts.append(_build(orig, resp, ep.items, ep.peak, rule, classifier, max_evidence_uids))
    return alerts


def _build(
    orig: str,
    resp: str,
    episode: list[ConnRecord],
    peak: int,
    rule: PortScanConfig,
    classifier: NetworkClassifier,
    max_evidence_uids: int,
) -> Alert:
    ports = sorted({_port(r) for r in episode}, key=lambda p: (p[1], p[0]))
    states = Counter(r.conn_state or "unknown" for r in episode)
    return Alert(
        alert_id=make_alert_id(RULE, orig, resp, episode[0].uid),
        rule=RULE,
        title=TITLE,
        summary=(
            f"{orig} contacted {len(ports):,} distinct destination ports on {resp}; "
            f"peak {peak:,} within a {rule.window_seconds:g} s window "
            f"(threshold {rule.distinct_ports_threshold:,})."
        ),
        first_seen=episode[0].ts,
        last_seen=episode[-1].ts,
        hosts={
            "originator": orig,
            "originator_internal": classifier.is_internal(orig),
            "target": resp,
            "target_internal": classifier.is_internal(resp),
        },
        observed={
            "peak_distinct_ports_in_window": peak,
            "distinct_ports_total": len(ports),
            "connections": len(episode),
            "conn_states": ranked(states, len(states)),
            "ports_sample": [f"{port}/{proto}" for proto, port in ports[:PORTS_SAMPLE_SIZE]],
        },
        threshold={
            "distinct_ports_threshold": rule.distinct_ports_threshold,
            "window_seconds": rule.window_seconds,
        },
        evidence_uids=tuple(r.uid for r in episode[:max_evidence_uids]),
        evidence_uid_count=len(episode),
    )
