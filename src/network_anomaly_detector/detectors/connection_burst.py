"""Connection burst: one originator starts an unusually high number of
connections within a time window.

* Grouping: by originator only. Connections to any target, any port and any
  protocol (including ICMP) count, because a burst is about volume.
* Each conn.log record is one connection.
* Window, trigger and episode behaviour: see windowing.py.
* A fast port scan is also a connection burst, so both rules can fire on the
  same activity. The engine links such alerts through related_alert_ids
  instead of hiding one of them.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable

from ..alerts import Alert, make_alert_id
from ..config import ConnectionBurstConfig
from ..networks import NetworkClassifier
from ..reader import ConnRecord
from .windowing import CountStat, find_episodes, ranked

RULE = "connection_burst"
TITLE = "Connection burst"
TOP = 5


def _service(record: ConnRecord) -> str:
    if record.proto in ("tcp", "udp") and record.resp_p is not None:
        return f"{record.resp_p}/{record.proto}"
    return record.proto or "unknown"


def detect_connection_bursts(
    records: Iterable[ConnRecord],
    rule: ConnectionBurstConfig,
    classifier: NetworkClassifier,
    max_evidence_uids: int,
) -> list[Alert]:
    groups: dict[str, list[ConnRecord]] = defaultdict(list)
    for record in records:
        groups[record.orig_h].append(record)

    alerts: list[Alert] = []
    for orig in sorted(groups):
        for ep in find_episodes(groups[orig], rule.window_seconds, CountStat, rule.connections_threshold):
            alerts.append(_build(orig, ep.items, ep.peak, rule, classifier, max_evidence_uids))
    return alerts


def _build(
    orig: str,
    episode: list[ConnRecord],
    peak: int,
    rule: ConnectionBurstConfig,
    classifier: NetworkClassifier,
    max_evidence_uids: int,
) -> Alert:
    targets = Counter(r.resp_h for r in episode)
    services = Counter(_service(r) for r in episode)
    states = Counter(r.conn_state or "unknown" for r in episode)
    protos = Counter(r.proto or "unknown" for r in episode)
    return Alert(
        alert_id=make_alert_id(RULE, orig, episode[0].uid),
        rule=RULE,
        title=TITLE,
        summary=(
            f"{orig} started {len(episode):,} connections to {len(targets):,} target(s); "
            f"peak {peak:,} within a {rule.window_seconds:g} s window "
            f"(threshold {rule.connections_threshold:,})."
        ),
        first_seen=episode[0].ts,
        last_seen=episode[-1].ts,
        hosts={"originator": orig, "originator_internal": classifier.is_internal(orig)},
        observed={
            "peak_connections_in_window": peak,
            "connections": len(episode),
            "distinct_targets": len(targets),
            "top_targets": ranked(targets, TOP),
            "distinct_services": len(services),
            "top_services": ranked(services, TOP),
            "protocols": ranked(protos, len(protos)),
            "conn_states": ranked(states, len(states)),
        },
        threshold={
            "connections_threshold": rule.connections_threshold,
            "window_seconds": rule.window_seconds,
        },
        evidence_uids=tuple(r.uid for r in episode[:max_evidence_uids]),
        evidence_uid_count=len(episode),
    )
