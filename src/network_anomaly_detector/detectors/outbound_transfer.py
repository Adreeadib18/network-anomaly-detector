"""Large outbound transfer: an internal host sends an unusually large amount
of data to external destinations within a time window.

What is measured (payload bytes the internal host sent):

* Internal host originated the connection to an external host: orig_bytes.
* External host originated the connection to an internal host: resp_bytes
  (for example, an external client downloading from an internal server).
* Internal-to-internal and external-to-external traffic is ignored, and so is
  data an external host sends *into* the network.
* Records with a missing or zero byte count contribute nothing and are ignored.

Grouping is by internal host; bytes to all external destinations are summed.
Window, trigger and episode behaviour: see windowing.py.

Limitations:

* For TCP, Zeek derives orig_bytes/resp_bytes from sequence numbers. They can
  stay close to the true size even with capture loss, but they are inferred;
  Zeek's docs warn they "might be inaccurate (e.g., due to large connections)".
  ip_bytes (what Zeek actually saw) and missed_bytes are reported alongside.
* missed_bytes is per connection, not per direction.
* A connection's bytes are counted at its start time (ts), even if the data
  flowed for minutes, so long transfers are placed at their start.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from ..alerts import Alert, make_alert_id
from ..config import OutboundTransferConfig
from ..networks import NetworkClassifier
from ..reader import ConnRecord
from .windowing import SumStat, find_episodes, ranked

RULE = "outbound_transfer"
TITLE = "Large outbound transfer"
TOP_DESTINATIONS = 10
INTERNAL_ORIGINATED = "internal_originated"
EXTERNAL_ORIGINATED = "external_originated"
MEASURE = "payload bytes sent by the internal host: orig_bytes if it originated, resp_bytes if it responded"


@dataclass(frozen=True)
class Contribution:
    ts: float
    uid: str
    internal_host: str
    external_host: str
    direction: str
    bytes_sent: int
    ip_bytes_sent: int | None
    missed_bytes: int | None


def contribution(record: ConnRecord, classifier: NetworkClassifier) -> Contribution | None:
    orig_in = classifier.is_internal(record.orig_h)
    resp_in = classifier.is_internal(record.resp_h)
    if orig_in is True and resp_in is False:
        internal, external, direction = record.orig_h, record.resp_h, INTERNAL_ORIGINATED
        sent, ip_sent = record.orig_bytes, record.orig_ip_bytes
    elif resp_in is True and orig_in is False:
        internal, external, direction = record.resp_h, record.orig_h, EXTERNAL_ORIGINATED
        sent, ip_sent = record.resp_bytes, record.resp_ip_bytes
    else:
        return None  # internal-internal, external-external, or no networks configured
    if not sent:
        return None
    return Contribution(record.ts, record.uid, internal, external, direction, int(sent),
                        None if ip_sent is None else int(ip_sent),
                        None if record.missed_bytes is None else int(record.missed_bytes))


def detect_outbound_transfers(
    records: Iterable[ConnRecord],
    rule: OutboundTransferConfig,
    classifier: NetworkClassifier,
    max_evidence_uids: int,
) -> list[Alert]:
    groups: dict[str, list[Contribution]] = defaultdict(list)
    for record in records:
        c = contribution(record, classifier)
        if c is not None:
            groups[c.internal_host].append(c)

    alerts: list[Alert] = []
    for host in sorted(groups):
        episodes = find_episodes(
            groups[host], rule.window_seconds, lambda: SumStat(lambda c: c.bytes_sent), rule.bytes_threshold
        )
        for ep in episodes:
            alerts.append(_build(host, ep.items, ep.peak, rule, max_evidence_uids))
    return alerts


def _build(
    host: str,
    episode: list[Contribution],
    peak: int,
    rule: OutboundTransferConfig,
    max_evidence_uids: int,
) -> Alert:
    total = sum(c.bytes_sent for c in episode)
    by_dest: Counter = Counter()
    for c in episode:
        by_dest[c.external_host] += c.bytes_sent
    directions = Counter({INTERNAL_ORIGINATED: 0, EXTERNAL_ORIGINATED: 0})
    directions.update(c.direction for c in episode)
    ip_known = [c.ip_bytes_sent for c in episode if c.ip_bytes_sent is not None]
    lossy = [c for c in episode if c.missed_bytes]
    missed_total = sum(c.missed_bytes or 0 for c in lossy)

    warnings: list[str] = []
    if lossy:
        warnings.append(
            f"{len(lossy):,} connection(s) had missed_bytes > 0 ({missed_total:,} bytes): the capture lost "
            "data. Byte totals are inferred from TCP sequence numbers, not observed; compare with "
            "ip_bytes_sent_total."
        )

    # Evidence: largest contributors first, so the cap never hides the big transfer.
    biggest = sorted(episode, key=lambda c: (-c.bytes_sent, c.ts, c.uid))
    summary = (
        f"{host} sent {total:,} bytes to {len(by_dest):,} external destination(s) in this alert; "
        f"peak {peak:,} bytes within a {rule.window_seconds:g} s window "
        f"(threshold {rule.bytes_threshold:,})."
    )
    if peak > total:
        summary += (
            " The peak is higher than the alert total because that window also holds earlier, "
            "smaller traffic from this host that was not needed to reach the threshold and is "
            "not part of this alert."
        )
    return Alert(
        alert_id=make_alert_id(RULE, host, episode[0].uid),
        rule=RULE,
        title=TITLE,
        summary=summary,
        first_seen=episode[0].ts,
        last_seen=episode[-1].ts,
        hosts={"internal_host": host},
        observed={
            "peak_bytes_in_window": peak,
            "bytes_sent_total": total,
            "connections": len(episode),
            "external_destinations": len(by_dest),
            "bytes_by_destination": ranked(by_dest, TOP_DESTINATIONS),
            "connections_by_direction": dict(directions),
            "ip_bytes_sent_total": sum(ip_known),
            "connections_without_ip_bytes": len(episode) - len(ip_known),
            "connections_with_missed_bytes": len(lossy),
            "missed_bytes_total": missed_total,
        },
        threshold={
            "bytes_threshold": rule.bytes_threshold,
            "window_seconds": rule.window_seconds,
            "measure": MEASURE,
        },
        evidence_uids=tuple(c.uid for c in biggest[:max_evidence_uids]),
        evidence_uid_count=len(episode),
        warnings=tuple(warnings),
    )
