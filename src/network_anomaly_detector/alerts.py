"""Alert structure shared by every detector.

The JSON shape produced by Alert.to_dict() is the tool's output contract:
the terminal view, the JSON alert file and the planned HTML report all read it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from .networks import describe
from .summary import utc_iso

NOTE = (
    "Investigation indicator, not proof of an attack. "
    "Review the evidence and the context before acting."
)


def make_alert_id(rule: str, *parts: str) -> str:
    """Deterministic ID: the same input and config always give the same ID."""
    digest = hashlib.sha256("|".join((rule, *parts)).encode("utf-8")).hexdigest()
    return f"{rule}-{digest[:12]}"


@dataclass(frozen=True)
class Alert:
    alert_id: str
    rule: str
    title: str
    summary: str
    first_seen: float
    last_seen: float
    hosts: dict[str, Any]
    observed: dict[str, Any]
    threshold: dict[str, Any]
    evidence_uids: tuple[str, ...]
    evidence_uid_count: int
    warnings: tuple[str, ...] = ()
    related_alert_ids: tuple[str, ...] = ()

    @property
    def subject_host(self) -> str | None:
        """The host the alert is about: originator, or internal host for transfers."""
        return self.hosts.get("originator") or self.hosts.get("internal_host")

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "rule": self.rule,
            "title": self.title,
            "summary": self.summary,
            "first_seen": self.first_seen,
            "first_seen_utc": utc_iso(self.first_seen),
            "last_seen": self.last_seen,
            "last_seen_utc": utc_iso(self.last_seen),
            "duration_seconds": round(self.last_seen - self.first_seen, 6),
            "hosts": dict(self.hosts),
            "observed": dict(self.observed),
            "threshold": dict(self.threshold),
            "evidence": {
                "uids": list(self.evidence_uids),
                "uid_count": self.evidence_uid_count,
                "uids_truncated": len(self.evidence_uids) < self.evidence_uid_count,
            },
            "warnings": list(self.warnings),
            "related_alert_ids": list(self.related_alert_ids),
            "note": NOTE,
        }


def _fmt(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return str(value)
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, dict):
        return ", ".join(f"{k}={_fmt(v)}" for k, v in value.items())
    if isinstance(value, list):
        shown = ", ".join(_fmt(v) for v in value[:10])
        return shown + (f", ... ({len(value):,} listed)" if len(value) > 10 else "")
    return str(value)


def _row(label: str, text: str) -> str:
    return f"    {label + ':':<11} {text}"


def format_alert_text(alert: dict[str, Any], index: int) -> str:
    """Render one alert dict (from to_dict) as ASCII text for the terminal."""
    hosts = alert["hosts"]
    ev = alert["evidence"]
    first_uids = ", ".join(ev["uids"][:5])
    lines = [
        f"[{index}] {alert['title']}  (rule: {alert['rule']}, id: {alert['alert_id']})",
        _row("When", f"{alert['first_seen_utc']} -> {alert['last_seen_utc']} ({alert['duration_seconds']:g} s)"),
    ]
    for key, value in hosts.items():
        if key.endswith("_internal"):
            continue
        text = str(value)
        if f"{key}_internal" in hosts:
            text += f" ({describe(hosts[f'{key}_internal'])})"
        lines.append(_row(key.replace("_", " ").capitalize(), text))
    lines.append(_row("Summary", alert["summary"]))
    lines.append("    Observed:")
    lines += [f"      {k}: {_fmt(v)}" for k, v in alert["observed"].items()]
    lines.append(_row("Threshold", _fmt(alert["threshold"])))
    lines.append(_row(
        "Evidence",
        f"{ev['uid_count']:,} connection uid(s); first: {first_uids}"
        + (f" ({len(ev['uids']):,} in JSON output)" if ev["uids_truncated"] else ""),
    ))
    for warning in alert.get("warnings", []):
        lines.append(_row("WARNING", warning))
    if alert.get("related_alert_ids"):
        lines.append(_row("Related", ", ".join(alert["related_alert_ids"])))
    lines.append(_row("Note", alert["note"]))
    return "\n".join(lines)
