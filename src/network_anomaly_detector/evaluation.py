"""Compare a JSON alert document with a lab ground-truth file.

This is for validating the detector on lab captures where we know what
happened. It reports outcomes per scenario phase; with one run per scenario
the counts are not detection or false-positive *rates*.

Matching rules
--------------
* An alert is **attributed** to a phase when the alert's subject host (the
  originator, or the internal host for transfers) is the phase's source or
  target, and the alert's ``first_seen`` lies in
  ``[start_epoch - tolerance, end_epoch + 1 + tolerance)``. ``end_epoch + 1``
  because the lab script records whole seconds (``date +%s``), rounded down.
  ``first_seen`` is where the alert's episode began, so each alert is
  attributed to the phase that started it, even if the episode later
  absorbs traffic from following phases. If several phases match, the one
  whose exact interval (no tolerance) is closest wins, and the alert is
  marked ``ambiguous``.
* A phase is **overlapped** by an alert when the host matches and the alert's
  ``[first_seen, last_seen]`` intersects the phase interval, but the alert
  was attributed to an earlier phase.

Truth classes
-------------
``positive`` and ``slow`` phases contain the behaviour a rule targets, so
they should be flagged (``slow`` is an expected miss for a rate-based rule,
but still a miss). ``near_miss`` and ``benign`` phases should stay quiet.

Outcomes
--------
should alert:  detected (own alert of the intended rule), covered (inside an
               earlier alert of the intended rule), detected_other_rule
               (only another rule's alert), missed; first match wins
should be quiet: quiet, alerted
otherwise:     unlabelled (phase name and category unknown; not scored)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .summary import utc_iso

SHOULD_ALERT = ("positive", "slow")
SHOULD_BE_QUIET = ("near_miss", "benign")
KNOWN_CATEGORIES = SHOULD_ALERT + SHOULD_BE_QUIET
GT_REQUIRED = ("phase", "source", "start_epoch", "end_epoch", "detail")

# Phases written by lab/scenario.sh: (default category, rule the phase is
# about). The category is only used when the ground truth has no category
# column (lab1 format). The rule is the one the phase was designed to test.
PHASES: dict[str, tuple[str, str | None]] = {
    "normal": ("benign", None),
    "burst": ("positive", "connection_burst"),
    "burst_near": ("near_miss", "connection_burst"),
    "polling": ("benign", "connection_burst"),
    "transfer": ("positive", "outbound_transfer"),
    "upload": ("positive", "outbound_transfer"),
    "download": ("benign", "outbound_transfer"),
    "internal_copy": ("benign", "outbound_transfer"),
    "upload_near": ("near_miss", "outbound_transfer"),
    "upload_split": ("positive", "outbound_transfer"),
    "external_pull": ("positive", "outbound_transfer"),
    "scan": ("positive", "port_scan"),
    "scan_small": ("near_miss", "port_scan"),
    "scan_slow": ("slow", "port_scan"),
}


class EvaluationError(Exception):
    """An input file is missing, unreadable or has the wrong structure."""


@dataclass
class Phase:
    line: int
    name: str
    source: str
    start: float
    end: float
    detail: str
    target: str = ""
    category: str = ""
    category_from_file: bool = False

    @property
    def hosts(self) -> set[str]:
        return {h for h in (self.source, self.target) if h}

    @property
    def intended_rule(self) -> str | None:
        return PHASES.get(self.name, ("", None))[1]

    def interval(self, tolerance: float) -> tuple[float, float]:
        return self.start - tolerance, self.end + 1 + tolerance


@dataclass
class GroundTruth:
    phases: list[Phase]
    problems: list[str] = field(default_factory=list)
    columns: int = 0


def load_ground_truth(path: str | Path) -> GroundTruth:
    """Read the tab-separated ground truth (5- or 7-column format)."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise EvaluationError(f"cannot read {path}: {exc.strerror or exc.__class__.__name__}") from None
    except UnicodeDecodeError:
        raise EvaluationError(f"{path} is not UTF-8 text") from None

    lines = [(n, l) for n, l in enumerate(text.splitlines(), start=1) if l.strip()]
    if not lines:
        raise EvaluationError(f"{path} is empty")
    header = [c.strip() for c in lines[0][1].split("\t")]
    missing = [c for c in GT_REQUIRED if c not in header]
    if missing:
        raise EvaluationError(f"{path}: header has no column(s) {', '.join(missing)} (is it tab-separated?)")

    truth = GroundTruth(phases=[], columns=len(header))
    for n, line in lines[1:]:
        cells = line.split("\t")
        if len(cells) != len(header):
            truth.problems.append(f"line {n}: {len(cells)} column(s), header has {len(header)}; skipped")
            continue
        row = {k: v.strip() for k, v in zip(header, cells)}
        try:
            start, end = float(row["start_epoch"]), float(row["end_epoch"])
        except ValueError:
            truth.problems.append(f"line {n}: start_epoch/end_epoch are not numbers; skipped")
            continue
        if end < start:
            truth.problems.append(f"line {n}: end_epoch is before start_epoch; skipped")
            continue
        category = row.get("category", "")
        from_file = bool(category)
        if not category:
            category = PHASES.get(row["phase"], ("unlabelled", None))[0]
        elif category not in KNOWN_CATEGORIES:
            truth.problems.append(f"line {n}: unknown category {category!r}; phase not scored")
        truth.phases.append(Phase(
            line=n, name=row["phase"], source=row["source"], start=start, end=end,
            detail=row["detail"], target=row.get("target", ""), category=category,
            category_from_file=from_file,
        ))
    if not truth.phases:
        raise EvaluationError(f"{path}: no usable phase rows")
    return truth


def load_alerts(path: str | Path) -> dict[str, Any]:
    """Read a JSON alert document written by ``nad detect --alerts-out``."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise EvaluationError(f"cannot read {path}: {exc.strerror or exc.__class__.__name__}") from None
    except UnicodeDecodeError:
        raise EvaluationError(f"{path} is not UTF-8 text") from None
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EvaluationError(f"{path} is not valid JSON (line {exc.lineno}): {exc.msg}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("alerts"), list):
        raise EvaluationError(f"{path} is not an nad alert document (no 'alerts' list)")
    for i, alert in enumerate(doc["alerts"], start=1):
        problem = _alert_problem(alert)
        if problem:
            raise EvaluationError(f"{path}: alert {i}: {problem}")
    return doc


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _alert_problem(alert: Any) -> str | None:
    if not isinstance(alert, dict):
        return "not an object"
    for key in ("alert_id", "rule"):
        if not isinstance(alert.get(key), str):
            return f"missing {key}"
    if not _number(alert.get("first_seen")) or not _number(alert.get("last_seen")):
        return "missing first_seen/last_seen"
    if not isinstance(alert.get("hosts"), dict) or not subject_host(alert):
        return "no originator or internal_host in hosts"
    return None


def subject_host(alert: dict[str, Any]) -> str | None:
    hosts = alert.get("hosts") or {}
    return hosts.get("originator") or hosts.get("internal_host")


def evaluate(doc: dict[str, Any], truth: GroundTruth, tolerance: float = 1.0) -> dict[str, Any]:
    """Match alerts to phases and return the evaluation document."""
    phases = sorted(truth.phases, key=lambda p: (p.start, p.line))
    alerts = doc["alerts"]

    attributed: dict[int, list[dict]] = {p.line: [] for p in phases}
    alert_rows: list[dict[str, Any]] = []
    for alert in alerts:
        host = subject_host(alert)
        candidates = [
            p for p in phases
            if host in p.hosts and p.interval(tolerance)[0] <= alert["first_seen"] < p.interval(tolerance)[1]
        ]
        # Prefer the phase whose exact interval contains first_seen; the
        # tolerance only decides between phases when none does.
        candidates.sort(key=lambda p: (_distance(alert["first_seen"], p), p.start, p.line))
        phase = candidates[0] if candidates else None
        if phase is not None:
            attributed[phase.line].append(alert)
        alert_rows.append({
            "alert_id": alert["alert_id"],
            "rule": alert["rule"],
            "subject_host": host,
            "first_seen_utc": utc_iso(alert["first_seen"]),
            "phase": phase.name if phase else None,
            "phase_line": phase.line if phase else None,
            "ambiguous": len(candidates) > 1,
        })

    phase_rows: list[dict[str, Any]] = []
    for p in phases:
        lo, hi = p.interval(0.0)
        own = attributed[p.line]
        overlapping = [
            a for a in alerts
            if subject_host(a) in p.hosts and a not in own
            and a["first_seen"] < hi and a["last_seen"] >= lo
            and a["first_seen"] < p.start
        ]
        outcome = _outcome(p, own, overlapping)
        phase_rows.append({
            "line": p.line,
            "phase": p.name,
            "category": p.category,
            "source": p.source,
            "target": p.target or None,
            "start_utc": utc_iso(p.start),
            "intended_rule": p.intended_rule,
            "outcome": outcome,
            "alerts": [{"alert_id": a["alert_id"], "rule": a["rule"]} for a in own],
            "overlapped_by": [{"alert_id": a["alert_id"], "rule": a["rule"]} for a in overlapping],
            "detail": p.detail,
        })

    totals = {
        "should_alert": _count(phase_rows, SHOULD_ALERT),
        "should_be_quiet": _count(phase_rows, SHOULD_BE_QUIET),
        "unlabelled_phases": sum(1 for r in phase_rows if r["outcome"] == "unlabelled"),
        "alerts": len(alerts),
        "alerts_not_matched": sum(1 for r in alert_rows if r["phase"] is None),
        "alerts_ambiguous": sum(1 for r in alert_rows if r["ambiguous"]),
    }
    return {
        "schema_version": 1,
        "tolerance_seconds": tolerance,
        "alerts_input": (doc.get("input") or {}).get("file"),
        "tool": doc.get("tool"),
        "thresholds": {
            name: {k: v for k, v in rule.items() if k != "enabled"}
            for name, rule in ((doc.get("config") or {}).get("rules") or {}).items()
            if isinstance(rule, dict)
        },
        "ground_truth_problems": list(truth.problems),
        "totals": totals,
        "phases": phase_rows,
        "alerts": alert_rows,
        "note": "One run per scenario: these are outcome counts, not detection or false-positive rates.",
    }


def _distance(ts: float, p: Phase) -> float:
    """Seconds from ts to the phase's exact interval [start, end + 1); 0 inside."""
    lo, hi = p.interval(0.0)
    if ts < lo:
        return lo - ts
    if ts >= hi:
        return ts - hi
    return 0.0


def _outcome(p: Phase, own: list[dict], overlapping: list[dict]) -> str:
    if p.category in SHOULD_BE_QUIET:
        return "alerted" if own else "quiet"
    if p.category in SHOULD_ALERT:
        # Precedence: the intended rule reporting the behaviour (its own alert,
        # then an earlier alert that extends into the phase) beats another
        # rule's alert. Example: with a long port-scan window, a fast scan can
        # be absorbed into the port-scan alert of a slow scan just before it,
        # while its own alert is only a connection burst.
        rule = p.intended_rule
        if own and (rule is None or any(a["rule"] == rule for a in own)):
            return "detected"
        if any(rule is None or a["rule"] == rule for a in overlapping):
            return "covered"
        if own:
            return "detected_other_rule"
        return "missed"
    return "unlabelled"


def _count(rows: list[dict], categories: tuple[str, ...]) -> dict[str, int]:
    counts: dict[str, int] = {"phases": 0}
    for r in rows:
        if r["category"] in categories:
            counts["phases"] += 1
            counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    return counts


def format_evaluation_text(ev: dict[str, Any], alerts_path: str, truth_path: str) -> str:
    t = ev["totals"]
    lines = [
        f"nad evaluate: {alerts_path}",
        f"Ground truth: {truth_path}",
        f"Alerts: {t['alerts']}   Phases: {len(ev['phases'])}   Time tolerance: {ev['tolerance_seconds']:g} s",
    ]
    for problem in ev["ground_truth_problems"]:
        lines.append(f"WARNING: ground truth {problem}")
    lines += ["", f"{'#':>3}  {'phase':<14} {'category':<10} {'host':<15} {'intended rule':<18} {'outcome':<20} alerts"]
    for i, r in enumerate(ev["phases"], start=1):
        alerts = ", ".join(a["alert_id"] for a in r["alerts"]) or "-"
        if r["overlapped_by"]:
            alerts += "  (inside " + ", ".join(a["alert_id"] for a in r["overlapped_by"]) + ")"
        lines.append(
            f"{i:>3}  {r['phase']:<14} {r['category']:<10} {r['source']:<15} "
            f"{r['intended_rule'] or '-':<18} {_label(r):<20} {alerts}"
        )

    sa, sq = t["should_alert"], t["should_be_quiet"]
    lines += [
        "",
        "Should alert (positive, slow):       " + _totals_text(sa, ("detected", "detected_other_rule", "covered", "missed")),
        "Should be quiet (near_miss, benign): " + _totals_text(sq, ("quiet", "alerted")),
        f"Alerts not matched to any phase: {t['alerts_not_matched']}",
    ]
    if t["unlabelled_phases"]:
        lines.append(f"Unlabelled phases (not scored): {t['unlabelled_phases']}")
    if t["alerts_ambiguous"]:
        lines.append(f"Alerts matching more than one phase (first used): {t['alerts_ambiguous']}")
    unmatched = [a for a in ev["alerts"] if a["phase"] is None]
    for a in unmatched:
        lines.append(f"  unmatched: {a['alert_id']} ({a['subject_host']}, {a['first_seen_utc']})")
    lines += ["", f"Note: {ev['note']}"]
    return "\n".join(lines)


def _label(row: dict) -> str:
    outcome = row["outcome"]
    if outcome in ("alerted", "missed"):
        return outcome.upper()
    return outcome


def _totals_text(counts: dict[str, int], keys: tuple[str, ...]) -> str:
    parts = [f"{counts.get(k, 0)} {k}" for k in keys]
    return f"{', '.join(parts)} (of {counts['phases']})"
