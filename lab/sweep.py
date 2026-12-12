"""Threshold sweep for a labelled lab capture (milestone 6C).

Answers: for each rule, which thresholds and windows would separate the
phases that should alert from the phases that should stay quiet, and by how
much? Lab helper, not part of the detector. Uses the installed package
(``pip install -e .``), so it applies exactly the same windowing as
``nad detect``. Standard library only.

Usage:
    python lab/sweep.py lab-data/lab2/conn.log lab-data/lab2/ground_truth.tsv
    python lab/sweep.py CONN_LOG GROUND_TRUTH --config config.json --out lab-data/lab2/sweep.md
    options: --window RULE=W1,W2 (seconds)  --threshold RULE=T1,T2  --tolerance S  --json FILE

Output (Markdown, so it can go straight into notes):

1. Phase signals: each phase's own peak value for every rule, counted only
   from that phase's traffic. "Own traffic" means records with ts in
   [start_epoch - tolerance, end_epoch + 1 + tolerance) that belong to the
   phase's hosts (see _phase_values). The same sliding window as the
   detector: [t - W, t], both ends inclusive.
2. Separation: per rule and window, the lowest "should alert" peak and the
   highest "should be quiet" peak. A rule alerts when value >= threshold, so a
   threshold T separates them when highest_quiet < T <= lowest_alert.
3. Detector sweep: the real detector and evaluator run at each candidate
   setting (the configured one, the edges of the separating range, and one
   step outside each edge), with the other rules left as configured. This
   includes effects table 1 cannot see: windows longer than the gap between
   phases combine neighbouring phases' traffic.

Every result describes one lab run. It shows what would have separated the
phases in this capture, not what will work on another network, and settings
chosen from it are tuned on it: check them on a fresh run.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict, deque
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from network_anomaly_detector.cli import build_alert_document
from network_anomaly_detector.config import RULE_NAMES, Config, ConfigError, load_config
from network_anomaly_detector.detectors.outbound_transfer import contribution
from network_anomaly_detector.detectors.windowing import CountStat, DistinctStat, SumStat
from network_anomaly_detector.engine import run_detectors
from network_anomaly_detector.evaluation import (
    SHOULD_ALERT,
    SHOULD_BE_QUIET,
    EvaluationError,
    Phase,
    evaluate,
    load_ground_truth,
)
from network_anomaly_detector.networks import NetworkClassifier
from network_anomaly_detector.reader import LogFormatError, read_conn_log

THRESHOLD_KEY = {
    "port_scan": "distinct_ports_threshold",
    "connection_burst": "connections_threshold",
    "outbound_transfer": "bytes_threshold",
}
MINIMUM = {"port_scan": 2, "connection_burst": 2, "outbound_transfer": 1}  # same limits as config.py
UNIT = {"port_scan": "distinct ports", "connection_burst": "connections", "outbound_transfer": "bytes"}
# Proposed windows to try (seconds), in addition to the configured window.
DEFAULT_WINDOWS = {
    "port_scan": [60, 300, 600],
    "connection_burst": [2, 5, 10, 30],
    "outbound_transfer": [60, 300, 900],
}


class SweepError(Exception):
    pass


# --------------------------------------------------------------------------
# Peak of a sliding-window statistic (same window as windowing.find_episodes)
# --------------------------------------------------------------------------

def peak(items: list, window: float, make_stat: Callable[[], Any]) -> int:
    """Highest value of the statistic over windows [t - W, t] ending at an item."""
    ordered = sorted(items, key=lambda x: (x.ts, x.uid))
    stat = make_stat()
    queue: deque = deque()
    best = 0
    for item in ordered:
        queue.append(item)
        stat.add(item)
        cutoff = item.ts - window
        while queue[0].ts < cutoff:
            stat.remove(queue.popleft())
        best = max(best, stat.value())
    return best


def _port(record) -> tuple[str, int]:
    return (record.proto or "", record.resp_p if record.resp_p is not None else -1)


def _phase_values(phase: Phase, records: list, classifier: NetworkClassifier,
                  windows: dict[str, float], tolerance: float) -> dict[str, int]:
    """The phase's own peak for each rule, at the given window per rule.

    port_scan:          records from the phase source, per (source, responder)
                        pair, TCP/UDP with a responder port; the highest pair.
    connection_burst:   all records from the phase source.
    outbound_transfer:  bytes sent by an internal phase host (source or
                        target) to external hosts, measured as the detector
                        does; the highest host.
    """
    lo, hi = phase.interval(tolerance)
    inside = [r for r in records if lo <= r.ts < hi]
    from_source = [r for r in inside if r.orig_h == phase.source]

    pairs: dict[str, list] = defaultdict(list)
    for r in from_source:
        if r.proto in ("tcp", "udp") and r.resp_p is not None:
            pairs[r.resp_h].append(r)
    ports = max((peak(items, windows["port_scan"], lambda: DistinctStat(_port)) for items in pairs.values()),
                default=0)

    burst = peak(from_source, windows["connection_burst"], CountStat)

    by_host: dict[str, list] = defaultdict(list)
    for r in inside:
        c = contribution(r, classifier)
        if c is not None and c.internal_host in phase.hosts:
            by_host[c.internal_host].append(c)
    sent = max((peak(items, windows["outbound_transfer"], lambda: SumStat(lambda c: c.bytes_sent))
                for items in by_host.values()), default=0)

    return {"port_scan": ports, "connection_burst": burst, "outbound_transfer": sent}


# --------------------------------------------------------------------------
# Separation
# --------------------------------------------------------------------------

def separation(rule: str, rows: list[dict]) -> dict[str, Any]:
    """rows: [{"phase", "category", "intended_rule", "value"}] for one window.

    Should-alert phases are those whose intended rule is this rule. Every
    should-be-quiet phase counts, whatever it was designed for, because a
    quiet phase alerting on any rule is a false alarm.
    """
    alert = [r for r in rows if r["category"] in SHOULD_ALERT and r["intended_rule"] == rule]
    positive = [r for r in alert if r["category"] == "positive"]
    quiet = [r for r in rows if r["category"] in SHOULD_BE_QUIET]

    def lowest(group):
        return min(group, key=lambda r: r["value"]) if group else None

    highest_quiet = max(quiet, key=lambda r: r["value"]) if quiet else None
    result: dict[str, Any] = {
        "lowest_positive": _pick(lowest(positive)),
        "lowest_should_alert": _pick(lowest(alert)),
        "highest_quiet": _pick(highest_quiet),
    }
    for key, group in (("range_positive", positive), ("range_all", alert)):
        low = lowest(group)
        if low is None:
            result[key] = None
            continue
        floor = max(MINIMUM[rule], (highest_quiet["value"] + 1) if highest_quiet else MINIMUM[rule])
        result[key] = [floor, low["value"]] if floor <= low["value"] else None
    return result


def _pick(row: dict | None) -> dict | None:
    return None if row is None else {"phase": row["phase"], "value": row["value"]}


# --------------------------------------------------------------------------
# Detector sweep
# --------------------------------------------------------------------------

def with_rule(config: Config, rule: str, threshold: int, window: float) -> Config:
    current = getattr(config, rule)
    changed = replace(current, **{THRESHOLD_KEY[rule]: threshold, "window_seconds": float(window)})
    return replace(config, **{rule: changed})


def candidate_thresholds(rule: str, sep: dict, base: int | None, extra: list[int]) -> list[int]:
    values = set(extra)
    if base is not None:
        values.add(base)
    for key in ("range_positive", "range_all"):
        rng = sep[key]
        if rng:
            values.update({rng[0] - 1, rng[0], rng[1], rng[1] + 1})
    if not sep["range_positive"]:  # no separation: show where each side breaks
        for key in ("lowest_positive", "highest_quiet"):
            if sep[key]:
                v = sep[key]["value"]
                values.update({v, v + 1})
    return sorted(v for v in values if v >= MINIMUM[rule])


def run_setting(result, config: Config, config_path: str, truth, tolerance: float) -> dict[str, Any]:
    alerts = run_detectors(result.records, config)
    doc = build_alert_document(result, config, config_path, alerts)
    ev = evaluate(doc, truth, tolerance=tolerance)
    problems = []
    for p in ev["phases"]:
        if p["outcome"] == "missed":
            problems.append(f"{p['phase']} MISSED")
        elif p["outcome"] == "alerted":
            rules = sorted({a["rule"] for a in p["alerts"]})
            problems.append(f"{p['phase']} ALERTED ({', '.join(rules)})")
        elif p["outcome"] == "covered":
            problems.append(f"{p['phase']} covered")
        elif p["outcome"] == "detected_other_rule":
            problems.append(f"{p['phase']} other rule only")
    t = ev["totals"]
    return {
        "alerts": t["alerts"],
        "should_alert": t["should_alert"],
        "should_be_quiet": t["should_be_quiet"],
        "alerts_not_matched": t["alerts_not_matched"],
        "notes": problems,
    }


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def _rule_list(items: list[str], option: str, cast: Callable[[str], Any]) -> dict[str, list]:
    out: dict[str, list] = {}
    for item in items or []:
        rule, sep, values = item.partition("=")
        if not sep or rule not in RULE_NAMES:
            raise SweepError(f"{option} {item!r}: use RULE=V1,V2 with RULE one of {', '.join(RULE_NAMES)}")
        try:
            parsed = [cast(v) for v in values.split(",") if v.strip()]
        except ValueError:
            raise SweepError(f"{option} {item!r}: values must be numbers") from None
        if not parsed or any(not (v > 0) for v in parsed):
            raise SweepError(f"{option} {item!r}: values must be positive")
        out.setdefault(rule, []).extend(parsed)
    return out


def sweep(conn_log: str, gt_path: str, config_path: str, windows: dict[str, list[float]],
          extra_thresholds: dict[str, list[int]], tolerance: float) -> dict[str, Any]:
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        raise SweepError(f"config: {exc}") from None
    try:
        result = read_conn_log(conn_log)
    except (LogFormatError, OSError) as exc:
        raise SweepError(f"cannot read {conn_log}: {exc}") from None
    try:
        truth = load_ground_truth(gt_path)
    except EvaluationError as exc:
        raise SweepError(str(exc)) from None

    classifier = NetworkClassifier(config.internal_networks)
    phases = sorted(truth.phases, key=lambda p: (p.start, p.line))
    records = result.records
    gaps = [b.start - (a.end + 1) for a, b in zip(phases, phases[1:])]
    min_gap = min(gaps) if gaps else None

    base = {rule: getattr(config, rule) for rule in RULE_NAMES}
    window_sets = {}
    for rule in RULE_NAMES:
        ws = set(windows.get(rule, DEFAULT_WINDOWS[rule]))
        ws.add(base[rule].window_seconds)
        window_sets[rule] = sorted(float(w) for w in ws)

    # 1. phase signals at the configured windows
    configured = {rule: base[rule].window_seconds for rule in RULE_NAMES}
    signals = []
    for p in phases:
        values = _phase_values(p, records, classifier, configured, tolerance)
        signals.append({"phase": p.name, "category": p.category, "source": p.source,
                        "intended_rule": p.intended_rule, "values": values})

    # 2. separation per rule and window, 3. detector runs at the candidates
    rules_out = {}
    for rule in RULE_NAMES:
        per_window = []
        for w in window_sets[rule]:
            ws = dict(configured, **{rule: w})
            rows = [{"phase": p.name, "category": p.category, "intended_rule": p.intended_rule,
                     "value": _phase_values(p, records, classifier, ws, tolerance)[rule]} for p in phases]
            sep = separation(rule, rows)
            is_base_window = w == base[rule].window_seconds
            base_t = getattr(base[rule], THRESHOLD_KEY[rule]) if is_base_window else None
            runs = []
            for t in candidate_thresholds(rule, sep, base_t, extra_thresholds.get(rule, [])):
                cfg = with_rule(config, rule, t, w)
                if not getattr(cfg, rule).enabled:
                    cfg = replace(cfg, **{rule: replace(getattr(cfg, rule), enabled=True)})
                outcome = run_setting(result, cfg, config_path, truth, tolerance)
                outcome.update({"threshold": t, "configured": is_base_window and t == base_t})
                runs.append(outcome)
            per_window.append({
                "window_seconds": w,
                "longer_than_min_gap": min_gap is not None and w > min_gap,
                "phase_values": [{"phase": r["phase"], "category": r["category"], "value": r["value"]}
                                 for r in rows],
                "separation": sep,
                "detector_runs": runs,
            })
        rules_out[rule] = {
            "configured": {"threshold": getattr(base[rule], THRESHOLD_KEY[rule]),
                           "window_seconds": base[rule].window_seconds,
                           "enabled": base[rule].enabled},
            "windows": per_window,
        }

    return {
        "schema_version": 1,
        "conn_log": str(conn_log),
        "ground_truth": str(gt_path),
        "config": str(config_path),
        "usable_records": len(records),
        "phases": len(phases),
        "tolerance_seconds": tolerance,
        "min_gap_between_phases_seconds": min_gap,
        "ground_truth_problems": list(truth.problems),
        "signals": signals,
        "rules": rules_out,
        "note": ("One lab run. Shows what separated the phases in this capture; thresholds chosen "
                 "from it are tuned on it and need checking on a fresh run."),
    }


def _fmt(value: int) -> str:
    return f"{value:,}"


def _range(rng: list | None) -> str:
    if rng is None:
        return "**none** (overlap)"
    lo, hi = rng
    return f"{_fmt(lo)} to {_fmt(hi)}" + ("" if lo == hi else f" (width {_fmt(hi - lo + 1)})")


def format_markdown(s: dict[str, Any]) -> str:
    out = [
        "# Threshold sweep",
        "",
        f"- Log: `{s['conn_log']}` ({_fmt(s['usable_records'])} usable records)",
        f"- Ground truth: `{s['ground_truth']}` ({s['phases']} phases); config: `{s['config']}`",
        f"- Phase time tolerance: {s['tolerance_seconds']:g} s",
    ]
    if s["min_gap_between_phases_seconds"] is not None:
        out.append(f"- Shortest quiet gap between phases: {s['min_gap_between_phases_seconds']:g} s")
    for problem in s["ground_truth_problems"]:
        out.append(f"- WARNING ground truth: {problem}")

    cfg = {r: s["rules"][r]["configured"] for r in RULE_NAMES}
    out += [
        "",
        "## 1. Phase signals at the configured windows",
        "",
        "Each phase's own peak, counted only from its own traffic. Bold: the rule the phase was designed for.",
        "",
        f"| # | Phase | Category | Source | Ports / {cfg['port_scan']['window_seconds']:g} s "
        f"| Conns / {cfg['connection_burst']['window_seconds']:g} s "
        f"| Outbound bytes / {cfg['outbound_transfer']['window_seconds']:g} s |",
        "|---|---|---|---|---:|---:|---:|",
    ]
    for i, sig in enumerate(s["signals"], start=1):
        cells = []
        for rule in RULE_NAMES:
            v = _fmt(sig["values"][rule])
            cells.append(f"**{v}**" if sig["intended_rule"] == rule else v)
        out.append(f"| {i} | {sig['phase']} | {sig['category']} | {sig['source']} | " + " | ".join(cells) + " |")
    out.append("")
    out.append("Configured thresholds: " + "; ".join(
        f"{r} {_fmt(cfg[r]['threshold'])} {UNIT[r]} / {cfg[r]['window_seconds']:g} s" for r in RULE_NAMES))

    out += [
        "",
        "## 2. Separation by window (phase-only values)",
        "",
        "A rule alerts when value >= threshold. Separating range: thresholds above every should-be-quiet "
        "phase and at or below every positive (or positive + slow) phase of that rule.",
    ]
    for rule in RULE_NAMES:
        out += ["", f"### {rule} ({UNIT[rule]})", "",
                "| Window | Lowest positive | Lowest incl. slow | Highest quiet | Separates positives | Separates incl. slow |",
                "|---:|---|---|---|---|---|"]
        for w in s["rules"][rule]["windows"]:
            sep = w["separation"]
            def who(x):
                return "-" if x is None else f"{_fmt(x['value'])} ({x['phase']})"
            flag = " *" if w["longer_than_min_gap"] else ""
            out.append(
                f"| {w['window_seconds']:g} s{flag} | {who(sep['lowest_positive'])} | {who(sep['lowest_should_alert'])} "
                f"| {who(sep['highest_quiet'])} | {_range(sep['range_positive'])} | {_range(sep['range_all'])} |"
            )
    out += ["", "\\* window longer than the shortest gap between phases: neighbouring phases can combine in "
            "the real detector (see table 3)."]

    out += ["", "## 3. Detector sweep (real detector + evaluator)", "",
            "One rule changed at a time; the others stay as configured. 'Should alert' counts phases "
            "detected by their intended rule (+ covered by an earlier alert of that rule); 'Quiet' "
            "counts quiet phases of all should-be-quiet phases. Departures list every phase that "
            "is not detected/quiet, so cross-rule effects show up too.", ""]
    for rule in RULE_NAMES:
        out += [f"### {rule}", "",
                "| Window | Threshold | Alerts | Should alert: detected + covered | Quiet | Not matched | Departures from ideal |",
                "|---:|---:|---:|---|---|---:|---|"]
        for w in s["rules"][rule]["windows"]:
            for run in w["detector_runs"]:
                sa, sq = run["should_alert"], run["should_be_quiet"]
                found = sa.get("detected", 0)  # intended rule only; other-rule-only is a departure
                cov = sa.get("covered", 0)
                mark = " (configured)" if run["configured"] else ""
                out.append(
                    f"| {w['window_seconds']:g} s | {_fmt(run['threshold'])}{mark} | {run['alerts']} "
                    f"| {found} + {cov} of {sa['phases']} | {sq.get('quiet', 0)} of {sq['phases']} "
                    f"| {run['alerts_not_matched']} | {'; '.join(run['notes']) or 'none'} |"
                )
        out.append("")
    out += [f"Note: {s['note']}"]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Threshold sweep for a labelled lab capture.")
    parser.add_argument("conn_log")
    parser.add_argument("ground_truth")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--window", action="append", metavar="RULE=W1,W2",
                        help="windows (seconds) to try for a rule, replacing the defaults")
    parser.add_argument("--threshold", action="append", metavar="RULE=T1,T2",
                        help="extra thresholds to run for a rule at every window")
    parser.add_argument("--tolerance", type=float, default=1.0)
    parser.add_argument("--out", metavar="FILE", help="also write the Markdown report to FILE")
    parser.add_argument("--json", metavar="FILE", help="also write the full results as JSON to FILE")
    args = parser.parse_args(argv)
    try:
        if not args.tolerance >= 0:
            raise SweepError("--tolerance must be 0 or more")
        windows = _rule_list(args.window, "--window", float)
        thresholds = _rule_list(args.threshold, "--threshold", int)
        s = sweep(args.conn_log, args.ground_truth, args.config, windows, thresholds, args.tolerance)
    except SweepError as exc:
        print(f"sweep: error: {exc}", file=sys.stderr)
        return 2
    text = format_markdown(s)
    try:
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        if args.json:
            Path(args.json).write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"sweep: error: cannot write output: {exc.strerror or exc}", file=sys.stderr)
        return 2
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
