"""Descriptive traffic summary for a conn.log.

The summary describes what is in the log. It does not judge anything as
suspicious; that is the detectors' job (milestones 4 and 5).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from .reader import ReadResult


def utc_iso(ts: float) -> str:
    """Format a Unix timestamp as UTC ISO 8601 with milliseconds, e.g. 2026-12-04T11:15:49.608Z."""
    text = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds")
    return text.replace("+00:00", "Z")


def _ranked(counter: Counter, top: int) -> list[tuple[Any, int]]:
    # Highest count first; ties broken by key so output is deterministic.
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:top]


def summarise(result: ReadResult, top: int = 10) -> dict[str, Any]:
    records = result.records

    connections: Counter = Counter()
    protocols: Counter = Counter()
    states: Counter = Counter()
    ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    bytes_sent: Counter = Counter()
    byte_records: Counter = Counter()
    missed_records = 0
    missed_total = 0
    no_orig_bytes = 0

    for r in records:
        connections[r.orig_h] += 1
        protocols[r.proto or "unknown"] += 1
        states[r.conn_state or "unknown"] += 1
        # Zeek stores ICMP type/code in the port fields, so they are not ports.
        if r.resp_p is not None and r.proto != "icmp":
            ports[(r.orig_h, r.resp_h)].add(r.resp_p)
        if r.orig_bytes is None:
            no_orig_bytes += 1
        else:
            bytes_sent[r.orig_h] += r.orig_bytes
            byte_records[r.orig_h] += 1
        if r.missed_bytes:
            missed_records += 1
            missed_total += r.missed_bytes

    time_range = None
    if records:
        first = min(r.ts for r in records)
        last = max(r.ts for r in records)
        time_range = {
            "first_ts": first,
            "last_ts": last,
            "first_utc": utc_iso(first),
            "last_utc": utc_iso(last),
            "span_seconds": round(last - first, 6),
        }

    pair_counts = Counter({pair: len(p) for pair, p in ports.items()})

    return {
        "file": result.path,
        "input": {
            "total_lines": result.total_lines,
            "blank_lines": result.blank_lines,
            "usable_records": len(records),
            "skipped_lines": result.skipped_total,
            "skipped_by_reason": dict(_ranked(result.skipped, len(result.skipped))),
            "skipped_examples": [
                {"line_number": s.line_number, "reason": s.reason} for s in result.skipped_examples
            ],
            "invalid_optional_fields": dict(_ranked(result.field_issues, len(result.field_issues))),
            "records_out_of_ts_order": result.out_of_order,
        },
        "time_range": time_range,
        "protocols": dict(_ranked(protocols, len(protocols))),
        "conn_states": dict(_ranked(states, len(states))),
        "top_originators_by_connections": [
            {"host": host, "connections": n} for host, n in _ranked(connections, top)
        ],
        "top_pairs_by_distinct_ports": [
            {"originator": o, "responder": r, "distinct_ports": n}
            for (o, r), n in _ranked(pair_counts, top)
        ],
        "top_originators_by_orig_bytes": [
            {"host": host, "orig_bytes": n, "records_with_orig_bytes": byte_records[host]}
            for host, n in _ranked(bytes_sent, top)
        ],
        "data_quality": {
            "records_with_missed_bytes": missed_records,
            "total_missed_bytes": missed_total,
            "records_without_orig_bytes": no_orig_bytes,
        },
    }


def _counts_inline(counts: dict[str, int]) -> str:
    return ", ".join(f"{k}={v:,}" for k, v in counts.items()) or "none"


def format_summary_text(summary: dict[str, Any]) -> str:
    """Render a summary as plain ASCII text for the terminal."""
    lines: list[str] = []
    add = lines.append
    inp = summary["input"]

    add(f"Zeek conn.log summary: {summary['file']}")
    add("Descriptive only: nothing in this summary is flagged as suspicious.")
    add("")
    add("Input")
    add(f"  Lines read:       {inp['total_lines']:,}")
    add(f"  Blank lines:      {inp['blank_lines']:,}")
    add(f"  Usable records:   {inp['usable_records']:,}")
    add(f"  Skipped lines:    {inp['skipped_lines']:,}")
    for reason, n in inp["skipped_by_reason"].items():
        add(f"    {reason:<24}{n:,}")
    if inp["skipped_examples"]:
        shown = ", ".join(f"{e['line_number']} ({e['reason']})" for e in inp["skipped_examples"])
        add(f"    first skipped lines: {shown}")
    if inp["invalid_optional_fields"]:
        add("  Invalid optional values (treated as unknown):")
        for name, n in inp["invalid_optional_fields"].items():
            add(f"    {name:<24}{n:,}")
    add(f"  Records with ts earlier than the previous record: {inp['records_out_of_ts_order']:,}")
    add("")

    if not inp["usable_records"]:
        add("No usable records found.")
        return "\n".join(lines)

    tr = summary["time_range"]
    add("Time range (UTC; ts is the first packet of each connection)")
    add(f"  First: {tr['first_utc']}  (ts {tr['first_ts']:.6f})")
    add(f"  Last:  {tr['last_utc']}  (ts {tr['last_ts']:.6f})")
    add(f"  Span:  {tr['span_seconds']:,.3f} s")
    add("")
    add(f"Protocols:         {_counts_inline(summary['protocols'])}")
    add(f"Connection states: {_counts_inline(summary['conn_states'])}")
    add("")

    add("Top originators by connection count")
    for row in summary["top_originators_by_connections"]:
        add(f"  {row['host']:<40}{row['connections']:>10,}")
    add("")

    add("Top originator -> responder pairs by distinct destination ports (ICMP excluded)")
    if summary["top_pairs_by_distinct_ports"]:
        for row in summary["top_pairs_by_distinct_ports"]:
            pair = f"{row['originator']} -> {row['responder']}"
            add(f"  {pair:<40}{row['distinct_ports']:>10,}")
    else:
        add("  none")
    add("")

    add("Top originators by orig_bytes (payload sent by the connection originator)")
    if summary["top_originators_by_orig_bytes"]:
        add(f"  {'host':<40}{'orig_bytes':>16}  records with orig_bytes")
        for row in summary["top_originators_by_orig_bytes"]:
            add(f"  {row['host']:<40}{row['orig_bytes']:>16,}  {row['records_with_orig_bytes']:,}")
    else:
        add("  none")
    add("")

    dq = summary["data_quality"]
    add("Data quality")
    add(
        f"  Records with missed_bytes > 0: {dq['records_with_missed_bytes']:,} "
        f"(total missed: {dq['total_missed_bytes']:,} bytes)"
    )
    add(f"  Records without orig_bytes:    {dq['records_without_orig_bytes']:,}")
    return "\n".join(lines)
