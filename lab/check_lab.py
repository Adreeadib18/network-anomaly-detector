"""Quick sanity check for a lab capture folder.

Summarises a Zeek JSON conn.log, reports capture-quality signals
(missed_bytes) and matches each ground-truth phase to the connections its
source made during that phase. This is a lab helper, not part of the
detector. Standard library only.

Usage: python lab/check_lab.py lab-data/lab2

Ground truth: lab/scenario.sh writes a tab-separated file with the header
    phase source start_epoch end_epoch detail [target category]
lab1 files have the first 5 columns only; both are accepted.
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

GT_REQUIRED = ["phase", "source", "start_epoch", "end_epoch", "detail"]


def _int(value) -> int:
    """Byte fields can be missing or null in Zeek; count those as 0."""
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def load_conn(path: Path) -> tuple[list[dict], int]:
    rows: list[dict] = []
    bad = 0
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if isinstance(record, dict):
                rows.append(record)
            else:
                bad += 1
    return rows, bad


def load_ground_truth(path: Path) -> tuple[list[dict], list[str]]:
    """Return (phases, problems). Accepts the 5- and 7-column formats."""
    problems: list[str] = []
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        return [], ["ground_truth.tsv is empty"]
    header = lines[0].split("\t")
    missing = [c for c in GT_REQUIRED if c not in header]
    if missing:
        return [], [f"ground_truth.tsv header lacks {missing}"]
    phases: list[dict] = []
    for n, line in enumerate(lines[1:], start=2):
        cells = line.split("\t")
        if len(cells) != len(header):
            problems.append(f"line {n}: {len(cells)} columns, header has {len(header)}")
            continue
        row = dict(zip(header, cells))
        try:
            row["start_epoch"] = int(row["start_epoch"])
            row["end_epoch"] = int(row["end_epoch"])
        except ValueError:
            problems.append(f"line {n}: start/end are not whole epoch seconds")
            continue
        row.setdefault("target", "")
        row.setdefault("category", "")
        phases.append(row)
    return phases, problems


def main(folder: str) -> int:
    base = Path(folder)
    conn = base / "conn.log"
    if not conn.is_file():
        print(f"no conn.log in {base}")
        return 1

    rows, bad = load_conn(conn)
    print(f"{len(rows)} records, {bad} unparseable lines")
    if not rows:
        return 0

    times = [r["ts"] for r in rows if isinstance(r.get("ts"), (int, float))]
    if times:
        print(f"time span: {min(times):.3f} -> {max(times):.3f} ({max(times) - min(times):.1f} s)")

    conns = Counter()
    states: dict[str, Counter] = defaultdict(Counter)
    ports: dict[tuple[str, str], set] = defaultdict(set)
    sent = Counter()
    received = Counter()
    missed = Counter()
    missed_conns = Counter()
    for r in rows:
        src = str(r.get("id.orig_h", "?"))
        dst = str(r.get("id.resp_h", "?"))
        conns[src] += 1
        states[src][str(r.get("conn_state", "?"))] += 1
        if r.get("id.resp_p") is not None:
            ports[(src, dst)].add((r.get("proto"), r["id.resp_p"]))
        sent[src] += _int(r.get("orig_bytes"))
        received[src] += _int(r.get("resp_bytes"))
        m = _int(r.get("missed_bytes"))
        if m > 0:
            missed[src] += m
            missed_conns[src] += 1

    print("\nper originator (resp_bytes = bytes the responder sent back):")
    for src, n in conns.most_common():
        top = ", ".join(f"{s}={c}" for s, c in states[src].most_common(4))
        print(
            f"  {src:<16} connections={n:<6} orig_bytes={sent[src]:<12} "
            f"resp_bytes={received[src]:<12} states: {top}"
        )

    print("\ndistinct destination ports per (originator -> responder):")
    for (src, dst), p in sorted(ports.items(), key=lambda kv: -len(kv[1])):
        print(f"  {src} -> {dst}: {len(p)}")

    total_missed = sum(missed.values())
    total_missed_conns = sum(missed_conns.values())
    print("\ncapture quality:")
    print(f"  connections with missed_bytes > 0: {total_missed_conns}")
    print(f"  missed_bytes total: {total_missed}")
    for src, m in missed.most_common():
        print(f"    {src:<16} {missed_conns[src]} connection(s), {m} bytes")
    if total_missed:
        print("  -> byte counts for these connections are partly inferred (see lab2-plan.md)")

    gt = base / "ground_truth.tsv"
    print("\nground truth:")
    if not gt.is_file():
        print("  (no ground_truth.tsv found)")
        return 0
    phases, problems = load_ground_truth(gt)
    for p in problems:
        print(f"  PROBLEM: {p}")
    if phases:
        print(
            "  connections from the phase's source during the phase "
            "(start_epoch <= ts < end_epoch + 1):"
        )
        print(f"  {'phase':<14} {'category':<10} {'source':<14} {'conns':>6} {'orig_bytes':>12} {'resp_bytes':>12} {'missed':>10}")
    for ph in phases:
        lo, hi = ph["start_epoch"], ph["end_epoch"] + 1
        sel = [
            r for r in rows
            if str(r.get("id.orig_h")) == ph["source"]
            and isinstance(r.get("ts"), (int, float))
            and lo <= r["ts"] < hi
        ]
        print(
            f"  {ph['phase']:<14} {ph['category'] or '-':<10} {ph['source']:<14} {len(sel):>6} "
            f"{sum(_int(r.get('orig_bytes')) for r in sel):>12} "
            f"{sum(_int(r.get('resp_bytes')) for r in sel):>12} "
            f"{sum(_int(r.get('missed_bytes')) for r in sel):>10}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
