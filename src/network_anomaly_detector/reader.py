"""Safe reader for Zeek JSON conn.log files.

Zeek's JSON output is "JSON Lines": one JSON object per line, with flat,
dotted field names such as "id.orig_h". This module turns those lines into
ConnRecord objects and keeps an exact account of everything it could not use.

Rules:

1. A record is usable only if it has valid ts, uid, id.orig_h and id.resp_h.
   Without them we can't place the connection in time, cite it as evidence,
   or say who talked to whom, so the line is skipped and the reason counted.
2. Every other field is optional. An absent key or JSON null becomes None.
   A present but invalid value (wrong type, out of range) also becomes None,
   and is counted in field_issues so problems are never silent.
3. Bad content never raises. Only problems with the file itself raise:
   OSError (missing or unreadable) or LogFormatError (clearly not JSON logs).
"""

from __future__ import annotations

import ipaddress
import json
import math
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_SKIPPED_EXAMPLES = 10


class LogFormatError(ValueError):
    """The file is not a Zeek JSON log (for example, Zeek's default TSV format)."""


@dataclass(frozen=True)
class ConnRecord:
    """One usable conn.log record. Optional fields are None when unknown."""

    line_number: int
    ts: float
    uid: str
    orig_h: str
    resp_h: str
    orig_p: int | None = None
    resp_p: int | None = None
    proto: str | None = None
    conn_state: str | None = None
    duration: float | None = None
    orig_bytes: int | None = None
    resp_bytes: int | None = None
    orig_ip_bytes: int | None = None
    resp_ip_bytes: int | None = None
    missed_bytes: int | None = None


@dataclass(frozen=True)
class SkippedLine:
    line_number: int
    reason: str


@dataclass
class ReadResult:
    path: str
    records: list[ConnRecord] = field(default_factory=list)
    total_lines: int = 0
    blank_lines: int = 0
    skipped: Counter = field(default_factory=Counter)
    skipped_examples: list[SkippedLine] = field(default_factory=list)
    field_issues: Counter = field(default_factory=Counter)
    out_of_order: int = 0

    @property
    def skipped_total(self) -> int:
        return sum(self.skipped.values())


# --- value converters: return a clean value or raise ValueError -------------

def _non_negative_number(value: Any) -> float:
    # bool is a subclass of int in Python, so reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("not a number")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError("not a finite, non-negative number")
    return number


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("not a non-negative integer")
    return value


def _port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise ValueError("not a port number")
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("not a non-empty string")
    return value.strip()


def _ip(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("not a string")
    # Normalises the text form, e.g. "2001:DB8:0::1" -> "2001:db8::1".
    return str(ipaddress.ip_address(value.strip()))


REQUIRED_FIELDS: tuple[tuple[str, Callable[[Any], Any]], ...] = (
    ("ts", _non_negative_number),
    ("uid", _text),
    ("id.orig_h", _ip),
    ("id.resp_h", _ip),
)

OPTIONAL_FIELDS: dict[str, tuple[str, Callable[[Any], Any]]] = {
    "id.orig_p": ("orig_p", _port),
    "id.resp_p": ("resp_p", _port),
    "proto": ("proto", _text),
    "conn_state": ("conn_state", _text),
    "duration": ("duration", _non_negative_number),
    "orig_bytes": ("orig_bytes", _count),
    "resp_bytes": ("resp_bytes", _count),
    "orig_ip_bytes": ("orig_ip_bytes", _count),
    "resp_ip_bytes": ("resp_ip_bytes", _count),
    "missed_bytes": ("missed_bytes", _count),
}


def parse_record(obj: Any, line_number: int) -> tuple[ConnRecord | None, str | None, list[str]]:
    """Convert one decoded JSON value into a ConnRecord.

    Returns (record, None, field_issues) on success, or (None, reason, []) if
    the line cannot be used.
    """
    if not isinstance(obj, dict):
        return None, "not_an_object", []

    required: dict[str, Any] = {}
    for name, convert in REQUIRED_FIELDS:
        raw = obj.get(name)
        if raw is None:
            return None, f"missing:{name}", []
        try:
            required[name] = convert(raw)
        except ValueError:
            return None, f"invalid:{name}", []

    optional: dict[str, Any] = {}
    issues: list[str] = []
    for key, (attr, convert) in OPTIONAL_FIELDS.items():
        raw = obj.get(key)
        if raw is None:
            continue
        try:
            optional[attr] = convert(raw)
        except ValueError:
            issues.append(key)

    record = ConnRecord(
        line_number=line_number,
        ts=required["ts"],
        uid=required["uid"],
        orig_h=required["id.orig_h"],
        resp_h=required["id.resp_h"],
        **optional,
    )
    return record, None, issues


def _skip(result: ReadResult, line_number: int, reason: str) -> None:
    result.skipped[reason] += 1
    if len(result.skipped_examples) < MAX_SKIPPED_EXAMPLES:
        result.skipped_examples.append(SkippedLine(line_number, reason))


class _LineParser:
    """Feeds lines one at a time into a ReadResult. Shared by the batch reader and LogFollower."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.result = ReadResult(path=str(path))
        self.previous_ts: float | None = None
        self.first_content_seen = False

    def feed(self, raw_line: str) -> None:
        result = self.result
        result.total_lines += 1
        line_number = result.total_lines
        line = raw_line.strip()
        if not line:
            result.blank_lines += 1
            return

        if not self.first_content_seen:
            self.first_content_seen = True
            if line.startswith(("#separator", "#fields")):
                raise LogFormatError(
                    f"{self.path} looks like Zeek's default tab-separated (TSV) format, "
                    "not JSON. Re-run Zeek with LogAscii::use_json=T."
                )

        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            _skip(result, line_number, "invalid_json")
            return

        record, reason, issues = parse_record(obj, line_number)
        if record is None:
            _skip(result, line_number, reason or "unknown")
            return

        result.field_issues.update(issues)
        if self.previous_ts is not None and record.ts < self.previous_ts:
            result.out_of_order += 1
        self.previous_ts = record.ts
        result.records.append(record)


def read_conn_log(path: str | Path) -> ReadResult:
    """Read a Zeek JSON conn.log, keeping file order.

    Zeek writes a conn.log entry when a connection ends, but ts is when it
    started, so records are usually not in ts order. out_of_order counts
    records whose ts is earlier than the previous usable record's ts.
    Anything that needs time order (the detectors) must sort first.
    """
    parser = _LineParser(Path(path))
    # utf-8-sig drops a byte-order mark if an editor added one;
    # errors="replace" means undecodable bytes become invalid JSON, not a crash.
    with parser.path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for raw_line in handle:
            parser.feed(raw_line)
    return parser.result


class LogFollower:
    """Reads a conn.log that is still being written, like `tail -f`.

    Each poll() reads only the bytes added since the last poll. A final line
    without its newline yet is held back until Zeek finishes writing it.
    If the file becomes shorter than what was already read (replaced or
    truncated), reading restarts from the beginning with a fresh result.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.restarts = 0
        self._reset()

    def _reset(self) -> None:
        self._parser = _LineParser(self.path)
        self._offset = 0
        self._pending = b""

    @property
    def result(self) -> ReadResult:
        return self._parser.result

    def poll(self) -> int:
        """Read new complete lines. Returns how many usable records were added.

        Raises OSError if the file cannot be read and LogFormatError if it is TSV.
        """
        if self.path.stat().st_size < self._offset:
            self.restarts += 1
            self._reset()
        with self.path.open("rb") as handle:
            handle.seek(self._offset)
            data = handle.read()
        self._offset += len(data)
        *lines, self._pending = (self._pending + data).split(b"\n")
        before = len(self.result.records)
        for raw in lines:
            text = raw.decode("utf-8", errors="replace")
            if self.result.total_lines == 0:
                text = text.removeprefix("\N{BYTE ORDER MARK}")  # same BOM handling as utf-8-sig in read_conn_log
            self._parser.feed(text)
        return len(self.result.records) - before
