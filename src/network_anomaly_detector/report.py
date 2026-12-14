"""Build the offline HTML dashboard (``nad report``) from nad's JSON output.

The page is one self-contained file: the alert document and the optional
evaluation are embedded as JSON, and a small inline script renders them.
It makes no network requests. The same template, with no embedded data, is
the live page for ``nad watch --dashboard`` (see dashboard.py).
"""

from __future__ import annotations

import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any

from .evaluation import EvaluationError, load_alerts

TEMPLATE = "report_template.html"
_SLOT = re.compile(r"__(ALERTS|EVALUATION)__")

# Fields the page reads. Documents written by 'nad detect --alerts-out' and
# 'nad evaluate --out' always have them; anything else is rejected up front.
DOC_KEYS = ("tool", "input", "config")
ALERT_KEYS = ("title", "summary", "first_seen_utc", "last_seen_utc", "duration_seconds",
              "observed", "threshold", "evidence", "warnings", "related_alert_ids", "note")
EVAL_KEYS = ("tolerance_seconds", "totals", "phases", "note")
PHASE_KEYS = ("phase", "category", "source", "start_utc", "outcome", "alerts")


class ReportError(Exception):
    """An input file that cannot be turned into a report."""


def _missing(obj: dict[str, Any], keys: tuple[str, ...]) -> str:
    return ", ".join(k for k in keys if k not in obj)


def load_report_alerts(path: str | Path) -> dict[str, Any]:
    try:
        doc = load_alerts(path)
    except EvaluationError as exc:
        raise ReportError(str(exc)) from None
    if missing := _missing(doc, DOC_KEYS):
        raise ReportError(f"{path}: missing {missing} (write it with 'nad detect --alerts-out')")
    for i, alert in enumerate(doc["alerts"], start=1):
        if missing := _missing(alert, ALERT_KEYS):
            raise ReportError(f"{path}: alert {i}: missing {missing}")
    return doc


def load_report_evaluation(path: str | Path) -> dict[str, Any]:
    try:
        ev = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ReportError(f"cannot read {path}: {exc.strerror or exc.__class__.__name__}") from None
    except UnicodeDecodeError:
        raise ReportError(f"{path} is not UTF-8 text") from None
    except json.JSONDecodeError as exc:
        raise ReportError(f"{path} is not valid JSON (line {exc.lineno}): {exc.msg}") from None
    hint = "(write it with 'nad evaluate --out')"
    if not isinstance(ev, dict) or not isinstance(ev.get("phases"), list):
        raise ReportError(f"{path} is not an nad evaluation {hint}")
    if missing := _missing(ev, EVAL_KEYS):
        raise ReportError(f"{path}: missing {missing} {hint}")
    totals = ev["totals"]
    if not isinstance(totals, dict) or not all(isinstance(totals.get(k), dict) for k in ("should_alert", "should_be_quiet")):
        raise ReportError(f"{path}: totals has no should_alert/should_be_quiet {hint}")
    for i, phase in enumerate(ev["phases"], start=1):
        if not isinstance(phase, dict) or not isinstance(phase.get("alerts"), list):
            raise ReportError(f"{path}: phase {i}: not a phase object {hint}")
        if missing := _missing(phase, PHASE_KEYS):
            raise ReportError(f"{path}: phase {i}: missing {missing}")
    return ev


def unknown_alert_ids(doc: dict[str, Any], ev: dict[str, Any]) -> list[str]:
    """Alert ids the evaluation links to that are not in the alert document (mismatched files)."""
    known = {a["alert_id"] for a in doc["alerts"]}
    linked = {x.get("alert_id") for p in ev["phases"] for x in p["alerts"] if isinstance(x, dict)}
    return sorted(str(i) for i in linked - known)


def _embed(obj: Any) -> str:
    # Escaping <, > and & keeps '</script>' or '<!--' in log data from ending the JSON block.
    text = json.dumps(obj, ensure_ascii=False, allow_nan=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def build_live_page() -> str:
    """The page served by 'nad watch --dashboard': no embedded data (null puts the
    script in live mode), and its CSP also allows fetching /api/alerts from the same origin."""
    return build_report(None).replace("default-src 'none';", "default-src 'none'; connect-src 'self';", 1)


def build_report(doc: dict[str, Any] | None, evaluation: dict[str, Any] | None = None) -> str:
    """Return the dashboard HTML. Deterministic: same inputs, same bytes."""
    template = files(__package__).joinpath(TEMPLATE).read_text(encoding="utf-8")
    try:
        values = {"ALERTS": _embed(doc), "EVALUATION": _embed(evaluation)}
    except ValueError:
        raise ReportError("input contains NaN or Infinity, which JSON cannot carry") from None
    # One pass, so text inside the data that looks like a slot is never replaced.
    return _SLOT.sub(lambda m: values[m.group(1)], template)
