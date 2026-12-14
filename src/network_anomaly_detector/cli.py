"""Command-line interface for Network Anomaly Detector (nad).

Exit codes:
  0  success, whether or not alerts were raised (including an empty log,
     or a log with some skipped lines)
  2  usage error; an input, config, alert or ground-truth file that is
     missing, unreadable or invalid; or an output file that cannot be written
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import __version__
from .alerts import format_alert_text
from .config import RULE_NAMES, Config, ConfigError, load_config
from .dashboard import DEFAULT_PORT, HOST, Snapshot, start_dashboard
from .engine import run_detectors
from .evaluation import EvaluationError, evaluate, format_evaluation_text, load_alerts, load_ground_truth
from .reader import LogFollower, LogFormatError, ReadResult, read_conn_log
from .report import (ReportError, build_live_page, build_report, load_report_alerts, load_report_evaluation,
                     unknown_alert_ids)
from .summary import format_summary_text, summarise, utc_iso

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
DEFAULT_CONFIG = "config.json"
OUTPUT_SCHEMA_VERSION = 1


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a whole number, got {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nad",
        description=(
            "Analyse Zeek JSON conn.log files from recorded traffic. "
            "'summary' describes a log; 'detect' applies the rule-based detectors "
            "and reports investigation indicators (not proof of an attack); "
            "'report' turns saved alerts into an offline HTML dashboard; "
            "'watch' follows a conn.log that Zeek is still writing."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    summary = sub.add_parser(
        "summary",
        help="describe the traffic in a conn.log",
        description="Describe the traffic in a Zeek JSON conn.log. Nothing is flagged as suspicious.",
    )
    summary.add_argument("conn_log", help="path to a conn.log written with LogAscii::use_json=T")
    summary.add_argument(
        "--top", type=_positive_int, default=10, help="rows to show in each ranking (default: 10)"
    )
    summary.add_argument("--json", action="store_true", help="print JSON instead of text")

    detect = sub.add_parser(
        "detect",
        help="run the detection rules and report alerts",
        description="Run the enabled detection rules from the config against a Zeek JSON conn.log.",
    )
    detect.add_argument("conn_log", help="path to a conn.log written with LogAscii::use_json=T")
    detect.add_argument(
        "--config", default=DEFAULT_CONFIG, help=f"path to the config file (default: {DEFAULT_CONFIG})"
    )
    detect.add_argument("--json", action="store_true", help="print the JSON alert document instead of text")
    detect.add_argument("--alerts-out", metavar="FILE", help="also write the JSON alert document to FILE")

    evaluate = sub.add_parser(
        "evaluate",
        help="compare a JSON alert file with a lab ground-truth file",
        description=(
            "Match alerts written by 'nad detect --alerts-out' to the phases in a lab "
            "ground_truth.tsv and report, per phase, whether it was detected or stayed quiet. "
            "Outcome counts from one run are not detection rates."
        ),
    )
    evaluate.add_argument("alerts_json", help="JSON alert document from 'nad detect --alerts-out'")
    evaluate.add_argument("ground_truth", help="tab-separated ground truth written by lab/scenario.sh")
    evaluate.add_argument(
        "--tolerance", type=_non_negative_float, default=1.0,
        help="seconds of slack around each phase when matching alert start times (default: 1)",
    )
    evaluate.add_argument("--json", action="store_true", help="print the JSON evaluation instead of text")
    evaluate.add_argument("--out", metavar="FILE", help="also write the JSON evaluation to FILE")

    report = sub.add_parser(
        "report",
        help="write an offline HTML dashboard from a JSON alert file",
        description=(
            "Write one self-contained HTML page (overview, alert list, per-alert detail, hosts, "
            "and optionally the evaluation) from 'nad detect --alerts-out' output. "
            "Open it in a browser; it makes no network requests."
        ),
    )
    report.add_argument("alerts_json", help="JSON alert document from 'nad detect --alerts-out'")
    report.add_argument("--evaluation", metavar="FILE", help="JSON evaluation from 'nad evaluate --out' to include")
    report.add_argument("--out", metavar="FILE", required=True, help="HTML file to write, e.g. reports\\report.html")

    watch = sub.add_parser(
        "watch",
        help="follow a conn.log that Zeek is still writing and print new alerts",
        description=(
            "Follow a growing Zeek JSON conn.log (lab use), re-running the rules whenever new "
            "records arrive and printing each new alert once. Press Ctrl+C to stop; the final "
            "alerts are then identical to 'nad detect' on the same file."
        ),
    )
    watch.add_argument("conn_log", help="path to the conn.log Zeek is writing (LogAscii::use_json=T)")
    watch.add_argument(
        "--config", default=DEFAULT_CONFIG, help=f"path to the config file (default: {DEFAULT_CONFIG})"
    )
    watch.add_argument(
        "--interval", type=_positive_float, default=2.0, help="seconds between checks of the file (default: 2)"
    )
    watch.add_argument("--alerts-out", metavar="FILE", help="write the final JSON alert document to FILE on Ctrl+C")
    watch.add_argument(
        "--dashboard", action="store_true",
        help=f"also serve a live dashboard at http://{HOST}:PORT (this computer only, read-only)",
    )
    watch.add_argument(
        "--port", type=_port_number, default=DEFAULT_PORT, help=f"port for --dashboard (default: {DEFAULT_PORT})"
    )
    return parser


def _port_number(text: str) -> int:
    value = _positive_int(text)
    if value > 65535:
        raise argparse.ArgumentTypeError("must be 65535 or less")
    return value


def _positive_float(text: str) -> float:
    value = _non_negative_float(text)
    if value == 0:
        raise argparse.ArgumentTypeError("must be more than 0")
    return value


def _non_negative_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a number, got {text!r}") from None
    if not value >= 0 or value == float("inf"):
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _read_log(path: str) -> ReadResult | None:
    try:
        return read_conn_log(path)
    except LogFormatError as exc:
        print(f"nad: error: {exc}", file=sys.stderr)
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        print(f"nad: error: cannot read {path}: {reason}", file=sys.stderr)
    return None


def _warn_skipped(result: ReadResult, where: str) -> None:
    if result.skipped_total:
        print(
            f"nad: warning: skipped {result.skipped_total} unusable line(s); {where}",
            file=sys.stderr,
        )


def _run_summary(args: argparse.Namespace) -> int:
    result = _read_log(args.conn_log)
    if result is None:
        return EXIT_INPUT_ERROR

    summary = summarise(result, top=args.top)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(format_summary_text(summary))
    _warn_skipped(result, "see the Input section for reasons")
    return EXIT_OK


def build_alert_document(result: ReadResult, config: Config, config_path: str, alerts: list) -> dict[str, Any]:
    """The JSON alert document. Deterministic: no wall-clock timestamps."""
    times = [r.ts for r in result.records]
    return {
        "schema_version": OUTPUT_SCHEMA_VERSION,
        "tool": {"name": "nad", "version": __version__},
        "input": {
            "file": str(result.path),
            "usable_records": len(result.records),
            "skipped_lines": result.skipped_total,
            "first_ts_utc": utc_iso(min(times)) if times else None,
            "last_ts_utc": utc_iso(max(times)) if times else None,
        },
        "config": {
            "file": config_path,
            "internal_networks": [str(n) for n in config.internal_networks],
            "max_evidence_uids": config.max_evidence_uids,
            "rules": {name: asdict(getattr(config, name)) for name in RULE_NAMES},
        },
        "alert_count": len(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }


def format_detect_text(doc: dict[str, Any]) -> str:
    inp, cfg = doc["input"], doc["config"]
    enabled = [name for name, rule in cfg["rules"].items() if rule["enabled"]]
    lines = [
        f"nad detect: {inp['file']}",
        f"Config: {cfg['file']}  (rules enabled: {', '.join(enabled) or 'none'})",
        f"Internal networks: {', '.join(cfg['internal_networks']) or 'none configured (internal/external unknown)'}",
        f"Usable records: {inp['usable_records']:,}   Skipped lines: {inp['skipped_lines']:,}",
        "",
    ]
    if not doc["alerts"]:
        lines.append("No alerts. (No rule threshold was met; this does not prove the traffic is benign.)")
    else:
        by_rule = Counter(a["rule"] for a in doc["alerts"])
        lines.append(f"{doc['alert_count']} alert(s): " + ", ".join(f"{r}={n}" for r, n in sorted(by_rule.items())))
        for i, alert in enumerate(doc["alerts"], start=1):
            lines += ["", format_alert_text(alert, i)]
    return "\n".join(lines)


def _run_detect(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"nad: error: config: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    result = _read_log(args.conn_log)
    if result is None:
        return EXIT_INPUT_ERROR

    alerts = run_detectors(result.records, config)
    doc = build_alert_document(result, config, args.config, alerts)
    text = json.dumps(doc, indent=2)

    if args.alerts_out:
        try:
            Path(args.alerts_out).write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            reason = exc.strerror or exc.__class__.__name__
            print(f"nad: error: cannot write {args.alerts_out}: {reason}", file=sys.stderr)
            return EXIT_INPUT_ERROR

    print(text if args.json else format_detect_text(doc))
    if args.alerts_out and not args.json:
        print(f"\nJSON alerts written to {args.alerts_out}")
    _warn_skipped(result, "run 'nad summary' on the log for reasons")
    return EXIT_OK


def _run_evaluate(args: argparse.Namespace) -> int:
    try:
        doc = load_alerts(args.alerts_json)
        truth = load_ground_truth(args.ground_truth)
    except EvaluationError as exc:
        print(f"nad: error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    ev = evaluate(doc, truth, tolerance=args.tolerance)
    text = json.dumps(ev, indent=2)
    if args.out:
        try:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            reason = exc.strerror or exc.__class__.__name__
            print(f"nad: error: cannot write {args.out}: {reason}", file=sys.stderr)
            return EXIT_INPUT_ERROR

    print(text if args.json else format_evaluation_text(ev, args.alerts_json, args.ground_truth))
    if args.out and not args.json:
        print(f"\nJSON evaluation written to {args.out}")
    return EXIT_OK


def _run_report(args: argparse.Namespace) -> int:
    try:
        doc = load_report_alerts(args.alerts_json)
        ev = load_report_evaluation(args.evaluation) if args.evaluation else None
        html = build_report(doc, ev)
    except ReportError as exc:
        print(f"nad: error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    try:
        Path(args.out).write_text(html, encoding="utf-8")
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        print(f"nad: error: cannot write {args.out}: {reason}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    print(f"Report written to {args.out} ({len(doc['alerts'])} alert(s){', with evaluation' if ev else ''}).")
    print("It contains host addresses and connection uids from the log: keep it out of public repositories.")
    if ev and (unknown := unknown_alert_ids(doc, ev)):
        print(
            f"nad: warning: the evaluation links {len(unknown)} alert id(s) not in {args.alerts_json} "
            f"(e.g. {unknown[0]}); were both files made from the same run?",
            file=sys.stderr,
        )
    return EXIT_OK


def _run_watch(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"nad: error: config: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    # Fail now rather than after a long session whose alerts could not be saved.
    if args.alerts_out and not Path(args.alerts_out).resolve().parent.is_dir():
        print(f"nad: error: cannot write {args.alerts_out}: folder does not exist", file=sys.stderr)
        return EXIT_INPUT_ERROR

    snapshot = server = None
    if args.dashboard:
        snapshot = Snapshot()
        try:
            server = start_dashboard(snapshot, build_live_page(), args.port)
        except OSError as exc:
            reason = exc.strerror or exc.__class__.__name__
            print(f"nad: error: cannot start the dashboard on {HOST}:{args.port}: {reason} "
                  "(is another nad watch running? try --port)", file=sys.stderr)
            return EXIT_INPUT_ERROR
    print(f"nad watch: {args.conn_log}  (checking every {args.interval:g} s, Ctrl+C to stop)", flush=True)
    if server:
        print(f"Dashboard: http://{HOST}:{args.port}  (this computer only; stops with nad watch)", flush=True)
    try:
        return _watch(args, config, snapshot)
    finally:
        if server:
            server.shutdown()
            server.server_close()


def _watch(args: argparse.Namespace, config: Config, snapshot: Snapshot | None) -> int:
    follower = LogFollower(args.conn_log)
    printed: set[str] = set()
    alerts: list = []
    restarts = 0
    read_error: str | None = None
    first_poll = True

    def publish() -> None:
        if snapshot:
            result = follower.result
            snapshot.set({
                "status": {"records": len(result.records), "skipped": result.skipped_total, "restarts": restarts,
                           "read_error": read_error, "last_poll_utc": utc_iso(time.time())},
                "document": build_alert_document(result, config, args.config, alerts),
            })

    publish()  # so the page has something to show before the first poll
    try:
        while True:
            try:
                added = follower.poll()
                read_error = None
            except LogFormatError as exc:
                print(f"nad: error: {exc}", file=sys.stderr)
                return EXIT_INPUT_ERROR
            except OSError as exc:
                reason = exc.strerror or exc.__class__.__name__
                if first_poll:
                    print(f"nad: error: cannot read {args.conn_log}: {reason}", file=sys.stderr)
                    return EXIT_INPUT_ERROR
                if read_error is None:  # warn once per outage, keep trying
                    print(f"nad: warning: cannot read {args.conn_log}: {reason}; retrying", file=sys.stderr, flush=True)
                read_error, added = f"cannot read the log: {reason}; retrying", 0
            first_poll = False
            restarted = follower.restarts != restarts
            if restarted:
                restarts = follower.restarts
                print("nad: warning: the log got shorter (replaced or truncated); reading it again from the start",
                      file=sys.stderr, flush=True)
            if added or restarted:
                alerts = run_detectors(follower.result.records, config)
                for alert in alerts:
                    if alert.alert_id not in printed:
                        printed.add(alert.alert_id)
                        print("\n" + format_alert_text(alert.to_dict(), len(printed)), flush=True)
            publish()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass

    result = follower.result
    alerts = run_detectors(result.records, config)
    doc = build_alert_document(result, config, args.config, alerts)
    print(
        f"\nStopped. Usable records: {len(result.records):,}   Skipped lines: {result.skipped_total:,}   "
        f"Alerts printed live: {len(printed)}   Alerts in final result: {len(alerts)}"
    )
    if args.alerts_out:
        try:
            Path(args.alerts_out).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            reason = exc.strerror or exc.__class__.__name__
            print(f"nad: error: cannot write {args.alerts_out}: {reason}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        print(f"JSON alerts written to {args.alerts_out}")
    _warn_skipped(result, "run 'nad summary' on the log for reasons")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    if args.command == "summary":
        return _run_summary(args)
    if args.command == "detect":
        return _run_detect(args)
    if args.command == "evaluate":
        return _run_evaluate(args)
    if args.command == "report":
        return _run_report(args)
    if args.command == "watch":
        return _run_watch(args)
    parser.error(f"unknown command {args.command!r}")
    return EXIT_INPUT_ERROR  # not reached; parser.error exits
