"""Load and validate config.json.

Validation is strict on purpose: unknown keys and out-of-range values are
errors. A typo such as "window_second" silently falling back to a default
would be worse than a clear failure, because the tool would appear to work
while using settings you never chose. Every rule must be present in the file
(set "enabled": false to turn one off), so a config always states its intent.
"""

from __future__ import annotations

import ipaddress
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_MAX_EVIDENCE_UIDS = 20
MAX_WINDOW_SECONDS = 86_400  # one day
RULE_NAMES = ("port_scan", "connection_burst", "outbound_transfer")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ConfigError(ValueError):
    """The configuration file is missing, unreadable, or invalid."""


@dataclass(frozen=True)
class PortScanConfig:
    enabled: bool
    distinct_ports_threshold: int
    window_seconds: float


@dataclass(frozen=True)
class ConnectionBurstConfig:
    enabled: bool
    connections_threshold: int
    window_seconds: float


@dataclass(frozen=True)
class OutboundTransferConfig:
    enabled: bool
    bytes_threshold: int
    window_seconds: float


@dataclass(frozen=True)
class Config:
    internal_networks: tuple[IPNetwork, ...]
    max_evidence_uids: int
    port_scan: PortScanConfig
    connection_burst: ConnectionBurstConfig
    outbound_transfer: OutboundTransferConfig


def _check_keys(obj: dict, allowed: set[str], where: str) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(allowed))})"
        )


def _whole_number(obj: dict, key: str, where: str, minimum: int, maximum: int, default: int | None = None) -> int:
    if key not in obj:
        if default is None:
            raise ConfigError(f"{where}.{key} is required")
        return default
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}.{key} must be a whole number, got {value!r}")
    if value < minimum:
        raise ConfigError(f"{where}.{key} must be at least {minimum:,}, got {value:,}")
    if value > maximum:
        raise ConfigError(f"{where}.{key} must be at most {maximum:,}, got {value:,}")
    return value


def _seconds(obj: dict, key: str, where: str) -> float:
    if key not in obj:
        raise ConfigError(f"{where}.{key} is required")
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ConfigError(f"{where}.{key} must be a number of seconds, got {value!r}")
    if not 0 < value <= MAX_WINDOW_SECONDS:
        raise ConfigError(f"{where}.{key} must be greater than 0 and at most {MAX_WINDOW_SECONDS}, got {value}")
    return float(value)


def _flag(obj: dict, key: str, where: str, default: bool) -> bool:
    value = obj.get(key, default)
    if not isinstance(value, bool):
        raise ConfigError(f"{where}.{key} must be true or false, got {value!r}")
    return value


def _networks(data: dict) -> tuple[IPNetwork, ...]:
    raw = data.get("internal_networks", [])
    if not isinstance(raw, list):
        raise ConfigError("config.internal_networks must be a list of networks, e.g. [\"10.0.0.0/8\"]")
    networks: list[IPNetwork] = []
    for i, item in enumerate(raw):
        if not isinstance(item, str):
            raise ConfigError(f"internal_networks[{i}] must be a string, got {item!r}")
        try:
            # strict=True rejects "172.30.0.5/26" (host bits set), which is usually a typo.
            networks.append(ipaddress.ip_network(item.strip(), strict=True))
        except ValueError as exc:
            raise ConfigError(f"internal_networks[{i}] {item!r} is not a valid network: {exc}") from None
    return tuple(networks)


def _rule_object(rules: dict, name: str, allowed: set[str]) -> dict:
    obj = rules.get(name)
    if not isinstance(obj, dict):
        raise ConfigError(f"rules.{name} is required and must be an object (use \"enabled\": false to turn it off)")
    _check_keys(obj, allowed, f"rules.{name}")
    return obj


def parse_config(data: Any) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("the config must be a JSON object")
    _check_keys(data, {"schema_version", "description", "internal_networks", "max_evidence_uids", "rules"}, "config")

    if data.get("schema_version") != SCHEMA_VERSION:
        raise ConfigError(f"config.schema_version must be {SCHEMA_VERSION}, got {data.get('schema_version')!r}")
    if "description" in data and not isinstance(data["description"], str):
        raise ConfigError("config.description must be a string")

    networks = _networks(data)
    max_uids = _whole_number(data, "max_evidence_uids", "config", 1, 10_000, DEFAULT_MAX_EVIDENCE_UIDS)

    rules = data.get("rules")
    if not isinstance(rules, dict):
        raise ConfigError("config.rules is required and must be an object")
    _check_keys(rules, set(RULE_NAMES), "rules")

    w = "rules.port_scan"
    ps = _rule_object(rules, "port_scan", {"enabled", "distinct_ports_threshold", "window_seconds"})
    port_scan = PortScanConfig(
        enabled=_flag(ps, "enabled", w, True),
        # 1 would alert on every connection; TCP + UDP have 2 x 65,536 port numbers.
        distinct_ports_threshold=_whole_number(ps, "distinct_ports_threshold", w, 2, 131_072),
        window_seconds=_seconds(ps, "window_seconds", w),
    )

    w = "rules.connection_burst"
    cb = _rule_object(rules, "connection_burst", {"enabled", "connections_threshold", "window_seconds"})
    burst = ConnectionBurstConfig(
        enabled=_flag(cb, "enabled", w, True),
        connections_threshold=_whole_number(cb, "connections_threshold", w, 2, 100_000_000),
        window_seconds=_seconds(cb, "window_seconds", w),
    )

    w = "rules.outbound_transfer"
    ot = _rule_object(rules, "outbound_transfer", {"enabled", "bytes_threshold", "window_seconds"})
    outbound = OutboundTransferConfig(
        enabled=_flag(ot, "enabled", w, True),
        bytes_threshold=_whole_number(ot, "bytes_threshold", w, 1, 10**15),
        window_seconds=_seconds(ot, "window_seconds", w),
    )
    if outbound.enabled and not networks:
        raise ConfigError(
            "rules.outbound_transfer needs internal_networks: without them the tool cannot tell "
            "outbound from inbound. Add your internal ranges or set \"enabled\": false."
        )

    return Config(
        internal_networks=networks,
        max_evidence_uids=max_uids,
        port_scan=port_scan,
        connection_burst=burst,
        outbound_transfer=outbound,
    )


def load_config(path: str | Path) -> Config:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc.strerror or exc.__class__.__name__}") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}") from None
    return parse_config(data)
