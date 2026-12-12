"""Internal/external host classification from the configured internal_networks.

Being the connection *originator* and being an *internal* host are separate
facts: an external host can originate a connection to an internal one, and
two internal hosts can talk to each other. This module only answers
"is this address inside one of my configured networks?"
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from .config import IPNetwork


class NetworkClassifier:
    def __init__(self, networks: Iterable[IPNetwork]) -> None:
        self._networks = tuple(networks)

    @property
    def configured(self) -> bool:
        return bool(self._networks)

    def is_internal(self, address: str) -> bool | None:
        """True or False, or None when no internal networks are configured (unknown)."""
        if not self._networks:
            return None
        ip = ipaddress.ip_address(address)
        # Compare versions explicitly: an IPv4 network never contains an IPv6 address.
        return any(ip.version == net.version and ip in net for net in self._networks)


def describe(internal: bool | None) -> str:
    if internal is None:
        return "internal/external unknown"
    return "internal" if internal else "external"
