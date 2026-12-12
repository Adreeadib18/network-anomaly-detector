"""Sliding-window episode logic shared by every rule.

All rules use the same time-window behaviour:

* Items are sorted by (ts, uid); conn.log is not in ts order.
* Sliding window: for an item at time t the window is [t - W, t], both ends
  inclusive.
* Trigger: the window's statistic (distinct ports, connection count, byte sum)
  reaches the threshold (>=).
* Episode start: at the moment of the trigger, the shortest run of most
  recent items in the window that still reaches the threshold. Older items
  that were not needed (a port already seen again later, a small transfer
  before one big one) are left out of the alert. For a plain count every item
  in the window is needed, so this changes nothing for connection_burst.
* Episode end: the episode absorbs every later item of the group until a quiet
  gap longer than W (a gap of exactly W keeps it open). One alert per episode.
* Peak: the highest window value seen while the episode was open.
"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass
from itertools import islice
from typing import Any


class CountStat:
    """Number of items in the window."""

    def __init__(self) -> None:
        self.n = 0

    def add(self, item: Any) -> None:
        self.n += 1

    def remove(self, item: Any) -> None:
        self.n -= 1

    def value(self) -> int:
        return self.n


class DistinctStat:
    """Number of distinct keys in the window."""

    def __init__(self, key: Callable[[Any], Hashable]) -> None:
        self.key = key
        self.counts: Counter = Counter()

    def add(self, item: Any) -> None:
        self.counts[self.key(item)] += 1

    def remove(self, item: Any) -> None:
        k = self.key(item)
        self.counts[k] -= 1
        if not self.counts[k]:
            del self.counts[k]

    def value(self) -> int:
        return len(self.counts)


class SumStat:
    """Sum of an amount over the items in the window."""

    def __init__(self, amount: Callable[[Any], int]) -> None:
        self.amount = amount
        self.total = 0

    def add(self, item: Any) -> None:
        self.total += self.amount(item)

    def remove(self, item: Any) -> None:
        self.total -= self.amount(item)

    def value(self) -> int:
        return self.total


@dataclass(frozen=True)
class Episode:
    items: list
    peak: int


def _shortest_suffix(window: deque, make_stat: Callable[[], Any], threshold: int) -> list:
    stat = make_stat()
    for i in range(len(window) - 1, -1, -1):
        stat.add(window[i])
        if stat.value() >= threshold:
            return list(islice(window, i, None))
    return list(window)  # not reached: the full window met the threshold


def find_episodes(
    items: Iterable[Any],
    window_seconds: float,
    make_stat: Callable[[], Any],
    threshold: int,
) -> list[Episode]:
    """Items need .ts and .uid attributes. Returns episodes in time order."""
    ordered = sorted(items, key=lambda x: (x.ts, x.uid))
    stat = make_stat()
    window: deque = deque()
    episodes: list[Episode] = []
    current: list | None = None
    peak = 0

    for item in ordered:
        if current is not None and item.ts - current[-1].ts > window_seconds:
            episodes.append(Episode(current, peak))
            current = None

        window.append(item)
        stat.add(item)
        cutoff = item.ts - window_seconds
        while window[0].ts < cutoff:
            stat.remove(window.popleft())
        value = stat.value()

        if current is not None:
            current.append(item)
            peak = max(peak, value)
        elif value >= threshold:
            current = _shortest_suffix(window, make_stat, threshold)
            peak = value

    if current is not None:
        episodes.append(Episode(current, peak))
    return episodes


def ranked(counter: Counter, limit: int) -> dict:
    """Top entries, largest first, ties broken by key for stable output."""
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))[:limit])
