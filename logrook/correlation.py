"""Temporal associations between SSH failures and successful logins."""


from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:
    from logrook.parser import _AuthEntry

DEFAULT_CORRELATION_WINDOW = 300


@dataclass(frozen=True)
class Correlation:
    """A success and its preceding failures, without a compromise verdict."""

    success: _AuthEntry
    failures: tuple[_AuthEntry, ...]
    window_seconds: int = DEFAULT_CORRELATION_WINDOW

    @property
    def same_user_count(self) -> int:
        """Count preceding failures for the account that authenticated."""
        user = self.success.event.username
        return sum(entry.event.username == user for entry in self.failures)


def correlate(
    entries: Iterable[_AuthEntry], *, threshold: int = 5,
    window_seconds: int = DEFAULT_CORRELATION_WINDOW,
) -> list[Correlation]:
    """Process filtered parser entries from one file in physical line order.

    Group by host and normalized IP. Skip groups mixing naive and aware
    timestamps. Within each group, break timestamp ties by line number.
    Each success closes the sequence, even below threshold or across accounts.
    Return matches in success line order so independent clocks need no comparison.
    """
    if threshold <= 0 or window_seconds <= 0:
        raise ValueError("threshold and window_seconds must be positive")

    groups = defaultdict(dict)
    for entry in entries:
        event = entry.event
        if event.host is None or event.timestamp is None:
            continue
        group = groups[event.host, event.ip]
        # A paired Failed password supersedes the earlier Invalid user record.
        if entry.replaced_line_number is not None:
            group.pop(entry.replaced_line_number, None)
        group[entry.line_number] = entry

    matches = []
    for group in groups.values():
        awareness = {
            item.event.timestamp.utcoffset() is not None for item in group.values()
        }
        if len(awareness) > 1:
            continue
        pending = []
        ordered = sorted(
            group.values(), key=lambda item: (item.event.timestamp, item.line_number),
        )
        for entry in ordered:
            if entry.event.kind == "failed":
                pending.append(entry)
            elif entry.event.kind == "accepted":
                failures = tuple(
                    failure for failure in pending
                    if (entry.event.timestamp - failure.event.timestamp).total_seconds()
                    <= window_seconds
                )
                if len(failures) >= threshold:
                    matches.append(Correlation(entry, failures, window_seconds))
                pending.clear()

    return sorted(matches, key=lambda match: match.success.line_number)
