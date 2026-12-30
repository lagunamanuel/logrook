"""Select local and per-login evidence from the original scan."""

from typing import Iterable, Optional

from logrook.correlation import Correlation
from logrook.parser import AttemptEvidence, EvidenceSummary, WindowSummary, _AuthEntry


def select_evidence(
    entries: Iterable[_AuthEntry],
    log_path: str,
    window: Optional[WindowSummary],
    limit: Optional[int],
) -> Optional[EvidenceSummary]:
    """Count all in-scope attempts, retaining the requested sample in file order."""
    if limit == 0:
        return None
    attempts = []
    total = 0
    for entry in entries:
        timestamp = entry.event.timestamp
        if window is not None and (
            timestamp is None or not window.start <= timestamp <= window.end
        ):
            continue
        total += 1
        if limit is None or len(attempts) < limit:
            attempts.append(AttemptEvidence(event=entry.event, sources=entry.sources))
    return EvidenceSummary(
        log_path=str(log_path), total_attempts=total, attempts=tuple(attempts), limit=limit,
    )


def login_failures(match: Correlation, evidence: EvidenceSummary) -> tuple[_AuthEntry, ...]:
    """Sample chronologically for each login, independently of the peak window."""
    return match.failures[:evidence.limit]
