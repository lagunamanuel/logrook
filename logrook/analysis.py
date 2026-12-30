"""Group parsed SSH events and select qualifying addresses and login sequences."""

from collections import Counter, defaultdict
from datetime import timedelta
from itertools import chain
from typing import Optional

from logrook.correlation import DEFAULT_CORRELATION_WINDOW, Correlation, correlate
from logrook.parser import (
    AnalysisDiagnostics, AttemptEvidence, EvidenceSummary, IPSummary, LogEvent,
    WindowSummary, _iter_auth_entries,
)


def _most_active_window(
        events: list[LogEvent],
        window_seconds: int,
) -> Optional[WindowSummary]:
    """Select the densest window, preferring the earliest on ties.

    The caller validates duration and timestamp compatibility.
    """
    ordered = sorted(
        (event for event in events if event.timestamp is not None),
        key=lambda event: event.timestamp,
    )
    if not ordered:
        return None

    duration = timedelta(seconds=window_seconds)
    left = 0
    best_left = 0
    best_right = 0
    best_count = 0

    for right, event in enumerate(ordered):
        while event.timestamp - ordered[left].timestamp > duration:
            left += 1

        count = right - left + 1
        if count > best_count:
            best_left = left
            best_right = right
            best_count = count

    selected = ordered[best_left:best_right + 1]
    return WindowSummary(
        start=selected[0].timestamp,
        end=selected[-1].timestamp,
        attempts=best_count,
        users=dict(Counter(event.username for event in selected)),
    )


def _group_entries(log_path, diagnostics, capture_sources, ip_filter, user_filter):
    """Keep selected failures and all successful sequence boundaries per IP."""
    failures_by_ip = defaultdict(dict)
    successes_by_ip = defaultdict(list)
    last_success = None

    with open(log_path, "r", encoding="utf-8") as file:
        for entry in _iter_auth_entries(
                file,
                diagnostics=diagnostics,
                capture_sources=capture_sources,
                include_accepted=True,
                diagnose_accepted=False,
        ):
            event = entry.event
            if ip_filter is not None and event.ip not in ip_filter:
                continue
            if event.kind == "accepted":
                # Only the first consecutive success at an identical instant
                # can close a nonempty sequence, even for out-of-order logs.
                key = (event.ip, event.host, event.timestamp)
                if key != last_success:
                    successes_by_ip[event.ip].append(entry)
                    last_success = key
                continue
            last_success = None
            if user_filter is not None and event.username not in user_filter:
                continue
            failures = failures_by_ip[event.ip]
            if entry.replaced_line_number is not None:
                del failures[entry.replaced_line_number]
            failures[entry.line_number] = entry
    return failures_by_ip, successes_by_ip


def _login_matches(entries, successes, threshold, window_seconds, user_filter, diagnostics):
    """Apply the account filter only after successes have reset each sequence."""
    if not successes:
        return ()
    matches = correlate(
        chain(entries.values(), successes), threshold=threshold,
        window_seconds=window_seconds or DEFAULT_CORRELATION_WINDOW,
    )
    correlations = tuple(
        match for match in matches
        if user_filter is None or match.success.event.username in user_filter
    )
    if diagnostics is not None:
        for match in correlations:
            if match.success.assumed_year is not None:
                diagnostics.assumed_year = match.success.assumed_year
                break
    return correlations


def analyze_log(
        log_path: str,
        threshold: int = 5,
        *,
        window_seconds: Optional[int] = None,
        diagnostics: Optional[AnalysisDiagnostics] = None,
        ip_filter: Optional[set[str]] = None,
        user_filter: Optional[set[str]] = None,
        evidence_limit: Optional[int] = 0,
) -> list[IPSummary]:
    """
    Return global context for IPs meeting the detection threshold.

    Correlated entries count once, using the password-failure event.
    Events without timestamps contribute to global counts only.
    Window mode selects the densest interval, preferring the earliest
    on ties, without changing the detection threshold.
    Each success has its own preceding window (300 seconds by default).
    Successes outside the user filter still reset their host/IP sequence.

    Args:
        log_path (str): Path to the UTF-8 log file.
        threshold (int): Minimum failed-attempt count.
        window_seconds (Optional[int]): Detection-window duration.
        diagnostics (Optional[AnalysisDiagnostics]): Optional metadata
            destination, reset for each analysis.
        ip_filter (Optional[set[str]]): Addresses to include. None includes
            all addresses; an empty set selects none. Threshold and window
            conditions still apply.
        user_filter (Optional[set[str]]): Exact usernames to include.
            None includes all users; an empty set selects none.
            Applied before threshold and window calculations.
        evidence_limit (Optional[int]): Maximum attempts per IP and independently
            per correlated login, excluding the successful event.
            Zero disables capture, a positive value limits the sample,
            and None includes all attempts in the selected scope.

    Returns:
        list[IPSummary]: Context for IPs meeting the detection threshold.

    Raises:
        ValueError: For invalid parameters or mixed timestamp awareness
            in window mode.
        OSError: If the log cannot be opened or read.
        UnicodeDecodeError: If the log is not valid UTF-8.
    """
    if threshold <= 0:
        raise ValueError("threshold must be positive")

    if window_seconds is not None and window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    if evidence_limit is not None and evidence_limit < 0:
        raise ValueError("evidence_limit must be non-negative or None")

    capture_sources = evidence_limit != 0

    if diagnostics is not None:
        diagnostics.assumed_year = None

    failures_by_ip, successes_by_ip = _group_entries(
        log_path, diagnostics, capture_sources, ip_filter, user_filter,
    )
    summaries = []
    for ip, entries in failures_by_ip.items():
        events = [entry.event for entry in entries.values()]
        timestamps = [
            event.timestamp
            for event in events
            if event.timestamp is not None
        ]

        awareness = {
            timestamp.utcoffset() is not None
            for timestamp in timestamps
        }
        mixed = len(awareness) > 1
        window = None

        if window_seconds is None:
            if len(events) < threshold:
                continue
        else:
            if mixed:
                raise ValueError(
                    "Cannot mix timezone-aware and naive timestamps"
                )

            window = _most_active_window(events, window_seconds)
            if window is None or window.attempts < threshold:
                continue
        first_seen = None
        last_seen = None
        if timestamps and not mixed:
            first_seen = min(timestamps)
            last_seen = max(timestamps)

        evidence = None
        if capture_sources:
            attempts = []
            scope_total = 0

            for entry in entries.values():
                event = entry.event
                if window is not None and (
                    event.timestamp is None
                    or not window.start <= event.timestamp <= window.end
                ):
                    continue

                scope_total += 1
                if (
                    evidence_limit is None
                    or len(attempts) < evidence_limit
                ):
                    attempts.append(
                        AttemptEvidence(
                            event=event,
                            sources=entry.sources,
                        )
                    )

            evidence = EvidenceSummary(
                log_path=str(log_path),
                total_attempts=scope_total,
                attempts=tuple(attempts),
                limit=evidence_limit,
            )

        correlations = _login_matches(
            entries, successes_by_ip.get(ip), threshold, window_seconds,
            user_filter, diagnostics,
        )
        summaries.append(
            IPSummary(
                ip=ip,
                total_attempts=len(events),
                users=dict(Counter(event.username for event in events)),
                first_seen=first_seen,
                last_seen=last_seen,
                timestamps_mixed=mixed,
                window=window,
                evidence=evidence,
                correlations=correlations,
            )
        )

    return summaries
