import re

import ipaddress
from datetime import datetime, timedelta
from typing import Optional
from dataclasses import dataclass

from logrook.correlation import Correlation

# Markers that identify a failed SSH authentication attempt in auth logs
FAILED_LOGIN_MARKERS = ("Failed password for ", "Invalid user ")

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# Classic syslog timestamp, e.g. "Jul 20 08:12:01" (the log line carries no year)
SYSLOG_TIMESTAMP = re.compile(r'^(' + '|'.join(MONTHS) + r')\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})')

# ISO 8601 timestamp, e.g. "2026-07-20T08:12:01+02:00"
ISO_TIMESTAMP = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?')

# Matches failed/accepted SSH authentication lines, capturing username and IP:
#   "Failed password for root from 192.0.2.42"
#   "Failed password for invalid user admin from 192.0.2.42"
#   "Accepted publickey for deploy from 192.0.2.42"
#   "Invalid user admin from 192.0.2.42"
# Match the prefix once; the username can itself contain " from ".
EVENT_PATTERN = re.compile(
    r'(?:(?P<kind>Failed|Accepted) (?P<method>\S+) for |Invalid user )'
)
_SOURCE = re.compile(r"(\S+)(?=\s+port\s|\s+\[preauth\]\s*$|\s*$)")
_EXTRA_ENDPOINT = re.compile(r" from \S+ port(?:\s|$)")


def _auth_fields(line, prefix):
    """Validate the final source without falling back to an earlier address."""
    separator = line.rfind(" from ", prefix.end())
    if separator < 0:
        return None
    username = line[prefix.end():separator]
    if prefix.group("kind") == "Failed":
        username = username.removeprefix("invalid user ")
    if not username.strip() or _EXTRA_ENDPOINT.search(username):
        return None
    source = _SOURCE.match(line, separator + len(" from "))
    if source is None:
        return None
    return username, source


@dataclass(frozen=True)
class LogEvent:
    """A parsed SSH authentication event."""
    ip: str
    kind: str  # "failed" or "accepted"
    username: str
    timestamp: Optional[datetime]
    host: Optional[str] = None
    method: Optional[str] = None


@dataclass(frozen=True)
class SourceLine:
    """Original log text and its one-based physical line number."""
    line_number: int
    text: str


@dataclass(frozen=True)
class AttemptEvidence:
    """One counted attempt and the original lines that support it."""
    event: LogEvent
    sources: tuple[SourceLine, ...]


@dataclass(frozen=True)
class EvidenceSummary:
    """Evidence from the whole file or the selected activity window."""
    log_path: str
    total_attempts: int
    attempts: tuple[AttemptEvidence, ...]
    limit: Optional[int] = None


@dataclass(frozen=True)
class _AuthEntry:
    """Authentication event with optional source references."""
    line_number: int
    event: LogEvent
    replaced_line_number: Optional[int] = None
    sources: tuple[SourceLine, ...] = ()
    assumed_year: Optional[int] = None

@dataclass(frozen=True)
class WindowSummary:
    """Counted failures in the selected time window."""
    start: datetime
    end: datetime
    attempts: int
    users: dict[str, int]


@dataclass(frozen=True)
class IPSummary:
    """Context for an IP that meets the detection threshold."""
    ip: str
    total_attempts: int
    users: dict[str, int]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    timestamps_mixed: bool = False
    window: Optional[WindowSummary] = None
    evidence: Optional[EvidenceSummary] = None
    correlations: tuple[Correlation, ...] = ()

@dataclass
class AnalysisDiagnostics:
    """
    Stores interpretation assumptions recorded during one analysis.

    Attributes:
        assumed_year (Optional[int]): Year used for valid, yearless
            timestamps in failures or correlated logins, or None.
        unparsed_auth_records: Direct supported SSH records with unreadable
            account or source fields, before IP or account filtering.
    """
    assumed_year: Optional[int] = None
    unparsed_auth_records: int = 0


def is_failed_login(line: str) -> bool:
    """
    Returns True if the log line records a failed authentication attempt.

    Args:
        line (str): A single line from the log file.

    Returns:
        bool: True if the line contains a known failed-login marker.
    """
    match = EVENT_PATTERN.search(line)
    return bool(match and match.group().startswith(FAILED_LOGIN_MARKERS)
                and _auth_fields(line, match))

def normalize_ip(raw_ip: str) -> str:
    """
    Validate and normalize an IPv4 or IPv6 address.

    IPv4-mapped IPv6 addresses are represented as IPv4.
    Scoped addresses and non-canonical IPv4 components are rejected.

    Raises:
        ValueError: If the address is invalid or unsupported.
    """
    if "%" in raw_ip:
        raise ValueError("Scoped IP addresses are not supported")

    if "." in raw_ip:
        ipv4_part = raw_ip.rsplit(":", 1)[-1]
        if str(ipaddress.IPv4Address(ipv4_part)) != ipv4_part:
            raise ValueError("Non-canonical IPv4 address")

    address = ipaddress.ip_address(raw_ip)

    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        if mapped is not None:
            return str(mapped)

    return str(address)


def is_public_ip(ip: str) -> bool:
    """
    Returns True for globally routable unicast addresses.

    Non-global, multicast, reserved and site-local IPv6 addresses
    are excluded from VirusTotal lookups. Invalid strings also
    return False.

    Args:
        ip (str): The IP address to classify.

    Returns:
        bool: Whether the address is eligible for a public-IP lookup.
    """
    try:
        address = ipaddress.ip_address(ip)

        if isinstance(address, ipaddress.IPv6Address):
            if address.is_reserved or address.is_site_local:
                return False
            if address in ipaddress.IPv6Network("3fff::/20"):
                return False

        return address.is_global and not address.is_multicast
    except ValueError:
        return False


def parse_timestamp(line: str, year: Optional[int] = None) -> Optional[datetime]:
    """
    Extracts the timestamp at the start of a log line.

    Supports classic syslog ("Jul 20 08:12:01") and ISO 8601
    ("2026-07-20T08:12:01+02:00") formats. Syslog lines carry no year,
    so `year` is used (defaults to the current year).

    Args:
        line (str): A single line from the log file.
        year (Optional[int]): Year to assume for syslog timestamps.

    Returns:
        Optional[datetime]: The parsed timestamp, or None if the line has
        no recognisable timestamp.
    """
    iso = ISO_TIMESTAMP.match(line)
    if iso:
        try:
            # fromisoformat rejects a trailing "Z" before Python 3.11
            return datetime.fromisoformat(iso.group().replace("Z", "+00:00"))
        except ValueError:
            return None

    syslog = SYSLOG_TIMESTAMP.match(line)
    if syslog:
        month, day, hour, minute, second = syslog.groups()
        try:
            return datetime(year or datetime.now().year, MONTHS.index(month) + 1,
                            int(day), int(hour), int(minute), int(second))
        except ValueError:
            return None

    return None


def parse_event(line: str, year: Optional[int] = None) -> Optional[LogEvent]:
    """
    Parses a single log line into a LogEvent.

    Recognises failed and accepted SSH authentication lines, including
    attempts against non-existent users ("Invalid user ...").

    Args:
        line (str): A single line from the log file.
        year (Optional[int]): Year to assume for syslog timestamps.

    Returns:
        Optional[LogEvent]: The parsed event, or None if the line is not
        an authentication event.
    """
    match = EVENT_PATTERN.search(line)
    fields = _auth_fields(line, match) if match else None
    return _parse_event(line, year, lambda value: value, match, fields)


def _parse_event(line, year, share, match, fields):
    if not fields:
        return None

    username, source = fields
    try:
        ip = normalize_ip(source.group(1))
    except ValueError:
        return None

    stamp = ISO_TIMESTAMP.match(line) or SYSLOG_TIMESTAMP.match(line)
    process = _SSH_PROCESS.match(line, stamp.end()) if stamp else None
    # Attribute only messages starting directly after the SSH process prefix.
    host = process.group(1) if process and process.end() == match.start() else None

    kind = "accepted" if match.group("kind") == "Accepted" else "failed"
    return LogEvent(
        ip=share(ip),
        kind=kind,
        username=share(username),
        timestamp=parse_timestamp(line, year),
        host=share(host),
        method=share(match.group("method")),
    )


def parse_events(log_path: str, year: Optional[int] = None) -> list[LogEvent]:
    """
    Reads an SSH authentication log into structured events.

    Preserves file order and events without timestamps.
    Lines not recognised by parse_event are ignored.

    Args:
        log_path (str): Path to the log file.
        year (Optional[int]): Year to assume for syslog timestamps.

    Returns:
        list[LogEvent]: Failed and accepted authentication events.

    Raises:
        OSError: If the log file cannot be opened or read.
    """
    if year is None:
        year = datetime.now().year

    events = []

    with open(log_path, "r", encoding="utf-8") as file:
        for line in file:
            event = parse_event(line, year)
            if event is not None:
                events.append(event)

    return events


def has_burst(
        timestamps: list[datetime],
        threshold: int,
        window_seconds: int,
) -> bool:
    """
    Checks whether enough timestamps fall within a time window.

    The caller must supply failed-login timestamps for a single IP.
    The window boundary is inclusive. Input order is not modified.

    Args:
        timestamps (list[datetime]): Timestamps to examine.
        threshold (int): Minimum number of occurrences.
        window_seconds (int): Maximum duration between first and last occurrence.

    Returns:
        bool: True if any group reaches the threshold within the window.

    Raises:
        ValueError: If threshold or window_seconds is not positive, or
            timezone-aware and naive timestamps are mixed.
    """
    if threshold <= 0:
        raise ValueError("threshold must be positive")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    awareness = {timestamp.utcoffset() is not None for timestamp in timestamps}
    if len(awareness) > 1:
        raise ValueError("Cannot mix timezone-aware and naive timestamps")

    ordered = sorted(timestamps)
    window = timedelta(seconds=window_seconds)

    for end in range(threshold - 1, len(ordered)):
        start = end - threshold + 1
        if ordered[end] - ordered[start] <= window:
            return True

    return False


# Match the SSH process after a supported timestamp.
# A syslog NILVALUE cannot identify a host for pairing or login correlation.
_SSH_PROCESS = re.compile(r"\s+(?!-\s)(\S+) sshd(?:-session|-auth)?\[(\d+)\]:\s+")
_SOURCE_PORT = re.compile(r"\s+port (\S+)")
_CONNECTION_END = (
    "Connection closed",
    "Connection reset",
    "Disconnected from",
    "Received disconnect",
)
_INVALID_USER_MATCH_SECONDS = 5


def _iter_auth_entries(
    lines,
    *,
    diagnostics: Optional[AnalysisDiagnostics] = None,
    capture_sources: bool = False,
    include_accepted: bool = False,
    diagnose_accepted: bool = True,
):
    """
    Yield failure candidates and optionally dated SSH successes in file order.

    Args:
        lines: Iterable of log lines.
        diagnostics (Optional[AnalysisDiagnostics]): Analysis metadata
            updated without printing messages.
        capture_sources (bool): Retain source text when explicitly enabled.
            Defaults to False.
        include_accepted (bool): Include direct SSH successes with a known host.
        diagnose_accepted (bool): Include successes in assumed-year diagnostics.

    Yields:
        _AuthEntry: Event with one-based physical line numbers,
            an optional replacement identifier and source references.
            Correlated entries preserve both original source lines.
    """
    pending = {}
    year = datetime.now().year
    # Share common tokens for this scan only. Bound the pool for logs with
    # many distinct users and avoid retaining oversized untrusted values.
    tokens = {}

    def share(value):
        if value is None or len(value) > 256:
            return value
        if len(tokens) < 4096:
            return tokens.setdefault(value, value)
        return tokens.get(value, value)

    for line_number, line in enumerate(lines, start=1):
        stamp = ISO_TIMESTAMP.match(line) or SYSLOG_TIMESTAMP.match(line)
        process = _SSH_PROCESS.match(line, stamp.end()) if stamp else None
        key = process.groups() if process else None
        message = line[process.end():] if process else ""

        if key is not None and message.startswith(_CONNECTION_END):
            pending.pop(key, None)
            continue

        match = EVENT_PATTERN.search(line)
        direct = process and match and process.end() == match.start()
        fields = _auth_fields(line, match) if match else None
        event = _parse_event(line, year, share, match, fields)
        if event is None:
            if direct:
                # Never join evidence across an unreadable authentication.
                pending.pop(key, None)
                if diagnostics is not None and (
                    match.group("kind") == "Accepted"
                    or message.startswith(FAILED_LOGIN_MARKERS)
                ):
                    diagnostics.unparsed_auth_records += 1
            continue

        replaced = None
        sources = (
            (SourceLine(line_number, line.rstrip("\r\n")),)
            if capture_sources and (event.kind == "failed" or include_accepted)
            else ()
        )
        if direct:
            # Any subsequent authentication entry consumes the prior candidate.
            previous = pending.pop(key, None)
            _, source = fields
            port_match = _SOURCE_PORT.match(line, source.end())
            port = None
            valid_port = True

            if port_match is not None:
                raw_port = port_match.group(1)
                valid_port = (
                        1 <= len(raw_port) <= 5
                        and raw_port.isascii()
                        and raw_port.isdecimal()
                )
                if valid_port:
                    port = int(raw_port)
                    valid_port = 1 <= port <= 65535

            if (
                    valid_port
                    and message.startswith("Invalid user ")
                    and event.timestamp is not None
            ):
                pending[key] = (line_number, event, port, sources)
            elif (
                    valid_port
                    and previous is not None
                    and message.startswith("Failed password for invalid user ")
                    and event.timestamp is not None
            ):
                prior_line, prior_event, prior_port, prior_sources = previous
                prior_time = prior_event.timestamp
                current_time = event.timestamp

                if (
                        prior_event.ip == event.ip
                        and prior_event.username == event.username
                        and (prior_port is None or port is None or prior_port == port)
                        and (prior_time.utcoffset() is None)
                        == (current_time.utcoffset() is None)
                        and timedelta(0) <= current_time - prior_time
                        <= timedelta(seconds=_INVALID_USER_MATCH_SECONDS)
                ):
                    replaced = prior_line
                    sources = prior_sources + sources

        # A success consumes the pending candidate even in failure-only mode.
        if event.kind == "accepted":
            if not include_accepted or event.host is None or event.timestamp is None:
                continue
        elif not match.group().startswith(FAILED_LOGIN_MARKERS):
            continue

        assumed_year = None
        if event.timestamp is not None and stamp and stamp.re is SYSLOG_TIMESTAMP:
            assumed_year = year
            if diagnostics is not None and (diagnose_accepted or event.kind == "failed"):
                diagnostics.assumed_year = year
        yield _AuthEntry(
            line_number=line_number,
            event=event,
            replaced_line_number=replaced,
            sources=sources,
            assumed_year=assumed_year,
        )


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
    """Compatibility entry point for callers importing analyze_log from parser."""
    from logrook.analysis import analyze_log as analyze

    return analyze(
        log_path, threshold, window_seconds=window_seconds, diagnostics=diagnostics,
        ip_filter=ip_filter, user_filter=user_filter, evidence_limit=evidence_limit,
    )


def extract_ips_from_log(
        log_path: str,
        threshold: int = 5,
        *,
        window_seconds: Optional[int] = None,
) -> list:
    """
    Extracts IPs whose failed-login occurrences reach the threshold.

    Both modes count failed-password and invalid-user events by source IP.
    Only timestamped attempts can qualify an address in window mode.

    Args:
        log_path (str): Path to the UTF-8 log file.
        threshold (int): Minimum number of failed-login occurrences.
        window_seconds (Optional[int]): Maximum duration of a burst.
            None disables time-window detection.

    Returns:
        list: IPs that reach the threshold.

    Raises:
        ValueError: If detection parameters are invalid or timestamps
            for an IP mix timezone-aware and naive datetimes.
        OSError: If the log file cannot be opened or read.
        UnicodeDecodeError: If the log is not valid UTF-8.
    """
    return [
        summary.ip
        for summary in analyze_log(
            log_path,
            threshold,
            window_seconds=window_seconds,
        )
    ]
