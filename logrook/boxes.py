"""
Pure formatting of authentication context and fixed-width box fields.
"""

import textwrap
from datetime import datetime
from typing import Optional

from logrook.correlation import Correlation
from logrook.evidence import login_failures
from logrook.parser import IPSummary
from logrook.terminal import colorize, safe_text as _safe_text


def _format_users(users: dict) -> str:
    """
    Formats targeted usernames and their attempt counts.

    Orders users by descending attempt count, then by username
    to resolve ties consistently. Escapes usernames before display.

    Args:
        users (dict): Mapping of usernames to counted attempts.

    Returns:
        str: Formatted username counts, or 'N/A' when empty.
    """
    ordered = sorted(users.items(), key=lambda item: (-item[1], item[0]))
    return ", ".join(
        f"{_safe_text(username)} ({count})"
        for username, count in ordered
    ) or "N/A"


def render_box_field(
        label: str,
        value: str,
        *,
        width: int = 72,
        use_unicode: bool = True,
) -> list[str]:
    """
    Formats a field as wrapped rows inside a fixed-width box.

    Values must already be escaped before formatting. Does not add colors
    or write to the terminal.

    Args:
        label (str): Field label aligned with other box fields.
        value (str): Display-safe field value.
        width (int): Total box width, including borders.
        use_unicode (bool): Use Unicode borders instead of ASCII.

    Returns:
        list[str]: Padded rows containing the label and wrapped value.
    """
    inner_width = width - 4
    vertical = "│" if use_unicode else "|"
    return [
        f"{vertical} {part.ljust(inner_width)} {vertical}"
        for part in textwrap.wrap(
            f"{label:<17}{value}",
            width=inner_width,
            subsequent_indent=" " * 17,
            break_long_words=True,
            break_on_hyphens=False,
        )
    ]


class _BoxRows:
    """Accumulate padded rows, adding color only after measuring visible text."""

    def __init__(self, width: int, use_unicode: bool, use_color: bool):
        self.width = width
        self.use_unicode = use_unicode
        self.use_color = use_color
        self.inner_width = width - 4
        self.vertical = "│" if use_unicode else "|"
        self.lines: list[str] = []

    def line(self, text: str = "", *, color: Optional[str] = None) -> None:
        row = f"{self.vertical} {text.ljust(self.inner_width)} {self.vertical}"
        if color and self.use_color:
            row = row.replace(text, colorize(text, color, enabled=True), 1)
        self.lines.append(row)

    def wrapped(self, text: str) -> None:
        for part in textwrap.wrap(text, width=self.inner_width, break_on_hyphens=False):
            self.line(part)

    def field(self, label: str, value: str, *, highlight: bool = False) -> None:
        rows = render_box_field(label, value, width=self.width, use_unicode=self.use_unicode)
        if highlight and self.use_color and rows:
            rows[0] = rows[0].replace(label, colorize(label, "cyan", enabled=True), 1)
        self.lines.extend(rows)


def _format_date(value: Optional[datetime]) -> str:
    return value.isoformat(sep=" ") if value is not None else "N/A"


def render_evidence_context(
        summary: IPSummary,
        *,
        width: int = 72,
        use_unicode: bool = True,
        use_color: bool = False,
) -> list[str]:
    """
    Formats local evidence as rows inside an existing context box.

    Escapes untrusted text and wraps without truncation. Does not add
    enclosing top/bottom borders, print output or perform external calls.

    Args:
        summary (IPSummary): Context containing optional evidence.
        width (int): Total box width, including borders.
        use_unicode (bool): Use Unicode rather than ASCII borders.
        use_color (bool): Highlight the heading and attempt labels in cyan.

    Returns:
        list[str]: Evidence rows, or an empty list without evidence.

    Raises:
        ValueError: If width is less than 40 characters.
    """
    if width < 40:
        raise ValueError("Box width must be at least 40 characters")

    evidence = summary.evidence
    if evidence is None:
        return []

    box = _BoxRows(width, use_unicode, use_color)
    box.line("[EVIDENCE] LOCAL EVIDENCE", color="cyan")
    box.field(
        "Scope",
        "Selected window" if summary.window is not None else "Whole file",
    )
    box.field("Log file", _safe_text(evidence.log_path))

    shown = len(evidence.attempts)
    total = evidence.total_attempts
    attempt_label = "attempt" if total == 1 else "attempts"
    box.field("Showing", f"{shown} of {total} {attempt_label}")

    if shown < total:
        box.field(
            "More",
            "Use --evidence-all to show all attempts in this scope",
        )

    for index, attempt in enumerate(evidence.attempts, start=1):
        box.line()
        event = attempt.event
        timestamp = (
            event.timestamp.isoformat(sep=" ")
            if event.timestamp is not None
            else "N/A"
        )
        box.field(
            f"Attempt {index}",
            f"{_safe_text(event.username)} - {timestamp}",
            highlight=True,
        )
        box.field(
            "Counted as",
            "1 attempt (correlated entries)"
            if len(attempt.sources) > 1
            else "1 attempt",
        )
        for source in attempt.sources:
            box.field(
                f"Line {source.line_number}",
                _safe_text(source.text),
            )

    return box.lines


def _add_login(box: _BoxRows, match: Correlation, summary: IPSummary) -> None:
    success = match.success.event
    total = len(match.failures)
    same = match.same_user_count
    box.line()
    heading = "[SSH] Successful login after failures"
    for part in textwrap.wrap(heading, width=box.inner_width):
        box.line(part, color="yellow")
    box.field("Accepted at", _format_date(success.timestamp))
    box.field("Host", _safe_text(success.host or "N/A"))
    box.field("Account", _safe_text(success.username))
    box.field("Method", _safe_text(success.method or "N/A"))
    box.field("Prior failures", f"{total} within {match.window_seconds} s")
    box.field("By account", f"{same} same account, {total - same} other")
    if summary.evidence is None:
        return
    failures = login_failures(match, summary.evidence)
    box.line("[LOGIN EVIDENCE]", color="cyan")
    noun = "failure" if total == 1 else "failures"
    box.field("Showing", f"{len(failures)} of {total} {noun} + login")
    if len(failures) < total:
        box.field("More", "Use --evidence-all for all preceding failures")
    for index, failure in enumerate(failures, 1):
        box.field(f"Failure {index}", _format_date(failure.event.timestamp))
        for source in failure.sources:
            box.field(f"Line {source.line_number}", _safe_text(source.text))
    box.field("Login", _format_date(success.timestamp))
    for source in match.success.sources:
        box.field(f"Line {source.line_number}", _safe_text(source.text))

def render_ip_context(
        summary: IPSummary,
        *,
        width: int = 72,
        use_unicode: bool = True,
        use_color: bool = False,
        vt_status: Optional[str] = None,
) -> str:
    """
    Renders local authentication context inside a fixed-width box.

    Includes global attempt counts, targeted users and first/last
    timestamps. Adds window context when available. Wraps long values
    without truncating them.

    Applies optional IP highlighting after calculating the box layout.
    Includes successful logins after failures and local evidence before the optional
    supplied VirusTotal status.
    Does not print output or make API calls.

    Args:
        summary (IPSummary): Local authentication summary for one IP.
        width (int): Total box width, including borders.
        use_unicode (bool): Use Unicode borders instead of ASCII.
        use_color (bool): Highlight the IP in yellow and evidence headings
            and attempt labels in cyan.
        vt_status (Optional[str]): Status to display, or None to omit it.

    Returns:
        str: Multiline box containing the local context.

    Raises:
        ValueError: If width is less than 40 characters.
    """
    if width < 40:
        raise ValueError("Box width must be at least 40 characters")

    if use_unicode:
        top_left, top_right = "┌", "┐"
        bottom_left, bottom_right = "└", "┘"
        horizontal = "─"
    else:
        top_left = top_right = bottom_left = bottom_right = "+"
        horizontal = "-"

    title = f"{horizontal} [IP] {_safe_text(summary.ip)} "
    title_fits = len(title) <= width - 2
    top = (
        title.ljust(width - 2, horizontal)
        if title_fits
        else horizontal * (width - 2)
    )
    box = _BoxRows(width, use_unicode, use_color)
    lines = box.lines
    lines.append(f"{top_left}{top}{top_right}")
    box.line()
    if not title_fits:
        box.wrapped(f"[IP] {_safe_text(summary.ip)}")
        box.line()

    box.field("Global attempts", str(summary.total_attempts))
    box.field("Users", _format_users(summary.users))
    box.field("First seen", _format_date(summary.first_seen))
    box.field("Last seen", _format_date(summary.last_seen))

    if summary.window is not None:
        window = summary.window
        box.line()
        box.line("Window context")
        box.field("Window attempts", str(window.attempts))
        box.field("Window users", _format_users(window.users))
        box.field("Window start", _format_date(window.start))
        box.field("Window end", _format_date(window.end))

    for match in summary.correlations:
        _add_login(box, match, summary)

    if summary.correlations:
        box.wrapped("Does not prove compromise. Verify the login was expected.")

    if summary.evidence is not None:
        box.line()
        lines.extend(
            render_evidence_context(
                summary,
                width=width,
                use_unicode=use_unicode,
                use_color=use_color,
            )
        )
    if vt_status is not None:
        box.line()
        box.field("VirusTotal", _safe_text(vt_status))

    box.line()
    lines.append(
        f"{bottom_left}{horizontal * (width - 2)}{bottom_right}"
    )
    output = "\n".join(lines)
    ip_label = f"[IP] {_safe_text(summary.ip)}"
    return output.replace(
        ip_label,
        colorize(ip_label, "yellow", enabled=use_color),
        1,
    )


def render_lookup_context(
        summary: IPSummary,
        *,
        width: int = 72,
        use_unicode: bool = True,
        use_color: bool = False,
) -> str:
    """
    Renders an IP-only box for a separate enrichment phase.

    Omits local authentication context. The presenter can insert a
    VirusTotal status before the closing spacer and border.

    Args:
        summary (IPSummary): Summary whose IP identifies the lookup.
        width (int): Total box width, including borders.
        use_unicode (bool): Use Unicode borders instead of ASCII.
        use_color (bool): Highlight the IP using ANSI yellow.

    Returns:
        str: Multiline box identifying the IP without local context.

    Raises:
        ValueError: If width is less than 40 characters.
    """
    if width < 40:
        raise ValueError("Box width must be at least 40 characters")

    if use_unicode:
        top_left, top_right = "┌", "┐"
        bottom_left, bottom_right = "└", "┘"
        horizontal, vertical = "─", "│"
    else:
        top_left = top_right = bottom_left = bottom_right = "+"
        horizontal, vertical = "-", "|"

    ip_label = f"[IP] {_safe_text(summary.ip)}"
    title = f"{horizontal} {ip_label} "
    title_fits = len(title) <= width - 2
    top = (
        title.ljust(width - 2, horizontal)
        if title_fits
        else horizontal * (width - 2)
    )
    lines = [f"{top_left}{top}{top_right}"]
    inner_width = width - 4
    spacer = f"{vertical} {' ' * inner_width} {vertical}"

    if not title_fits:
        lines.append(spacer)
        for part in textwrap.wrap(
                ip_label,
                width=inner_width,
                break_long_words=True,
                break_on_hyphens=False,
        ):
            lines.append(
                f"{vertical} {part.ljust(inner_width)} {vertical}"
            )

    lines.extend([
        spacer,
        f"{bottom_left}{horizontal * (width - 2)}{bottom_right}",
    ])
    return "\n".join(lines).replace(
        ip_label,
        colorize(ip_label, "yellow", enabled=use_color),
        1,
    )
