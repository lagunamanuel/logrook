import pytest

from logrook import correlation
from logrook.boxes import render_ip_context, render_lookup_context
from logrook.cli import demo_log_path
from logrook.parser import _iter_auth_entries, analyze_log


def record(time, user="root", *, success=False, host="lab", ip="192.0.2.42"):
    action = "Accepted publickey" if success else "Failed password"
    return f"2026-07-20T{time} {host} sshd[7]: {action} for {user} from {ip} port 22"


def analyze(lines, **options):
    entries = _iter_auth_entries(lines, include_accepted=True, capture_sources=True)
    return correlation.correlate(entries, **options)


def test_missing_host_cannot_link_failures_or_successes(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        record("08:00:00", host="-").replace("Failed password for", "Invalid user"),
        record("08:00:01", host="-").replace("for root", "for invalid user root"),
        record("08:00:02", host="-", success=True),
    ]), encoding="utf-8")
    summary, = analyze_log(path, threshold=1, evidence_limit=None)
    assert summary.correlations == ()
    assert summary.total_attempts == 2
    assert all(a.event.host is None for a in summary.evidence.attempts)


def test_out_of_order_successes_and_ties_retain_first_login_after_each_failure(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        record("08:02:00", success=True),
        record("08:02:00", "deploy", success=True),
        record("08:01:00"),
        record("08:02:00"),
        record("08:02:00", "deploy", success=True),
    ]), encoding="utf-8")
    summary, = analyze_log(path, threshold=1, evidence_limit=None)
    assert [(m.success.line_number, m.failures[0].line_number)
            for m in summary.correlations] == [(1, 3), (5, 4)]


def test_hidden_success_resets_without_appearing_in_filtered_results(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        record("08:00:00"),
        record("08:01:00", "deploy", success=True),
        record("08:02:00"),
        record("08:02:30", "deploy"),
        record("08:03:00", success=True),
    ]), encoding="utf-8")
    filtered, = analyze_log(path, threshold=2, user_filter={"root"})
    assert filtered.users == {"root": 2}
    assert filtered.correlations == ()
    unfiltered, = analyze_log(path, threshold=2)
    match, = unfiltered.correlations
    assert [entry.line_number for entry in match.failures] == [3, 4]
    assert match.same_user_count == 1


def test_user_filter_hides_cross_account_match_even_above_threshold(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        record("08:00:00"), record("08:01:00"),
        record("08:02:00", "deploy", success=True),
    ]), encoding="utf-8")
    summary, = analyze_log(path, threshold=2, user_filter={"root"})
    assert summary.correlations == ()
    both, = analyze_log(path, threshold=2, user_filter={"root", "deploy"})
    match, = both.correlations
    assert match.same_user_count == 0
    assert match.success.sources == ()
    assert both.total_attempts == 2


@pytest.mark.parametrize("window, expected", [(None, [4, 5]), (299, []), (300, [4, 5])])
def test_success_window_independent_of_peak_and_evidence_sample(tmp_path, window, expected):
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        record("08:00:00"), record("08:01:00"), record("08:02:00"),
        record("08:15:00"), record("08:16:00"), record("08:20:00", success=True),
    ]), encoding="utf-8")
    summary, = analyze_log(path, threshold=2, window_seconds=window, evidence_limit=1)
    assert summary.evidence.attempts[0].sources[0].line_number == 1
    assert [f.line_number for m in summary.correlations for f in m.failures] == expected


def test_multiple_logins_show_account_context_before_evidence_and_lookup(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        record("08:00:00"), record("08:00:01", "deploy", success=True),
        record("08:00:02"), record("08:00:03", success=True),
    ]), encoding="utf-8")
    summary, = analyze_log(path, threshold=1, window_seconds=60, evidence_limit=1)
    text = render_ip_context(summary, vt_status="pending")
    assert text.count("[SSH]") == 2
    assert text.index("Window context") < text.index("[SSH]") < text.index("deploy")
    assert text.index("0 same account, 1 other") < text.index("1 same account, 0 other")
    assert text.index("08:00:03") < text.index("[EVIDENCE]") < text.index("VirusTotal")
    assert "1 within 60 s" in text
    assert "publickey" in text and "lab" in text
    assert "[SSH]" not in render_lookup_context(summary)


def test_login_fields_are_escaped_and_wrap_in_narrow_boxes(tmp_path):
    path = tmp_path / "auth.log"
    user = "x" * 50 + "\x1b[31m"
    path.write_text("\n".join([
        record("08:00:00"), record("08:00:01", user, success=True),
    ]), encoding="utf-8")
    summary, = analyze_log(path, threshold=1)
    text = render_ip_context(summary, width=40, use_unicode=False)
    assert "[SSH]" in text and "\x1b" not in text
    account = text.split("Account", 1)[1].split("Method", 1)[0]
    assert "".join(account.replace("|", "").split()) == "x" * 50 + r"\u001b[31m"
    assert all(len(line) == 40 for line in text.splitlines())
    assert "\x1b[33m[SSH]" in render_ip_context(summary, use_color=True)


def test_demo_analysis_limits_correlations_to_selected_ip():
    summary, = analyze_log(demo_log_path(), ip_filter={"192.0.2.42"})
    match, = summary.correlations
    assert match.success.line_number == 11
    assert len(match.failures) == 5
    assert summary.total_attempts == 7
    assert summary.evidence is None
    assert "[LOGIN EVIDENCE]" not in render_ip_context(summary)


@pytest.mark.parametrize("limit, shown", [(5, 5), (None, 6)])
def test_login_evidence_has_its_own_sample_and_always_shows_success(tmp_path, limit, shown):
    path = tmp_path / "auth.log"
    lines = [record(f"08:00:0{i}") for i in range(7)]
    for minute in ("15", "30"):
        lines.extend(record(f"08:{minute}:0{i}") for i in range(6))
        lines.append(record(f"08:{minute}:09", success=True))
    path.write_text("\n".join(lines), encoding="utf-8")
    summary, = analyze_log(path, window_seconds=60, evidence_limit=limit)
    text = render_ip_context(summary)
    logins, local = text.split("[EVIDENCE] LOCAL EVIDENCE")
    _, first, second = logins.split("[LOGIN EVIDENCE]")
    assert "Line 1 " in local and "Line 8 " not in local
    for section, start in ((first, 8), (second, 15)):
        assert f"{shown} of 6 failures" in section
        assert ("--evidence-all" in section) == (shown < 6)
        assert "Accepted publickey" in section
        assert [n for n in range(1, 22) if f"Line {n} " in section] == [
            *range(start, start + shown), start + 6,
        ]
    assert "[LOGIN EVIDENCE]" not in render_lookup_context(summary)


def test_login_evidence_counts_paired_sources_once_and_escapes_text(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        record("08:00:00").replace("Failed password for", "Invalid user"),
        record("08:00:01").replace("for root", "for invalid user root"),
        record("08:00:02", success=True) + "\x1b[31m",
    ]), encoding="utf-8")
    summary, = analyze_log(path, threshold=1, evidence_limit=1)
    output = render_ip_context(summary, use_unicode=False)
    section = output.split("[LOGIN EVIDENCE]")[1].split("[EVIDENCE]")[0]
    assert "1 of 1 failure " in section
    assert section.index("Line 1 ") < section.index("Line 2 ") < section.index("Line 3 ")
    assert r"\u001b" in section and "\x1b" not in section
    assert all(len(row) == 40 for row in render_ip_context(summary, width=40).splitlines())


def test_demo_preserves_five_normalized_attempts_and_success():
    with open(demo_log_path(), encoding="utf-8") as stream:
        result, = analyze(stream)
    assert result.success.line_number == 11
    assert result.success.event.method == "password"
    assert result.same_user_count == 5
    assert [entry.line_number for entry in result.failures] == [1, 4, 7, 9, 10]


def test_window_is_inclusive_retrospective_and_sorted_by_time_then_line():
    lines = [
        record("08:05:00", "admin"),
        record("08:05:00", success=True),
        record("08:05:00"),
        record("07:59:59"),
        record("08:00:00"),
    ]
    result, = analyze(lines, threshold=2)
    assert [entry.line_number for entry in result.failures] == [5, 1]
    assert result.same_user_count == 1
    assert analyze(lines, threshold=2, window_seconds=299) == []
    assert analyze(lines, threshold=3) == []


def test_success_resets_only_its_host_and_ip_even_below_threshold():
    lines = [
        record("08:00:00"),
        record("08:00:01", host="other"),
        record("08:00:02", ip="2001:db8::1"),
        record("08:00:03", success=True),
        record("08:00:04"),
        record("08:00:05", success=True),
        record("08:00:06", host="other"),
        record("08:00:07", "deploy", host="other", success=True),
        record("08:00:08", host="other", success=True),
        record("08:00:09", ip="2001:db8::1"),
        record("08:00:10", ip="2001:db8::1", success=True),
    ]
    first, second = analyze(lines, threshold=2)
    assert (first.success.line_number, first.same_user_count) == (8, 0)
    assert (second.success.line_number, second.same_user_count) == (11, 2)


def test_pair_counts_once_with_both_sources():
    lines = [
        "2026-07-20T08:00:00 lab sshd[7]: Invalid user admin from 192.0.2.42 port 22",
        record("08:00:01", "invalid user admin"),
        record("08:00:02", success=True),
    ]
    assert analyze(lines, threshold=2) == []
    result, = analyze(lines, threshold=1)
    failure, = result.failures
    assert [source.text for source in failure.sources] == lines[:2]


def test_ambiguous_group_and_unattributed_failures_do_not_affect_other_hosts():
    lines = [
        record("08:00:00"), record("08:00:00Z"), record("08:00:01", success=True),
        record("08:00:00", host="web").replace("sshd[7]", "logger"),
        "sshd[7]: Failed password for root from 192.0.2.42",
        record("08:00:01", host="web", success=True),
        record("10:00:00+02:00", host="db"),
        record("08:00:01Z", host="db", success=True),
    ]
    result, = analyze(lines, threshold=1)
    assert result.success.event.host == "db"


@pytest.mark.parametrize("options", [{"threshold": 0}, {"window_seconds": -1}])
def test_invalid_limits_are_rejected_even_without_entries(options):
    with pytest.raises(ValueError):
        analyze([], **options)
