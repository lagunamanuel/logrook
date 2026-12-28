import pytest

from logrook import correlation
from logrook.cli import demo_log_path
from logrook.parser import _iter_auth_entries


def record(time, user="root", *, success=False, host="lab", ip="192.0.2.42"):
    action = "Accepted publickey" if success else "Failed password"
    return f"2026-07-20T{time} {host} sshd[7]: {action} for {user} from {ip} port 22"


def analyze(lines, **options):
    entries = _iter_auth_entries(lines, include_accepted=True, capture_sources=True)
    return correlation.correlate(entries, **options)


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
