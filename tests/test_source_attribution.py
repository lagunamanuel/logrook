import pytest

from logrook.analysis import analyze_log
from logrook.parser import parse_event


@pytest.mark.parametrize("process", ["sshd", "sshd-session", "sshd-auth"])
@pytest.mark.parametrize("prefix,username,source,tail", [
    ("Invalid user ", " 0101", "192.0.2.42", " port 22"),
    ("Failed password for invalid user ", "a  b", "2001:db8::7", ""),
    ("Failed password for ", "x from 192.0.2.9", "192.0.2.42", " port 22 ssh2"),
    ("Accepted publickey for ", "a b", "::ffff:192.0.2.42", " port 22 ssh2: ED25519 SHA256:key"),
    ("Accepted password for ", "invalid user admin", "192.0.2.42", " port 22 ssh2"),
])
def test_full_account_and_source(process, prefix, username, source, tail):
    line = f"Jul 20 08:00:01 srv {process}[1]: {prefix}{username} from {source}{tail}\n"
    event = parse_event(line, 2026)
    assert event.username == username
    assert event.ip == source.removeprefix("::ffff:")
    assert event.host == "srv"


@pytest.mark.parametrize("tail", [" from bad port 22", " from ", " unexpected", " port 22 ssh2 from 192.0.2.2 port 23"])
def test_ambiguous_or_incomplete_source_is_ignored(tail):
    assert parse_event("sshd[1]: Failed password for root from 192.0.2.1" + tail) is None


def test_exact_spaced_account_pair_and_login_evidence(tmp_path):
    log = tmp_path / "auth.log"
    prefix = "2026-01-01T10:00:00 lab sshd[42]: "
    lines = [prefix + message for message in (
        "Invalid user  0101 from 192.0.2.42",
        "Failed password for invalid user  0101 from 192.0.2.42 port 22 ssh2",
        "Accepted password for  0101 from 192.0.2.42 port 22 ssh2",
    )]
    log.write_text("\n".join(lines), encoding="utf-8")
    assert not analyze_log(log, 1, user_filter={"0101"})
    result, = analyze_log(log, 1, user_filter={" 0101"}, ip_filter={"192.0.2.42"}, evidence_limit=None)
    assert result.total_attempts == 1
    login, = result.correlations
    assert login.same_user_count == 1
    assert login.success.line_number == 3
    assert login.failures[0].sources == result.evidence.attempts[0].sources
    assert [(s.line_number, s.text) for s in login.failures[0].sources] == list(enumerate(lines[:2], 1))


def test_unparsed_auth_message_breaks_pending_pair(tmp_path):
    log = tmp_path / "auth.log"
    prefix = "2026-01-01T10:00:00 lab sshd[42]: "
    log.write_text("\n".join(prefix + message for message in (
        "Invalid user a b from 192.0.2.42",
        "Accepted password for root from unknown",
        "Failed password for invalid user a b from 192.0.2.42",
    )), encoding="utf-8")
    result, = analyze_log(log, 1, evidence_limit=None)
    assert result.total_attempts == 2
    assert result.correlations == ()
