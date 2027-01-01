import pytest

from logrook.parser import parse_event


@pytest.mark.parametrize("process", ["sshd", "sshd-session", "sshd-auth"])
@pytest.mark.parametrize("prefix,username,source,tail", [
    ("Invalid user ", " 0101", "192.0.2.42", " port 22"),
    ("Failed password for invalid user ", "a  b", "2001:db8::7", ""),
    ("Failed password for ", "x from 192.0.2.9", "192.0.2.42", " port 22 ssh2"),
    ("Accepted publickey for ", "a b", "::ffff:192.0.2.42", " port 22 ssh2: ED25519 SHA256:key"),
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
