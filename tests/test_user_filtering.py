import csv
import sys

import pytest

from logrook.main import main
from logrook.parser import analyze_log


@pytest.fixture
def auth_log(tmp_path):
    path = tmp_path / "auth.log"
    lines = [
        ("00", "root", "192.0.2.42"),
        ("01", "Root", "192.0.2.42"),
        ("02", "root2", "192.0.2.42"),
        ("10", "admin", "192.0.2.42"),
        ("11", "root", "2001:db8::7"),
        ("12", "admin", "2001:db8::7"),
    ]
    path.write_text("".join(
        f"2026-07-20T08:00:{second} lab sshd[1]: Failed password for {user} "
        f"from {ip} port 22 ssh2\n"
        for second, user, ip in lines
    ), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("users, threshold", [(set(), 1), ({"root"}, 2)])
def test_exact_case_sensitive_filter_precedes_threshold(auth_log, users, threshold):
    assert analyze_log(auth_log, threshold, user_filter=users) == []


def test_excluded_users_cannot_form_a_window(auth_log):
    results = analyze_log(auth_log, 2, window_seconds=9, user_filter={"root", "admin"})
    assert [item.ip for item in results] == ["2001:db8::7"]


def test_repeated_users_combine_with_ip_and_limit_exported_evidence(
    auth_log, tmp_path, monkeypatch,
):
    report = tmp_path / "results.csv"
    monkeypatch.setattr(sys, "argv", [
        "logrook", "-f", auth_log, "-i", "192.0.2.42",
        "-u", "root", "--user", "admin", "-u", "root",
        "-t", "2", "-w", "10", "--evidence-all", "-o", str(report),
    ])
    main()
    with report.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [(r["ip"], r["attempt_username"], r["source_line_numbers"]) for r in rows] == [
        ("192.0.2.42", "root", "1"), ("192.0.2.42", "admin", "4"),
    ]
    assert all(r["total_attempts"] == "2" for r in rows)


def test_empty_username_is_rejected(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["logrook", "--demo", "-u", ""])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    assert "--user" in capsys.readouterr().err
