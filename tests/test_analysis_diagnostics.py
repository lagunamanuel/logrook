import json

import pytest

from logrook.analysis import analyze_log
from logrook.main import main
from logrook.parser import AnalysisDiagnostics


def write_log(path, messages):
    path.write_text("".join(
        f"2026-01-01T10:00:00 lab sshd[1]: {message}\n" for message in messages
    ), encoding="utf-8")


def test_unparsed_count_precedes_filters_and_resets(tmp_path):
    path = tmp_path / "auth.log"
    diagnostics = AnalysisDiagnostics()
    write_log(path, [
        "Failed password for root from unknown",
        "Invalid user incomplete",
        "Accepted publickey for admin from",
        "Failed password for root from 192.0.2.42",
        "Failed publickey for root from 192.0.2.42",
        "Disconnected from 192.0.2.42",
        "pam_unix(sshd:session): session opened for user root",
        "debug: Invalid user incomplete",
    ])
    assert not analyze_log(path, 1, diagnostics=diagnostics, user_filter={"other"})
    assert diagnostics.unparsed_auth_records == 3
    write_log(path, [])
    assert not analyze_log(path, diagnostics=diagnostics)
    assert diagnostics.unparsed_auth_records == 0


@pytest.mark.parametrize("valid", [False, True])
def test_warning_without_disclosing_log_text(tmp_path, monkeypatch, capsys, valid):
    path = tmp_path / "auth.log"
    report = tmp_path / "report.json"
    messages = ["Invalid user SECRET from unknown"]
    if valid:
        messages.append("Failed password for root from 192.0.2.42")
    write_log(path, messages)
    monkeypatch.setattr("sys.argv", ["logrook", "-f", str(path), "-t", "1", "-o", str(report)])
    main()
    out, err = capsys.readouterr()
    assert err.count("[WARN] 1 SSH authentication record could not be parsed.") == 1
    assert "Results may be incomplete" in err
    assert "could not be parsed" not in out
    assert "SECRET" not in out + err
    assert report.exists() == valid
    if valid:
        data = json.loads(report.read_text(encoding="utf-8"))
        assert data["analysis"]["unparsed_auth_records"] == 1
        assert data["schema_version"] == 1
