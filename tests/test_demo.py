import csv
import json

import pytest

from logrook.main import main


@pytest.fixture
def demo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VT_API_KEY", "unused")
    monkeypatch.setattr("logrook.main.check_ip_virustotal",
                        lambda *a, **kw: pytest.fail("Unexpected VirusTotal lookup"))

    def run(*options):
        monkeypatch.setattr("sys.argv", ["logrook", "--demo", *options])
        main()

    return run


@pytest.mark.parametrize("options", [(), ("--local-first",)])
def test_demo_shows_correlations_without_evidence(demo, capsys, options):
    demo(*options)
    output = capsys.readouterr().out
    assert output.count("[SSH] Successful login after failures") == 1
    assert "2026-07-20 08:00:36" in output
    assert "5 within 300 s" in output
    assert "5 same account, 0 other" in output
    assert "Does not prove compromise" in output
    assert "\x1b" not in output


def test_demo_ignores_working_directory(demo, tmp_path, capsys):
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples/auth.log").write_text("", encoding="utf-8")
    demo("--local-first", "-o", "report.json")
    assert "Demo (synthetic SSH log)" in capsys.readouterr().out
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["analysis"]["virustotal_enabled"] is False
    assert [(r["ip"], r["total_attempts"]) for r in report["results"]] == [
        ("192.0.2.42", 7), ("2001:db8::7", 5),
    ]


@pytest.mark.parametrize("flag,count", [("-e", 5), ("--evidence-all", 7)])
def test_demo_window_and_exports(demo, tmp_path, flag, count):
    demo("-w", "60", flag, "-o", "a.csv", "-o", "a.json")
    with (tmp_path / "a.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    result, = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))["results"]
    assert result["ip"] == "192.0.2.42"
    assert len(rows) == len(result["evidence"]["attempts"]) == count
    assert json.loads(rows[0]["correlations"]) == result["correlations"]
    assert all(row["correlations"] == "" for row in rows[1:])


def test_demo_csv_correlations_without_raw_evidence(demo, tmp_path):
    demo("-o", "summary.csv")
    with (tmp_path / "summary.csv").open(encoding="utf-8", newline="") as stream:
        ipv4, ipv6 = csv.DictReader(stream)
    login, = json.loads(ipv4["correlations"])
    assert login["total_failures"] == 5
    assert login["evidence"] is None
    assert ipv6["correlations"] == ""


def test_demo_json_records_selected_users_and_correlated_login(demo, tmp_path):
    demo("-u", "root", "-u", "admin", "-e", "-o", "login.json")
    report = json.loads((tmp_path / "login.json").read_text(encoding="utf-8"))
    assert report["analysis"]["user_filter"] == ["admin", "root"]
    login, = report["results"][0]["correlations"]
    assert login["evidence"]["success_sources"][0]["line_number"] == 11
    assert login["same_user_count"] == 5


def test_demo_distinguishes_login_and_below_threshold_control(demo, tmp_path):
    demo("-t", "2", "-u", "root", "-u", "deploy", "-e", "-o", "case.json")
    report = json.loads((tmp_path / "case.json").read_text(encoding="utf-8"))
    ipv4, ipv6 = report["results"]
    login, = ipv4["correlations"]
    assert login["success"]["username"] == "root"
    assert [s["sources"][0]["line_number"] for s in login["evidence"]["failures"]] == [
        1, 4, 7, 9, 10,
    ]
    assert ipv6["correlations"] == []
    assert ipv6["total_attempts"] == 3


def test_demo_lower_threshold_reveals_cross_account_login(demo, tmp_path):
    demo("-i", "2001:db8::7", "-t", "1", "-e", "-o", "cross.json")
    report = json.loads((tmp_path / "cross.json").read_text(encoding="utf-8"))
    login, = report["results"][0]["correlations"]
    assert login["success"]["username"] == "deploy"
    assert login["same_user_count"] == 0
    assert login["other_user_count"] == 1
    assert login["evidence"]["failures"][0]["username"] == "admin"
    assert login["evidence"]["success_sources"][0]["line_number"] == 17


def test_demo_ipv6_filter(demo, capsys):
    demo("--ip", "2001:DB8::7", "-e")
    out = capsys.readouterr().out
    assert "2001:db8::7" in out and "192.0.2.42" not in out
    assert "Line 2" in out and "Line 3" in out


@pytest.mark.parametrize("flag", ["--vt", "--vt-premium"])
@pytest.mark.parametrize("with_key", [True, False])
def test_demo_rejects_vt_before_credentials(demo, flag, with_key, monkeypatch, capsys):
    if not with_key:
        monkeypatch.delenv("VT_API_KEY")
    with pytest.raises(SystemExit) as exc:
        demo(flag)
    assert exc.value.code == 2
    assert capsys.readouterr().err.strip() == "[ERROR] VirusTotal is not compatible with --demo"


def test_demo_excludes_log(demo, capsys):
    with pytest.raises(SystemExit) as exc:
        demo("-l", "auth.log")
    assert exc.value.code == 2
    error = capsys.readouterr().err.split("[ERROR]")[-1]
    assert "--demo" in error and "--log" in error
