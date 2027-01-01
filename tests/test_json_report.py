import json

import pytest

from logrook import reporter
from logrook.parser import IPSummary, analyze_log


@pytest.mark.parametrize("enabled, queried, engines, status", [
    (False, False, "N/A", "disabled"),
    (True, False, "N/A", "non_public"),
    (True, True, "N/A", "error"),
    (True, True, 0, "success"),
    (True, True, 3, "success"),
])
def test_json_summary_distinguishes_unavailable_from_zero(enabled, queried, engines, status):
    ip = "fd00::1" if status == "non_public" else "2606:4700:4700::1111"
    summary = IPSummary(ip, 2, {"root": 2}, None, None)
    result = {"ip": ip, "malicious_engines": engines}
    item = reporter.json_result(summary, result, vt_enabled=enabled, query_vt=queried)
    assert item == {
        "ip": ip, "total_attempts": 2, "users": {"root": 2},
        "first_seen": None, "last_seen": None, "window": None, "evidence": None,
        "correlations": [],
        "virustotal": {
            "status": status,
            "malicious_engines": engines if status == "success" else None,
        },
    }
    assert result == {"ip": ip, "malicious_engines": engines}


def test_json_window_keeps_original_correlated_sources(tmp_path):
    path = tmp_path / "auth.log"
    lines = [
        "2026-07-20T08:00:00+02:00 srv sshd[1]: Invalid user álix from 2001:DB8::1 port 42",
        "2026-07-20T08:00:01+02:00 srv sshd[1]: Failed password for invalid user álix from 2001:db8::1 port 42 ssh2",
        "2026-07-20T08:00:11+02:00 srv sshd[2]: Failed password for root from 2001:db8::1",
        "2026-07-20T09:00:00+02:00 srv sshd[3]: Failed password for root from 2001:db8::1",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    summary, = analyze_log(str(path), threshold=2, window_seconds=10, evidence_limit=1)
    path.unlink()
    result = {"ip": summary.ip, "malicious_engines": "N/A"}
    item = reporter.json_result(summary, result, vt_enabled=False, query_vt=False)
    assert item["total_attempts"] == 3
    assert item["first_seen"] == "2026-07-20T08:00:01+02:00"
    assert item["last_seen"] == "2026-07-20T09:00:00+02:00"
    assert item["window"] == {
        "start": "2026-07-20T08:00:01+02:00", "end": "2026-07-20T08:00:11+02:00",
        "attempts": 2, "users": {"álix": 1, "root": 1},
    }
    assert item["evidence"] == {
        "log_path": str(path), "scope": "selected_window",
        "total_attempts": 2, "shown_attempts": 1,
        "attempts": [{
            "number": 1, "username": "álix", "timestamp": "2026-07-20T08:00:01+02:00",
            "sources": [{"line_number": 1, "text": lines[0]}, {"line_number": 2, "text": lines[1]}],
        }],
    }
    assert json.loads(json.dumps(item)) == item


def test_json_whole_file_preserves_order_and_missing_dates(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("Failed password for z from 8.8.8.8\nFailed password for a from 8.8.8.8\n")
    summary, = analyze_log(str(path), threshold=2, evidence_limit=None)
    result = {"ip": summary.ip, "malicious_engines": 0}
    evidence = reporter.json_result(summary, result, vt_enabled=True, query_vt=True)["evidence"]
    assert evidence["scope"] == "whole_file"
    assert [(a["number"], a["username"], a["timestamp"]) for a in evidence["attempts"]] == [
        (1, "z", None), (2, "a", None),
    ]


@pytest.mark.parametrize("limit, mode", [(0, "disabled"), (5, "sample"), (None, "all")])
def test_json_report_metadata(limit, mode):
    results = [{"ip": "8.8.8.8"}, {"ip": "2001:db8::1"}]
    report = reporter.json_report(
        results, threshold=5, window_seconds=60, ip_filter={"8.8.8.8", "2001:db8::1"},
        assumed_year=2026, vt_enabled=True, evidence_limit=limit, interrupted=True,
    )
    assert report == {
        "schema_version": 1,
        "analysis": {
            "threshold": 5, "window_seconds": 60, "ip_filter": ["2001:db8::1", "8.8.8.8"],
            "assumed_year": 2026, "virustotal_enabled": True, "evidence_mode": mode,
            "unparsed_auth_records": 0,
            "interrupted": True, "user_filter": None, "correlation_window_seconds": 60,
        },
        "results": [{"ip": "8.8.8.8"}, {"ip": "2001:db8::1"}],
    }


def test_json_report_without_optional_settings():
    report = reporter.json_report(
        [], threshold=5, window_seconds=None, ip_filter=None, assumed_year=None,
        vt_enabled=False, evidence_limit=0, interrupted=False,
    )
    assert report["results"] == []
    assert report["analysis"]["ip_filter"] is None
    assert report["analysis"]["window_seconds"] is None
    assert report["analysis"]["correlation_window_seconds"] == 300
    assert report["analysis"]["assumed_year"] is None
    assert report["analysis"]["interrupted"] is False


@pytest.mark.parametrize("limit, shown", [(0, 0), (1, 1), (None, 2)])
def test_json_login_evidence_is_independent_of_peak_window(tmp_path, limit, shown):
    path = tmp_path / "auth.log"
    messages = [
        ("00:00", "Failed password for root"),
        ("00:01", "Failed password for root"),
        ("00:02", "Failed password for root"),
        ("15:00", "Invalid user álix"),
        ("15:01", "Failed password for invalid user álix"),
        ("15:02", "Failed password for root"),
        ("15:03", "Accepted publickey for root"),
    ]
    lines = [
        f"2026-07-20T08:{time}+02:00 lab sshd[7]: {msg} from 192.0.2.42 port 22"
        for time, msg in messages
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    summary, = analyze_log(path, threshold=2, window_seconds=60, evidence_limit=limit)
    path.unlink()
    item = reporter.json_result(summary, {"ip": summary.ip, "malicious_engines": "N/A"},
                                vt_enabled=False, query_vt=False)
    assert item["window"]["attempts"] == 3
    match, = item["correlations"]
    assert match["success"] == {
        "host": "lab", "username": "root", "method": "publickey",
        "timestamp": "2026-07-20T08:15:03+02:00",
    }
    assert match["total_failures"] == 2
    assert match["same_user_count"] == match["other_user_count"] == 1
    assert match["window_seconds"] == 60
    evidence = match["evidence"]
    if not shown:
        assert evidence is None
        assert "sshd[7]" not in json.dumps(item)
        return
    assert evidence["shown_failures"] == len(evidence["failures"]) == shown
    assert evidence["success_sources"] == [{"line_number": 7, "text": lines[6]}]
    assert evidence["failures"][0]["sources"] == [
        {"line_number": n, "text": lines[n - 1]} for n in (4, 5)
    ]
    assert evidence["failures"][-1]["username"] == ("álix" if shown == 1 else "root")
