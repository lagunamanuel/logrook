import csv
import hashlib
import subprocess
import sys
from pathlib import Path

from benchmarks import benchmark
from benchmarks.benchmark import generate
from logrook.parser import analyze_log


def test_synthetic_counts_and_repeatability(tmp_path):
    log = tmp_path / "synthetic.log"
    for addresses in (8, 20):
        digest = generate(log, 1000, addresses)
        assert digest == hashlib.sha256(log.read_bytes()).hexdigest()
        assert len(log.read_bytes().splitlines()) == 1000
        assert generate(log, 1000, addresses) == digest
        summaries = analyze_log(log)
        assert len(summaries) == addresses
        assert sum(item.total_attempts for item in summaries) == 100


def test_login_workload_preserves_line_count_and_pairs(tmp_path):
    log = tmp_path / "logins.log"
    generate(log, 10000, 8, logins=True)
    assert len(log.read_bytes().splitlines()) == 10000
    results = analyze_log(log)
    assert sum(r.total_attempts for r in results) == 1000
    matches = [m for r in results for m in r.correlations]
    assert len(matches) == 200
    assert all(len(m.failures) == 5 for m in matches)


def test_metadata_without_git_or_model_name(tmp_path, monkeypatch):
    monkeypatch.setattr(benchmark, "ROOT", tmp_path)
    assert benchmark.checkout_commit() is None
    assert benchmark.cpu_model("processor : 0\n") == benchmark.platform.machine()


def test_small_matrix(tmp_path):
    dest = tmp_path / "run"
    subprocess.run([
        sys.executable, str(Path(__file__).with_name("benchmark.py")),
        str(dest), "--sizes", "1000", "--runs", "2",
    ], check=True)
    with (dest / "runs.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 2 * 10
    assert all(float(row["rss_mib"]) > 0 and float(row["wall_s"]) > 0 for row in rows)
    assert all(int(row["output_bytes"]) > 0 for row in rows if row["mode"] == "both")
    assert len({row["sha256"] for row in rows}) == 2
    assert not list(dest.rglob("*.log"))
    assert (dest / "summary.csv").exists()
    assert (dest / "results.svg").exists()
