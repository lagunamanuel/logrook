import io
from logrook.parser import IPSummary
import pytest

from logrook.display import ConsoleDisplay
from logrook.main import main


def test_terminal_escapes_paths_without_changing_files_or_evidence(tmp_path, monkeypatch, capsys):
    import json

    monkeypatch.chdir(tmp_path)
    log = "input\t\u202e.log"
    report = "output\x1b.json"
    (tmp_path / log).write_text(
        "sshd[1]: Failed password for root from 192.0.2.42 port 22 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.argv", ["logrook", "-l", log, "-t", "1", "-e", "-o", report])
    main()
    out = capsys.readouterr().out
    assert r"File        input\t\u202e.log" in out
    assert r"Results exported to output\u001b.json" in out
    assert log not in out and report not in out
    data = json.loads((tmp_path / report).read_text(encoding="utf-8"))
    assert data["results"][0]["evidence"]["log_path"] == log


@pytest.mark.parametrize("args", [
    ["-l", "missing\x1b.log"],
    ["--demo", "--unknown\x1b"],
    ["--demo", "-o", "missing/out\x1b.csv"],
])
def test_external_values_are_escaped_in_errors(args, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["logrook", *args])
    with pytest.raises(SystemExit):
        main()
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert r"\u001b" in err


def test_size_warning_escapes_exception_text(capsys):
    ConsoleDisplay().warn_export_size("CSV", OSError("bad\npath\x1b"))
    assert r"bad\npath\u001b" in capsys.readouterr().err


class OutputStream(io.StringIO):
    """Expose selectable terminal capabilities without a real terminal."""

    def __init__(self, interactive):
        super().__init__()
        self._interactive = interactive

    def isatty(self):
        return self._interactive


@pytest.mark.parametrize(
    "stdout_tty, stderr_tty, no_color",
    [
        (False, False, False),
        (True, False, False),
        (False, True, False),
        (True, True, True),
    ],
)
def test_display_indicators_respect_each_output_stream(
    monkeypatch, stdout_tty, stderr_tty, no_color,
):
    """Keep semantic markers and independently apply each stream's colors."""
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("NO_COLOR", raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "")

    output = OutputStream(stdout_tty)
    errors = OutputStream(stderr_tty)
    display = ConsoleDisplay(stream=output, error_stream=errors)

    display.start_results(2)
    display.warn_mixed_timestamps("8.8.8.8")
    display.interrupted()
    display.exported("results.csv")
    display.export_size("CSV", 123)
    display.warn_export_size("CSV", OSError("size unavailable"))
    display.finish(65)

    stdout = output.getvalue()
    stderr = errors.getvalue()

    assert "[SCAN] Found 2 unique IPs." in stdout
    assert "[FILE] Results exported to results.csv" in stdout
    assert "[FILE] CSV size: 123 bytes" in stdout
    assert "[DONE] Elapsed time: 0:01:05" in stdout

    assert "[WARN] Mixed timestamp awareness for 8.8.8.8;" in stderr
    assert "[WARN] Interrupted by user." in stderr
    assert "[WARN] Could not determine CSV size:" in stderr
    assert "[WARN]" not in stdout
    assert "[FILE]" not in stderr

    if stdout_tty and not no_color:
        assert "\x1b[36m[SCAN]" in stdout
        assert "\x1b[36m[FILE]" in stdout
        assert "\x1b[32m[DONE]" in stdout
    else:
        assert "\x1b" not in stdout

    if stderr_tty and not no_color:
        assert "\x1b[33m[WARN]" in stderr
    else:
        assert "\x1b" not in stderr

    assert "[*]" not in stdout
    assert "[!]" not in stderr


@pytest.mark.parametrize(
    "extra_args, expected",
    [
        (["--vt"], "VT_API_KEY environment variable is not set."),
        (["--threshold", "abc"], "invalid int value"),
        (["--unknown-option"], "unrecognized arguments"),
    ],
)
@pytest.mark.parametrize(
    "interactive, no_color",
    [(False, False), (True, False), (True, True)],
)
def test_cli_errors_use_consistent_markers_and_stderr_colors(
    monkeypatch, capsys, extra_args, expected, interactive, no_color,
):
    """Style validation and argument-parser errors without printing a banner."""
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "")

    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    monkeypatch.setattr("sys.stderr.isatty", lambda: interactive)
    monkeypatch.setattr(
        "sys.argv",
        ["logrook", "-l", "auth.log", *extra_args],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "[ERROR]" in captured.err
    assert expected in captured.err
    assert ".----." not in captured.err
    assert "_..------.._" not in captured.err

    if interactive and not no_color:
        assert "\x1b[31m[ERROR]" in captured.err
    else:
        assert "\x1b" not in captured.err


@pytest.mark.parametrize("compact", [False, True])
def test_lookup_uses_singular_for_one_engine(compact):
    """Use singular wording in both context and compact lookup boxes."""
    stream = io.StringIO()
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=1,
        users={"root": 1},
        first_seen=None,
        last_seen=None,
    )

    with ConsoleDisplay(stream=stream).lookup(
        summary, compact=compact,
    ) as lookup:
        lookup.complete(1)

    output = stream.getvalue()
    assert "1 engine flagged" in output
    assert "1 engines flagged" not in output
