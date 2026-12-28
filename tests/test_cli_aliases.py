from importlib.metadata import version

import pytest

from logrook.cli import build_parser, validate_args
from logrook.main import main


def test_file_alias_selects_the_log():
    assert build_parser().parse_args(["-f", "auth.log"]).log == "auth.log"


def test_short_and_long_ip_options_share_one_normalized_filter():
    parser = build_parser()
    args = parser.parse_args([
        "--demo", "-i", "::ffff:192.0.2.42", "--ip", "2001:db8::7", "-i", "192.0.2.43",
    ])
    validate_args(parser, args)
    assert args.ip == {"192.0.2.42", "2001:db8::7", "192.0.2.43"}


@pytest.mark.parametrize("flag", ["-V", "--version"])
def test_version_prints_only_installed_version_without_input(flag, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["logrook", flag])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert captured.out == f"LogRook v{version('logrook')}\n"
    assert captured.err == ""
