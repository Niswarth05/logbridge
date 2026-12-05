"""Tests for the LogBridge command-line entry point."""

import json
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest

from logbridge.cli import main


def test_no_arguments_show_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0

    output = capsys.readouterr()
    assert "usage: logbridge" in output.out
    assert "--version" in output.out
    assert output.err == ""


def test_version_matches_package_metadata(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])

    assert exit_info.value.code == 0
    assert capsys.readouterr().out == f"logbridge {version('logbridge')}\n"


def test_unknown_argument_returns_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--unknown"])

    assert exit_info.value.code == 2
    assert "unrecognized arguments: --unknown" in capsys.readouterr().err


def test_explicit_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])

    assert exit_info.value.code == 0
    assert "parse a local log file" in capsys.readouterr().out


def test_module_cli_preserves_crlf_and_last_unterminated_record(tmp_path: Path) -> None:
    # Synthetic events use documentation-only IP ranges.
    first_record = (
        "2026-12-05T10:34:56Z gateway kernel: [UFW BLOCK] "
        "SRC=192.0.2.10 DST=198.51.100.20 PROTO=TCP SPT=12345 DPT=443\r\n"
    )
    second_record = (
        "2026-12-05T10:35:00Z gateway kernel: [UFW ALLOW] "
        "SRC=2001:db8::1 DST=2001:db8::2 PROTO=UDP DPT=53"
    )
    path = tmp_path / "synthetic.log"
    path.write_bytes((first_record + second_record).encode("utf-8"))

    result = subprocess.run(
        [sys.executable, "-m", "logbridge", "parse", str(path), "--parser", "ufw"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert result.stderr == ""
    first_event, second_event = map(json.loads, result.stdout.splitlines())
    assert first_event["raw_log"] == first_record
    assert first_event["action"] == "block"
    assert first_event["source_ip"] == "192.0.2.10"
    assert second_event["raw_log"] == second_record
    assert second_event["action"] == "allow"
    assert second_event["destination_ip"] == "2001:db8::2"


def test_parse_continues_after_bad_records(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "mixed.log"
    record = "[UFW ALLOW] IN=eth0 SRC=192.0.2.10 DST=198.51.100.20 PROTO=TCP\n"
    path.write_bytes(b"\x1b[31mprivate-invalid-record\n\xff\n" + record.encode("utf-8"))

    assert main(["parse", str(path), "--parser", "ufw"]) == 1

    output = capsys.readouterr()
    assert json.loads(output.out)["raw_log"] == record
    first_error, second_error = output.err.splitlines()
    assert "mixed.log:1:" in first_error
    assert "mixed.log:2:" in second_error
    assert "UTF-8" in second_error
    assert "private-invalid-record" not in output.err
    assert "\x1b" not in output.err


def test_module_cli_streams_ssh_events_and_reports_errors(tmp_path: Path) -> None:
    samples = Path(__file__).resolve().parents[1] / "datasets" / "samples"
    records = (samples / "ssh.log").read_bytes().splitlines(keepends=True)
    accepted, failed = records[0], records[2]
    unrelated = (
        b"Dec  5 10:35:01 gateway.example backup[1029]: Failed password for bob "
        b"from 198.51.100.20 port 49152 ssh2\n"
    )
    notice = (
        b"Dec  5 10:35:03 gateway.example sshd[1026]: "
        b"Invalid user guest from 2001:db8::10 port 53000\n"
    )
    path = tmp_path / "mixed-ssh.log"
    path.write_bytes(accepted + unrelated + notice + failed)

    result = subprocess.run(
        [sys.executable, "-m", "logbridge", "parse", str(path), "--parser", "ssh"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 1
    first, second = map(json.loads, result.stdout.splitlines())
    assert first["raw_log"] == accepted.decode()
    assert (first["username"], first["outcome"]) == ("alice", "success")
    assert second["raw_log"] == failed.decode()
    assert (second["username"], second["outcome"]) == ("guest", "failure")
    assert second["invalid_user"] is True
    assert second["source_port"] == 53000
    assert second["destination_port"] is None

    unrelated_error, notice_error = result.stderr.splitlines()
    assert "mixed-ssh.log:2:" in unrelated_error
    assert "mixed-ssh.log:3:" in notice_error


def test_module_cli_continues_after_a_truncated_nginx_record(tmp_path: Path) -> None:
    samples = Path(__file__).resolve().parents[1] / "datasets" / "samples"
    records = (samples / "nginx.log").read_bytes().splitlines(keepends=True)
    denied, allowed = records[:2]
    truncated = (
        b'192.0.2.35 - - [05/Dec/2026:10:34:57 +0000] "GET / HTTP/1.1" '
        b'200 128 "-" "synthetic truncated user agent\n'
    )
    path = tmp_path / "mixed-nginx.log"
    path.write_bytes(denied + truncated + allowed)

    result = subprocess.run(
        [sys.executable, "-m", "logbridge", "parse", str(path), "--parser", "nginx"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 1
    first, second = map(json.loads, result.stdout.splitlines())
    assert first["raw_log"] == denied.decode()
    assert first["http_status"] == 403
    assert first["response_body_bytes"] == 0
    assert second["raw_log"] == allowed.decode()
    assert second["source_ip"] == "2001:db8::25"
    assert second["http_status"] == 200
    assert second["response_body_bytes"] == 1536

    (diagnostic,) = result.stderr.splitlines()
    assert "mixed-nginx.log:2:" in diagnostic
    assert "synthetic truncated user agent" not in diagnostic


@pytest.mark.parametrize(
    ("parser_args", "expected_error"),
    [
        ([], "required"),
        (["--parser", "unknown"], "invalid choice"),
    ],
)
def test_parse_requires_a_supported_parser(
    parser_args: list[str], expected_error: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["parse", "synthetic.log", *parser_args])

    assert exit_info.value.code == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "--parser" in output.err
    assert expected_error in output.err


def test_parse_reports_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "missing\x1b.log"

    assert main(["parse", str(path), "--parser", "ufw"]) == 1

    output = capsys.readouterr()
    assert output.out == ""
    assert "missing\\x1b.log" in output.err
    assert "\x1b" not in output.err


def test_parse_emits_events_with_validation_warnings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "synthetic.log"
    record = "[UFW BLOCK] SRC=invalid DST=198.51.100.20 PROTO=TCP\n"
    path.write_text(record, encoding="utf-8")

    assert main(["parse", str(path), "--parser", "ufw"]) == 0

    output = capsys.readouterr()
    assert output.err == ""
    event = json.loads(output.out)
    assert event["raw_log"] == record
    assert event["source_ip"] is None
    assert event["validation_warnings"]


def test_parse_escapes_control_characters_in_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "synthetic.log"
    record = "[UFW BLOCK] IN=eth0 LABEL=\x1b[31mexample\x00\n"
    path.write_text(record, encoding="utf-8")

    assert main(["parse", str(path), "--parser", "ufw"]) == 0

    output = capsys.readouterr()
    assert output.err == ""
    assert "\x1b" not in output.out and "\x00" not in output.out
    assert json.loads(output.out)["raw_log"] == record
