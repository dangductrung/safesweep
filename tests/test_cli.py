from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

import safesweep.cli as cli_module
from safesweep.cli import _write_new_file, build_parser


def test_scan_output_is_exclusive_and_permission_restricted(tmp_path: Path) -> None:
    destination = tmp_path / "scan.json"
    _write_new_file(destination, "first\n")

    with pytest.raises(FileExistsError):
        _write_new_file(destination, "replacement\n")

    assert destination.read_text(encoding="utf-8") == "first\n"
    if os.name != "nt":
        assert destination.stat().st_mode & 0o777 == 0o600


def test_cli_has_no_noninteractive_cleanup_subcommand() -> None:
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(["clean", "--yes"])


def test_scan_json_remains_valid_when_terminal_is_narrow(monkeypatch, capsys) -> None:
    scan_config = SimpleNamespace(with_cli=lambda **_options: object())
    report = SimpleNamespace(
        to_dict=lambda **_options: {"message": "x" * 300, "paths": ["/a/very/long/path"]}
    )
    monkeypatch.setattr(
        cli_module,
        "load_config",
        lambda _path: SimpleNamespace(scan=scan_config),
    )
    monkeypatch.setattr(cli_module, "discover_roots", lambda: object())
    monkeypatch.setattr(cli_module, "scan_system", lambda _config, *, roots: report)
    args = SimpleNamespace(
        command="scan",
        config=None,
        project_root=[],
        deep=False,
        projects=False,
        json=True,
        redact_home=True,
        output=None,
    )

    assert cli_module._run(args, Console(width=20)) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["message"] == "x" * 300
