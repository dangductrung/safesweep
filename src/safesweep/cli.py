from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from safesweep import __version__
from safesweep.config import (
    ConfigError,
    config_file,
    initialize_config,
    load_config,
    render_config,
)
from safesweep.formatting import format_bytes
from safesweep.models import ScanReport
from safesweep.platforms import UnsupportedPlatformError, discover_roots
from safesweep.receipts import latest_receipt, list_receipts
from safesweep.scanner import scan_system


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safesweep",
        description=(
            "Evidence-first storage scanner and interactive cleanup planner for macOS and Windows."
        ),
    )
    parser.add_argument("--version", action="version", version=f"SafeSweep {__version__}")
    parser.add_argument("--config", type=Path, help="use a specific configuration file")
    parser.add_argument(
        "--deep", action="store_true", help="add read-only personal-data size advice"
    )
    parser.add_argument(
        "--projects", action="store_true", help="scan known git-ignored build output"
    )
    parser.add_argument(
        "--project-root",
        type=Path,
        action="append",
        default=[],
        help="project root to scan (repeatable; implies --projects)",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="run a read-only scan without the TUI")
    scan.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    scan.add_argument(
        "--redact-home", action="store_true", help="replace the home path with ~ in JSON"
    )
    scan.add_argument("--output", type=Path, help="write output to a new file instead of stdout")

    subparsers.add_parser("tui", help="open the interactive keyboard and mouse interface")

    report = subparsers.add_parser("report", help="inspect local cleanup receipts")
    report.add_argument("--list", action="store_true", help="list receipt files")
    report.add_argument("--json", action="store_true", help="print the latest receipt as JSON")

    config = subparsers.add_parser("config", help="inspect or initialize safe configuration")
    config.add_argument("action", choices=("path", "show", "init"), nargs="?", default="show")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()
    try:
        exit_code = _run(args, console)
    except (ConfigError, UnsupportedPlatformError, OSError) as error:
        console.print(f"[bold red]Error:[/bold red] {error}", highlight=False)
        exit_code = 2
    raise SystemExit(exit_code)


def _run(args: argparse.Namespace, console: Console) -> int:
    if args.command == "config":
        return _run_config(args, console)
    if args.command == "report":
        return _run_report(args, console)

    config = load_config(args.config)
    project_roots = [path.expanduser().absolute() for path in args.project_root]
    scan_config = config.scan.with_cli(
        deep=args.deep,
        projects=args.projects,
        project_roots=project_roots,
    )
    if args.config is not None:
        custom_config = args.config.expanduser().absolute()
        scan_config = replace(
            scan_config,
            excluded_paths=(*scan_config.excluded_paths, custom_config),
        )
    roots = discover_roots()
    if args.command == "scan":
        report = scan_system(scan_config, roots=roots)
        if args.json:
            payload = json.dumps(
                report.to_dict(redact=args.redact_home), indent=2, ensure_ascii=False
            )
        else:
            payload = _render_scan_text(report, console.color_system is not None)
        if args.output:
            _write_new_file(args.output, payload + ("" if payload.endswith("\n") else "\n"))
            console.print(f"Wrote {args.output}")
        elif args.json:
            sys.stdout.write(payload + ("" if payload.endswith("\n") else "\n"))
        else:
            console.print(payload, markup=False, highlight=False)
        return 0

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ConfigError("interactive mode needs a terminal; use `safesweep scan` for text output")
    from safesweep.tui import SafeSweepApp

    app = SafeSweepApp(roots=roots, config=scan_config)
    app.run()
    return 0


def _run_config(args: argparse.Namespace, console: Console) -> int:
    location = args.config or config_file()
    if args.action == "path":
        console.print(str(location), highlight=False)
        return 0
    if args.action == "init":
        created = initialize_config(location)
        console.print(f"Created {created}")
        return 0
    console.print(render_config(load_config(location)), highlight=False)
    return 0


def _run_report(args: argparse.Namespace, console: Console) -> int:
    if args.list:
        files = list_receipts()
        if not files:
            console.print("No cleanup receipts yet.")
            return 0
        for path in files:
            console.print(str(path), highlight=False)
        return 0
    latest = latest_receipt()
    if latest is None:
        console.print("No cleanup receipts yet.")
        return 0
    path, document = latest
    if args.json:
        payload = json.dumps(document, indent=2, ensure_ascii=False)
        sys.stdout.write(payload + "\n")
        return 0
    console.print(f"[bold]Latest receipt:[/bold] {path}", highlight=False)
    console.print(f"Run: {document.get('run_id', 'unknown')}")
    console.print(f"Planned moved/removed: {format_bytes(int(document.get('planned_bytes', 0)))}")
    console.print(
        f"Measured free-space change: {format_bytes(int(document.get('free_space_change', 0)))}"
    )
    table = Table("Result", "Action", "Size", "Item", "Message")
    for result in document.get("results", []):
        table.add_row(
            "OK" if result.get("success") else "FAILED",
            str(result.get("action", "")),
            format_bytes(int(result.get("bytes_planned", 0))),
            str(result.get("title", "")),
            str(result.get("message", "")),
        )
    console.print(table)
    return 0


def _render_scan_text(report: ScanReport, color: bool) -> str:
    del color
    console = Console(record=True, force_terminal=False, width=120)
    console.print(
        f"[bold]SafeSweep read-only scan[/bold] — {report.platform.value} — "
        f"{format_bytes(report.disk_before.free)} free of {format_bytes(report.disk_before.total)}"
    )
    table = Table("Default", "Recommendation", "Action", "Size", "Category", "Item")
    for candidate in report.candidates:
        table.add_row(
            "yes" if candidate.selected else "no",
            candidate.recommendation.label,
            candidate.action.value,
            format_bytes(candidate.estimated_bytes),
            candidate.category,
            Text(
                candidate.title
                + (
                    f" [blocked: {candidate.blocked_reason}]"
                    if candidate.blocked_reason
                    else " [locked: incomplete measurement]"
                    if candidate.partial
                    else ""
                )
            ),
        )
    console.print(table)
    console.print(
        f"Cleanable estimate: {format_bytes(report.cleanable_bytes)}. "
        "Scan only: nothing was moved or deleted."
    )
    if report.scan_warnings:
        console.print(f"Scan gaps: {len(report.scan_warnings)} (use --json for details)")
    return console.export_text()


def _write_new_file(path: Path, content: str) -> None:
    destination = path.expanduser().absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(destination, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
