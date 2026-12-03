from __future__ import annotations

import json
import os
import tomllib
from contextlib import suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from platformdirs import user_config_path, user_state_path


class ConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ScanConfig:
    minimum_bytes: int = 1_048_576
    workers: int = 4
    stale_temp_days: int = 7
    stale_log_days: int = 30
    excluded_paths: tuple[Path, ...] = ()
    project_roots: tuple[Path, ...] = ()
    deep: bool = False
    projects: bool = False

    def with_cli(self, *, deep: bool, projects: bool, project_roots: list[Path]) -> ScanConfig:
        roots = tuple(project_roots) if project_roots else self.project_roots
        return replace(
            self,
            deep=self.deep or deep,
            projects=self.projects or projects or bool(project_roots),
            project_roots=roots,
        )


@dataclass(frozen=True, slots=True)
class AppConfig:
    scan: ScanConfig = field(default_factory=ScanConfig)


def config_file() -> Path:
    return user_config_path("SafeSweep", "SafeSweep", ensure_exists=False) / "config.toml"


def state_directory() -> Path:
    return user_state_path("SafeSweep", "SafeSweep", ensure_exists=False)


def load_config(path: Path | None = None) -> AppConfig:
    location = path or config_file()
    if not location.exists():
        return AppConfig()
    try:
        with location.open("rb") as handle:
            document = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"cannot read {location}: {error}") from error
    return _parse_config(document, location.parent)


def initialize_config(path: Path | None = None) -> Path:
    location = path or config_file()
    location.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(location, flags, 0o600)
    except FileExistsError as error:
        raise ConfigError(f"configuration already exists: {location}") from error
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(default_config_text())
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as error:
        with suppress(OSError):
            location.unlink()
        raise ConfigError(f"cannot initialize {location}: {error}") from error
    return location


def default_config_text() -> str:
    return """# SafeSweep only accepts exclusions and project scan roots here.
# Cleanup targets always come from the audited built-in catalog.

[scan]
minimum_bytes = 1048576
workers = 4
stale_temp_days = 7
stale_log_days = 30
deep = false
projects = false
excluded_paths = []
project_roots = []
"""


def render_config(config: AppConfig) -> str:
    scan = config.scan
    excluded = ", ".join(json.dumps(str(path)) for path in scan.excluded_paths)
    roots = ", ".join(json.dumps(str(path)) for path in scan.project_roots)
    return (
        "[scan]\n"
        f"minimum_bytes = {scan.minimum_bytes}\n"
        f"workers = {scan.workers}\n"
        f"stale_temp_days = {scan.stale_temp_days}\n"
        f"stale_log_days = {scan.stale_log_days}\n"
        f"deep = {str(scan.deep).lower()}\n"
        f"projects = {str(scan.projects).lower()}\n"
        f"excluded_paths = [{excluded}]\n"
        f"project_roots = [{roots}]\n"
    )


def _parse_config(document: dict[str, Any], base: Path) -> AppConfig:
    unknown_sections = set(document) - {"scan"}
    if unknown_sections:
        raise ConfigError(f"unknown configuration sections: {', '.join(sorted(unknown_sections))}")
    scan_doc = document.get("scan", {})
    if not isinstance(scan_doc, dict):
        raise ConfigError("[scan] must be a table")
    allowed = {
        "minimum_bytes",
        "workers",
        "stale_temp_days",
        "stale_log_days",
        "excluded_paths",
        "project_roots",
        "deep",
        "projects",
    }
    unknown = set(scan_doc) - allowed
    if unknown:
        raise ConfigError(f"unknown [scan] keys: {', '.join(sorted(unknown))}")
    minimum_bytes = _bounded_int(scan_doc, "minimum_bytes", 1_048_576, 0, 1 << 50)
    workers_value = scan_doc.get("workers", 4)
    if isinstance(workers_value, bool) or not isinstance(workers_value, int):
        raise ConfigError("scan.workers must be an integer")
    if workers_value < 1:
        raise ConfigError("scan.workers must be at least 1")
    workers = min(workers_value, min(16, os.cpu_count() or 4))
    stale_temp_days = _bounded_int(scan_doc, "stale_temp_days", 7, 1, 3650)
    stale_log_days = _bounded_int(scan_doc, "stale_log_days", 30, 1, 3650)
    excluded = _path_list(scan_doc.get("excluded_paths", []), "excluded_paths", base)
    project_roots = _path_list(scan_doc.get("project_roots", []), "project_roots", base)
    deep = _bool(scan_doc, "deep", False)
    projects = _bool(scan_doc, "projects", False)
    return AppConfig(
        ScanConfig(
            minimum_bytes=minimum_bytes,
            workers=workers,
            stale_temp_days=stale_temp_days,
            stale_log_days=stale_log_days,
            excluded_paths=excluded,
            project_roots=project_roots,
            deep=deep,
            projects=projects,
        )
    )


def _bounded_int(table: dict[str, Any], name: str, default: int, minimum: int, maximum: int) -> int:
    value = table.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"scan.{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ConfigError(f"scan.{name} must be between {minimum} and {maximum}")
    return int(value)


def _bool(table: dict[str, Any], name: str, default: bool) -> bool:
    value = table.get(name, default)
    if not isinstance(value, bool):
        raise ConfigError(f"scan.{name} must be true or false")
    return value


def _path_list(value: Any, name: str, base: Path) -> tuple[Path, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ConfigError(f"scan.{name} must be an array of path strings")
    paths: list[Path] = []
    for item in value:
        expanded = Path(item).expanduser()
        path = expanded if expanded.is_absolute() else base / expanded
        paths.append(path.absolute())
    return tuple(paths)
