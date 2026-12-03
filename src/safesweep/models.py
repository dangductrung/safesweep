from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any


class PlatformKind(StrEnum):
    MACOS = "macos"
    WINDOWS = "windows"


class Recommendation(StrEnum):
    RECOMMENDED = "recommended"
    REVIEW = "review"
    ADVICE = "advice"
    KEEP = "keep"

    @property
    def label(self) -> str:
        return {
            Recommendation.RECOMMENDED: "Recommended",
            Recommendation.REVIEW: "Review",
            Recommendation.ADVICE: "Advice",
            Recommendation.KEEP: "Keep",
        }[self]


class ActionKind(StrEnum):
    TRASH = "trash"
    MANAGER = "manager"
    ADVICE = "advice"

    @property
    def irreversible(self) -> bool:
        return self is ActionKind.MANAGER


class ManagerKind(StrEnum):
    SIMCTL_RUNTIME_DELETE = "simctl-runtime-delete"
    SIMCTL_DEVICE_DELETE = "simctl-device-delete"
    SIMCTL_DYLD_CLEAN = "simctl-dyld-clean"
    AVD_DELETE = "android-avd-delete"


@dataclass(frozen=True, slots=True)
class DiskUsage:
    total: int
    used: int
    free: int

    def to_dict(self) -> dict[str, int]:
        return {"total": self.total, "used": self.used, "free": self.free}


@dataclass(frozen=True, slots=True)
class PathSnapshot:
    """Identity and measurement captured during the read-only scan."""

    path: Path
    allowed_root: Path
    bytes_used: int
    file_count: int
    latest_mtime_ns: int
    device: int
    inode: int
    shared_bytes: int = 0
    excluded_paths: tuple[Path, ...] = ()
    partial: bool = False
    warnings: tuple[str, ...] = ()

    def to_dict(self, home: Path | None = None) -> dict[str, Any]:
        rendered = redact_home(self.path, home)
        return {
            "path": rendered,
            "bytes": self.bytes_used,
            "shared_bytes": self.shared_bytes,
            "files": self.file_count,
            "partial": self.partial,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class ManagerAction:
    kind: ManagerKind
    executable: str
    args: tuple[str, ...]
    identity: str = ""

    @property
    def display_command(self) -> str:
        return shlex.join((self.executable, *self.args))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "command": [self.executable, *self.args],
            "identity": self.identity,
        }


@dataclass(frozen=True, slots=True)
class LaunchAgentAction:
    label: str
    plist_path: Path
    executable_path: Path
    user_id: int

    @property
    def command(self) -> tuple[str, ...]:
        return (
            "/bin/launchctl",
            "bootout",
            f"gui/{self.user_id}",
            str(self.plist_path),
        )

    @property
    def display_command(self) -> str:
        return shlex.join(self.command)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "plist_path": str(self.plist_path),
            "executable_path": str(self.executable_path),
            "command": list(self.command),
        }


@dataclass(slots=True)
class Candidate:
    id: str
    title: str
    category: str
    recommendation: Recommendation
    action: ActionKind
    reason: str
    impact: str
    targets: tuple[PathSnapshot, ...] = ()
    manager_action: ManagerAction | None = None
    launch_agent_action: LaunchAgentAction | None = None
    advice: str = ""
    estimated_bytes: int = 0
    blocked_reason: str = ""
    processes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    verify_no_open_files: bool = False
    verify_git_ignored: bool = False
    allow_personal_folders: bool = False
    selected: bool = False

    def __post_init__(self) -> None:
        if self.estimated_bytes == 0 and self.targets:
            self.estimated_bytes = sum(target.bytes_used for target in self.targets)
        if self.action is ActionKind.TRASH and not self.targets:
            raise ValueError("trash candidates require at least one target")
        if self.action is ActionKind.MANAGER and self.manager_action is None:
            raise ValueError("manager candidates require a manager action")
        if self.action is ActionKind.ADVICE and self.manager_action is not None:
            raise ValueError("advice candidates cannot carry executable actions")
        if self.launch_agent_action is not None:
            if self.action is not ActionKind.TRASH or self.manager_action is not None:
                raise ValueError("launch-agent cleanup must be a trash-only action")
            if (
                len(self.targets) != 1
                or self.targets[0].path != self.launch_agent_action.plist_path
            ):
                raise ValueError("launch-agent cleanup requires its exact plist target")

    @property
    def shared_bytes(self) -> int:
        return sum(target.shared_bytes for target in self.targets)

    @property
    def cleanable(self) -> bool:
        return (
            self.recommendation in {Recommendation.RECOMMENDED, Recommendation.REVIEW}
            and self.action is not ActionKind.ADVICE
            and not self.blocked_reason
            and not self.partial
        )

    @property
    def irreversible(self) -> bool:
        return self.action.irreversible

    @property
    def partial(self) -> bool:
        return any(target.partial for target in self.targets)

    def set_selected(self, value: bool) -> None:
        self.selected = bool(value and self.cleanable)

    def to_dict(self, home: Path | None = None) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "recommendation": self.recommendation.value,
            "action": self.action.value,
            "reason": self.reason,
            "impact": self.impact,
            "advice": self.advice,
            "estimated_bytes": self.estimated_bytes,
            "shared_bytes": self.shared_bytes,
            "blocked_reason": self.blocked_reason or None,
            "processes": list(self.processes),
            "warnings": list(self.warnings),
            "verify_no_open_files": self.verify_no_open_files,
            "verify_git_ignored": self.verify_git_ignored,
            "selected": self.selected,
            "partial": self.partial,
            "targets": [target.to_dict(home) for target in self.targets],
            "manager_action": self.manager_action.to_dict() if self.manager_action else None,
            "launch_agent_action": (
                self.launch_agent_action.to_dict() if self.launch_agent_action else None
            ),
        }


@dataclass(slots=True)
class ScanReport:
    platform: PlatformKind
    home: Path
    started_at: datetime
    finished_at: datetime
    disk_before: DiskUsage
    candidates: list[Candidate]
    scan_warnings: list[str] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return sum(candidate.estimated_bytes for candidate in self.candidates)

    @property
    def cleanable_bytes(self) -> int:
        return sum(
            candidate.estimated_bytes for candidate in self.candidates if candidate.cleanable
        )

    @property
    def selected(self) -> list[Candidate]:
        return [candidate for candidate in self.candidates if candidate.selected]

    @property
    def selected_bytes(self) -> int:
        return sum(candidate.estimated_bytes for candidate in self.selected)

    def to_dict(self, *, redact: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": 1,
            "platform": self.platform.value,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat(),
            "disk": self.disk_before.to_dict(),
            "totals": {
                "observed_bytes": self.total_bytes,
                "cleanable_bytes": self.cleanable_bytes,
                "candidate_count": len(self.candidates),
            },
            "options": self.options,
            "scan_warnings": self.scan_warnings,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
        }
        return _redact_mapping(payload, self.home) if redact else payload


@dataclass(frozen=True, slots=True)
class ActionResult:
    candidate_id: str
    title: str
    action: ActionKind
    success: bool
    bytes_planned: int
    paths: tuple[str, ...] = ()
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "title": self.title,
            "action": self.action.value,
            "success": self.success,
            "bytes_planned": self.bytes_planned,
            "paths": list(self.paths),
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class CleanupReceipt:
    run_id: str
    created_at: datetime
    platform: PlatformKind
    disk_before: DiskUsage
    disk_after: DiskUsage
    results: tuple[ActionResult, ...]

    @property
    def planned_bytes(self) -> int:
        return sum(result.bytes_planned for result in self.results)

    @property
    def free_space_change(self) -> int:
        return self.disk_after.free - self.disk_before.free

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "run_id": self.run_id,
            "created_at": self.created_at.isoformat(),
            "platform": self.platform.value,
            "disk_before": self.disk_before.to_dict(),
            "disk_after": self.disk_after.to_dict(),
            "planned_bytes": self.planned_bytes,
            "free_space_change": self.free_space_change,
            "results": [result.to_dict() for result in self.results],
        }


def utc_now() -> datetime:
    return datetime.now(UTC)


def redact_home(path: Path, home: Path | None) -> str:
    if home is None:
        return str(path)
    try:
        relative = path.relative_to(home)
    except ValueError:
        return str(path)
    return "~" if not relative.parts else str(Path("~") / relative)


def _redact_mapping(value: dict[str, Any], home: Path) -> dict[str, Any]:
    return {key: _redact_value(item, home) for key, item in value.items()}


def _redact_value(value: Any, home: Path) -> Any:
    if isinstance(value, str):
        return re.sub(re.escape(str(home)) + r"(?=[/\\]|$)", lambda _: "~", value)
    if isinstance(value, dict):
        return {key: _redact_value(item, home) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, home) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(item, home) for item in value)
    return value
