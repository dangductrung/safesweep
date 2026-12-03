from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from safesweep.config import config_file, state_directory
from safesweep.filesystem import is_link_or_reparse, is_secret_like_path, snapshot_path
from safesweep.models import ActionKind, Candidate, ManagerKind, PathSnapshot, PlatformKind
from safesweep.platforms import PlatformRoots
from safesweep.rules import MACOS_PROTECTED_TEMP_NAMES


@dataclass(frozen=True, slots=True)
class SafetyFailure:
    path: Path
    reason: str


class SafetyPolicy:
    """Fail-closed path policy applied again immediately before every trash action."""

    def __init__(self, roots: PlatformRoots) -> None:
        self.roots = roots
        self.protected_roots = _protected_roots(roots)

    def static_block_reason(self, path: Path, *, allow_personal_folders: bool = False) -> str:
        if path == self.roots.home:
            return "the home directory is always protected"
        if any(part.casefold() == ".git" for part in path.parts):
            return "Git metadata is always protected"
        resolved = path.resolve(strict=False)
        if allow_personal_folders:
            for name in ("Desktop", "Documents"):
                personal = (self.roots.home / name).resolve(strict=False)
                synced = self.roots.home / "Library/Mobile Documents/com~apple~CloudDocs" / name
                if synced.exists() and (resolved == personal or _is_descendant(resolved, personal)):
                    return f"iCloud-synced personal folder is protected: {personal}"
        for protected in self.protected_roots:
            if (
                allow_personal_folders
                and protected not in self.roots.cloud_roots
                and protected
                in {self.roots.home / name for name in ("Desktop", "Documents", "Downloads")}
            ):
                continue
            root = protected.resolve(strict=False)
            if resolved == root or _is_descendant(resolved, root):
                return f"protected area: {protected}"
        return ""

    def validate_snapshot(
        self, snapshot: PathSnapshot, *, allow_personal_folders: bool = False
    ) -> SafetyFailure | None:
        path = snapshot.path
        allowed = snapshot.allowed_root
        if snapshot.partial:
            return SafetyFailure(path, "scan was incomplete; target remains protected")
        if not path.is_absolute() or not allowed.is_absolute():
            return SafetyFailure(path, "target and allowlist root must be absolute")
        if path == self.roots.home:
            return SafetyFailure(path, "the home directory is always protected")
        if ".." in path.parts:
            return SafetyFailure(path, "target contains a parent traversal component")
        if self.roots.kind is PlatformKind.MACOS and _is_protected_temp_path(path, self.roots.temp):
            return SafetyFailure(path, "macOS cloud and transfer temporary state is protected")
        for excluded in snapshot.excluded_paths:
            if path == excluded or _is_descendant(path, excluded) or _is_descendant(excluded, path):
                return SafetyFailure(path, f"target overlaps configured exclusion: {excluded}")
        if path == allowed:
            return SafetyFailure(path, "refusing to move an allowlist root itself")
        if any(part.casefold() == ".git" for part in path.parts):
            return SafetyFailure(path, "Git metadata is always protected")
        if is_secret_like(path):
            return SafetyFailure(path, "secret or credential-like files are always protected")
        try:
            item_stat = path.stat(follow_symlinks=False)
        except FileNotFoundError:
            return SafetyFailure(path, "target disappeared after the scan")
        except OSError as error:
            return SafetyFailure(path, f"cannot inspect target: {error}")
        if is_link_or_reparse(item_stat):
            return SafetyFailure(
                path, "symbolic links and reparse points are never cleanup targets"
            )
        if snapshot.device != item_stat.st_dev or (
            snapshot.inode and item_stat.st_ino and snapshot.inode != item_stat.st_ino
        ):
            return SafetyFailure(path, "target identity changed after the scan; rescan required")
        try:
            resolved = path.resolve(strict=True)
            resolved_allowed = allowed.resolve(strict=True)
        except OSError as error:
            return SafetyFailure(path, f"cannot resolve target safely: {error}")
        if not _is_descendant(resolved, resolved_allowed):
            return SafetyFailure(path, "target escapes its built-in allowlist root")
        reason = self.static_block_reason(path, allow_personal_folders=allow_personal_folders)
        if reason:
            return SafetyFailure(path, reason)
        current = snapshot_path(
            path,
            allowed_root=allowed,
            excluded_paths=snapshot.excluded_paths,
        )
        if current is None:
            return SafetyFailure(path, "target could not be remeasured safely")
        if current.partial:
            return SafetyFailure(path, "pre-cleanup remeasurement was incomplete")
        if (
            current.bytes_used != snapshot.bytes_used
            or current.file_count != snapshot.file_count
            or current.latest_mtime_ns != snapshot.latest_mtime_ns
        ):
            return SafetyFailure(path, "target contents changed after the scan; rescan required")
        return None

    def validate_plan(self, candidates: list[Candidate]) -> list[SafetyFailure]:
        failures: list[SafetyFailure] = []
        resolved: list[tuple[Path, str]] = []
        for candidate in candidates:
            if not candidate.cleanable:
                failures.append(
                    SafetyFailure(
                        Path(candidate.title),
                        "candidate is blocked, incomplete, or advice-only",
                    )
                )
                continue
            if candidate.action is ActionKind.MANAGER:
                action = candidate.manager_action
                if action is not None and action.kind in {
                    ManagerKind.AVD_DELETE,
                    ManagerKind.SIMCTL_DEVICE_DELETE,
                }:
                    for target in candidate.targets:
                        failure = self.validate_snapshot(target)
                        if failure:
                            failures.append(failure)
                continue
            for target in candidate.targets:
                failure = self.validate_snapshot(
                    target, allow_personal_folders=candidate.allow_personal_folders
                )
                if failure:
                    failures.append(failure)
                    continue
                target_resolved = target.path.resolve(strict=True)
                for previous, previous_id in resolved:
                    if (
                        target_resolved == previous
                        or _is_descendant(target_resolved, previous)
                        or _is_descendant(previous, target_resolved)
                    ):
                        failures.append(
                            SafetyFailure(
                                target.path,
                                f"overlaps another selected target ({previous_id})",
                            )
                        )
                        break
                else:
                    resolved.append((target_resolved, candidate.id))
        return failures


def is_secret_like(path: Path) -> bool:
    return is_secret_like_path(path)


def _protected_roots(roots: PlatformRoots) -> tuple[Path, ...]:
    home = roots.home
    names = ["Desktop", "Documents", "Downloads", "Pictures", "Music"]
    names.append("Movies" if roots.kind is PlatformKind.MACOS else "Videos")
    protected = [home / name for name in names]
    protected.extend(
        [
            home / ".ssh",
            home / ".gnupg",
            home / ".password-store",
            config_file(),
            state_directory(),
            *roots.cloud_roots,
        ]
    )
    if roots.kind is PlatformKind.MACOS:
        protected.extend(
            [
                *(roots.temp / name for name in MACOS_PROTECTED_TEMP_NAMES),
                home / "Library" / "Keychains",
                home / "Library" / "Mobile Documents",
                home / "Library" / "CloudStorage",
                Path("/System"),
                Path("/Library"),
                Path("/usr"),
                Path("/opt"),
                Path("/System/Volumes/VM"),
            ]
        )
    else:
        protected.extend(
            [
                roots.local_data / "Microsoft" / "Credentials",
                roots.local_data / "Microsoft" / "Crypto",
                roots.roaming_data / "Microsoft" / "Credentials",
                roots.roaming_data / "Microsoft" / "Crypto",
                roots.roaming_data / "Microsoft" / "Protect",
            ]
        )
        if roots.system_root is not None:
            protected.append(roots.system_root)
        if roots.program_data is not None:
            protected.append(roots.program_data)
    return tuple(_unique_paths(protected))


def _is_protected_temp_path(path: Path, temp_root: Path) -> bool:
    try:
        relative = path.absolute().relative_to(temp_root.absolute())
    except ValueError:
        return False
    if not relative.parts:
        return False
    name = relative.parts[0].casefold()
    return any(
        name == protected or name.startswith(protected + ".")
        for protected in MACOS_PROTECTED_TEMP_NAMES
    )


def _unique_paths(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    result: list[Path] = []
    for path in paths:
        normalized = os.path.normcase(os.path.abspath(path))
        if normalized in seen:
            continue
        seen.add(normalized)
        result.append(path.absolute())
    return result


def _is_descendant(path: Path, root: Path) -> bool:
    path_text = os.path.normcase(os.path.abspath(path))
    root_text = os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath((path_text, root_text)) == root_text and path_text != root_text
    except ValueError:
        return False
