from __future__ import annotations

import hashlib
import os
from pathlib import Path, PurePosixPath

from safesweep.commands import CommandRunner, run_command
from safesweep.config import ScanConfig
from safesweep.filesystem import path_is_link_or_reparse, snapshot_path
from safesweep.models import ActionKind, Candidate, PathSnapshot, Recommendation
from safesweep.platforms import PlatformRoots
from safesweep.safety import is_secret_like

_JUNK_NAMES = {
    ".gradle",
    ".mypy_cache",
    ".next",
    ".parcel-cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".turbo",
    ".venv",
    "Pods",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "target",
}
_PRUNE_NAMES = {
    ".cache",
    ".gradle",
    ".Trash",
    ".venv",
    "AppData",
    "Library",
    "Mobile Documents",
    "node_modules",
    "target",
}


def scan_projects(
    roots: PlatformRoots,
    config: ScanConfig,
    *,
    runner: CommandRunner = run_command,
) -> tuple[list[Candidate], list[str]]:
    scan_roots = config.project_roots or tuple(
        path
        for name in ("Developer", "Projects", "Source", "Code")
        if (path := roots.home / name).is_dir()
    )
    candidates: list[Candidate] = []
    warnings: list[str] = []
    for repo in _discover_repositories(scan_roots, config.excluded_paths):
        candidate, repo_warnings = _scan_repository(repo, config, runner)
        warnings.extend(repo_warnings)
        if candidate is not None:
            candidates.append(candidate)
    return candidates, warnings


def _discover_repositories(
    roots: tuple[Path, ...], excluded_paths: tuple[Path, ...], max_depth: int = 5
) -> list[Path]:
    repositories: list[Path] = []
    seen: set[str] = set()
    for scan_root in roots:
        if not scan_root.is_dir() or _is_excluded(scan_root, excluded_paths):
            continue
        for directory, child_dirs, _files in os.walk(scan_root, topdown=True, followlinks=False):
            current = Path(directory)
            depth = len(current.relative_to(scan_root).parts)
            child_dirs[:] = [
                name
                for name in child_dirs
                if name not in _PRUNE_NAMES
                and not path_is_link_or_reparse(current / name)
                and not _is_excluded(current / name, excluded_paths)
            ]
            if ".git" in child_dirs:
                child_dirs.remove(".git")
                key = os.path.normcase(os.path.abspath(current))
                if key not in seen:
                    seen.add(key)
                    repositories.append(current.absolute())
            if depth >= max_depth:
                child_dirs[:] = []
    return repositories


def _scan_repository(
    repo: Path, config: ScanConfig, runner: CommandRunner
) -> tuple[Candidate | None, list[str]]:
    warnings: list[str] = []
    ignored = runner(
        (
            "git",
            "-C",
            str(repo),
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
            "--directory",
        ),
        timeout=20,
        parse_locale=True,
    )
    if not ignored.ok:
        warnings.append(f"Could not inspect ignored build output in {repo}")
        return None, warnings
    selected_paths: dict[str, Path] = {}
    for raw in ignored.stdout.split("\0"):
        if not raw:
            continue
        relative = PurePosixPath(raw.rstrip("/"))
        parts = relative.parts
        junk_index = next((index for index, part in enumerate(parts) if part in _JUNK_NAMES), None)
        if junk_index is None:
            continue
        reduced = PurePosixPath(*parts[: junk_index + 1])
        target = repo.joinpath(*reduced.parts).absolute()
        if (
            is_secret_like(target)
            or any(part.casefold().startswith(".env") for part in parts)
            or _overlaps_exclusion(target, config.excluded_paths)
        ):
            continue
        try:
            target.relative_to(repo)
        except ValueError:
            continue
        if path_is_link_or_reparse(target) or not target.exists():
            continue
        key = os.path.normcase(os.path.abspath(target))
        selected_paths[key] = target

    snapshots: list[PathSnapshot] = []
    for target in sorted(selected_paths.values()):
        relative_text = target.relative_to(repo).as_posix()
        ignored_check = runner(
            ("git", "-C", str(repo), "check-ignore", "-q", "--", relative_text),
            timeout=5,
            parse_locale=True,
        )
        if not ignored_check.ok:
            continue
        tracked = runner(
            ("git", "-C", str(repo), "ls-files", "--error-unmatch", "--", relative_text),
            timeout=5,
            parse_locale=True,
        )
        if tracked.ok:
            warnings.append(f"Protected tracked path reported as junk: {target}")
            continue
        snapshot = snapshot_path(
            target,
            allowed_root=repo,
            excluded_paths=config.excluded_paths,
        )
        if snapshot is not None and snapshot.bytes_used >= config.minimum_bytes:
            snapshots.append(snapshot)
    snapshots = _remove_nested(snapshots)
    if not snapshots:
        return None, warnings
    digest = hashlib.sha256(str(repo).encode()).hexdigest()[:12]
    return (
        Candidate(
            id=f"project-junk-{digest}",
            title=f"Ignored build output: {repo.name}",
            category="Projects",
            recommendation=Recommendation.REVIEW,
            action=ActionKind.TRASH,
            reason=(
                "Each target is untracked, git-ignored, and has a known generated-output name."
            ),
            impact=(
                "Dependencies and build products regenerate; offline builds "
                "may fail until restored."
            ),
            targets=tuple(snapshots),
            verify_git_ignored=True,
            advice=(
                f"Repository: {repo}. .env*, secrets, tracked files, and .git are always excluded."
            ),
        ),
        warnings,
    )


def _remove_nested(snapshots: list[PathSnapshot]) -> list[PathSnapshot]:
    ordered = sorted(snapshots, key=lambda snapshot: len(snapshot.path.parts))
    kept: list[PathSnapshot] = []
    for snapshot in ordered:
        if any(_is_descendant(snapshot.path, existing.path) for existing in kept):
            continue
        kept.append(snapshot)
    return kept


def _is_descendant(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return path != root


def _is_excluded(path: Path, exclusions: tuple[Path, ...]) -> bool:
    for exclusion in exclusions:
        try:
            path.absolute().relative_to(exclusion.absolute())
        except ValueError:
            continue
        return True
    return False


def _overlaps_exclusion(path: Path, exclusions: tuple[Path, ...]) -> bool:
    absolute = path.absolute()
    for exclusion in exclusions:
        blocked = exclusion.absolute()
        if (
            absolute == blocked
            or _is_descendant(absolute, blocked)
            or _is_descendant(blocked, absolute)
        ):
            return True
    return False
