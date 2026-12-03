from __future__ import annotations

import glob
import os
import re
import shutil
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path, PurePosixPath

import psutil

from safesweep.commands import CommandRunner, run_command
from safesweep.config import ScanConfig
from safesweep.filesystem import is_link_or_reparse, path_is_link_or_reparse, snapshot_path
from safesweep.models import (
    ActionKind,
    Candidate,
    DiskUsage,
    PathSnapshot,
    PlatformKind,
    Recommendation,
    ScanReport,
    utc_now,
)
from safesweep.platforms import PlatformRoots, discover_roots
from safesweep.rules import RuleMode, RuleSpec, rules_for
from safesweep.safety import SafetyPolicy

ProgressCallback = Callable[[str, int, int], None]


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    name: str
    argv: tuple[str, ...] | None = None


ProcessInventory = set[str] | set[ProcessInfo]


@dataclass(slots=True)
class _RuleResult:
    index: int
    candidate: Candidate | None
    warnings: list[str]


def scan_system(
    config: ScanConfig,
    *,
    roots: PlatformRoots | None = None,
    runner: CommandRunner = run_command,
    process_names: set[str] | None = None,
    progress: ProgressCallback | None = None,
) -> ScanReport:
    """Inventory cleanup candidates. This function never mutates the filesystem."""

    actual_roots = roots or discover_roots(runner=runner)
    started = utc_now()
    disk = read_disk_usage(actual_roots.home)
    specs = rules_for(actual_roots.kind)
    inventory: ProcessInventory = (
        process_names if process_names is not None else running_processes()
    )
    running = process_name_set(inventory)
    results: list[_RuleResult] = []
    total_steps = len(specs) + 1

    with ThreadPoolExecutor(
        max_workers=config.workers, thread_name_prefix="safesweep-scan"
    ) as pool:
        futures = {
            pool.submit(_scan_rule, index, rule, actual_roots, config, inventory): index
            for index, rule in enumerate(specs)
        }
        for completed, future in enumerate(as_completed(futures), start=1):
            index = futures[future]
            try:
                result = future.result()
            except Exception as error:
                result = _RuleResult(
                    index=index,
                    candidate=None,
                    warnings=[f"{specs[index].title}: scan failed ({type(error).__name__})"],
                )
            results.append(result)
            if progress:
                title = result.candidate.title if result.candidate else specs[index].title
                progress(title, completed, total_steps)

    results.sort(key=lambda result: result.index)
    candidates = [result.candidate for result in results if result.candidate is not None]
    warnings = [warning for result in results for warning in result.warnings]

    try:
        if actual_roots.kind is PlatformKind.MACOS:
            from safesweep.scan_macos import scan_macos_special

            special, special_warnings = scan_macos_special(
                actual_roots, config, runner=runner, running_processes=running
            )
        else:
            from safesweep.scan_windows import scan_windows_special

            special, special_warnings = scan_windows_special(actual_roots, config, runner=runner)
    except Exception as error:
        special = []
        special_warnings = [
            f"Platform inventory failed ({type(error).__name__}); remaining scans continued"
        ]
    candidates.extend(special)
    warnings.extend(special_warnings)
    try:
        from safesweep.scan_android import scan_android

        android, android_warnings = scan_android(
            actual_roots,
            config,
            runner=runner,
            running_processes=running,
        )
    except Exception as error:
        android = []
        android_warnings = [
            f"Android inventory failed ({type(error).__name__}); remaining scans continued"
        ]
    candidates.extend(android)
    warnings.extend(android_warnings)
    if progress:
        progress("Platform inventory", total_steps, total_steps)

    if config.projects:
        try:
            from safesweep.projects import scan_projects

            project_candidates, project_warnings = scan_projects(
                actual_roots, config, runner=runner
            )
        except Exception as error:
            project_candidates = []
            project_warnings = [
                f"Project inventory failed ({type(error).__name__}); remaining scans continued"
            ]
        candidates.extend(project_candidates)
        warnings.extend(project_warnings)
    if config.deep:
        try:
            candidates.extend(_deep_user_advice(actual_roots, config))
        except Exception as error:
            warnings.append(
                f"Personal-data inventory failed ({type(error).__name__}); "
                "remaining scans continued"
            )

    candidates = _deduplicate_targets(candidates)
    policy = SafetyPolicy(actual_roots)
    for candidate in candidates:
        if candidate.action is ActionKind.TRASH:
            for target in candidate.targets:
                reason = policy.static_block_reason(
                    target.path, allow_personal_folders=candidate.allow_personal_folders
                )
                if reason:
                    candidate.blocked_reason = candidate.blocked_reason or reason
                    break
    candidates.sort(key=_candidate_sort_key)
    for candidate in candidates:
        candidate.set_selected(
            candidate.recommendation is Recommendation.RECOMMENDED
            and candidate.action is ActionKind.TRASH
        )

    return ScanReport(
        platform=actual_roots.kind,
        home=actual_roots.home,
        started_at=started,
        finished_at=utc_now(),
        disk_before=disk,
        candidates=candidates,
        scan_warnings=_stable_unique(warnings),
        options={"deep": config.deep, "projects": config.projects},
    )


def read_disk_usage(path: Path) -> DiskUsage:
    usage = shutil.disk_usage(path)
    return DiskUsage(total=usage.total, used=usage.used, free=usage.free)


def running_process_names() -> set[str]:
    return process_name_set(running_processes())


def running_processes() -> set[ProcessInfo]:
    ignored_pids = _safesweep_process_ids()
    processes: set[ProcessInfo] = set()
    for process in psutil.process_iter(("name",)):
        if process.pid in ignored_pids:
            continue
        try:
            value = process.info.get("name")
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        if isinstance(value, str) and value:
            try:
                argv = tuple(process.cmdline()) or None
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                argv = None
            processes.add(ProcessInfo(value, argv))
    return processes


def process_name_set(inventory: ProcessInventory) -> set[str]:
    return {_normalize_process(item if isinstance(item, str) else item.name) for item in inventory}


def _safesweep_process_ids() -> set[int]:
    process_ids = {os.getpid()}
    try:
        parents = psutil.Process().parents()
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return process_ids
    for parent in parents:
        try:
            command = parent.cmdline()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        if any(
            Path(argument).name.casefold() in {"launch.py", "safesweep"} for argument in command
        ) or any(a == "-m" and b == "safesweep" for a, b in pairwise(command)):
            process_ids.add(parent.pid)
    return process_ids


def _scan_rule(
    index: int,
    rule: RuleSpec,
    roots: PlatformRoots,
    config: ScanConfig,
    running: ProcessInventory,
) -> _RuleResult:
    warnings: list[str] = []
    snapshots = []
    variables = roots.variables()
    seen: set[str] = set()
    for rule_path in rule.paths:
        root = variables.get(rule_path.root)
        if root is None:
            continue
        expanded = _join_pattern(root, rule_path.pattern)
        matches = _expand_pattern(expanded)
        for match in matches:
            key = os.path.normcase(os.path.abspath(match))
            if key in seen or _excluded(match, config.excluded_paths):
                continue
            seen.add(key)
            try:
                item_stat = match.stat(follow_symlinks=False)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as error:
                warnings.append(f"Cannot inspect {match}: {error}")
                continue
            if is_link_or_reparse(item_stat):
                warnings.append(f"Skipped symbolic link or reparse point: {match}")
                continue
            if rule.mode is RuleMode.STALE_CHILDREN:
                snapshots.extend(
                    _stale_children(match, rule, config, warnings, config.excluded_paths)
                )
                continue
            snapshot = snapshot_path(
                match,
                allowed_root=root,
                excluded_paths=config.excluded_paths,
            )
            if snapshot is not None and (
                snapshot.bytes_used >= config.minimum_bytes or rule.action is ActionKind.ADVICE
            ):
                snapshots.append(snapshot)

    if not snapshots:
        return _RuleResult(index, None, warnings)
    blocked = _running_block(
        rule.processes, running, rule.interpreter_markers, rule.match_any_script
    )
    target_warnings = tuple(warning for snapshot in snapshots for warning in snapshot.warnings)
    candidate = Candidate(
        id=rule.id,
        title=rule.title,
        category=rule.category,
        recommendation=rule.recommendation,
        action=rule.action,
        reason=rule.reason,
        impact=rule.impact,
        targets=tuple(snapshots),
        advice=rule.advice,
        blocked_reason=blocked,
        processes=rule.processes,
        warnings=target_warnings,
        verify_no_open_files=rule.verify_no_open_files,
    )
    return _RuleResult(index, candidate, warnings)


def _stale_children(
    directory: Path,
    rule: RuleSpec,
    config: ScanConfig,
    warnings: list[str],
    excluded_paths: Iterable[Path],
) -> list[PathSnapshot]:
    if not directory.is_dir():
        return []
    age_days = getattr(config, rule.age_setting)
    cutoff_ns = time.time_ns() - age_days * 86_400 * 1_000_000_000
    snapshots: list[PathSnapshot] = []
    try:
        children = list(directory.iterdir())
    except OSError as error:
        warnings.append(f"Cannot list {directory}: {error}")
        return []
    for child in children:
        child_name = child.name.casefold()
        protected_child = any(
            child_name == name.casefold() or child_name.startswith(name.casefold() + ".")
            for name in rule.excluded_child_names
        )
        if protected_child or path_is_link_or_reparse(child) or _excluded(child, excluded_paths):
            continue
        snapshot = snapshot_path(
            child,
            allowed_root=directory,
            excluded_paths=excluded_paths,
        )
        if snapshot is None:
            continue
        if snapshot.latest_mtime_ns > cutoff_ns:
            continue
        if snapshot.bytes_used >= config.minimum_bytes:
            snapshots.append(snapshot)
    return snapshots


def _deep_user_advice(roots: PlatformRoots, config: ScanConfig) -> list[Candidate]:
    names = ["Desktop", "Documents", "Downloads", "Pictures", "Music"]
    names.append("Movies" if roots.kind is PlatformKind.MACOS else "Videos")
    candidates: list[Candidate] = []
    for name in names:
        path = roots.home / name
        snapshot = snapshot_path(
            path,
            allowed_root=roots.home,
            excluded_paths=config.excluded_paths,
        )
        if snapshot is None or snapshot.bytes_used < config.minimum_bytes:
            continue
        candidates.append(
            Candidate(
                id=f"user-data-{name.casefold()}",
                title=f"User data: {name}",
                category="User Data",
                recommendation=Recommendation.ADVICE,
                action=ActionKind.ADVICE,
                reason=(
                    "Large personal data can explain disk pressure but is never treated as junk."
                ),
                impact="Only you can decide whether to archive, move, or delete these files.",
                targets=(snapshot,),
                advice="Review large files manually or move them to external/cloud storage.",
            )
        )
    return candidates


def _join_pattern(root: Path, pattern: str) -> Path:
    if not pattern:
        return root
    return root.joinpath(*PurePosixPath(pattern).parts)


def _expand_pattern(pattern: Path) -> list[Path]:
    text = str(pattern)
    if not glob.has_magic(text):
        return [pattern] if pattern.exists() else []
    return [Path(match) for match in glob.iglob(text, recursive=False, include_hidden=True)]


_GENERIC_INTERPRETERS = frozenset({"node", "python", "java"})
# Interpreter options that run inline code instead of a script: the tool cannot be identified.
_INLINE_CODE_OPTIONS = frozenset({"-e", "--eval", "-p", "--print", "-c"})
# Interpreter options whose value is a separate argument and must not be read as the script.
_VALUE_OPTIONS = frozenset(
    {
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "-C",
        "--conditions",
        "-W",
        "-X",
        "-cp",
        "-classpath",
        "--class-path",
        "-jar",
    }
)


def matching_processes(
    processes: tuple[str, ...],
    running: ProcessInventory,
    markers: tuple[str, ...] = (),
    match_any_script: bool = False,
) -> list[str]:
    """Return rule processes that are running.

    A generic interpreter (node, python, java) counts only when its arguments name one of the
    rule's markers. Unreadable arguments, inline code, and a bare interactive interpreter count
    as matches so the check fails closed.
    """

    expected = {_normalize_process(process) for process in processes}
    matches: set[str] = set()
    for item in running:
        info = ProcessInfo(item) if isinstance(item, str) else item
        name = _normalize_process(info.name)
        if name not in expected:
            continue
        if (
            name in _GENERIC_INTERPRETERS
            and markers
            and not _interpreter_may_use_rule(info.argv, markers, match_any_script)
        ):
            continue
        matches.add(name)
    return sorted(matches)


def _interpreter_may_use_rule(
    argv: tuple[str, ...] | None, markers: tuple[str, ...], match_any_script: bool
) -> bool:
    if not argv:
        return True
    arguments = argv[1:]
    script_found = False
    skip_value = False
    for argument in arguments:
        if skip_value:
            skip_value = False
            continue
        option = argument.partition("=")[0]
        if option in _INLINE_CODE_OPTIONS:
            return True
        if argument == "-m" or not argument.startswith("-"):
            script_found = True
            break
        skip_value = argument in _VALUE_OPTIONS
    if not script_found and not any(option in {"-jar", "-cp", "-classpath"} for option in argv):
        return True
    if match_any_script:
        return True
    wanted = tuple(marker.casefold() for marker in markers)
    return any(
        token == marker or token.startswith((marker + "-", marker + "."))
        for argument in arguments
        for token in _argument_tokens(argument)
        for marker in wanted
    )


def _argument_tokens(argument: str) -> list[str]:
    tokens: list[str] = []
    for segment in re.split(r"[/\\:=;,]", argument.casefold()):
        if segment:
            tokens.append(segment)
            tokens.extend(part for part in segment.split(".") if part)
    return tokens


def _running_block(
    processes: tuple[str, ...],
    running: ProcessInventory,
    markers: tuple[str, ...] = (),
    match_any_script: bool = False,
) -> str:
    matches = matching_processes(processes, running, markers, match_any_script)
    if not matches:
        return ""
    return "Close running process(es), then rescan: " + ", ".join(matches)


def _normalize_process(name: str) -> str:
    normalized = Path(name).name.casefold().removesuffix(".exe")
    normalized = normalized.partition(" (")[0]
    return "python" if re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", normalized) else normalized


def _excluded(path: Path, exclusions: Iterable[Path]) -> bool:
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


def _is_descendant(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return path != root


def _deduplicate_targets(candidates: list[Candidate]) -> list[Candidate]:
    seen: set[str] = set()
    kept: list[Candidate] = []
    for candidate in candidates:
        unique = []
        for target in candidate.targets:
            key = os.path.normcase(os.path.abspath(target.path))
            if key in seen:
                continue
            seen.add(key)
            unique.append(target)
        candidate.targets = tuple(unique)
        if candidate.action is ActionKind.TRASH and not candidate.targets:
            continue
        if candidate.targets:
            candidate.estimated_bytes = sum(target.bytes_used for target in candidate.targets)
        kept.append(candidate)
    return kept


def _candidate_sort_key(candidate: Candidate) -> tuple[int, int, str]:
    recommendation_order = {
        Recommendation.RECOMMENDED: 0,
        Recommendation.REVIEW: 1,
        Recommendation.ADVICE: 2,
        Recommendation.KEEP: 3,
    }
    return (
        recommendation_order[candidate.recommendation],
        -candidate.estimated_bytes,
        candidate.title,
    )


def _stable_unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))
