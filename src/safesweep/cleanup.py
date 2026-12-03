from __future__ import annotations

import json
import os
import re
import secrets
import time
from collections.abc import Callable
from pathlib import Path

from send2trash import send2trash as _send2trash

from safesweep.commands import (
    MACOS_LAUNCHCTL,
    MACOS_LSOF,
    MACOS_XCRUN,
    CommandRunner,
    git_argv,
    run_command,
)
from safesweep.models import (
    ActionKind,
    ActionResult,
    Candidate,
    CleanupReceipt,
    LaunchAgentAction,
    ManagerAction,
    ManagerKind,
    PathSnapshot,
    ScanReport,
    utc_now,
)
from safesweep.platforms import PlatformRoots
from safesweep.receipts import save_receipt
from safesweep.rules import rules_for
from safesweep.safety import SafetyFailure, SafetyPolicy
from safesweep.scan_macos import parse_simctl_runtimes, validate_user_launch_agent_action
from safesweep.scanner import (
    ProcessInventory,
    matching_processes,
    process_name_set,
    read_disk_usage,
    running_processes,
)

TrashFunction = Callable[[str], None]
ProcessProvider = Callable[[], ProcessInventory]


class UnsafePlanError(RuntimeError):
    def __init__(self, failures: list[SafetyFailure]) -> None:
        self.failures = failures
        super().__init__("; ".join(f"{failure.path}: {failure.reason}" for failure in failures))


def preflight_cleanup(
    candidates: list[Candidate],
    roots: PlatformRoots,
    *,
    runner: CommandRunner = run_command,
    process_provider: ProcessProvider = running_processes,
) -> list[SafetyFailure]:
    failures = SafetyPolicy(roots).validate_plan(candidates)
    running = process_provider()
    for candidate in candidates:
        active = _active_processes(candidate, running, roots)
        if active:
            failures.append(
                SafetyFailure(
                    Path(candidate.title),
                    "running process started after scan: " + ", ".join(active),
                )
            )
        if candidate.verify_git_ignored:
            for target in candidate.targets:
                reason = _validate_git_target(target, runner)
                if reason:
                    failures.append(SafetyFailure(target.path, reason))
        if candidate.action is ActionKind.MANAGER:
            reason = _validate_manager(candidate, roots, runner, process_name_set(running))
            if reason:
                failures.append(SafetyFailure(Path(candidate.title), reason))
        elif candidate.action is ActionKind.TRASH:
            if candidate.launch_agent_action is not None:
                reason = _validate_launch_agent(candidate, roots, runner)
                if reason:
                    failures.append(SafetyFailure(Path(candidate.title), reason))
            if candidate.verify_no_open_files:
                for target in candidate.targets:
                    result = runner(
                        (MACOS_LSOF, "+D", str(target.path)),
                        timeout=6,
                        parse_locale=True,
                    )
                    if result.not_found or result.timed_out:
                        failures.append(
                            SafetyFailure(
                                target.path, "could not prove that the target is inactive"
                            )
                        )
                    elif result.stderr.strip():
                        failures.append(
                            SafetyFailure(target.path, "open-file check returned diagnostics")
                        )
                    elif result.returncode == 0 and result.stdout.strip():
                        failures.append(
                            SafetyFailure(target.path, "target became active after the scan")
                        )
                    elif result.returncode not in {0, 1}:
                        failures.append(SafetyFailure(target.path, "open-file check failed"))
    return failures


def execute_cleanup(
    report: ScanReport,
    roots: PlatformRoots,
    candidates: list[Candidate],
    *,
    runner: CommandRunner = run_command,
    trash: TrashFunction = _send2trash,
    process_provider: ProcessProvider = running_processes,
    receipt_directory: Path | None = None,
) -> tuple[CleanupReceipt, Path]:
    if not candidates:
        raise ValueError("cleanup plan is empty")
    failures = preflight_cleanup(
        candidates,
        roots,
        runner=runner,
        process_provider=process_provider,
    )
    if failures:
        raise UnsafePlanError(failures)
    disk_before = read_disk_usage(roots.home)

    policy = SafetyPolicy(roots)
    results: list[ActionResult] = []
    for candidate in candidates:
        if candidate.action is ActionKind.TRASH:
            results.append(_execute_trash(candidate, policy, runner, trash, process_provider))
        elif candidate.action is ActionKind.MANAGER:
            current_failures = policy.validate_plan([candidate])
            current_running = process_provider()
            reason = _validate_manager(candidate, roots, runner, process_name_set(current_running))
            if reason:
                current_failures.append(SafetyFailure(Path(candidate.title), reason))
            if current_failures:
                results.append(
                    _manager_result(
                        candidate,
                        False,
                        "; ".join(failure.reason for failure in current_failures),
                    )
                )
            else:
                results.append(_execute_manager(candidate, runner))
        else:
            results.append(
                ActionResult(
                    candidate_id=candidate.id,
                    title=candidate.title,
                    action=candidate.action,
                    success=False,
                    bytes_planned=0,
                    message="Advice-only candidates cannot be executed",
                )
            )

    receipt = CleanupReceipt(
        run_id=_new_run_id(),
        created_at=utc_now(),
        platform=report.platform,
        disk_before=disk_before,
        disk_after=read_disk_usage(roots.home),
        results=tuple(results),
    )
    path = save_receipt(receipt, receipt_directory)
    return receipt, path


def _execute_trash(
    candidate: Candidate,
    policy: SafetyPolicy,
    runner: CommandRunner,
    trash: TrashFunction,
    process_provider: ProcessProvider,
) -> ActionResult:
    launch_message = ""
    if candidate.launch_agent_action is not None:
        target_failure = policy.validate_snapshot(candidate.targets[0])
        reason = (
            target_failure.reason
            if target_failure is not None
            else _validate_launch_agent(candidate, policy.roots, runner)
        )
        if reason:
            return ActionResult(
                candidate_id=candidate.id,
                title=candidate.title,
                action=candidate.action,
                success=False,
                bytes_planned=0,
                message=reason,
            )
        launch_message, reason = _unload_launch_agent(candidate.launch_agent_action, runner)
        if reason:
            return ActionResult(
                candidate_id=candidate.id,
                title=candidate.title,
                action=candidate.action,
                success=False,
                bytes_planned=0,
                message=reason,
            )
    moved: list[str] = []
    moved_bytes = 0
    errors: list[str] = []
    for target in candidate.targets:
        failure = policy.validate_snapshot(
            target, allow_personal_folders=candidate.allow_personal_folders
        )
        if failure:
            errors.append(f"{target.path}: {failure.reason}")
            continue
        if candidate.verify_git_ignored:
            reason = _validate_git_target(target, runner)
            if reason:
                errors.append(f"{target.path}: {reason}")
                continue
        if candidate.verify_no_open_files:
            lsof = runner((MACOS_LSOF, "+D", str(target.path)), timeout=6, parse_locale=True)
            if (
                lsof.not_found
                or lsof.timed_out
                or lsof.stderr.strip()
                or lsof.returncode not in {0, 1}
            ):
                errors.append(f"{target.path}: open-file check failed")
                continue
            if lsof.returncode == 0 and lsof.stdout.strip():
                errors.append(f"{target.path}: target is in use")
                continue
        if candidate.processes:
            active = _active_processes(candidate, process_provider(), policy.roots)
            if active:
                errors.append("running process started before cleanup: " + ", ".join(active))
                break
        try:
            trash(str(target.path))
        except Exception as error:  # Provider boundary: preserve partial-result accounting.
            errors.append(f"{target.path}: {error}")
            continue
        if os.path.lexists(target.path):
            errors.append(f"{target.path}: trash provider returned but target still exists")
            continue
        moved.append(str(target.path))
        moved_bytes += target.bytes_used
    success = not errors and len(moved) == len(candidate.targets)
    message = launch_message or "Moved to Trash/Recycle Bin"
    if errors:
        message = "; ".join(errors)
    return ActionResult(
        candidate_id=candidate.id,
        title=candidate.title,
        action=candidate.action,
        success=success,
        bytes_planned=moved_bytes,
        paths=tuple(moved),
        message=message,
    )


def _validate_launch_agent(
    candidate: Candidate,
    roots: PlatformRoots,
    runner: CommandRunner,
) -> str:
    action = candidate.launch_agent_action
    if action is None:
        return "missing launch-agent action"
    if roots.kind.value != "macos" or action.command[0] != MACOS_LAUNCHCTL:
        return "launch-agent cleanup is only permitted through launchctl on macOS"
    reason = validate_user_launch_agent_action(action, roots)
    if reason:
        return reason
    _loaded, reason = _launch_agent_loaded(action, runner)
    return reason


def _unload_launch_agent(
    action: LaunchAgentAction,
    runner: CommandRunner,
) -> tuple[str, str]:
    loaded, reason = _launch_agent_loaded(action, runner)
    if reason:
        return "", reason
    if not loaded:
        return "Launchd service was already unloaded; moved plist to Trash", ""

    result = runner(action.command, timeout=15, parse_locale=True)
    if not result.ok:
        loaded_after_failure, verify_reason = _launch_agent_loaded(action, runner)
        if verify_reason:
            return "", verify_reason
        if loaded_after_failure:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
            return "", f"launchctl could not unload the user service: {detail}"
    loaded_after, verify_reason = _launch_agent_loaded(action, runner)
    if verify_reason:
        return "", verify_reason
    if loaded_after:
        return "", "launchctl still reports the user service after bootout"
    return "Unloaded with launchctl and moved plist to Trash", ""


def _launch_agent_loaded(
    action: LaunchAgentAction,
    runner: CommandRunner,
) -> tuple[bool, str]:
    service_target = f"gui/{action.user_id}/{action.label}"
    result = runner(
        (MACOS_LAUNCHCTL, "print", service_target),
        timeout=8,
        parse_locale=True,
    )
    if result.ok:
        return True, ""
    if result.not_found or result.timed_out:
        return False, "launchctl is unavailable or timed out"
    detail = f"{result.stderr}\n{result.stdout}".casefold()
    if result.returncode == 113 and "could not find service" in detail:
        return False, ""
    return False, "could not verify the current launchd service state"


def _validate_git_target(target: PathSnapshot, runner: CommandRunner) -> str:
    repository = target.allowed_root
    try:
        relative = target.path.relative_to(repository).as_posix()
    except ValueError:
        return "project target escaped its repository"
    if not (repository / ".git").exists():
        return "project repository metadata disappeared; rescan required"
    tracked = runner(
        git_argv("-C", str(repository), "ls-files", "--error-unmatch", "--", relative),
        timeout=8,
        parse_locale=True,
    )
    if tracked.ok:
        return "project target is now tracked by Git; rescan required"
    if tracked.not_found or tracked.timed_out or tracked.returncode != 1:
        return "could not prove that the project target remains untracked"
    ignored = runner(
        git_argv("-C", str(repository), "check-ignore", "-q", "--", relative),
        timeout=8,
        parse_locale=True,
    )
    if not ignored.ok:
        return "project target is no longer Git-ignored; rescan required"
    return ""


def _validate_manager(
    candidate: Candidate,
    roots: PlatformRoots,
    runner: CommandRunner,
    running: set[str],
) -> str:
    action = candidate.manager_action
    if action is None:
        return "missing manager action"
    if action.kind in {
        ManagerKind.SIMCTL_RUNTIME_DELETE,
        ManagerKind.SIMCTL_DEVICE_DELETE,
        ManagerKind.SIMCTL_DYLD_CLEAN,
    }:
        if roots.kind.value != "macos" or action.executable != MACOS_XCRUN:
            return "simctl actions are only permitted through xcrun on macOS"
        if {"xcode", "simulator"} & running:
            return "Xcode or Simulator is running"
    if action.kind is ManagerKind.SIMCTL_RUNTIME_DELETE:
        runtime_args = ("simctl", "runtime", "delete", action.identity)
        if action.args != runtime_args or not _valid_uuid(action.identity):
            return "invalid simctl runtime action"
        inventory = runner(
            (MACOS_XCRUN, "simctl", "runtime", "list", "-v"),
            timeout=15,
            parse_locale=True,
        )
        if not inventory.ok:
            return "could not refresh Simulator runtime inventory"
        runtimes = parse_simctl_runtimes(inventory.stdout)
        target = next(
            (runtime for runtime in runtimes if runtime.identifier == action.identity),
            None,
        )
        ready = [
            runtime
            for runtime in runtimes
            if runtime.platform == "iOS" and runtime.state.casefold() == "ready"
        ]
        if target is None:
            return "runtime disappeared; rescan required"
        if target.platform != "iOS":
            return "only iOS runtimes with a matching SDK guard may be deleted"
        if not target.deletable or target.state.casefold() != "ready":
            return "runtime is not currently ready and deletable"
        if len(ready) <= 1:
            return "refusing to delete the last ready Simulator runtime"
        sdk_result = runner(
            (MACOS_XCRUN, "--sdk", "iphonesimulator", "--show-sdk-version"),
            timeout=8,
            parse_locale=True,
        )
        if not sdk_result.ok:
            return "could not confirm the current Simulator SDK"
        sdk_version = _version_tuple(sdk_result.stdout.strip())
        if not sdk_version:
            return "current Simulator SDK version is invalid"
        if sdk_version == target.version:
            return "refusing to delete the runtime matching the current SDK"
        if not any(
            runtime.identifier != target.identifier
            and runtime.platform == "iOS"
            and runtime.state.casefold() == "ready"
            and runtime.version == sdk_version
            for runtime in runtimes
        ):
            return "no other ready runtime matches the current Simulator SDK"
    elif action.kind is ManagerKind.SIMCTL_DEVICE_DELETE:
        device_args = ("simctl", "delete", action.identity)
        if (
            action.args != device_args
            or not _valid_uuid(action.identity)
            or len(candidate.targets) != 1
        ):
            return "invalid simctl device action"
        devices = runner(
            (MACOS_XCRUN, "simctl", "list", "devices", "unavailable", "--json"),
            timeout=10,
            parse_locale=True,
        )
        if not devices.ok or not _simctl_device_present(
            devices.stdout,
            action.identity,
            require_unavailable=True,
        ):
            return "device is no longer listed as unavailable; rescan required"
    elif action.kind is ManagerKind.SIMCTL_DYLD_CLEAN:
        dyld_args = ("simctl", "runtime", "dyld_shared_cache", "remove", "--all")
        if action.args != dyld_args or action.identity:
            return "invalid Simulator dyld cache action"
    elif action.kind is ManagerKind.AVD_DELETE:
        if roots.android_sdk is None:
            return "Android SDK root is unavailable"
        executable = Path(action.executable)
        try:
            resolved = executable.resolve(strict=True)
            sdk_root = roots.android_sdk.resolve(strict=True)
            resolved.relative_to(sdk_root)
        except (OSError, ValueError):
            return "avdmanager is outside the detected Android SDK"
        avd_args = ("delete", "avd", "-n", action.identity)
        if action.args != avd_args or not _valid_manager_name(action.identity):
            return "invalid avdmanager action"
        if {"emulator", "qemu-system-aarch64", "qemu-system-x86_64"} & running:
            return "an Android emulator is running"
        listed = runner((action.executable, "list", "avd"), timeout=20, parse_locale=True)
        if not listed.ok:
            return "AVD inventory refresh failed; rescan required"
        registered_path = _listed_avd_path(listed.stdout, action.identity)
        if registered_path is None:
            return "AVD is no longer registered; rescan required"
        if len(candidate.targets) != 1:
            return "AVD cleanup requires one exact measured data path"
        try:
            registered = registered_path.expanduser().resolve(strict=True)
            measured = candidate.targets[0].path.resolve(strict=True)
        except OSError:
            return "AVD data path is unavailable; rescan required"
        if registered != measured:
            return "registered AVD path changed after the scan; rescan required"
    return ""


def _listed_avd_path(inventory: str, identity: str) -> Path | None:
    current_name = ""
    for raw_line in inventory.splitlines():
        key, separator, value = raw_line.strip().partition(":")
        if not separator:
            continue
        if key == "Name":
            current_name = value.strip()
        elif key == "Path" and current_name == identity:
            rendered = value.strip()
            return Path(rendered) if rendered else None
    return None


def _execute_manager(candidate: Candidate, runner: CommandRunner) -> ActionResult:
    action = candidate.manager_action
    assert action is not None
    if action.kind in {ManagerKind.SIMCTL_RUNTIME_DELETE, ManagerKind.SIMCTL_DYLD_CLEAN}:
        shutdown = runner(
            (MACOS_XCRUN, "simctl", "shutdown", "all"),
            timeout=30,
            parse_locale=True,
        )
        if not shutdown.ok:
            return _manager_result(candidate, False, "simctl could not shut down all devices")
    result = runner((action.executable, *action.args), timeout=180, parse_locale=True)
    if not result.ok:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        return _manager_result(candidate, False, detail)
    verified, message = _verify_manager_action(action.kind, action, runner)
    return _manager_result(candidate, verified, message)


def _verify_manager_action(
    kind: ManagerKind, action: ManagerAction, runner: CommandRunner
) -> tuple[bool, str]:
    if kind is ManagerKind.SIMCTL_RUNTIME_DELETE:
        for _ in range(60):
            inventory = runner(
                (MACOS_XCRUN, "simctl", "runtime", "list", "-v"),
                timeout=15,
                parse_locale=True,
            )
            if inventory.ok and action.identity not in inventory.stdout.upper():
                runtimes = parse_simctl_runtimes(inventory.stdout)
                ready = [
                    runtime
                    for runtime in runtimes
                    if runtime.platform == "iOS" and runtime.state.casefold() == "ready"
                ]
                sdk_result = runner(
                    (MACOS_XCRUN, "--sdk", "iphonesimulator", "--show-sdk-version"),
                    timeout=8,
                    parse_locale=True,
                )
                sdk_version = _version_tuple(sdk_result.stdout.strip()) if sdk_result.ok else ()
                if sdk_version and any(runtime.version == sdk_version for runtime in ready):
                    return True, "Deleted with simctl; verified absent with current runtime ready"
                return False, "Deleted, but no ready runtime matches the current Simulator SDK"
            time.sleep(1)
        return False, "simctl still reports the runtime after 60 seconds"
    if kind is ManagerKind.SIMCTL_DEVICE_DELETE:
        inventory = runner(
            (MACOS_XCRUN, "simctl", "list", "devices", "--json"),
            timeout=10,
            parse_locale=True,
        )
        if not inventory.ok:
            return False, "Could not verify simctl device inventory"
        present = _simctl_device_present(inventory.stdout, action.identity)
        if present is None:
            return False, "simctl device inventory was invalid"
        if present:
            return False, "simctl still reports the device"
        return True, "Deleted with simctl; verified absent"
    if kind is ManagerKind.AVD_DELETE:
        inventory = runner((action.executable, "list", "avd"), timeout=20, parse_locale=True)
        pattern = re.compile(rf"^\s*Name:\s*{re.escape(action.identity)}\s*$", re.MULTILINE)
        absent = inventory.ok and not pattern.search(inventory.stdout)
        return absent, "Deleted with avdmanager" if absent else "AVD is still registered"
    return True, "Official manager completed successfully"


def _simctl_device_present(
    inventory: str,
    identity: str,
    *,
    require_unavailable: bool = False,
) -> bool | None:
    try:
        document = json.loads(inventory)
    except json.JSONDecodeError:
        return None
    groups = document.get("devices")
    if not isinstance(groups, dict):
        return None
    for devices in groups.values():
        if not isinstance(devices, list):
            continue
        for device in devices:
            if not isinstance(device, dict):
                continue
            if str(device.get("udid", "")).upper() != identity:
                continue
            if not require_unavailable or device.get("isAvailable") is False:
                return True
    return False


def _manager_result(candidate: Candidate, success: bool, message: str) -> ActionResult:
    action = candidate.manager_action
    return ActionResult(
        candidate_id=candidate.id,
        title=candidate.title,
        action=candidate.action,
        success=success,
        bytes_planned=candidate.estimated_bytes if success else 0,
        paths=(action.display_command,) if action else (),
        message=message,
    )


def _new_run_id() -> str:
    timestamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    return f"{timestamp}-{secrets.token_hex(4)}"


def _active_processes(
    candidate: Candidate, running: ProcessInventory, roots: PlatformRoots
) -> list[str]:
    rule = next((rule for rule in rules_for(roots.kind) if rule.id == candidate.id), None)
    if rule is None:
        return matching_processes(candidate.processes, running)
    return matching_processes(
        candidate.processes, running, rule.interpreter_markers, rule.match_any_script
    )


def _valid_uuid(value: str) -> bool:
    return bool(re.fullmatch(r"[A-F0-9]{8}(?:-[A-F0-9]{4}){3}-[A-F0-9]{12}", value))


def _valid_manager_name(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,127}", value))


def _version_tuple(value: str) -> tuple[int, ...]:
    return (
        tuple(int(part) for part in value.split("."))
        if re.fullmatch(r"\d+(?:\.\d+)*", value)
        else ()
    )
