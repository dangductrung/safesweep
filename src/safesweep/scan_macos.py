from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from safesweep.commands import MACOS_LSOF, MACOS_XCRUN, CommandRunner, run_command
from safesweep.config import ScanConfig
from safesweep.filesystem import snapshot_path
from safesweep.formatting import parse_human_bytes
from safesweep.models import (
    ActionKind,
    Candidate,
    ManagerAction,
    ManagerKind,
    Recommendation,
)
from safesweep.platforms import PlatformRoots


@dataclass(frozen=True, slots=True)
class SimulatorRuntime:
    platform: str
    name: str
    version: tuple[int, ...]
    build: str
    identifier: str
    state: str
    deletable: bool
    size: int
    image_path: str
    last_used: str


_RUNTIME_HEADER = re.compile(
    r"^(?P<name>.+?) \((?P<build>[^)]+)\) - "
    r"(?P<identifier>[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12})$"
)
_VERSION = re.compile(r"(?P<platform>iOS|watchOS|tvOS|visionOS)\s+(?P<version>\d+(?:\.\d+)*)")


def scan_macos_special(
    roots: PlatformRoots,
    config: ScanConfig,
    *,
    runner: CommandRunner = run_command,
    running_processes: set[str] | None = None,
) -> tuple[list[Candidate], list[str]]:
    candidates: list[Candidate] = []
    warnings: list[str] = []
    running = running_processes or set()

    simulator_candidates, simulator_warnings = _scan_simulators(roots, config, runner, running)
    candidates.extend(simulator_candidates)
    warnings.extend(simulator_warnings)
    candidates.extend(_scan_code_sign_clones(roots, config, runner, warnings))

    snapshot_result = runner(("tmutil", "listlocalsnapshots", "/"), timeout=8)
    if snapshot_result.ok:
        snapshot_names = [
            line.strip()
            for line in snapshot_result.stdout.splitlines()
            if line.strip() and not line.lower().startswith("snapshots for")
        ]
        if snapshot_names:
            candidates.append(
                Candidate(
                    id="mac-time-machine-snapshots",
                    title=f"Time Machine local snapshots ({len(snapshot_names)})",
                    category="System",
                    recommendation=Recommendation.ADVICE,
                    action=ActionKind.ADVICE,
                    reason="Snapshots are APFS/Time Machine managed, not ordinary files.",
                    impact="Manual removal can interfere with backup retention.",
                    advice=(
                        "Use Time Machine or macOS storage management; "
                        "SafeSweep never deletes snapshots."
                    ),
                )
            )
    elif not snapshot_result.not_found:
        warnings.append("Could not inventory Time Machine local snapshots")

    swap_result = runner(("sysctl", "vm.swapusage"), timeout=5, parse_locale=True)
    if swap_result.ok and (swap_used := parse_swap_used(swap_result.stdout)) > 0:
        candidates.append(
            Candidate(
                id="mac-swap-usage",
                title="macOS swap usage",
                category="System",
                recommendation=Recommendation.ADVICE,
                action=ActionKind.ADVICE,
                reason="Swap is evidence of memory pressure, not disposable cache data.",
                impact=(
                    "Deleting swap files manually can destabilize the system and they will return."
                ),
                estimated_bytes=swap_used,
                advice=(
                    "Inspect memory-heavy processes, close the cause, and reboot if appropriate."
                ),
            )
        )

    if roots.machine in {"arm64", "aarch64"}:
        legacy = Path("/usr/local/Cellar")
        snapshot = snapshot_path(
            legacy,
            allowed_root=Path("/usr/local"),
            excluded_paths=config.excluded_paths,
        )
        if snapshot is not None and snapshot.bytes_used >= config.minimum_bytes:
            in_use = runner((MACOS_LSOF, "+D", str(legacy)), timeout=8, parse_locale=True)
            state = (
                "Active files were detected."
                if in_use.ok and in_use.stdout
                else "Usage is unproven."
            )
            candidates.append(
                Candidate(
                    id="mac-legacy-intel-homebrew",
                    title="Legacy Intel Homebrew tree",
                    category="Package Manager",
                    recommendation=Recommendation.ADVICE,
                    action=ActionKind.ADVICE,
                    reason="Apple Silicon can retain a separate x86_64 Homebrew installation.",
                    impact="Removing it can break services or scripts still using Intel binaries.",
                    targets=(snapshot,),
                    advice=f"{state} Migrate active consumers to ARM Homebrew before any removal.",
                )
            )

    return candidates, warnings


def parse_simctl_runtimes(text: str) -> list[SimulatorRuntime]:
    runtimes: list[SimulatorRuntime] = []
    header: re.Match[str] | None = None
    fields: dict[str, str] = {}

    def flush() -> None:
        nonlocal header, fields
        if header is None:
            return
        name = header.group("name")
        version_match = _VERSION.search(name)
        version = (
            tuple(int(part) for part in version_match.group("version").split("."))
            if version_match
            else ()
        )
        runtimes.append(
            SimulatorRuntime(
                name=name,
                platform=version_match.group("platform") if version_match else "",
                version=version,
                build=header.group("build"),
                identifier=header.group("identifier").upper(),
                state=fields.get("State", ""),
                deletable=fields.get("Deletable", "").casefold() == "yes",
                size=parse_human_bytes(fields.get("Size", "0")),
                image_path=fields.get("Image Path", ""),
                last_used=fields.get("Last Used At", ""),
            )
        )
        header = None
        fields = {}

    for raw_line in text.splitlines():
        if not raw_line.startswith(" "):
            match = _RUNTIME_HEADER.match(raw_line.strip())
            if match:
                flush()
                header = match
                fields = {}
            continue
        if header is None:
            continue
        key, separator, value = raw_line.strip().partition(":")
        if separator:
            fields[key] = value.strip()
    flush()
    return runtimes


def parse_swap_used(text: str) -> int:
    match = re.search(r"\bused\s*=\s*([\d.]+)\s*([KMGT])", text, re.IGNORECASE)
    return parse_human_bytes("".join(match.groups())) if match else 0


def _scan_simulators(
    roots: PlatformRoots,
    config: ScanConfig,
    runner: CommandRunner,
    running: set[str],
) -> tuple[list[Candidate], list[str]]:
    candidates: list[Candidate] = []
    warnings: list[str] = []
    inventory = runner(
        (MACOS_XCRUN, "simctl", "runtime", "list", "-v"),
        timeout=15,
        parse_locale=True,
    )
    if inventory.not_found:
        return candidates, warnings
    if not inventory.ok:
        warnings.append("Xcode Simulator runtime inventory failed or timed out")
        return candidates, warnings
    runtimes = parse_simctl_runtimes(inventory.stdout)
    sdk_result = runner(
        (MACOS_XCRUN, "--sdk", "iphonesimulator", "--show-sdk-version"),
        timeout=8,
        parse_locale=True,
    )
    sdk_version = _version_tuple(sdk_result.stdout.strip()) if sdk_result.ok else ()
    keep_id = _runtime_to_keep(runtimes, sdk_version)
    xcode_running = bool({"xcode", "simulator"} & running)

    for runtime in runtimes:
        size = runtime.size
        if runtime.platform != "iOS":
            candidates.append(
                Candidate(
                    id=f"sim-runtime-advice-{runtime.identifier.casefold()}",
                    title=f"Review {runtime.name} Simulator runtime",
                    category="Apple Developer",
                    recommendation=Recommendation.ADVICE,
                    action=ActionKind.ADVICE,
                    reason=(
                        "SafeSweep only correlates iOS runtimes with the installed "
                        "iphonesimulator SDK."
                    ),
                    impact=(
                        "Deleting the only watchOS, tvOS, visionOS, or unknown-family "
                        "runtime can break that simulator workflow."
                    ),
                    estimated_bytes=size,
                    advice="Review this runtime in Xcode Settings > Platforms.",
                )
            )
            continue
        if runtime.identifier == keep_id:
            candidates.append(
                Candidate(
                    id=f"sim-runtime-keep-{runtime.identifier.casefold()}",
                    title=f"Keep {runtime.name} Simulator runtime",
                    category="Apple Developer",
                    recommendation=Recommendation.KEEP,
                    action=ActionKind.ADVICE,
                    reason="This runtime best matches the currently installed Simulator SDK.",
                    impact="Deleting the last matching runtime prevents local simulator testing.",
                    estimated_bytes=size,
                    advice="SafeSweep protects this runtime from selection.",
                )
            )
            continue
        blocked = ""
        if not sdk_version:
            blocked = "Current iOS Simulator SDK could not be confirmed; deletion is protected"
        elif not runtime.deletable or runtime.state.casefold() != "ready":
            blocked = f"Runtime state is {runtime.state or 'unknown'} or it is not deletable"
        elif xcode_running:
            blocked = "Close Xcode and Simulator, then rescan"
        candidates.append(
            Candidate(
                id=f"sim-runtime-{runtime.identifier.casefold()}",
                title=f"Old Simulator runtime: {runtime.name}",
                category="Apple Developer",
                recommendation=Recommendation.REVIEW,
                action=ActionKind.MANAGER,
                reason=(
                    "The runtime does not match the current Simulator SDK and "
                    "can be downloaded again."
                ),
                impact=(
                    "Backward-compatibility testing for this OS stops until a large re-download."
                ),
                manager_action=ManagerAction(
                    kind=ManagerKind.SIMCTL_RUNTIME_DELETE,
                    executable=MACOS_XCRUN,
                    args=("simctl", "runtime", "delete", runtime.identifier),
                    identity=runtime.identifier,
                ),
                estimated_bytes=size,
                blocked_reason=blocked,
                advice=f"Last used: {runtime.last_used or 'unknown'}. Uses Apple's simctl manager.",
            )
        )

    dyld_root = (roots.program_data or Path("/Library")) / "Developer/CoreSimulator/Caches"
    dyld = dyld_root / "dyld"
    dyld_snapshot = snapshot_path(
        dyld,
        allowed_root=dyld_root,
        excluded_paths=config.excluded_paths,
    )
    if dyld_snapshot is not None and dyld_snapshot.bytes_used >= config.minimum_bytes:
        candidates.append(
            Candidate(
                id="simulator-dyld-cache",
                title="Simulator dyld shared cache",
                category="Apple Developer",
                recommendation=Recommendation.RECOMMENDED,
                action=ActionKind.MANAGER,
                reason="simctl can rebuild this shared runtime cache.",
                impact="The first simulator boot/build afterwards is substantially slower.",
                targets=(dyld_snapshot,),
                manager_action=ManagerAction(
                    kind=ManagerKind.SIMCTL_DYLD_CLEAN,
                    executable=MACOS_XCRUN,
                    args=("simctl", "runtime", "dyld_shared_cache", "remove", "--all"),
                ),
                blocked_reason="Close Xcode and Simulator, then rescan" if xcode_running else "",
                advice="This is irreversible and therefore never preselected.",
            )
        )

    devices_result = runner(
        (MACOS_XCRUN, "simctl", "list", "devices", "unavailable", "--json"),
        timeout=10,
        parse_locale=True,
    )
    if devices_result.ok:
        candidates.extend(
            _unavailable_device_candidates(roots, config, devices_result.stdout, xcode_running)
        )
    return candidates, warnings


def _unavailable_device_candidates(
    roots: PlatformRoots,
    config: ScanConfig,
    payload: str,
    xcode_running: bool,
) -> list[Candidate]:
    try:
        document = json.loads(payload)
    except json.JSONDecodeError:
        return []
    candidates: list[Candidate] = []
    devices = document.get("devices", {})
    if not isinstance(devices, dict):
        return []
    device_root = roots.home / "Library" / "Developer" / "CoreSimulator" / "Devices"
    for runtime_devices in devices.values():
        if not isinstance(runtime_devices, list):
            continue
        for device in runtime_devices:
            if not isinstance(device, dict):
                continue
            identifier = str(device.get("udid", "")).upper()
            if not _valid_uuid(identifier):
                continue
            path = device_root / identifier
            snapshot = snapshot_path(
                path,
                allowed_root=device_root,
                excluded_paths=config.excluded_paths,
            )
            size = snapshot.bytes_used if snapshot is not None else 0
            if snapshot is None or size < config.minimum_bytes:
                continue
            name = str(device.get("name", "Unavailable simulator"))
            candidates.append(
                Candidate(
                    id=f"sim-device-{identifier.casefold()}",
                    title=f"Unavailable Simulator device: {name}",
                    category="Apple Developer",
                    recommendation=Recommendation.REVIEW,
                    action=ActionKind.MANAGER,
                    reason="The device references a runtime that is no longer available.",
                    impact="Its simulator app state and test data are permanently removed.",
                    targets=(snapshot,) if snapshot else (),
                    manager_action=ManagerAction(
                        kind=ManagerKind.SIMCTL_DEVICE_DELETE,
                        executable=MACOS_XCRUN,
                        args=("simctl", "delete", identifier),
                        identity=identifier,
                    ),
                    estimated_bytes=size,
                    blocked_reason="Close Xcode and Simulator, then rescan"
                    if xcode_running
                    else "",
                    advice="Uses Apple's simctl manager; not recoverable from Trash.",
                )
            )
    return candidates


def _scan_code_sign_clones(
    roots: PlatformRoots,
    config: ScanConfig,
    runner: CommandRunner,
    warnings: list[str],
) -> list[Candidate]:
    root = roots.darwin_x
    if root is None or not root.is_dir():
        return []
    candidates: list[Candidate] = []
    for directory, child_dirs, _files in os.walk(root, topdown=True, followlinks=False):
        current = Path(directory)
        depth = len(current.relative_to(root).parts)
        child_dirs[:] = [name for name in child_dirs if not (current / name).is_symlink()]
        if depth >= 3:
            child_dirs[:] = []
        for name in tuple(child_dirs):
            if "code_sign_clone" not in name:
                continue
            path = current / name
            child_dirs.remove(name)
            snapshot = snapshot_path(
                path,
                allowed_root=root,
                excluded_paths=config.excluded_paths,
            )
            if snapshot is None or snapshot.bytes_used < config.minimum_bytes:
                continue
            try:
                owner_ok = path.stat(follow_symlinks=False).st_uid == os.getuid()
            except OSError:
                owner_ok = False
            lsof = runner((MACOS_LSOF, "+D", str(path)), timeout=6, parse_locale=True)
            if lsof.not_found:
                blocked = "lsof is unavailable, so inactivity cannot be proven"
            elif lsof.timed_out:
                blocked = "Open-file check timed out; clone remains protected"
            elif lsof.stderr.strip():
                blocked = "Open-file check returned diagnostics; clone remains protected"
            elif lsof.returncode == 0 and lsof.stdout.strip():
                blocked = "The clone is currently used by a running application"
            elif lsof.returncode not in {0, 1}:
                blocked = "Open-file check failed; clone remains protected"
            elif not owner_ok:
                blocked = "The clone is not owned by the current user"
            else:
                blocked = ""
            digest = hashlib.sha256(str(path).encode()).hexdigest()[:12]
            candidates.append(
                Candidate(
                    id=f"mac-code-sign-clone-{digest}",
                    title=(
                        f"Inactive app code-sign clone: {name.removesuffix('.code_sign_clone')}"
                    ),
                    category="Applications",
                    recommendation=Recommendation.RECOMMENDED,
                    action=ActionKind.TRASH,
                    reason=("Updater-created app clones duplicate a complete application bundle."),
                    impact=(
                        "Only the exact inactive clone is moved; browser/app "
                        "profiles are untouched."
                    ),
                    targets=(snapshot,),
                    blocked_reason=blocked,
                    verify_no_open_files=True,
                    advice="SafeSweep rechecks the path identity and open files before moving it.",
                )
            )
    return candidates


def _runtime_to_keep(runtimes: list[SimulatorRuntime], sdk: tuple[int, ...]) -> str:
    ready = [
        runtime
        for runtime in runtimes
        if runtime.platform == "iOS" and runtime.state.casefold() == "ready"
    ]
    if not ready:
        return ""
    matching = [runtime for runtime in ready if sdk and runtime.version == sdk]
    selected = max(matching or ready, key=lambda runtime: runtime.version)
    return selected.identifier


def _version_tuple(value: str) -> tuple[int, ...]:
    return (
        tuple(int(part) for part in value.split("."))
        if re.fullmatch(r"\d+(?:\.\d+)*", value)
        else ()
    )


def _valid_uuid(value: str) -> bool:
    return bool(re.fullmatch(r"[A-F0-9]{8}(?:-[A-F0-9]{4}){3}-[A-F0-9]{12}", value))
