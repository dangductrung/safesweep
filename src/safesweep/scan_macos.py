from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

from safesweep.commands import (
    MACOS_LSOF,
    MACOS_SFLTOOL,
    MACOS_XCRUN,
    CommandRunner,
    run_command,
)
from safesweep.config import ScanConfig
from safesweep.filesystem import snapshot_path
from safesweep.formatting import parse_human_bytes
from safesweep.models import (
    ActionKind,
    Candidate,
    LaunchAgentAction,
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


@dataclass(frozen=True, slots=True)
class LaunchPlist:
    label: str
    executable_path: Path


@dataclass(frozen=True, slots=True)
class BackgroundRegistration:
    user_id: int
    name: str
    kind: str
    disposition: str
    identifier: str
    url: str
    executable_path: str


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
    background_candidates, background_warnings = scan_macos_background_items(
        roots, config, runner=runner
    )
    candidates.extend(background_candidates)
    warnings.extend(background_warnings)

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


def scan_macos_background_items(
    roots: PlatformRoots,
    config: ScanConfig,
    *,
    runner: CommandRunner = run_command,
) -> tuple[list[Candidate], list[str]]:
    """Find broken launch plists and enabled registrations without mutating macOS state."""

    candidates: list[Candidate] = []
    warnings: list[str] = []
    user_id = _current_user_id()
    observed_plists: set[str] = set()
    launch_roots: list[tuple[Path, str]] = [(roots.home / "Library" / "LaunchAgents", "user")]
    if roots.program_data is not None:
        launch_roots.extend(
            [
                (roots.program_data / "LaunchAgents", "system agent"),
                (roots.program_data / "LaunchDaemons", "system daemon"),
            ]
        )

    for launch_root, scope in launch_roots:
        if not launch_root.is_dir():
            continue
        try:
            plists = sorted(launch_root.glob("*.plist"), key=lambda path: path.name.casefold())
        except OSError as error:
            warnings.append(f"Cannot inventory {launch_root}: {error}")
            continue
        for plist_path in plists:
            observed_plists.add(os.path.normcase(os.path.abspath(plist_path)))
            try:
                item = read_launch_plist(plist_path)
            except (OSError, plistlib.InvalidFileException, ValueError) as error:
                warnings.append(f"Cannot parse launch item {plist_path}: {error}")
                continue
            if item is None or os.path.lexists(item.executable_path):
                continue
            snapshot = snapshot_path(
                plist_path,
                allowed_root=launch_root,
                excluded_paths=config.excluded_paths,
            )
            if snapshot is None:
                warnings.append(f"Could not safely measure launch item: {plist_path}")
                continue

            app_bundle = _direct_application_bundle(item.executable_path, roots)
            relocated = _find_relocated_app(app_bundle.name, roots) if app_bundle else None
            confirmed_user_orphan = (
                scope == "user"
                and user_id > 0
                and app_bundle is not None
                and not os.path.lexists(app_bundle)
                and relocated is None
            )
            digest = hashlib.sha256(
                f"{scope}:{plist_path}".encode("utf-8", errors="surrogateescape")
            ).hexdigest()[:12]
            if confirmed_user_orphan:
                action = LaunchAgentAction(
                    label=item.label,
                    plist_path=plist_path.absolute(),
                    executable_path=item.executable_path,
                    user_id=user_id,
                )
                candidates.append(
                    Candidate(
                        id=f"mac-orphan-launch-agent-{digest}",
                        title=f"Orphaned user launch agent: {item.label}",
                        category="Background Items",
                        recommendation=Recommendation.REVIEW,
                        action=ActionKind.TRASH,
                        reason=(
                            f"The registered executable is missing and its top-level app "
                            f"bundle is absent: {item.executable_path}"
                        ),
                        impact=(
                            "The removed app will no longer start this service at login. "
                            "Reinstalling the app may recreate the launch agent."
                        ),
                        targets=(snapshot,),
                        launch_agent_action=action,
                        blocked_reason=validate_user_launch_agent_action(action, roots),
                        advice=(
                            "SafeSweep revalidates the plist, unloads this exact user service "
                            "with launchctl, then moves only the plist to Trash."
                        ),
                    )
                )
                continue

            if scope == "user":
                impact = (
                    "This may be a broken custom service or a shared updater. "
                    "Automatic removal could disable an application that is still installed."
                )
                advice = (
                    "Confirm which application owns this label. SafeSweep keeps ambiguous "
                    "user launch items advice-only."
                )
            else:
                impact = (
                    "System-wide launch items can affect every user and may rely on privileged "
                    "helpers or an application-specific uninstaller."
                )
                advice = (
                    "Use the owning application's uninstaller or reinstall it before removal. "
                    "SafeSweep never elevates or changes system launch directories."
                )
            if relocated is not None:
                advice = f"an app with the same name exists at {relocated}; it may have moved"
            candidates.append(
                Candidate(
                    id=f"mac-broken-launch-item-{digest}",
                    title=f"Broken {scope} launch item: {item.label}",
                    category="Background Items",
                    recommendation=Recommendation.ADVICE,
                    action=ActionKind.ADVICE,
                    reason=(
                        f"The launch plist points to a missing executable: {item.executable_path}"
                        + (f"; {advice}" if relocated is not None else "")
                    ),
                    impact=impact,
                    targets=(snapshot,),
                    advice=advice,
                )
            )

    inventory = runner((MACOS_SFLTOOL, "dumpbtm"), timeout=15, parse_locale=True)
    if inventory.ok:
        candidates.extend(
            _missing_background_registrations(
                parse_background_registrations(inventory.stdout),
                user_id=user_id,
                observed_plists=observed_plists,
            )
        )
    elif not inventory.not_found:
        warnings.append("macOS background-item registration inventory failed or timed out")
    return candidates, warnings


def parse_background_registrations(text: str) -> list[BackgroundRegistration]:
    records: list[BackgroundRegistration] = []
    user_id: int | None = None
    fields: dict[str, str] | None = None

    def flush() -> None:
        nonlocal fields
        if user_id is None or fields is None:
            return
        kind = fields.get("Type", "").partition(" (")[0].strip().casefold()
        records.append(
            BackgroundRegistration(
                user_id=user_id,
                name=_nonnull(fields.get("Name", "")),
                kind=kind,
                disposition=fields.get("Disposition", ""),
                identifier=_nonnull(fields.get("Identifier", "")),
                url=_nonnull(fields.get("URL", "")),
                executable_path=_nonnull(fields.get("Executable Path", "")),
            )
        )
        fields = None

    section_pattern = re.compile(r"^ Records for UID (?P<uid>-?\d+)\s*:")
    item_pattern = re.compile(r"^ #\d+:\s*$")
    kept_fields = {
        "Name",
        "Type",
        "Disposition",
        "Identifier",
        "URL",
        "Executable Path",
    }
    for raw_line in text.splitlines():
        if section := section_pattern.match(raw_line):
            flush()
            user_id = int(section.group("uid"))
            continue
        if item_pattern.match(raw_line):
            flush()
            fields = {}
            continue
        if fields is None:
            continue
        key, separator, value = raw_line.strip().partition(":")
        if separator and key in kept_fields:
            fields[key] = value.strip()
    flush()
    return records


def read_launch_plist(path: Path) -> LaunchPlist | None:
    with path.open("rb") as handle:
        payload = plistlib.load(handle)
    if not isinstance(payload, dict):
        return None
    label = payload.get("Label")
    program = payload.get("Program")
    if not isinstance(program, str) or not program:
        arguments = payload.get("ProgramArguments")
        program = (
            arguments[0]
            if isinstance(arguments, list) and arguments and isinstance(arguments[0], str)
            else ""
        )
    if (
        not isinstance(label, str)
        or not label
        or "\x00" in label
        or not program
        or "\x00" in program
    ):
        return None
    executable = Path(program)
    if not executable.is_absolute() or ".." in executable.parts:
        return None
    return LaunchPlist(label=label, executable_path=executable)


def validate_user_launch_agent_action(
    action: LaunchAgentAction,
    roots: PlatformRoots,
) -> str:
    user_id = _current_user_id()
    launch_root = (roots.home / "Library" / "LaunchAgents").absolute()
    plist_path = action.plist_path.absolute()
    if user_id <= 0 or action.user_id != user_id:
        return "launch-agent cleanup is allowed only for the current non-root user"
    if plist_path.parent != launch_root or plist_path.suffix.casefold() != ".plist":
        return "launch-agent plist escaped the current user's LaunchAgents directory"
    try:
        item_stat = plist_path.stat(follow_symlinks=False)
    except OSError as error:
        return f"cannot inspect launch-agent plist: {error}"
    if item_stat.st_uid != user_id:
        return "launch-agent plist is not owned by the current user"
    try:
        current = read_launch_plist(plist_path)
    except (OSError, plistlib.InvalidFileException, ValueError) as error:
        return f"cannot reparse launch-agent plist: {error}"
    if current is None:
        return "launch-agent plist no longer has one absolute executable"
    if current.label != action.label or current.executable_path != action.executable_path:
        return "launch-agent label or executable changed after the scan; rescan required"
    if os.path.lexists(action.executable_path):
        return "launch executable now exists; rescan required"
    app_bundle = _direct_application_bundle(action.executable_path, roots)
    if app_bundle is None:
        return "missing top-level application ownership is not proven"
    if os.path.lexists(app_bundle):
        return "parent application now exists; rescan required"
    relocated = _find_relocated_app(app_bundle.name, roots)
    if relocated is not None:
        return f"an app with the same name exists at {relocated}; it may have moved"
    return ""


def _missing_background_registrations(
    registrations: list[BackgroundRegistration],
    *,
    user_id: int,
    observed_plists: set[str],
) -> list[Candidate]:
    candidates: list[Candidate] = []
    seen_paths: set[str] = set()
    for registration in registrations:
        if (
            registration.user_id != user_id
            or registration.kind not in {"app", "login item"}
            or "enabled" not in registration.disposition.casefold()
        ):
            continue
        path = _absolute_file_url(registration.url)
        if path is None:
            continue
        normalized = os.path.normcase(os.path.abspath(path))
        if normalized in observed_plists or normalized in seen_paths or os.path.lexists(path):
            continue
        seen_paths.add(normalized)
        digest = hashlib.sha256(
            f"{registration.identifier}:{path}".encode("utf-8", errors="surrogateescape")
        ).hexdigest()[:12]
        name = registration.name or registration.identifier or path.name
        candidates.append(
            Candidate(
                id=f"mac-stale-background-registration-{digest}",
                title=f"Stale background registration: {name}",
                category="Background Items",
                recommendation=Recommendation.ADVICE,
                action=ActionKind.ADVICE,
                reason=(
                    "macOS still has an enabled background/login registration, "
                    f"but its absolute item path is missing: {path}"
                ),
                impact=(
                    "The stale record can remain visible in Login Items, but resetting the "
                    "entire background database would also affect valid applications."
                ),
                advice=(
                    "Review System Settings > General > Login Items. SafeSweep does not call "
                    "the destructive private background-database reset command."
                ),
            )
        )
    return candidates


def _find_relocated_app(name: str, roots: PlatformRoots) -> Path | None:
    for root in (roots.volume_root / "Applications", roots.home / "Applications"):
        if not root.is_dir() or root.is_symlink():
            continue
        for directory, dirs, _ in os.walk(root, followlinks=False):
            current = Path(directory)
            depth = len(current.relative_to(root).parts)
            dirs[:] = [entry for entry in dirs if not (current / entry).is_symlink()]
            for entry in dirs:
                if depth < 2 and entry == name:
                    return current / entry
            if depth >= 2:
                dirs[:] = []
    return None


def _direct_application_bundle(executable: Path, roots: PlatformRoots) -> Path | None:
    for application_root in (
        roots.volume_root / "Applications",
        roots.home / "Applications",
    ):
        try:
            relative = executable.relative_to(application_root)
        except ValueError:
            continue
        if relative.parts and relative.parts[0].casefold().endswith(".app"):
            return application_root / relative.parts[0]
    return None


def _absolute_file_url(value: str) -> Path | None:
    parsed = urlparse(value)
    if parsed.scheme.casefold() != "file" or parsed.netloc not in {"", "localhost"}:
        return None
    path = Path(unquote(parsed.path))
    return path if path.is_absolute() else None


def _nonnull(value: str) -> str:
    return "" if value == "(null)" else value


def _current_user_id() -> int:
    getuid = getattr(os, "getuid", None)
    return int(getuid()) if getuid is not None else -1
