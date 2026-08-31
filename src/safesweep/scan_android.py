from __future__ import annotations

import configparser
import hashlib
import os
import re
from pathlib import Path

from safesweep.commands import CommandRunner, run_command
from safesweep.config import ScanConfig
from safesweep.filesystem import path_is_link_or_reparse, snapshot_path
from safesweep.models import (
    ActionKind,
    Candidate,
    ManagerAction,
    ManagerKind,
    PlatformKind,
    Recommendation,
)
from safesweep.platforms import PlatformRoots


def scan_android(
    roots: PlatformRoots,
    config: ScanConfig,
    *,
    runner: CommandRunner = run_command,
    running_processes: set[str] | None = None,
) -> tuple[list[Candidate], list[str]]:
    del runner
    candidates: list[Candidate] = []
    warnings: list[str] = []
    avd_root = roots.home / ".android" / "avd"
    sdk = roots.android_sdk
    sdk_excluded = sdk is not None and _excluded(sdk, config.excluded_paths)
    manager = None if sdk_excluded else _find_avdmanager(roots)
    if avd_root.is_dir() and not _excluded(avd_root, config.excluded_paths):
        for ini_path in sorted(avd_root.glob("*.ini")):
            if _excluded(ini_path, config.excluded_paths):
                continue
            candidate = _scan_avd(
                roots,
                config,
                avd_root,
                ini_path,
                manager,
                running_processes or set(),
                warnings,
            )
            if candidate is not None:
                candidates.append(candidate)

    if sdk is None or sdk_excluded:
        return candidates, warnings
    ndk_root = sdk / "ndk"
    pinned = _find_pinned_ndk_versions(
        config.project_roots if config.projects else (),
        config.excluded_paths,
    )
    if ndk_root.is_dir():
        for version_dir in sorted(path for path in ndk_root.iterdir() if path.is_dir()):
            snapshot = snapshot_path(
                version_dir,
                allowed_root=ndk_root,
                excluded_paths=config.excluded_paths,
            )
            if snapshot is None or snapshot.bytes_used < config.minimum_bytes:
                continue
            version = version_dir.name
            is_pinned = version in pinned
            candidates.append(
                Candidate(
                    id=f"android-ndk-{_slug(version)}",
                    title=f"Android NDK {version}",
                    category="Android Developer",
                    recommendation=(Recommendation.KEEP if is_pinned else Recommendation.ADVICE),
                    action=ActionKind.ADVICE,
                    reason=(
                        "A scanned project pins this NDK version."
                        if is_pinned
                        else "NDKs are versioned build toolchains, not ordinary caches."
                    ),
                    impact="Removing a required NDK breaks native Android and Flutter builds.",
                    targets=(snapshot,),
                    advice=(
                        "Keep: found ndkVersion in a configured project root."
                        if is_pinned
                        else (
                            "Audit project ndkVersion values, then use "
                            f"sdkmanager --uninstall 'ndk;{version}'."
                        )
                    ),
                )
            )
    system_images = sdk / "system-images"
    snapshot = snapshot_path(
        system_images,
        allowed_root=sdk,
        excluded_paths=config.excluded_paths,
    )
    if snapshot is not None and snapshot.bytes_used >= config.minimum_bytes:
        candidates.append(
            Candidate(
                id="android-system-images",
                title="Android Emulator system images",
                category="Android Developer",
                recommendation=Recommendation.ADVICE,
                action=ActionKind.ADVICE,
                reason="System images may back AVDs and are managed by the Android SDK Manager.",
                impact="Removing an image makes matching virtual devices unusable.",
                targets=(snapshot,),
                advice="Review AVD mappings first, then uninstall exact packages with sdkmanager.",
            )
        )
    return candidates, warnings


def _scan_avd(
    roots: PlatformRoots,
    config: ScanConfig,
    avd_root: Path,
    ini_path: Path,
    manager: Path | None,
    running: set[str],
    warnings: list[str],
) -> Candidate | None:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        content = "[avd]\n" + ini_path.read_text(encoding="utf-8", errors="replace")
        parser.read_string(content)
    except (OSError, configparser.Error) as error:
        warnings.append(f"Cannot parse Android AVD {ini_path}: {error}")
        return None
    raw_path = parser.get("avd", "path", fallback="")
    relative = parser.get("avd", "path.rel", fallback="")
    if raw_path:
        avd_path = Path(raw_path).expanduser()
    elif relative:
        avd_path = roots.home / relative
    else:
        avd_path = avd_root / f"{ini_path.stem}.avd"
    avd_path = avd_path.absolute()
    try:
        avd_path.resolve(strict=True).relative_to(avd_root.resolve(strict=True))
    except (OSError, ValueError):
        warnings.append(
            f"AVD path is unavailable or escapes ~/.android/avd and was protected: {avd_path}"
        )
        return None
    snapshot = snapshot_path(
        avd_path,
        allowed_root=avd_root,
        excluded_paths=config.excluded_paths,
    )
    if snapshot is None or snapshot.bytes_used < config.minimum_bytes:
        return None
    name = ini_path.stem
    blocked = ""
    normalized_running = {value.casefold().removesuffix(".exe") for value in running}
    if {"emulator", "qemu-system-aarch64", "qemu-system-x86_64"} & normalized_running:
        blocked = "Shut down Android emulators, then rescan"
    if manager is None:
        return Candidate(
            id=_avd_identifier(name),
            title=f"Android virtual device: {name}",
            category="Android Developer",
            recommendation=Recommendation.ADVICE,
            action=ActionKind.ADVICE,
            reason="AVDs contain emulator user data and are managed by avdmanager.",
            impact="Deletion permanently removes installed apps, snapshots, and test state.",
            targets=(snapshot,),
            advice="Install Android command-line tools, then delete the exact AVD with avdmanager.",
        )
    if roots.kind is PlatformKind.WINDOWS:
        return Candidate(
            id=_avd_identifier(name),
            title=f"Android virtual device: {name}",
            category="Android Developer",
            recommendation=Recommendation.ADVICE,
            action=ActionKind.ADVICE,
            reason="AVDs contain emulator user data and are managed by avdmanager.",
            impact="Deletion permanently removes installed apps, snapshots, and test state.",
            targets=(snapshot,),
            advice=(
                "Use Android Studio Device Manager or avdmanager for the exact "
                f"AVD named {name!r} after shutting down the emulator."
            ),
        )
    return Candidate(
        id=_avd_identifier(name),
        title=f"Android virtual device: {name}",
        category="Android Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.MANAGER,
        reason="This AVD is a selectable test environment managed by avdmanager.",
        impact="Deletion permanently removes installed apps, snapshots, and emulator state.",
        targets=(snapshot,),
        manager_action=ManagerAction(
            kind=ManagerKind.AVD_DELETE,
            executable=str(manager),
            args=("delete", "avd", "-n", name),
            identity=name,
        ),
        blocked_reason=blocked,
        advice="Official avdmanager action; irreversible and never preselected.",
    )


def _find_avdmanager(roots: PlatformRoots) -> Path | None:
    sdk = roots.android_sdk
    if sdk is None:
        return None
    suffix = ".bat" if roots.kind is PlatformKind.WINDOWS else ""
    candidates = [sdk / "cmdline-tools" / "latest" / "bin" / f"avdmanager{suffix}"]
    cmdline = sdk / "cmdline-tools"
    if cmdline.is_dir():
        candidates.extend(sorted(cmdline.glob(f"*/bin/avdmanager{suffix}"), reverse=True))
    return next((path for path in candidates if path.is_file()), None)


def _find_pinned_ndk_versions(
    roots: tuple[Path, ...],
    excluded_paths: tuple[Path, ...],
) -> set[str]:
    versions: set[str] = set()
    pattern = re.compile(r"\bndkVersion\s*[=: ]\s*[\"']([0-9.]+)[\"']")
    filenames = {"build.gradle", "build.gradle.kts", "gradle.properties", "local.properties"}
    pruned_names = {".git", "node_modules", "build", ".gradle"}
    for root in roots:
        if not root.is_dir() or _excluded(root, excluded_paths):
            continue
        for directory, child_dirs, files in os.walk(root, topdown=True, followlinks=False):
            current = Path(directory)
            child_dirs[:] = [
                name
                for name in child_dirs
                if name not in pruned_names
                and not path_is_link_or_reparse(current / name)
                and not _excluded(current / name, excluded_paths)
            ]
            for name in filenames & set(files):
                path = current / name
                if _excluded(path, excluded_paths):
                    continue
                try:
                    if path.stat().st_size > 2_000_000:
                        continue
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                versions.update(pattern.findall(text))
    return versions


def _excluded(path: Path, excluded_paths: tuple[Path, ...]) -> bool:
    absolute = path.absolute()
    for excluded in excluded_paths:
        try:
            absolute.relative_to(excluded.absolute())
        except ValueError:
            continue
        return True
    return False


def _avd_identifier(name: str) -> str:
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
    return f"android-avd-{_slug(name)}-{digest}"


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9_.-]+", "-", value.casefold()).strip("-")
    return slug or "unknown"
