from __future__ import annotations

import os
import platform as std_platform
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from safesweep.commands import CommandRunner, run_command
from safesweep.models import PlatformKind


class UnsupportedPlatformError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PlatformRoots:
    kind: PlatformKind
    home: Path
    cache: Path
    local_data: Path
    roaming_data: Path
    temp: Path
    volume_root: Path
    system_root: Path | None
    program_data: Path | None
    android_sdk: Path | None
    darwin_x: Path | None = None
    cloud_roots: tuple[Path, ...] = ()
    machine: str = ""

    def variables(self) -> dict[str, Path]:
        values = {
            "home": self.home,
            "cache": self.cache,
            "local_data": self.local_data,
            "roaming_data": self.roaming_data,
            "temp": self.temp,
        }
        optional = {
            "system_root": self.system_root,
            "program_data": self.program_data,
            "android_sdk": self.android_sdk,
            "darwin_x": self.darwin_x,
        }
        values.update({name: path for name, path in optional.items() if path is not None})
        return values


def detect_platform() -> PlatformKind:
    system = std_platform.system()
    if system == "Darwin":
        return PlatformKind.MACOS
    if system == "Windows":
        return PlatformKind.WINDOWS
    raise UnsupportedPlatformError("SafeSweep supports macOS and Windows only")


def discover_roots(
    kind: PlatformKind | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    runner: CommandRunner = run_command,
) -> PlatformRoots:
    selected = kind or detect_platform()
    env = dict(os.environ if environ is None else environ)
    home = _absolute(Path(env.get("USERPROFILE") or env.get("HOME") or Path.home()))
    if selected is PlatformKind.MACOS:
        return _macos_roots(home, env, runner)
    return _windows_roots(home, env)


def _macos_roots(
    home: Path,
    env: Mapping[str, str],
    runner: CommandRunner,
) -> PlatformRoots:
    temp_raw = env.get("TMPDIR", "").strip()
    if temp_raw:
        temp = Path(temp_raw)
    else:
        result = runner(("getconf", "DARWIN_USER_TEMP_DIR"), timeout=3, parse_locale=True)
        discovered = result.stdout.strip() if result.ok else ""
        temp = Path(discovered) if discovered else Path(tempfile.gettempdir())
    temp = _absolute(temp)
    darwin_x = temp.parent / "X" if temp.name == "T" else None
    android_sdk_raw = env.get("ANDROID_SDK_ROOT") or env.get("ANDROID_HOME")
    android_sdk = (
        _absolute(Path(android_sdk_raw))
        if android_sdk_raw
        else home / "Library" / "Android" / "sdk"
    )
    cloud_candidates = (
        home / "Library" / "Mobile Documents",
        home / "Library" / "CloudStorage",
        home / "Dropbox",
        home / "Google Drive",
    )
    return PlatformRoots(
        kind=PlatformKind.MACOS,
        home=home,
        cache=home / "Library" / "Caches",
        local_data=home / "Library" / "Application Support",
        roaming_data=home / "Library" / "Application Support",
        temp=temp,
        volume_root=Path("/"),
        system_root=Path("/System"),
        program_data=Path("/Library"),
        android_sdk=android_sdk,
        darwin_x=darwin_x,
        cloud_roots=tuple(cloud_candidates),
        machine=std_platform.machine().lower(),
    )


def _windows_roots(home: Path, env: Mapping[str, str]) -> PlatformRoots:
    local_data = _from_env_or(env, "LOCALAPPDATA", home / "AppData" / "Local")
    roaming_data = _from_env_or(env, "APPDATA", home / "AppData" / "Roaming")
    temp = _from_env_or(env, "TEMP", local_data / "Temp")
    system_root = _from_env_or(env, "SystemRoot", Path("C:/Windows"))
    program_data = _from_env_or(env, "ProgramData", Path("C:/ProgramData"))
    android_sdk_raw = env.get("ANDROID_SDK_ROOT") or env.get("ANDROID_HOME")
    android_sdk = (
        _absolute(Path(android_sdk_raw)) if android_sdk_raw else local_data / "Android" / "Sdk"
    )
    cloud_values = {
        value
        for key in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")
        if (value := env.get(key))
    }
    cloud_values.update(
        str(path) for path in (home / "OneDrive", home / "Dropbox", home / "Google Drive")
    )
    return PlatformRoots(
        kind=PlatformKind.WINDOWS,
        home=home,
        cache=local_data,
        local_data=local_data,
        roaming_data=roaming_data,
        temp=temp,
        volume_root=Path(system_root.anchor or system_root.parent),
        system_root=system_root,
        program_data=program_data,
        android_sdk=android_sdk,
        cloud_roots=tuple(_absolute(Path(value)) for value in sorted(cloud_values)),
        machine=std_platform.machine().lower(),
    )


def _from_env_or(env: Mapping[str, str], name: str, fallback: Path) -> Path:
    value = env.get(name)
    return _absolute(Path(value)) if value else _absolute(fallback)


def _absolute(path: Path) -> Path:
    return path.expanduser().absolute()
