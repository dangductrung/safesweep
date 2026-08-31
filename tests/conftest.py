from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from safesweep.commands import CommandResult
from safesweep.models import PlatformKind
from safesweep.platforms import PlatformRoots


@pytest.fixture
def roots_factory(tmp_path: Path) -> Callable[[PlatformKind], PlatformRoots]:
    def make(kind: PlatformKind) -> PlatformRoots:
        volume = tmp_path / ("mac-volume" if kind is PlatformKind.MACOS else "windows-drive")
        home = volume / "Users" / "tester"
        local_data = (
            home / "Library" / "Application Support"
            if kind is PlatformKind.MACOS
            else home / "AppData" / "Local"
        )
        roaming_data = local_data if kind is PlatformKind.MACOS else home / "AppData" / "Roaming"
        cache = home / "Library" / "Caches" if kind is PlatformKind.MACOS else local_data
        temp = volume / "private" / "var" / "folders" / "test" / "T"
        program_data = volume / ("Library" if kind is PlatformKind.MACOS else "ProgramData")
        system_root = volume / ("System" if kind is PlatformKind.MACOS else "Windows")
        android_sdk = (
            home / "Library" / "Android" / "sdk"
            if kind is PlatformKind.MACOS
            else local_data / "Android" / "Sdk"
        )
        darwin_x = temp.parent / "X" if kind is PlatformKind.MACOS else None
        for path in (
            home,
            local_data,
            roaming_data,
            cache,
            temp,
            program_data,
            system_root,
            android_sdk,
        ):
            path.mkdir(parents=True, exist_ok=True)
        if darwin_x is not None:
            darwin_x.mkdir(parents=True, exist_ok=True)
        return PlatformRoots(
            kind=kind,
            home=home,
            cache=cache,
            local_data=local_data,
            roaming_data=roaming_data,
            temp=temp,
            volume_root=volume,
            system_root=system_root,
            program_data=program_data,
            android_sdk=android_sdk,
            darwin_x=darwin_x,
            cloud_roots=(home / "OneDrive", home / "Library" / "CloudStorage"),
            machine="x86_64",
        )

    return make


@pytest.fixture
def unavailable_runner() -> Callable[..., CommandResult]:
    def run(
        args: Sequence[str],
        *,
        timeout: float = 10.0,
        parse_locale: bool = False,
    ) -> CommandResult:
        del timeout, parse_locale
        argv = tuple(str(arg) for arg in args)
        return CommandResult(argv, 127, "", "not installed", not_found=True)

    return run


def write_sized(path: Path, size: int = 4096) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(os.urandom(size))
    return path
