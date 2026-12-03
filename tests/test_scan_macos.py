from __future__ import annotations

import os
import plistlib
from collections.abc import Sequence
from pathlib import Path

import pytest
from conftest import write_sized

from safesweep.commands import MACOS_SFLTOOL, MACOS_XCRUN, CommandResult
from safesweep.config import ScanConfig
from safesweep.models import ActionKind, ManagerKind, PlatformKind, Recommendation
from safesweep.scan_macos import (
    parse_background_registrations,
    parse_simctl_runtimes,
    parse_swap_used,
    scan_macos_background_items,
    scan_macos_special,
    validate_user_launch_agent_action,
)

_CURRENT_ID = "11111111-1111-4111-8111-111111111111"
_OLD_ID = "22222222-2222-4222-8222-222222222222"
_WATCH_ID = "33333333-3333-4333-8333-333333333333"

RUNTIME_INVENTORY = f"""== Disk Images ==
-- iOS --
iOS 18.2 (22C000) - {_CURRENT_ID}
    State: Ready
    Deletable: YES
    Last Used At: 2025-01-15 12:00:00 +0000
    Image Path: /System/Library/AssetsV2/current.dmg
    Size: 5.0G
iOS 17.5 (21F000) - {_OLD_ID}
    State: Ready
    Deletable: YES
    Last Used At: 2025-01-10 12:00:00 +0000
    Image Path: /System/Library/AssetsV2/old.dmg
    Size: 4.0G
watchOS 11.0 (22R000) - {_WATCH_ID}
    State: Ready
    Deletable: YES
    Last Used At: 2025-01-05 12:00:00 +0000
    Image Path: /System/Library/AssetsV2/watch.dmg
    Size: 3.0G
Total Disk Images: 3 (12.0G)
"""


def test_parse_simulator_runtime_and_swap_formats() -> None:
    runtimes = parse_simctl_runtimes(RUNTIME_INVENTORY)
    assert [runtime.version for runtime in runtimes] == [(18, 2), (17, 5), (11, 0)]
    assert [runtime.platform for runtime in runtimes] == ["iOS", "iOS", "watchOS"]
    assert runtimes[1].deletable
    assert runtimes[1].size == 4_000_000_000
    assert (
        parse_swap_used("vm.swapusage: total = 4096.00M used = 1536.50M free = 0.00M")
        == 1_536_500_000
    )


def test_current_runtime_is_kept_and_old_runtime_uses_simctl(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    assert roots.program_data is not None
    write_sized(
        roots.program_data / "Developer" / "CoreSimulator" / "Caches" / "dyld" / "cache.bin"
    )

    def runner(
        args: Sequence[str],
        *,
        timeout: float = 10,
        parse_locale: bool = False,
    ) -> CommandResult:
        del timeout, parse_locale
        argv = tuple(args)
        if argv == (MACOS_XCRUN, "simctl", "runtime", "list", "-v"):
            return CommandResult(argv, 0, RUNTIME_INVENTORY, "")
        if argv == (MACOS_XCRUN, "--sdk", "iphonesimulator", "--show-sdk-version"):
            return CommandResult(argv, 0, "18.2\n", "")
        if argv == (MACOS_XCRUN, "simctl", "list", "devices", "unavailable", "--json"):
            return CommandResult(argv, 0, '{"devices": {}}', "")
        return CommandResult(argv, 127, "", "missing", not_found=True)

    candidates, warnings = scan_macos_special(
        roots,
        ScanConfig(minimum_bytes=1),
        runner=runner,
        running_processes=set(),
    )
    assert not warnings
    keep = next(
        candidate for candidate in candidates if candidate.id.startswith("sim-runtime-keep")
    )
    old = next(candidate for candidate in candidates if candidate.title.endswith("iOS 17.5"))
    dyld = next(candidate for candidate in candidates if candidate.id == "simulator-dyld-cache")
    watch = next(candidate for candidate in candidates if "watchOS 11.0" in candidate.title)
    assert keep.recommendation is Recommendation.KEEP
    assert keep.action is ActionKind.ADVICE
    assert old.action is ActionKind.MANAGER
    assert old.manager_action is not None
    assert old.manager_action.kind is ManagerKind.SIMCTL_RUNTIME_DELETE
    assert watch.recommendation is Recommendation.ADVICE
    assert watch.action is ActionKind.ADVICE
    assert not watch.cleanable
    assert old.manager_action.args[-1] == _OLD_ID
    assert dyld.action is ActionKind.MANAGER


def test_confirmed_orphan_user_launch_agent_is_review_cleanup(roots_factory) -> None:
    if os.getuid() == 0:
        pytest.skip("launch-agent cleanup is intentionally disabled for root")
    roots = roots_factory(PlatformKind.MACOS)
    plist_path = roots.home / "Library" / "LaunchAgents" / "com.example.removed.plist"
    executable = (
        roots.volume_root
        / "Applications"
        / "Removed Tool.app"
        / "Contents"
        / "MacOS"
        / "Removed Tool"
    )
    _write_launch_plist(plist_path, "com.example.removed", executable)

    candidates, warnings = scan_macos_background_items(
        roots,
        ScanConfig(minimum_bytes=10**9),
        runner=_background_runner(""),
    )

    assert not warnings
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.recommendation is Recommendation.REVIEW
    assert candidate.action is ActionKind.TRASH
    assert candidate.cleanable
    assert not candidate.selected
    assert candidate.targets[0].path == plist_path.absolute()
    assert candidate.launch_agent_action is not None
    assert candidate.launch_agent_action.label == "com.example.removed"
    assert candidate.launch_agent_action.command == (
        "/bin/launchctl",
        "bootout",
        f"gui/{os.getuid()}",
        str(plist_path.absolute()),
    )


def test_relocated_app_blocks_orphan_at_scan_and_revalidation(roots_factory) -> None:
    if os.getuid() == 0:
        pytest.skip("launch-agent cleanup is intentionally disabled for root")
    roots = roots_factory(PlatformKind.MACOS)
    plist = roots.home / "Library" / "LaunchAgents" / "example.plist"
    executable = roots.volume_root / "Applications" / "Foo.app" / "Contents" / "MacOS" / "Foo"
    _write_launch_plist(plist, "example", executable)
    candidates, _ = scan_macos_background_items(roots, ScanConfig(), runner=_background_runner(""))
    action = candidates[0].launch_agent_action
    assert action is not None
    relocated = roots.home / "Applications" / "Utilities" / "Foo.app"
    relocated.mkdir(parents=True)
    assert str(relocated) in validate_user_launch_agent_action(action, roots)
    candidates, _ = scan_macos_background_items(roots, ScanConfig(), runner=_background_runner(""))
    assert candidates[0].action is ActionKind.ADVICE
    assert str(relocated) in candidates[0].reason


def test_ambiguous_user_and_system_launch_items_remain_advice(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    user_plist = roots.home / "Library" / "LaunchAgents" / "dev.example.worker.plist"
    system_plist = roots.program_data / "LaunchDaemons" / "com.example.removed.plist"
    _write_launch_plist(
        user_plist,
        "dev.example.worker",
        roots.home / ".example" / "venv" / "bin" / "python",
    )
    _write_launch_plist(
        system_plist,
        "com.example.removed",
        roots.volume_root / "Applications" / "Removed Tool.app" / "Contents" / "MacOS" / "helper",
    )

    candidates, warnings = scan_macos_background_items(
        roots,
        ScanConfig(minimum_bytes=10**9),
        runner=_background_runner(""),
    )

    assert not warnings
    assert {candidate.title for candidate in candidates} == {
        "Broken user launch item: dev.example.worker",
        "Broken system daemon launch item: com.example.removed",
    }
    assert all(candidate.recommendation is Recommendation.ADVICE for candidate in candidates)
    assert all(candidate.action is ActionKind.ADVICE for candidate in candidates)
    assert all(candidate.launch_agent_action is None for candidate in candidates)


def test_enabled_missing_btm_app_is_advice_without_database_reset(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    missing_app = roots.volume_root / "Applications" / "Removed Login App.app"
    payload = f"""
========================
 Records for UID {os.getuid()} : 00000000-0000-0000-0000-000000000000
========================
 Items:

 #1:
                 Name: Removed Login App
                 Type: app (0x2)
          Disposition: [enabled, allowed, notified] (0xb)
           Identifier: 2.com.example.removed
                  URL: {missing_app.as_uri()}

 #2:
                 Name: Disabled Missing App
                 Type: app (0x2)
          Disposition: [disabled, allowed, notified] (0xa)
           Identifier: 2.com.example.disabled
                  URL: {missing_app.with_name("Disabled.app").as_uri()}
"""
    records = parse_background_registrations(payload)
    assert [(record.name, record.kind) for record in records] == [
        ("Removed Login App", "app"),
        ("Disabled Missing App", "app"),
    ]

    candidates, warnings = scan_macos_background_items(
        roots,
        ScanConfig(minimum_bytes=10**9),
        runner=_background_runner(payload),
    )

    assert not warnings
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.title == "Stale background registration: Removed Login App"
    assert candidate.recommendation is Recommendation.ADVICE
    assert candidate.action is ActionKind.ADVICE
    assert "does not call" in candidate.advice


def _write_launch_plist(path: Path, label: str, executable: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        plistlib.dump(
            {
                "Label": label,
                "ProgramArguments": [str(executable), "--background"],
                "RunAtLoad": True,
            },
            handle,
        )


def _background_runner(payload: str):
    def runner(
        args: Sequence[str],
        *,
        timeout: float = 10,
        parse_locale: bool = False,
    ) -> CommandResult:
        del timeout, parse_locale
        argv = tuple(args)
        if argv == (MACOS_SFLTOOL, "dumpbtm"):
            return CommandResult(argv, 0, payload, "")
        return CommandResult(argv, 127, "", "missing", not_found=True)

    return runner
