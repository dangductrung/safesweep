from __future__ import annotations

from collections.abc import Sequence

from conftest import write_sized

from safesweep.commands import MACOS_XCRUN, CommandResult
from safesweep.config import ScanConfig
from safesweep.models import ActionKind, ManagerKind, PlatformKind, Recommendation
from safesweep.scan_macos import parse_simctl_runtimes, parse_swap_used, scan_macos_special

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
