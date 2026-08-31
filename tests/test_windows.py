from __future__ import annotations

from conftest import write_sized

from safesweep.config import ScanConfig
from safesweep.models import ActionKind, PlatformKind, Recommendation
from safesweep.safety import SafetyPolicy
from safesweep.scan_windows import scan_windows_special


def test_windows_managed_files_and_previous_installation_are_advice_only(
    roots_factory,
) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    write_sized(roots.volume_root / "hiberfil.sys", 8192)
    write_sized(roots.volume_root / "pagefile.sys", 8192)
    write_sized(roots.volume_root / "Windows.old" / "system.bin", 8192)

    candidates, warnings = scan_windows_special(
        roots,
        ScanConfig(minimum_bytes=1, deep=True),
    )

    assert not warnings
    by_id = {candidate.id: candidate for candidate in candidates}
    assert by_id["windows-managed-hiberfil"].action is ActionKind.ADVICE
    assert by_id["windows-managed-pagefile"].recommendation is Recommendation.ADVICE
    assert by_id["windows-old-installation"].action is ActionKind.ADVICE
    assert all(not candidate.cleanable for candidate in candidates)


def test_windows_system_root_is_protected_but_user_temp_child_is_permitted(
    roots_factory,
) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    assert roots.system_root is not None
    system_file = write_sized(roots.system_root / "Temp" / "system.tmp")
    user_file = write_sized(roots.temp / "old" / "user.tmp")

    from safesweep.filesystem import snapshot_path

    system_snapshot = snapshot_path(system_file, allowed_root=roots.system_root)
    user_snapshot = snapshot_path(user_file, allowed_root=roots.temp)
    assert system_snapshot is not None and user_snapshot is not None
    policy = SafetyPolicy(roots)

    system_failure = policy.validate_snapshot(system_snapshot)
    assert system_failure is not None
    assert "protected area" in system_failure.reason
    assert policy.validate_snapshot(user_snapshot) is None
