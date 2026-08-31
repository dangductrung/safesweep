from __future__ import annotations

from pathlib import Path

from conftest import write_sized

from safesweep.config import ScanConfig
from safesweep.models import ActionKind, PlatformKind, Recommendation
from safesweep.scan_android import scan_android


def test_android_avd_uses_manager_and_blocks_paths_outside_avd_root(
    roots_factory, tmp_path: Path
) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    avd_root = roots.home / ".android" / "avd"
    safe_avd = avd_root / "Safe.avd"
    write_sized(safe_avd / "userdata.img")
    avd_root.mkdir(parents=True, exist_ok=True)
    (avd_root / "Safe.ini").write_text(f"path={safe_avd}\n", encoding="utf-8")

    outside = tmp_path / "outside.avd"
    write_sized(outside / "private.img")
    (avd_root / "Escaped.avd").symlink_to(outside, target_is_directory=True)
    (avd_root / "Escaped.ini").write_text(f"path={avd_root / 'Escaped.avd'}\n", encoding="utf-8")

    assert roots.android_sdk is not None
    manager = roots.android_sdk / "cmdline-tools" / "latest" / "bin" / "avdmanager"
    write_sized(manager)

    candidates, warnings = scan_android(
        roots,
        ScanConfig(minimum_bytes=1),
        running_processes={"emulator"},
    )

    safe = next(candidate for candidate in candidates if candidate.title.endswith(": Safe"))
    assert safe.action is ActionKind.MANAGER
    assert not safe.cleanable
    assert "Shut down Android emulators" in safe.blocked_reason
    assert all(not candidate.title.endswith(": Escaped") for candidate in candidates)
    assert any("escapes ~/.android/avd" in warning for warning in warnings)
    assert (outside / "private.img").exists()

    excluded_candidates, _warnings = scan_android(
        roots,
        ScanConfig(minimum_bytes=1, excluded_paths=(safe_avd,)),
    )
    assert all(not candidate.title.endswith(": Safe") for candidate in excluded_candidates)


def test_project_pinned_android_ndk_is_keep_advice(roots_factory, tmp_path: Path) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    assert roots.android_sdk is not None
    version = "27.2.12479018"
    write_sized(roots.android_sdk / "ndk" / version / "toolchain.bin")
    project = tmp_path / "android-project"
    project.mkdir()
    (project / "build.gradle.kts").write_text(
        f'android {{ ndkVersion = "{version}" }}\n', encoding="utf-8"
    )

    candidates, _warnings = scan_android(
        roots,
        ScanConfig(
            minimum_bytes=1,
            projects=True,
            project_roots=(project,),
        ),
    )

    ndk = next(candidate for candidate in candidates if candidate.id.startswith("android-ndk-"))
    assert ndk.recommendation is Recommendation.KEEP
    assert ndk.action is ActionKind.ADVICE
    assert not ndk.cleanable

    excluded_candidates, _warnings = scan_android(
        roots,
        ScanConfig(
            minimum_bytes=1,
            projects=True,
            project_roots=(project,),
            excluded_paths=(project,),
        ),
    )
    excluded_ndk = next(
        candidate for candidate in excluded_candidates if candidate.id.startswith("android-ndk-")
    )
    assert excluded_ndk.recommendation is Recommendation.ADVICE
