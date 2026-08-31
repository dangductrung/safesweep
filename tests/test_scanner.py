from __future__ import annotations

import os
import time
from pathlib import Path

from conftest import write_sized

import safesweep.scanner as scanner_module
from safesweep.config import ScanConfig
from safesweep.models import ActionKind, PlatformKind, Recommendation
from safesweep.scanner import scan_system


def _candidate(report, identifier: str):
    return next(candidate for candidate in report.candidates if candidate.id == identifier)


def _age_tree(path: Path, days: int) -> None:
    timestamp = time.time() - days * 86_400
    for item in sorted(path.rglob("*"), reverse=True):
        os.utime(item, (timestamp, timestamp), follow_symlinks=False)
    os.utime(path, (timestamp, timestamp), follow_symlinks=False)


def test_macos_scan_recommends_only_rebuildable_cache(roots_factory, unavailable_runner) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    write_sized(roots.home / ".npm" / "_cacache" / "package.bin")
    write_sized(roots.home / "Library" / "Developer" / "Xcode" / "Archives" / "release.xcarchive")
    stale = roots.temp / "old-session"
    write_sized(stale / "payload.bin")
    _age_tree(stale, 30)
    protected_temp = roots.temp / "com.apple.fileproviderd.session"
    write_sized(protected_temp / "cloud-state.bin")
    _age_tree(protected_temp, 30)
    write_sized(roots.home / "Downloads" / "personal.mov")

    report = scan_system(
        ScanConfig(minimum_bytes=1, workers=2, deep=True),
        roots=roots,
        runner=unavailable_runner,
        process_names=set(),
    )

    node = _candidate(report, "node-package-cache")
    archives = _candidate(report, "xcode-archives")
    temp = _candidate(report, "mac-stale-temp")
    downloads = _candidate(report, "user-data-downloads")
    assert node.selected and node.recommendation is Recommendation.RECOMMENDED
    assert archives.action is ActionKind.ADVICE and not archives.cleanable
    assert temp.recommendation is Recommendation.REVIEW and not temp.selected
    assert {target.path.name for target in temp.targets} == {"old-session"}
    assert downloads.action is ActionKind.ADVICE
    assert all(candidate.action is not ActionKind.MANAGER for candidate in report.candidates)


def test_running_process_blocks_associated_cache(roots_factory, unavailable_runner) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    write_sized(roots.home / ".npm" / "_cacache" / "package.bin")
    write_sized(roots.cache / "Google" / "Chrome" / "cache.bin")
    report = scan_system(
        ScanConfig(minimum_bytes=1, workers=1),
        roots=roots,
        runner=unavailable_runner,
        process_names={"node", "Google Chrome Helper (Renderer)"},
    )
    node = _candidate(report, "node-package-cache")
    assert not node.cleanable
    assert not node.selected
    assert "node" in node.blocked_reason
    assert "node.exe" not in node.blocked_reason
    browser = _candidate(report, "mac-browser-caches")
    assert not browser.cleanable
    assert "google chrome helper" in browser.blocked_reason


def test_windows_scan_keeps_system_data_advice_only(roots_factory, unavailable_runner) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    write_sized(roots.local_data / "D3DSCache" / "shader.bin")
    stale = roots.temp / "old-installer"
    write_sized(stale / "payload.tmp")
    _age_tree(stale, 20)
    assert roots.system_root is not None
    write_sized(roots.system_root / "SoftwareDistribution" / "Download" / "update.bin")

    report = scan_system(
        ScanConfig(minimum_bytes=1, workers=2),
        roots=roots,
        runner=unavailable_runner,
        process_names=set(),
    )

    directx = _candidate(report, "windows-directx-cache")
    system = _candidate(report, "windows-system-cleanup")
    guidance = _candidate(report, "windows-storage-sense-guidance")
    stale_temp = _candidate(report, "windows-stale-temp")
    assert directx.selected and directx.action is ActionKind.TRASH
    assert system.action is ActionKind.ADVICE and not system.cleanable
    assert guidance.recommendation is Recommendation.ADVICE
    assert stale_temp.recommendation is Recommendation.REVIEW
    assert all(not candidate.id.startswith("xcode-") for candidate in report.candidates)


def test_rule_failure_is_reported_as_scan_gap_instead_of_aborting(
    roots_factory, unavailable_runner, monkeypatch
) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)

    def fail_rule(*_args, **_kwargs):
        raise RuntimeError("fixture failure")

    monkeypatch.setattr(scanner_module, "_scan_rule", fail_rule)
    report = scan_system(
        ScanConfig(minimum_bytes=1, workers=2),
        roots=roots,
        runner=unavailable_runner,
        process_names=set(),
    )

    assert report.scan_warnings
    assert all("scan failed (RuntimeError)" in warning for warning in report.scan_warnings)


def test_nested_exclusion_suppresses_whole_cleanup_target(
    roots_factory, unavailable_runner
) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    cache_root = roots.home / ".npm" / "_cacache"
    excluded = write_sized(cache_root / "must-keep" / "private.bin").parent
    write_sized(cache_root / "disposable.bin")

    report = scan_system(
        ScanConfig(minimum_bytes=1, workers=1, excluded_paths=(excluded,)),
        roots=roots,
        runner=unavailable_runner,
        process_names=set(),
    )

    assert all(candidate.id != "node-package-cache" for candidate in report.candidates)
