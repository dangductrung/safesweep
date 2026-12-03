from __future__ import annotations

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import write_sized

from safesweep.filesystem import is_link_or_reparse, snapshot_path
from safesweep.models import ActionKind, Candidate, PlatformKind, Recommendation
from safesweep.safety import SafetyPolicy


def _candidate(identifier: str, snapshot) -> Candidate:
    return Candidate(
        id=identifier,
        title=identifier,
        category="Test",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="fixture",
        impact="fixture",
        targets=(snapshot,),
    )


def test_measurement_does_not_follow_symlinks(tmp_path: Path) -> None:
    outside = write_sized(tmp_path / "outside" / "large.bin", 8192)
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "link").symlink_to(outside)
    snapshot = snapshot_path(cache, allowed_root=tmp_path)
    assert snapshot is not None
    assert snapshot.file_count == 0
    assert snapshot.bytes_used < outside.stat().st_size


def test_measurement_rejects_parent_symlink_escape(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    target = write_sized(outside / "nested" / "private.bin", 8192)
    try:
        (allowed / "linked").symlink_to(outside, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"symlink creation is unavailable: {error}")

    escaped = allowed / "linked" / target.relative_to(outside)

    assert snapshot_path(escaped, allowed_root=allowed) is None


def test_protected_personal_directory_is_blocked(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    target = write_sized(roots.home / "Downloads" / "archive.bin")
    snapshot = snapshot_path(target, allowed_root=roots.home)
    assert snapshot is not None
    failure = SafetyPolicy(roots).validate_snapshot(snapshot)
    assert failure is not None
    assert "protected area" in failure.reason


def test_personal_exception_keeps_sensitive_roots_protected(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    for folder in ("Pictures", ".ssh"):
        target = write_sized(roots.home / folder / "project" / "output.bin")
        snapshot = snapshot_path(target, allowed_root=roots.home)
        assert snapshot is not None
        assert SafetyPolicy(roots).validate_snapshot(snapshot, allow_personal_folders=True)


def test_macos_file_provider_temp_variants_are_protected(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    target = write_sized(roots.temp / "com.apple.fileproviderd.session" / "cloud-state.bin").parent
    snapshot = snapshot_path(target, allowed_root=roots.temp)
    assert snapshot is not None

    failure = SafetyPolicy(roots).validate_snapshot(snapshot)

    assert failure is not None
    assert "cloud and transfer temporary state" in failure.reason


def test_changed_file_identity_requires_rescan(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    target = write_sized(roots.cache / "tool" / "cache.bin")
    snapshot = snapshot_path(target, allowed_root=roots.cache)
    assert snapshot is not None
    replacement = write_sized(target.parent / "replacement.bin", 2048)
    os.replace(replacement, target)
    failure = SafetyPolicy(roots).validate_snapshot(snapshot)
    assert failure is not None
    assert "identity changed" in failure.reason


def test_overlapping_selected_targets_fail_closed(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    parent = roots.cache / "tool"
    child = write_sized(parent / "nested" / "cache.bin")
    parent_snapshot = snapshot_path(parent, allowed_root=roots.cache)
    child_snapshot = snapshot_path(child, allowed_root=parent)
    assert parent_snapshot is not None and child_snapshot is not None
    failures = SafetyPolicy(roots).validate_plan(
        [_candidate("parent", parent_snapshot), _candidate("child", child_snapshot)]
    )
    assert any("overlaps" in failure.reason for failure in failures)


def test_allowlist_root_itself_cannot_be_cleaned(roots_factory) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    write_sized(roots.temp / "old.tmp")
    snapshot = snapshot_path(roots.temp, allowed_root=roots.temp)
    assert snapshot is not None
    failure = SafetyPolicy(roots).validate_snapshot(snapshot)
    assert failure is not None
    assert "allowlist root" in failure.reason


def test_partial_measurement_is_never_selectable_or_cleanable(
    roots_factory,
) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    target = roots.cache / "partial"
    write_sized(target / "first.bin")
    write_sized(target / "second.bin")
    snapshot = snapshot_path(target, allowed_root=roots.cache, max_entries=1)
    assert snapshot is not None and snapshot.partial
    candidate = _candidate("partial", snapshot)

    candidate.set_selected(True)
    failure = SafetyPolicy(roots).validate_snapshot(snapshot)

    assert not candidate.cleanable
    assert not candidate.selected
    assert failure is not None
    assert "incomplete" in failure.reason


def test_credential_like_descendant_locks_whole_cleanup_target(roots_factory) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    target = roots.cache / "generated-cache"
    write_sized(target / "artifact.bin")
    write_sized(target / "nested" / "secrets.json")

    snapshot = snapshot_path(target, allowed_root=roots.cache)
    assert snapshot is not None
    candidate = _candidate("credential-cache", snapshot)
    candidate.set_selected(True)

    assert snapshot.partial
    assert any("credential-like" in warning for warning in snapshot.warnings)
    assert not candidate.cleanable
    assert not candidate.selected


def test_windows_reparse_attribute_is_treated_as_a_link() -> None:
    item_stat = SimpleNamespace(
        st_mode=stat.S_IFDIR,
        st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
    )

    assert is_link_or_reparse(item_stat)


def test_content_change_after_scan_requires_rescan(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    target = roots.cache / "changing"
    write_sized(target / "first.bin")
    snapshot = snapshot_path(target, allowed_root=roots.cache)
    assert snapshot is not None
    write_sized(target / "added-after-scan.bin")

    failure = SafetyPolicy(roots).validate_snapshot(snapshot)

    assert failure is not None
    assert "contents changed" in failure.reason


def test_exclusion_nested_inside_target_protects_the_whole_target(roots_factory) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    target = roots.cache / "tool-cache"
    excluded = write_sized(target / "must-keep" / "state.bin").parent
    write_sized(target / "disposable.bin")
    snapshot = snapshot_path(
        target,
        allowed_root=roots.cache,
        excluded_paths=(excluded,),
    )
    assert snapshot is None
