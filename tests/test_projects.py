from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import write_sized

from safesweep.cleanup import preflight_cleanup
from safesweep.config import ScanConfig
from safesweep.models import PlatformKind
from safesweep.projects import scan_projects


def test_explicit_desktop_project_preflight_and_synced_block(roots_factory, monkeypatch) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    monkeypatch.setenv("HOME", str(roots.home))
    root = roots.home / "Desktop" / "Source"
    repo = root / "repo"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    (repo / ".gitignore").write_text("dist/\n", encoding="utf-8")
    write_sized(repo / "dist" / "output.bin")
    config = ScanConfig(minimum_bytes=1, projects=True, project_roots=(root,))
    candidates, _ = scan_projects(roots, config)
    assert len(candidates) == 1 and candidates[0].allow_personal_folders
    assert not preflight_cleanup(candidates, roots, process_provider=lambda: set())
    synced = roots.home / "Library/Mobile Documents/com~apple~CloudDocs/Desktop"
    synced.mkdir(parents=True)
    assert preflight_cleanup(candidates, roots, process_provider=lambda: set())
    candidates, _ = scan_projects(roots, config)
    assert candidates[0].blocked_reason and not candidates[0].cleanable


def test_discovered_personal_project_is_blocked(roots_factory, monkeypatch) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    repo = roots.home / "Desktop" / "repo"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    (repo / ".gitignore").write_text("dist/\n", encoding="utf-8")
    write_sized(repo / "dist" / "output.bin")
    monkeypatch.setattr("safesweep.projects._discover_repositories", lambda *args: [repo])
    candidates, _ = scan_projects(roots, ScanConfig(minimum_bytes=1, projects=True))
    assert not candidates[0].allow_personal_folders
    assert "explicitly" in candidates[0].blocked_reason
    candidates[0].set_selected(True)
    assert not candidates[0].selected


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_project_scan_uses_git_ignore_and_protects_tracked_or_secret_data(
    roots_factory, tmp_path: Path
) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    repo = tmp_path / "project"
    repo.mkdir()
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    (repo / ".gitignore").write_text("node_modules/\nbuild/\n.env*\n", encoding="utf-8")
    write_sized(repo / "build" / "output.bin")
    write_sized(repo / "node_modules" / "tracked.bin")
    write_sized(repo / "node_modules" / "ignored.bin")
    write_sized(repo / ".env.production")
    subprocess.run(
        ["git", "-C", str(repo), "add", ".gitignore"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "add", "--force", "node_modules/tracked.bin"],
        check=True,
        capture_output=True,
        text=True,
    )

    candidates, _warnings = scan_projects(
        roots,
        ScanConfig(
            minimum_bytes=1,
            projects=True,
            project_roots=(repo,),
        ),
    )

    assert len(candidates) == 1
    paths = {target.path.relative_to(repo).as_posix() for target in candidates[0].targets}
    assert paths == {"build"}
    assert candidates[0].verify_git_ignored
    assert all(".env" not in str(target.path) for target in candidates[0].targets)
    assert (repo / "node_modules" / "tracked.bin").exists()
    assert (repo / ".git").is_dir()

    subprocess.run(
        ["git", "-C", str(repo), "add", "--force", "build/output.bin"],
        check=True,
        capture_output=True,
        text=True,
    )
    failures = preflight_cleanup(candidates, roots, process_provider=lambda: set())

    assert any("tracked by Git" in failure.reason for failure in failures)
