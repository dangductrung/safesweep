from pathlib import Path

import pytest

from safesweep.commands import git_argv
from safesweep.config import ConfigError, _parse_config
from safesweep.filesystem import snapshot_path
from safesweep.models import ActionKind, Candidate, PlatformKind, Recommendation, _redact_value
from safesweep.projects import _discover_repositories
from safesweep.scan_macos import _find_relocated_app


def test_shared_allocation_and_json(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    source = target / "file"
    source.write_bytes(b"data")
    plain = snapshot_path(target, allowed_root=tmp_path)
    assert plain is not None and plain.shared_bytes == 0
    (tmp_path / "outside").hardlink_to(source)
    snapshot = snapshot_path(target, allowed_root=tmp_path)
    assert snapshot is not None
    assert snapshot.shared_bytes == source.stat().st_blocks * 512
    candidate = Candidate(
        "x", "x", "x", Recommendation.REVIEW, ActionKind.TRASH, "", "", targets=(snapshot,)
    )
    assert candidate.to_dict()["shared_bytes"] == snapshot.shared_bytes
    assert candidate.to_dict()["targets"][0]["shared_bytes"] == snapshot.shared_bytes


def test_hard_links_contained_in_target_are_not_shared(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    source = target / "file"
    source.write_bytes(b"data")
    (target / "second-link").hardlink_to(source)
    snapshot = snapshot_path(target, allowed_root=tmp_path)
    assert snapshot is not None and snapshot.shared_bytes == 0


def test_git_isolation_and_worktree_discovery(tmp_path: Path) -> None:
    assert git_argv("status") == ("git", "-c", "core.fsmonitor=false", "status")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").write_text("gitdir: /somewhere\n")
    assert _discover_repositories((tmp_path,), ()) == [repo]


def test_worker_clamp_and_validation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("safesweep.config.os.cpu_count", lambda: 2)
    assert _parse_config({"scan": {"workers": 10}}, tmp_path).scan.workers == 2
    for value in (0, "2", True):
        with pytest.raises(ConfigError):
            _parse_config({"scan": {"workers": value}}, tmp_path)


def test_redaction_boundary() -> None:
    assert (
        _redact_value("/Users/bobby /Users/bob/file /Users/bob", Path("/Users/bob"))
        == "/Users/bobby ~/file ~"
    )


def test_relocated_app_discovery(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    app = roots.home / "Applications" / "Utilities" / "Foo.app"
    app.mkdir(parents=True)
    assert _find_relocated_app("Foo.app", roots) == app
