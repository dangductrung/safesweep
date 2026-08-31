from __future__ import annotations

from pathlib import Path

import pytest

from safesweep.config import ConfigError, initialize_config, load_config


def test_config_resolves_relative_paths_without_accepting_cleanup_rules(tmp_path: Path) -> None:
    location = tmp_path / "settings" / "config.toml"
    location.parent.mkdir()
    location.write_text(
        """[scan]
minimum_bytes = 0
workers = 1
stale_temp_days = 2
stale_log_days = 3
deep = true
projects = true
excluded_paths = ["private"]
project_roots = ["projects"]
""",
        encoding="utf-8",
    )

    config = load_config(location).scan

    assert config.minimum_bytes == 0
    assert config.excluded_paths == ((location.parent / "private").absolute(),)
    assert config.project_roots == ((location.parent / "projects").absolute(),)
    assert config.deep and config.projects


def test_config_rejects_unknown_keys_instead_of_creating_custom_delete_paths(
    tmp_path: Path,
) -> None:
    location = tmp_path / "config.toml"
    location.write_text('[scan]\ncleanup_paths = ["/tmp"]\n', encoding="utf-8")

    with pytest.raises(ConfigError, match=r"unknown \[scan\] keys: cleanup_paths"):
        load_config(location)


def test_config_initialization_never_overwrites_existing_file(tmp_path: Path) -> None:
    location = tmp_path / "config.toml"
    created = initialize_config(location)
    original = created.read_text(encoding="utf-8")

    with pytest.raises(ConfigError, match="already exists"):
        initialize_config(location)

    assert created.read_text(encoding="utf-8") == original
