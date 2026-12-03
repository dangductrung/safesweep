from __future__ import annotations

import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from safesweep.models import PathSnapshot


@dataclass(slots=True)
class _LinkedFile:
    allocated: int
    link_count: int
    seen_inside: int = 0


@dataclass(slots=True)
class _Measurement:
    bytes_used: int = 0
    file_count: int = 0
    latest_mtime_ns: int = 0
    partial: bool = False
    warnings: list[str] | None = None
    linked_files: dict[tuple[int, int], _LinkedFile] = field(default_factory=dict)

    def warn(self, message: str) -> None:
        self.partial = True
        if self.warnings is None:
            self.warnings = []
        if len(self.warnings) < 20:
            self.warnings.append(message)

    def count_link(self, identity: tuple[int, int], item_stat: os.stat_result) -> None:
        linked = self.linked_files.get(identity)
        if linked is None:
            linked = _LinkedFile(_allocated_bytes(item_stat), item_stat.st_nlink)
            self.linked_files[identity] = linked
        linked.seen_inside += 1

    def shared_bytes(self) -> int:
        """Bytes of hard-linked files that keep a link outside the measured tree."""

        return sum(
            linked.allocated
            for linked in self.linked_files.values()
            if linked.link_count > linked.seen_inside
        )


def snapshot_path(
    path: Path,
    *,
    allowed_root: Path,
    excluded_paths: Iterable[Path] = (),
    same_filesystem: bool = True,
    max_entries: int = 1_000_000,
) -> PathSnapshot | None:
    """Measure allocated bytes without following links, reparse points, or mount points."""

    target = path.absolute()
    exclusions = tuple(item.absolute() for item in excluded_paths)
    if _is_excluded(target, exclusions):
        return None
    try:
        resolved_target = target.resolve(strict=True)
        resolved_allowed = allowed_root.absolute().resolve(strict=True)
        resolved_target.relative_to(resolved_allowed)
    except (OSError, ValueError):
        return None
    try:
        root_stat = target.stat(follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        return None
    if is_link_or_reparse(root_stat):
        return None

    measurement = _Measurement(
        bytes_used=_allocated_bytes(root_stat),
        file_count=1 if stat.S_ISREG(root_stat.st_mode) else 0,
        latest_mtime_ns=root_stat.st_mtime_ns,
    )
    root_device = root_stat.st_dev
    seen_links: set[tuple[int, int]] = set()
    if stat.S_ISREG(root_stat.st_mode) and root_stat.st_ino:
        seen_links.add((root_stat.st_dev, root_stat.st_ino))
        if root_stat.st_nlink > 1:
            measurement.count_link((root_stat.st_dev, root_stat.st_ino), root_stat)

    if stat.S_ISDIR(root_stat.st_mode):
        _measure_tree(
            target,
            root_device,
            measurement,
            seen_links,
            exclusions,
            same_filesystem,
            max_entries,
        )

    return PathSnapshot(
        path=target,
        allowed_root=allowed_root.absolute(),
        bytes_used=measurement.bytes_used,
        shared_bytes=measurement.shared_bytes(),
        file_count=measurement.file_count,
        latest_mtime_ns=measurement.latest_mtime_ns,
        device=root_stat.st_dev,
        inode=root_stat.st_ino,
        excluded_paths=exclusions,
        partial=measurement.partial,
        warnings=tuple(measurement.warnings or ()),
    )


def _measure_tree(
    root: Path,
    root_device: int,
    measurement: _Measurement,
    seen_links: set[tuple[int, int]],
    excluded_paths: tuple[Path, ...],
    same_filesystem: bool,
    max_entries: int,
) -> None:
    stack = [root]
    visited = 0
    while stack:
        directory = stack.pop()
        try:
            iterator = os.scandir(directory)
        except OSError as error:
            measurement.warn(f"Cannot read {directory}: {error.strerror or error}")
            continue
        with iterator:
            for entry in iterator:
                visited += 1
                if visited > max_entries:
                    measurement.warn(f"Stopped after {max_entries:,} entries under {root}")
                    return
                child = Path(entry.path)
                if _is_excluded(child, excluded_paths):
                    continue
                if is_secret_like_path(child):
                    measurement.warn(f"Protected credential-like entry under {root}: {child}")
                    continue
                try:
                    item_stat = entry.stat(follow_symlinks=False)
                except OSError as error:
                    measurement.warn(f"Cannot inspect {child}: {error.strerror or error}")
                    continue
                mode = item_stat.st_mode
                if is_link_or_reparse(item_stat):
                    continue
                if same_filesystem and item_stat.st_dev != root_device:
                    measurement.warn(f"Skipped mounted filesystem at {child}")
                    continue
                measurement.latest_mtime_ns = max(
                    measurement.latest_mtime_ns, item_stat.st_mtime_ns
                )
                if stat.S_ISDIR(mode):
                    measurement.bytes_used += _allocated_bytes(item_stat)
                    stack.append(child)
                    continue
                if not stat.S_ISREG(mode):
                    continue
                identity = (item_stat.st_dev, item_stat.st_ino)
                if item_stat.st_ino and item_stat.st_nlink > 1:
                    measurement.count_link(identity, item_stat)
                if item_stat.st_ino and identity in seen_links:
                    continue
                if item_stat.st_ino:
                    seen_links.add(identity)
                measurement.bytes_used += _allocated_bytes(item_stat)
                measurement.file_count += 1


def is_link_or_reparse(item_stat: os.stat_result) -> bool:
    attributes = getattr(item_stat, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(item_stat.st_mode) or bool(attributes & reparse_flag)


def path_is_link_or_reparse(path: Path) -> bool:
    try:
        item_stat = path.stat(follow_symlinks=False)
    except OSError:
        return True
    return is_link_or_reparse(item_stat)


def is_secret_like_path(path: Path) -> bool:
    name = path.name.casefold()
    if name.startswith(".env"):
        return True
    if name in {
        "credentials",
        "id_rsa",
        "id_ed25519",
        "keychain-db",
        "secrets.json",
    }:
        return True
    return path.suffix.casefold() in {".pem", ".key", ".p12", ".pfx", ".kdbx"}


def _allocated_bytes(item_stat: os.stat_result) -> int:
    blocks = getattr(item_stat, "st_blocks", 0)
    if isinstance(blocks, int) and blocks > 0:
        return blocks * 512
    return item_stat.st_size


def _is_excluded(path: Path, excluded_paths: Iterable[Path]) -> bool:
    absolute = os.path.normcase(os.path.abspath(path))
    for excluded in excluded_paths:
        blocked = os.path.normcase(os.path.abspath(excluded))
        try:
            common = os.path.commonpath((absolute, blocked))
        except ValueError:
            continue
        if common in {absolute, blocked}:
            return True
    return False
