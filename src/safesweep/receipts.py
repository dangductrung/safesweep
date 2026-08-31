from __future__ import annotations

import json
import os
from contextlib import suppress
from pathlib import Path
from typing import Any

from safesweep.config import state_directory
from safesweep.models import CleanupReceipt

_MAX_RECEIPTS = 20


def receipts_directory() -> Path:
    return state_directory() / "receipts"


def save_receipt(receipt: CleanupReceipt, directory: Path | None = None) -> Path:
    root = directory or receipts_directory()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with suppress(OSError):
        root.chmod(0o700)
    filename = f"{receipt.run_id}.json"
    destination = root / filename
    temporary = root / f".{filename}.tmp"
    payload = json.dumps(receipt.to_dict(), indent=2, ensure_ascii=False) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(temporary, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(destination)
    _prune_receipts(root)
    return destination


def latest_receipt(directory: Path | None = None) -> tuple[Path, dict[str, Any]] | None:
    files = list_receipts(directory)
    if not files:
        return None
    path = files[0]
    return path, json.loads(path.read_text(encoding="utf-8"))


def list_receipts(directory: Path | None = None) -> list[Path]:
    root = directory or receipts_directory()
    if not root.is_dir():
        return []
    return sorted(root.glob("*.json"), key=lambda path: path.stat().st_mtime_ns, reverse=True)


def _prune_receipts(root: Path) -> None:
    for stale in list_receipts(root)[_MAX_RECEIPTS:]:
        try:
            stale.unlink()
        except OSError:
            continue
