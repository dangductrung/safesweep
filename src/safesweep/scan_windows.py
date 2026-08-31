from __future__ import annotations

from safesweep.commands import CommandRunner, run_command
from safesweep.config import ScanConfig
from safesweep.filesystem import snapshot_path
from safesweep.models import ActionKind, Candidate, Recommendation
from safesweep.platforms import PlatformRoots


def scan_windows_special(
    roots: PlatformRoots,
    config: ScanConfig,
    *,
    runner: CommandRunner = run_command,
) -> tuple[list[Candidate], list[str]]:
    del runner  # Reserved for read-only Windows manager probes.
    candidates: list[Candidate] = [
        Candidate(
            id="windows-storage-sense-guidance",
            title="Windows Cleanup recommendations and Storage Sense",
            category="System",
            recommendation=Recommendation.ADVICE,
            action=ActionKind.ADVICE,
            reason="Windows owns update, Delivery Optimization, and servicing caches.",
            impact="Bypassing Windows servicing tools can break updates or rollback capability.",
            advice=(
                "Open Settings > System > Storage > Cleanup recommendations. Review Downloads "
                "and cloud content separately; SafeSweep never selects them."
            ),
        )
    ]
    warnings: list[str] = []
    system_root = roots.system_root
    if system_root is None:
        return candidates, warnings
    drive_root = roots.volume_root
    managed_files = (
        (
            "hiberfil.sys",
            "Windows hibernation file",
            "Use `powercfg /hibernate off` only if you do not use hibernation or Fast Startup.",
        ),
        (
            "pagefile.sys",
            "Windows page file",
            "Change virtual-memory settings through Windows; never delete this file manually.",
        ),
        (
            "swapfile.sys",
            "Windows application swap file",
            "Windows manages this file; never delete it manually.",
        ),
    )
    for filename, title, advice in managed_files:
        path = drive_root / filename
        snapshot = snapshot_path(
            path,
            allowed_root=drive_root,
            excluded_paths=config.excluded_paths,
        )
        if snapshot is None or snapshot.bytes_used < config.minimum_bytes:
            continue
        candidates.append(
            Candidate(
                id=f"windows-managed-{filename.removesuffix('.sys')}",
                title=title,
                category="System",
                recommendation=Recommendation.ADVICE,
                action=ActionKind.ADVICE,
                reason="This is active operating-system state, not junk.",
                impact="Manual removal can crash Windows or disable expected power behavior.",
                targets=(snapshot,),
                advice=advice,
            )
        )
    if config.deep:
        old_windows = drive_root / "Windows.old"
        snapshot = snapshot_path(
            old_windows,
            allowed_root=drive_root,
            excluded_paths=config.excluded_paths,
        )
        if snapshot is not None and snapshot.bytes_used >= config.minimum_bytes:
            candidates.append(
                Candidate(
                    id="windows-old-installation",
                    title="Previous Windows installation (Windows.old)",
                    category="System",
                    recommendation=Recommendation.ADVICE,
                    action=ActionKind.ADVICE,
                    reason="Windows.old enables rollback after a feature upgrade.",
                    impact=(
                        "Removing it is irreversible and removes the option to "
                        "return to the prior version."
                    ),
                    targets=(snapshot,),
                    advice=(
                        "Use Windows Cleanup recommendations after the rollback "
                        "window is no longer needed."
                    ),
                )
            )
    return candidates, warnings
