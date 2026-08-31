from __future__ import annotations

from pathlib import Path

import pytest

from safesweep.formatting import format_bytes, parse_human_bytes
from safesweep.models import (
    ActionKind,
    Candidate,
    DiskUsage,
    PathSnapshot,
    PlatformKind,
    Recommendation,
    ScanReport,
    utc_now,
)


def test_human_size_round_trip_units() -> None:
    assert parse_human_bytes("7.5G") == 7_500_000_000
    assert parse_human_bytes("2 GiB") == 2 * 1024**3
    assert parse_human_bytes("nonsense") == 0
    assert format_bytes(1536) == "1.5 KiB"


def test_advice_candidate_is_never_cleanable() -> None:
    candidate = Candidate(
        id="advice",
        title="Managed data",
        category="System",
        recommendation=Recommendation.ADVICE,
        action=ActionKind.ADVICE,
        reason="Managed",
        impact="Do not delete",
    )
    candidate.set_selected(True)
    assert not candidate.cleanable
    assert not candidate.selected


@pytest.mark.parametrize(
    "recommendation",
    [Recommendation.ADVICE, Recommendation.KEEP],
)
def test_protected_recommendation_cannot_be_selected_for_cleanup(
    recommendation: Recommendation,
) -> None:
    snapshot = PathSnapshot(
        path=Path("/fixture/cache"),
        allowed_root=Path("/fixture"),
        bytes_used=4096,
        file_count=1,
        latest_mtime_ns=1,
        device=1,
        inode=1,
    )
    candidate = Candidate(
        id="protected",
        title="Protected item",
        category="Test",
        recommendation=recommendation,
        action=ActionKind.TRASH,
        reason="Protection contract",
        impact="Must remain unselected",
        targets=(snapshot,),
    )

    candidate.set_selected(True)

    assert not candidate.cleanable
    assert not candidate.selected


def test_trash_candidate_requires_exact_targets() -> None:
    with pytest.raises(ValueError, match="require at least one target"):
        Candidate(
            id="unsafe",
            title="Unsafe",
            category="Test",
            recommendation=Recommendation.RECOMMENDED,
            action=ActionKind.TRASH,
            reason="None",
            impact="None",
        )


def test_home_redaction_does_not_hide_external_paths() -> None:
    from safesweep.models import redact_home

    home = Path("/Users/example")
    assert redact_home(home / "Library" / "Caches", home) == "~/Library/Caches"
    assert redact_home(Path("/Library/Caches"), home) == "/Library/Caches"


def test_report_redacts_home_from_every_string_field() -> None:
    home = Path("/Users/example")
    candidate = Candidate(
        id="project-advice",
        title="Project output",
        category="Projects",
        recommendation=Recommendation.ADVICE,
        action=ActionKind.ADVICE,
        reason=f"Measured under {home}/Source",
        impact="Review only",
        advice=f"Repository: {home}/Source/private",
        warnings=(f"Cannot inspect {home}/secret",),
    )
    now = utc_now()
    report = ScanReport(
        platform=PlatformKind.MACOS,
        home=home,
        started_at=now,
        finished_at=now,
        disk_before=DiskUsage(total=10, used=5, free=5),
        candidates=[candidate],
        scan_warnings=[f"Skipped {home}/Library"],
        options={"project_root": f"{home}/Source"},
    )

    redacted = report.to_dict(redact=True)
    unredacted = report.to_dict(redact=False)

    assert redacted["candidates"][0]["selected"] is False
    assert str(home) not in repr(redacted)
    assert "~/Source/private" in redacted["candidates"][0]["advice"]
    assert str(home) in repr(unredacted)
