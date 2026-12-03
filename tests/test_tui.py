from __future__ import annotations

import threading
from pathlib import Path

import pytest
from conftest import write_sized
from textual.widgets import Button, DataTable, Input

from safesweep.config import ScanConfig
from safesweep.filesystem import snapshot_path
from safesweep.models import (
    ActionKind,
    ActionResult,
    Candidate,
    CleanupReceipt,
    PlatformKind,
    Recommendation,
    ScanReport,
    utc_now,
)
from safesweep.scanner import read_disk_usage
from safesweep.tui import CandidateDetailsScreen, CleanupPlanScreen, SafeSweepApp


def _fixture_report(roots) -> ScanReport:
    recommended_path = write_sized(roots.cache / "recommended" / "cache.bin")
    recommended_path_2 = write_sized(roots.cache / "recommended" / "code-cache.bin")
    review_path = write_sized(roots.cache / "review" / "cache.bin")
    recommended_snapshot = snapshot_path(recommended_path, allowed_root=roots.cache)
    recommended_snapshot_2 = snapshot_path(recommended_path_2, allowed_root=roots.cache)
    review_snapshot = snapshot_path(review_path, allowed_root=roots.cache)
    assert (
        recommended_snapshot is not None
        and recommended_snapshot_2 is not None
        and review_snapshot is not None
    )
    recommended = Candidate(
        id="recommended",
        title="Recommended cache",
        category="Test",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Generated fixture",
        impact="Regenerates",
        targets=(recommended_snapshot, recommended_snapshot_2),
    )
    recommended.set_selected(True)
    review = Candidate(
        id="review",
        title="Review cache",
        category="Test",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Generated fixture",
        impact="May require a download",
        targets=(review_snapshot,),
    )
    advice = Candidate(
        id="advice",
        title="Managed data",
        category="System",
        recommendation=Recommendation.ADVICE,
        action=ActionKind.ADVICE,
        reason="Managed by the OS",
        impact="Use the official settings surface",
        advice="Open Storage settings.",
    )
    now = utc_now()
    return ScanReport(
        platform=roots.kind,
        home=roots.home,
        started_at=now,
        finished_at=now,
        disk_before=read_disk_usage(roots.home),
        candidates=[recommended, review, advice],
    )


@pytest.mark.asyncio
async def test_tui_keyboard_navigation_mouse_filters_and_review_plan(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    report = _fixture_report(roots)
    app = SafeSweepApp(roots=roots, config=ScanConfig(), initial_report=report)

    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        table = app.query_one("#candidate-table", DataTable)
        assert table.row_count == 3

        await pilot.press("space")
        assert not report.candidates[0].selected
        await pilot.press("space")
        assert report.candidates[0].selected

        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, CandidateDetailsScreen)
        await pilot.press("escape")

        assert await pilot.click("#filter-advice")
        assert app.visible_ids == ["advice"]
        assert await pilot.click("#filter-all")
        assert await pilot.click("#clear-selection")
        assert not report.selected
        assert await pilot.click("#select-recommended")
        assert [candidate.id for candidate in report.selected] == ["recommended"]

        await pilot.press("c")
        await pilot.pause()
        assert isinstance(app.screen, CleanupPlanScreen)
        assert not app.screen.query_one("#execute-plan", Button).disabled
        assert app.screen.query_one("#plan-table", DataTable).row_count == 2
        assert len(app.screen.query(Input)) == 0
        await pilot.press("escape")


@pytest.mark.asyncio
async def test_tui_executes_reviewed_plan_without_typed_phrase(
    roots_factory, tmp_path: Path
) -> None:
    roots = roots_factory(PlatformKind.WINDOWS)
    report = _fixture_report(roots)
    calls: list[list[str]] = []
    started = threading.Event()
    release = threading.Event()

    def fake_cleanup(_report, _roots, candidates):
        calls.append([candidate.id for candidate in candidates])
        started.set()
        release.wait(timeout=2)
        now = utc_now()
        receipt = CleanupReceipt(
            run_id="fixture",
            created_at=now,
            platform=roots.kind,
            disk_before=report.disk_before,
            disk_after=report.disk_before,
            results=(
                ActionResult(
                    candidate_id=candidates[0].id,
                    title=candidates[0].title,
                    action=candidates[0].action,
                    success=True,
                    bytes_planned=candidates[0].estimated_bytes,
                    paths=(str(candidates[0].targets[0].path),),
                    message="Fixture only",
                ),
            ),
        )
        return receipt, tmp_path / "fixture-receipt.json"

    app = SafeSweepApp(
        roots=roots,
        config=ScanConfig(),
        initial_report=report,
        cleanup_callable=fake_cleanup,
    )

    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("c")
        await pilot.pause()
        assert isinstance(app.screen, CleanupPlanScreen)
        button = app.screen.query_one("#execute-plan", Button)
        assert not button.disabled
        assert len(app.screen.query(Input)) == 0
        assert await pilot.click("#execute-plan")
        await pilot.pause(0.1)
        assert started.is_set()
        assert isinstance(app.screen, CleanupPlanScreen)
        assert app.screen.executing
        await pilot.press("escape", "q")
        assert isinstance(app.screen, CleanupPlanScreen)
        release.set()
        await pilot.pause(0.2)

        assert calls == [["recommended"]]
        assert isinstance(app.screen, CleanupPlanScreen)
        assert app.screen.completed
        assert app.screen.query_one("#execute-plan", Button).label == "Close and rescan"
        assert report.candidates[0].targets[0].path.exists()


@pytest.mark.asyncio
async def test_tui_cannot_review_stale_selection_during_rescan(roots_factory) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    report = _fixture_report(roots)
    started = threading.Event()
    release = threading.Event()

    def slow_scan(_config, *, roots, progress):
        del roots, progress
        started.set()
        release.wait(timeout=2)
        return report

    app = SafeSweepApp(
        roots=roots,
        config=ScanConfig(),
        initial_report=report,
        scan_callable=slow_scan,
    )

    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("r")
        await pilot.pause(0.1)
        try:
            assert started.is_set()
            assert app.scanning
            await pilot.press("c")
            await pilot.pause()
            assert not isinstance(app.screen, CleanupPlanScreen)
        finally:
            release.set()
        await pilot.pause(0.2)
        assert not app.scanning


@pytest.mark.asyncio
async def test_preflight_worker_keeps_cancel_responsive(roots_factory, monkeypatch) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    report = _fixture_report(roots)
    started = threading.Event()
    release = threading.Event()

    def slow_preflight(*args):
        started.set()
        release.wait(timeout=3)
        return []

    monkeypatch.setattr("safesweep.tui.preflight_cleanup", slow_preflight)
    app = SafeSweepApp(roots=roots, config=ScanConfig(), initial_report=report)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.press("c")
        await pilot.pause(0.1)
        try:
            assert started.is_set()
            assert app.screen.query_one("#execute-plan", Button).disabled
            await pilot.press("escape")
            assert not isinstance(app.screen, CleanupPlanScreen)
        finally:
            release.set()
        await pilot.pause(0.1)


@pytest.mark.asyncio
async def test_preflight_enables_execute_after_completion(roots_factory, monkeypatch) -> None:
    roots = roots_factory(PlatformKind.MACOS)
    report = _fixture_report(roots)
    release = threading.Event()

    def slow_preflight(*args):
        release.wait(timeout=3)
        return []

    monkeypatch.setattr("safesweep.tui.preflight_cleanup", slow_preflight)
    app = SafeSweepApp(roots=roots, config=ScanConfig(), initial_report=report)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.press("c")
        await pilot.pause(0.1)
        assert app.screen.query_one("#execute-plan", Button).disabled
        release.set()
        await pilot.pause(0.2)
        assert not app.screen.query_one("#execute-plan", Button).disabled
