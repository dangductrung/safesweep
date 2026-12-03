from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from typing import Any, ClassVar

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Label,
    LoadingIndicator,
    ProgressBar,
    Static,
)

from safesweep.cleanup import (
    UnsafePlanError,
    execute_cleanup,
    preflight_cleanup,
)
from safesweep.config import ScanConfig
from safesweep.formatting import format_bytes
from safesweep.models import ActionKind, Candidate, CleanupReceipt, Recommendation, ScanReport
from safesweep.platforms import PlatformRoots
from safesweep.scanner import scan_system

_FILTERS = ("all", "recommended", "review", "advice")


class CandidateDetailsScreen(ModalScreen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "close", "Close"),
        Binding("q", "close", "Close"),
    ]

    def __init__(self, candidate: Candidate) -> None:
        super().__init__()
        self.candidate = candidate

    def compose(self) -> ComposeResult:
        with Vertical(id="details-dialog"):
            yield Label(self.candidate.title, id="details-title")
            with ScrollableContainer(id="details-scroll"):
                yield Static(_candidate_detail_text(self.candidate, full=True), id="details-body")
            yield Button("Close", id="close-details", variant="primary")

    def action_close(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#close-details")
    def close_button(self) -> None:
        self.dismiss(None)


class HelpScreen(ModalScreen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "close", "Close"),
        Binding("q", "close", "Close"),
    ]

    HELP = """[b]Navigation[/b]
Up/Down or j/k: move    Left/Right or h/l: filter
Space: toggle           Enter: full details

[b]Selection[/b]
a: recommended recoverable items    n: none
c: review selected items             r: rescan

[b]Mouse[/b]
Click a cell to focus it. Click the Pick cell to toggle. Use the wheel to scroll.
All buttons are clickable.

[b]Safety[/b]
Normal files go to Trash/Recycle Bin. Advice and Keep rows cannot be selected.
Official manager actions are irreversible and never preselected.
Review every exact target, then use the explicit action button to continue.
SafeSweep reruns every path, process, overlap, and manager check after confirmation.
"""

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog"):
            yield Label("SafeSweep help", id="help-title")
            yield Static(self.HELP, id="help-body")
            yield Button("Close", id="close-help", variant="primary")

    def action_close(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#close-help")
    def close_button(self) -> None:
        self.dismiss(None)


class CleanupPlanScreen(ModalScreen[bool]):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "Cancel"),
        Binding("q", "cancel", "Cancel"),
        Binding("r,c", "stay_on_plan", "", show=False),
    ]

    def __init__(
        self,
        report: ScanReport,
        roots: PlatformRoots,
        candidates: list[Candidate],
        *,
        cleanup_callable: Callable[..., tuple[CleanupReceipt, Any]] = execute_cleanup,
    ) -> None:
        super().__init__()
        self.report = report
        self.roots = roots
        self.candidates = candidates
        self.cleanup_callable = cleanup_callable
        self.completed = False
        self.executing = False
        self.preflight_closed = False

    def compose(self) -> ComposeResult:
        irreversible = any(candidate.irreversible for candidate in self.candidates)
        unloads_services = any(
            candidate.launch_agent_action is not None for candidate in self.candidates
        )
        if irreversible:
            warning = "This plan includes irreversible official-manager deletion."
        elif unloads_services:
            warning = (
                "User launch services will be unloaded before their exact plists move to Trash."
            )
        else:
            warning = (
                "Every target will move to Trash/Recycle Bin; space returns after you empty it."
            )
        with Vertical(id="plan-dialog"):
            yield Label("Review exact cleanup plan", id="plan-title")
            yield Static(warning, id="plan-warning", classes="danger" if irreversible else "")
            yield DataTable(
                cursor_type="row",
                zebra_stripes=True,
                show_row_labels=False,
                id="plan-table",
            )
            yield Static("Running safety preflight…", id="plan-result")
            with Horizontal(id="plan-buttons"):
                yield Button("Cancel", id="cancel-plan")
                yield Button(
                    "Execute reviewed plan",
                    id="execute-plan",
                    variant="error" if irreversible else "warning",
                    disabled=True,
                )

    def on_mount(self) -> None:
        table = self.query_one("#plan-table", DataTable)
        table.add_column("Action", key="action", width=10)
        table.add_column("Size", key="size", width=12)
        table.add_column("Item", key="item", width=42)
        table.add_column("Exact target / command", key="target", width=72)
        for candidate in self.candidates:
            if candidate.launch_agent_action is not None:
                table.add_row(
                    "UNLOAD",
                    "",
                    candidate.title,
                    candidate.launch_agent_action.display_command,
                    key=f"{candidate.id}:command",
                )
                for index, target in enumerate(candidate.targets):
                    table.add_row(
                        "TRASH" if index == 0 else "",
                        format_bytes(target.bytes_used),
                        "Launch-agent plist" if index == 0 else "Continued target",
                        str(target.path),
                        key=f"{candidate.id}:target:{index}",
                    )
                continue
            if candidate.manager_action is not None:
                table.add_row(
                    "DELETE",
                    format_bytes(candidate.estimated_bytes),
                    candidate.title,
                    candidate.manager_action.display_command,
                    key=f"{candidate.id}:command",
                )
                for index, target in enumerate(candidate.targets):
                    table.add_row(
                        "",
                        "",
                        "Measured target",
                        str(target.path),
                        key=f"{candidate.id}:target:{index}",
                    )
                continue
            for index, target in enumerate(candidate.targets):
                table.add_row(
                    "TRASH" if index == 0 else "",
                    format_bytes(target.bytes_used),
                    candidate.title if index == 0 else "Continued target",
                    str(target.path),
                    key=f"{candidate.id}:target:{index}",
                )
        self.run_preflight_worker()

    @work(thread=True, exclusive=True, group="preflight")
    def run_preflight_worker(self) -> None:
        try:
            failures = preflight_cleanup(self.candidates, self.roots)
            message = "; ".join(f.reason for f in failures)
        except Exception as error:
            message = str(error) or type(error).__name__
        with suppress(RuntimeError):
            self.app.call_from_thread(self._preflight_finished, message)

    def _preflight_finished(self, message: str) -> None:
        if self.preflight_closed or not self.is_mounted:
            return
        if message:
            self.query_one("#plan-result", Static).update(
                Text("Preflight blocked: " + message, style="bold red")
            )
        else:
            self.query_one("#plan-result", Static).update("")
            self.query_one("#execute-plan", Button).disabled = False

    @on(Button.Pressed)
    def button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel-plan":
            self.action_cancel()
        elif event.button.id == "execute-plan":
            if self.completed:
                self.dismiss(True)
            else:
                self._begin_cleanup()

    def action_cancel(self) -> None:
        if self.executing:
            self.notify("Cleanup is still running", severity="warning")
            return
        self.preflight_closed = True
        self.dismiss(self.completed)

    def action_stay_on_plan(self) -> None:
        self.notify("Close this cleanup plan before rescanning or opening another plan")

    def _begin_cleanup(self) -> None:
        if self.executing:
            return
        self.executing = True
        self.query_one("#execute-plan", Button).disabled = True
        self.query_one("#cancel-plan", Button).disabled = True
        self.query_one("#plan-result", Static).update("Executing reviewed actions...")
        self.run_cleanup_worker()

    @work(thread=True, exclusive=True, group="cleanup")
    def run_cleanup_worker(self) -> None:
        try:
            receipt, path = self.cleanup_callable(
                self.report,
                self.roots,
                self.candidates,
            )
        except UnsafePlanError as error:
            message = "Blocked before cleanup: " + "; ".join(
                failure.reason for failure in error.failures
            )
            self.app.call_from_thread(self._cleanup_failed, message)
        except Exception as error:  # UI boundary: preserve terminal and report exact failure.
            self.app.call_from_thread(self._cleanup_failed, str(error))
        else:
            self.app.call_from_thread(self._cleanup_finished, receipt, str(path))

    def _cleanup_failed(self, message: str) -> None:
        self.executing = False
        self.query_one("#plan-result", Static).update(Text(message, style="bold red"))
        self.query_one("#cancel-plan", Button).disabled = False
        self.query_one("#execute-plan", Button).disabled = False

    def _cleanup_finished(self, receipt: CleanupReceipt, path: str) -> None:
        self.completed = True
        self.executing = False
        succeeded = sum(result.success for result in receipt.results)
        failed = len(receipt.results) - succeeded
        message = Text()
        message.append(f"Completed: {succeeded} succeeded, {failed} failed.\n", "bold green")
        message.append(f"Planned moved/removed: {format_bytes(receipt.planned_bytes)}\n")
        message.append(f"Measured free-space change: {format_bytes(receipt.free_space_change)}\n")
        message.append("Trash/Recycle Bin still occupies disk until you empty it.\n", "yellow")
        message.append(f"Receipt: {path}")
        self.query_one("#plan-result", Static).update(message)
        close = self.query_one("#execute-plan", Button)
        close.label = "Close and rescan"
        close.variant = "success"
        close.disabled = False
        self.query_one("#cancel-plan", Button).display = False


class SafeSweepApp(App[None]):
    TITLE = "SafeSweep"
    SUB_TITLE = "Evidence-first storage review"
    ENABLE_COMMAND_PALETTE = False

    CSS = """
    Screen { background: $surface; }
    Header { dock: top; }
    Footer { dock: bottom; }
    #main { height: 1fr; padding: 0 1; }
    #scan-status { height: 2; padding: 0 1; }
    #scan-progress { height: 1; margin: 0 1; }
    #loading { height: 1; }
    #filter-bar { height: 3; padding: 0 1; align-vertical: middle; }
    #filter-bar Label { width: auto; margin-right: 1; }
    #filter-bar Button { min-width: 12; height: 3; margin-right: 1; }
    #workspace { height: 1fr; }
    #candidate-table { width: 2fr; height: 1fr; border: round $primary; }
    #summary-scroll { width: 1fr; height: 1fr; border: round $secondary; padding: 0 1; }
    #candidate-summary { width: 100%; }
    #actions { height: 3; align-horizontal: right; padding: 0 1; }
    #actions Button { min-width: 17; height: 3; margin-left: 1; }
    #details-dialog, #help-dialog, #plan-dialog {
        width: 92%; height: 88%; padding: 1 2; border: thick $primary; background: $panel;
        margin: 2 4;
    }
    #help-dialog { width: 72%; height: auto; margin: 5 10; }
    #details-title, #help-title, #plan-title { text-style: bold; height: 2; }
    #details-scroll { height: 1fr; border: round $secondary; padding: 1; }
    #close-details, #close-help { dock: bottom; width: 16; align-horizontal: right; }
    #plan-warning { height: auto; min-height: 2; padding: 0 1; }
    .danger { color: $error; text-style: bold; }
    #plan-table { height: 1fr; border: round $secondary; }
    #plan-result { height: auto; max-height: 7; margin-top: 1; }
    #plan-buttons { height: 3; align-horizontal: right; }
    #plan-buttons Button { min-width: 18; margin-left: 1; }
    """

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("q", "quit", "Quit"),
        Binding("up,k", "cursor_up", "Up", show=False, priority=True),
        Binding("down,j", "cursor_down", "Down", show=False, priority=True),
        Binding("left,h", "previous_filter", "Previous filter", show=False, priority=True),
        Binding("right,l", "next_filter", "Next filter", show=False, priority=True),
        Binding("space", "toggle_selection", "Toggle", priority=True),
        Binding("enter", "details", "Details", priority=True),
        Binding("a", "select_recommended", "Recommended"),
        Binding("n", "select_none", "None"),
        Binding("c", "review", "Review & clean"),
        Binding("r", "rescan", "Rescan"),
        Binding("?", "help", "Help"),
    ]

    def __init__(
        self,
        *,
        roots: PlatformRoots,
        config: ScanConfig,
        initial_report: ScanReport | None = None,
        scan_callable: Callable[..., ScanReport] = scan_system,
        cleanup_callable: Callable[..., tuple[CleanupReceipt, Any]] = execute_cleanup,
    ) -> None:
        super().__init__()
        self.roots = roots
        self.config = config
        self.report = initial_report
        self.scan_callable = scan_callable
        self.cleanup_callable = cleanup_callable
        self.filter_index = 0
        self.visible_ids: list[str] = []
        self.scanning = False

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical(id="main"):
            yield Static("Preparing read-only scan...", id="scan-status")
            yield ProgressBar(total=100, show_eta=False, id="scan-progress")
            with Horizontal(id="filter-bar"):
                yield Label("Filter:")
                yield Button("All", id="filter-all", variant="primary")
                yield Button("Recommended", id="filter-recommended")
                yield Button("Review", id="filter-review")
                yield Button("Advice / Keep", id="filter-advice")
                yield LoadingIndicator(id="loading")
            with Horizontal(id="workspace"):
                yield DataTable(
                    cursor_type="cell",
                    zebra_stripes=True,
                    show_row_labels=False,
                    fixed_columns=1,
                    id="candidate-table",
                )
                with ScrollableContainer(id="summary-scroll"):
                    yield Static("Select a row to see its evidence.", id="candidate-summary")
            with Horizontal(id="actions"):
                yield Button("Select recommended", id="select-recommended")
                yield Button("Clear selection", id="clear-selection")
                yield Button("Rescan", id="rescan")
                yield Button("Review selected", id="review", variant="warning", disabled=True)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#candidate-table", DataTable)
        table.add_column("Pick", key="pick", width=6)
        table.add_column("Recommendation", key="recommendation", width=14)
        table.add_column("Size", key="size", width=12)
        table.add_column("Action", key="action", width=9)
        table.add_column("Category", key="category", width=18)
        table.add_column("Item", key="item", width=45)
        if self.report is not None:
            self._load_report(self.report)
        else:
            self.action_rescan()

    @work(thread=True, exclusive=True, group="scan")
    def run_scan_worker(self) -> None:
        try:
            report = self.scan_callable(
                self.config,
                roots=self.roots,
                progress=self._thread_progress,
            )
        except Exception as error:  # UI boundary: a scan gap must not strand raw terminal state.
            self.call_from_thread(self._scan_failed, str(error))
        else:
            self.call_from_thread(self._load_report, report)

    def _thread_progress(self, title: str, completed: int, total: int) -> None:
        self.call_from_thread(self._update_progress, title, completed, total)

    def _update_progress(self, title: str, completed: int, total: int) -> None:
        percent = int(completed * 100 / max(1, total))
        self.query_one("#scan-progress", ProgressBar).update(progress=percent)
        self.query_one("#scan-status", Static).update(f"Read-only scan: {title}")

    def _scan_failed(self, message: str) -> None:
        self.scanning = False
        self.query_one("#loading", LoadingIndicator).display = False
        self.query_one("#scan-status", Static).update(
            Text(f"Scan failed: {message}", style="bold red")
        )
        self._set_actions_enabled(True)

    def _load_report(self, report: ScanReport) -> None:
        self.report = report
        self.scanning = False
        self.query_one("#loading", LoadingIndicator).display = False
        self.query_one("#scan-progress", ProgressBar).update(progress=100)
        self._set_actions_enabled(True)
        self._refresh_table()
        self._refresh_status()

    def _refresh_table(self) -> None:
        table = self.query_one("#candidate-table", DataTable)
        focused = self._focused_candidate_id()
        table.clear(columns=False)
        self.visible_ids = []
        if self.report is None:
            return
        for candidate in self.report.candidates:
            if not self._matches_filter(candidate):
                continue
            self.visible_ids.append(candidate.id)
            table.add_row(
                _pick_text(candidate),
                _recommendation_text(candidate),
                format_bytes(candidate.estimated_bytes),
                "DELETE" if candidate.irreversible else candidate.action.value.upper(),
                candidate.category,
                candidate.title,
                key=candidate.id,
            )
        if not self.visible_ids:
            self.query_one("#candidate-summary", Static).update("No candidates in this filter.")
            return
        row = self.visible_ids.index(focused) if focused in self.visible_ids else 0
        table.move_cursor(row=row, column=0)
        self._show_summary(self.visible_ids[row])
        self._update_review_button()

    def _refresh_status(self) -> None:
        if self.report is None:
            return
        selected = self.report.selected
        warning = (
            f" | scan gaps {len(self.report.scan_warnings)}" if self.report.scan_warnings else ""
        )
        self.query_one("#scan-status", Static).update(
            f"Disk {format_bytes(self.report.disk_before.free)} free / "
            f"{format_bytes(self.report.disk_before.total)} | "
            f"selected {len(selected)} ({format_bytes(self.report.selected_bytes)}) | "
            f"observed {len(self.report.candidates)} items{warning}"
        )

    def _show_summary(self, candidate_id: str) -> None:
        candidate = self._candidate(candidate_id)
        if candidate:
            self.query_one("#candidate-summary", Static).update(
                _candidate_detail_text(candidate, full=False)
            )

    def _focused_candidate_id(self) -> str | None:
        table = self.query_one("#candidate-table", DataTable)
        if not self.visible_ids or table.row_count == 0:
            return None
        row = min(table.cursor_row, len(self.visible_ids) - 1)
        return self.visible_ids[row]

    def _candidate(self, candidate_id: str | None) -> Candidate | None:
        if self.report is None or candidate_id is None:
            return None
        return next((item for item in self.report.candidates if item.id == candidate_id), None)

    def _matches_filter(self, candidate: Candidate) -> bool:
        selected = _FILTERS[self.filter_index]
        if selected == "all":
            return True
        if selected == "recommended":
            return candidate.recommendation is Recommendation.RECOMMENDED
        if selected == "review":
            return candidate.recommendation is Recommendation.REVIEW
        return candidate.recommendation in {Recommendation.ADVICE, Recommendation.KEEP}

    def _set_filter(self, index: int) -> None:
        self.filter_index = index % len(_FILTERS)
        for offset, name in enumerate(_FILTERS):
            button = self.query_one(f"#filter-{name}", Button)
            button.variant = "primary" if offset == self.filter_index else "default"
        self._refresh_table()

    def _toggle_candidate(self, candidate_id: str | None) -> None:
        if self.scanning:
            self.notify("Wait for the read-only scan to finish", severity="warning")
            return
        candidate = self._candidate(candidate_id)
        if candidate is None or not candidate.cleanable:
            if candidate and candidate.blocked_reason:
                self.notify(candidate.blocked_reason, severity="warning")
            elif candidate and candidate.partial:
                self.notify("Incomplete scan; this target remains protected", severity="warning")
            return
        candidate.set_selected(not candidate.selected)
        table = self.query_one("#candidate-table", DataTable)
        if candidate.id in self.visible_ids:
            table.update_cell(candidate.id, "pick", _pick_text(candidate))
        self._refresh_status()
        self._show_summary(candidate.id)
        self._update_review_button()

    def _update_review_button(self) -> None:
        selected = bool(self.report and self.report.selected)
        self.query_one("#review", Button).disabled = self.scanning or not selected

    def _set_actions_enabled(self, enabled: bool) -> None:
        for identifier in ("select-recommended", "clear-selection", "rescan"):
            self.query_one(f"#{identifier}", Button).disabled = not enabled
        self._update_review_button()

    def action_cursor_up(self) -> None:
        table = self.query_one("#candidate-table", DataTable)
        table.focus()
        table.action_cursor_up()

    def action_cursor_down(self) -> None:
        table = self.query_one("#candidate-table", DataTable)
        table.focus()
        table.action_cursor_down()

    def action_previous_filter(self) -> None:
        self._set_filter(self.filter_index - 1)

    def action_next_filter(self) -> None:
        self._set_filter(self.filter_index + 1)

    def action_toggle_selection(self) -> None:
        self._toggle_candidate(self._focused_candidate_id())

    def action_details(self) -> None:
        candidate = self._candidate(self._focused_candidate_id())
        if candidate:
            self.push_screen(CandidateDetailsScreen(candidate))

    def action_select_recommended(self) -> None:
        if self.scanning:
            return
        if self.report is None:
            return
        for candidate in self.report.candidates:
            candidate.set_selected(
                candidate.recommendation is Recommendation.RECOMMENDED
                and candidate.action is ActionKind.TRASH
            )
        self._refresh_table()
        self._refresh_status()

    def action_select_none(self) -> None:
        if self.scanning:
            return
        if self.report is None:
            return
        for candidate in self.report.candidates:
            candidate.set_selected(False)
        self._refresh_table()
        self._refresh_status()

    def action_review(self) -> None:
        if self.scanning:
            self.notify("Wait for the read-only scan to finish", severity="warning")
            return
        if self.report is None or not self.report.selected:
            self.notify("Select at least one cleanable item first", severity="warning")
            return
        screen = CleanupPlanScreen(
            self.report,
            self.roots,
            list(self.report.selected),
            cleanup_callable=self.cleanup_callable,
        )
        self.push_screen(screen, self._after_plan)

    def _after_plan(self, completed: bool | None) -> None:
        if completed:
            self.action_rescan()

    def action_rescan(self) -> None:
        if self.scanning:
            return
        self.scanning = True
        self.query_one("#loading", LoadingIndicator).display = True
        self.query_one("#scan-progress", ProgressBar).update(progress=0)
        self.query_one("#scan-status", Static).update("Starting read-only scan...")
        self._set_actions_enabled(False)
        self.run_scan_worker()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    @on(DataTable.CellHighlighted, "#candidate-table")
    def cell_highlighted(self, event: DataTable.CellHighlighted) -> None:
        row_key = event.cell_key.row_key.value
        if row_key:
            self._show_summary(row_key)

    @on(DataTable.CellSelected, "#candidate-table")
    def cell_selected(self, event: DataTable.CellSelected) -> None:
        row_key = event.cell_key.row_key.value
        if event.coordinate.column == 0:
            self._toggle_candidate(row_key)
        else:
            candidate = self._candidate(row_key)
            if candidate:
                self.push_screen(CandidateDetailsScreen(candidate))

    @on(Button.Pressed)
    def button_pressed(self, event: Button.Pressed) -> None:
        identifier = event.button.id or ""
        if identifier.startswith("filter-"):
            self._set_filter(_FILTERS.index(identifier.removeprefix("filter-")))
        elif identifier == "select-recommended":
            self.action_select_recommended()
        elif identifier == "clear-selection":
            self.action_select_none()
        elif identifier == "rescan":
            self.action_rescan()
        elif identifier == "review":
            self.action_review()


def _pick_text(candidate: Candidate) -> Text:
    if candidate.blocked_reason or candidate.partial:
        return Text("LOCK", style="bold yellow")
    if not candidate.cleanable:
        return Text("--", style="dim")
    return Text(
        "[x]" if candidate.selected else "[ ]", style="bold green" if candidate.selected else ""
    )


def _recommendation_text(candidate: Candidate) -> Text:
    style = {
        Recommendation.RECOMMENDED: "bold green",
        Recommendation.REVIEW: "bold yellow",
        Recommendation.ADVICE: "bold cyan",
        Recommendation.KEEP: "bold magenta",
    }[candidate.recommendation]
    return Text(candidate.recommendation.label, style=style)


def _candidate_detail_text(candidate: Candidate, *, full: bool) -> Text:
    text = Text()
    text.append(f"{candidate.recommendation.label} | {candidate.action.value.upper()} | ")
    text.append(format_bytes(candidate.estimated_bytes), "bold")
    if candidate.partial:
        text.append(" | PARTIAL ESTIMATE", "bold yellow")
    if candidate.shared_bytes:
        text.append(
            f"\nOf which {format_bytes(candidate.shared_bytes)} is hard-linked "
            "elsewhere and will not be freed"
        )
    text.append("\n\nWhy: ", "bold")
    text.append(candidate.reason)
    text.append("\n\nImpact: ", "bold")
    text.append(candidate.impact)
    if candidate.blocked_reason:
        text.append("\n\nBlocked: ", "bold yellow")
        text.append(candidate.blocked_reason)
    if candidate.advice:
        text.append("\n\nAdvice: ", "bold cyan")
        text.append(candidate.advice)
    if candidate.manager_action:
        text.append("\n\nOfficial command: ", "bold red")
        text.append(candidate.manager_action.display_command)
    if candidate.launch_agent_action:
        text.append("\n\nUnload command: ", "bold yellow")
        text.append(candidate.launch_agent_action.display_command)
    if candidate.warnings:
        text.append("\n\nMeasurement warnings:\n", "bold yellow")
        for warning in candidate.warnings:
            text.append(f"- {warning}\n")
    if candidate.targets:
        limit = 200 if full else 8
        text.append("\n\nExact measured targets:\n", "bold")
        for target in candidate.targets[:limit]:
            partial = " (partial)" if target.partial else ""
            text.append(f"- {format_bytes(target.bytes_used):>10}  {target.path}{partial}\n")
        if len(candidate.targets) > limit:
            text.append(
                f"... and {len(candidate.targets) - limit} more; open full details to review.\n"
            )
    if candidate.action is ActionKind.TRASH:
        if candidate.launch_agent_action:
            text.append(
                "\nRecoverable action: launchctl unloads this exact user service, then the "
                "plist moves to Trash. The removed app's other files are untouched.",
                "dim",
            )
        else:
            text.append(
                "\nRecoverable action: the OS moves these exact targets to Trash/Recycle Bin. "
                "No disk space is reclaimed until it is emptied.",
                "dim",
            )
    elif candidate.action is ActionKind.MANAGER:
        text.append(
            "\nIrreversible action: the official manager removes this item permanently. "
            "It is never preselected.",
            "bold red",
        )
    return text
