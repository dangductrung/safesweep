# SafeSweep

SafeSweep is an interactive storage scanner and cleanup planner for macOS and Windows. It inventories rebuildable caches, developer runtimes, stale temporary data, managed storage, and optional project build output before any cleanup is allowed.

## Safety model

- Every scan is read-only.
- Cleanup is available only through the interactive review screen.
- Ordinary files are moved to macOS Trash or the Windows Recycle Bin, never permanently deleted by SafeSweep.
- Irreversible runtime actions use official managers such as `simctl` or `avdmanager`; they are never preselected.
- On macOS, a confirmed orphan user LaunchAgent is Review-only: SafeSweep unloads the exact service with `launchctl`, then moves only its plist to Trash.
- Exact paths, commands, estimated sizes, impact, and blockers are shown before execution.
- Paths, plist contents, service state, process state, symlinks/reparse points, ownership, overlap, and manager inventories are checked again immediately before cleanup.
- System launch items, ambiguous custom scripts/shared updaters, and background-database records are advice-only; SafeSweep never requests `sudo`, resets the background database, empties Trash/Recycle Bin, or uploads scan data.

## Requirements

- macOS 13+ or Windows 10/11.
- Python 3.11+ or [`uv`](https://docs.astral.sh/uv/).
- Internet access on the first run to install hash-locked dependencies.
- An interactive terminal such as Terminal.app, iTerm2, Windows Terminal, PowerShell, or a modern IDE terminal.

### No Python installed?

The source release still needs a runtime bootstrap. If Python is unavailable, install `uv` first; `uv` can provision the managed Python runtime used by SafeSweep.

macOS:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Windows PowerShell:

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Reopen the terminal after installation and run the normal platform entrypoint. A machine with neither Python nor `uv` cannot start the current source release.

## Run SafeSweep

Once Python or `uv` is available, keep the release or repository files together. No environment activation or project installation command is required.

### macOS

```bash
./safesweep
```

If the executable bit was lost while unpacking the files:

```bash
chmod +x safesweep
./safesweep
```

### Windows

```powershell
.\safesweep.cmd
```

The platform entrypoint creates a private `.safesweep-runtime`, verifies the locked dependencies in `requirements.lock`, and starts the TUI. Later runs reuse that runtime.

## Screenshots

The screenshots use synthetic paths and sample scan results; they contain no data from a real machine.

### Scan overview

![SafeSweep scan overview showing recommendations, sizes, actions, and exact-target details](docs/images/safesweep-overview.png)

### Cleanup plan

![SafeSweep cleanup plan showing reviewed targets and the explicit execution button](docs/images/safesweep-cleanup-plan.png)

## TUI controls

| Input | Action |
| --- | --- |
| Up / Down or `j` / `k` | Move between candidates |
| Left / Right or `h` / `l` | Change the recommendation filter |
| Space | Select or clear the focused cleanable item |
| Enter | Open complete details for the focused item |
| `a` | Select recommended recoverable items |
| `n` | Clear the current selection |
| `c` | Review the selected cleanup plan |
| `r` | Run a new read-only scan |
| `?` | Open help |
| `q` | Quit |
| Mouse wheel | Scroll tables and detail views |
| Left click | Focus rows, toggle selection cells, and press buttons |

Advice-only, protected, incomplete, or process-blocked items cannot be selected. Close the named application and rescan instead of cleaning a live cache.

## Cleanup workflow

1. Run a read-only scan.
2. Review each candidate's recommendation, impact, estimated size, blockers, and exact targets.
3. Select recoverable cache items, a confirmed orphan user LaunchAgent, or separately choose an irreversible official-manager action.
4. Press `c` to open the exact cleanup plan.
5. Review every listed path and command.
6. Press **Execute reviewed plan**. No typed confirmation phrase is required.
7. SafeSweep repeats all safety and process checks before executing any action. A failed preflight disables execution.
8. Review the result and receipt, then close the plan to rescan.

Items moved to Trash or the Recycle Bin still occupy disk space. Inspect them and empty Trash/Recycle Bin yourself only when satisfied.

## Read-only commands

Show all options:

```bash
./safesweep --help
```

Print a human-readable scan without opening the TUI:

```bash
./safesweep scan
```

Emit JSON with the home directory redacted:

```bash
./safesweep scan --json --redact-home
```

Write JSON to a new file:

```bash
./safesweep scan --json --redact-home --output scan.json
```

SafeSweep refuses to overwrite an existing output file. Cleanup is deliberately unavailable from non-interactive commands.

On Windows, replace `./safesweep` with `.\safesweep.cmd` in every command.

## Optional scan modes

### Personal-data sizing

```bash
./safesweep --deep
```

This measures common personal folders but reports them as Advice only. Personal folders themselves, media folders, and cloud storage are never selected for cleanup.

### Generated project output

```bash
./safesweep --projects
./safesweep --projects --project-root "$HOME/Projects"
```

A project target is eligible only when all of these checks pass:

1. Git reports it as untracked.
2. Git reports it as ignored.
3. A path component has a known generated name such as `node_modules`, `target`, `dist`, `.venv`, or `Pods`.
4. The target is not a symlink or reparse point.
5. The target is not source control state, an environment file, a key, a certificate, or credential-like data.

Git worktrees and submodules with a `.git` file are also discovered. Generated project output is classified as Review and is moved to Trash/Recycle Bin.

Projects in Desktop, Documents, or Downloads are cleanable only when their repository is under an explicitly named project root (`--project-root` or `project_roots`). Cloud roots and iCloud-synced Desktop or Documents remain protected.

For generic Node, Python, and Java processes, cache blockers inspect the script or module being run for the relevant tool. Inline code (`-e`, `-c`) and unreadable arguments block conservatively.

## Scan coverage

### Cross-platform

- npm, pnpm, Yarn, Vite, webpack, Turbo, Parcel, ESLint, and Prettier caches.
- pip, uv, Poetry, Ruff, and mypy caches.
- Go, Gradle, Maven, Cargo, Playwright, and model caches.
- Android AVD, NDK, and Emulator system-image storage.
- Optional Git-ignored generated project output.

### macOS

- Xcode DerivedData, indexes, device support, and protected archives.
- Simulator runtimes, unavailable devices, and dyld cache.
- Homebrew and CocoaPods downloads.
- Browser and Electron cache-only paths.
- Stale per-user temporary items and logs.
- Inactive code-sign clones after an open-file check.
- Broken per-user and system launch plists, plus enabled macOS background/login registrations whose absolute app path is missing.
- Time Machine snapshots, swap, Docker storage, and legacy Intel Homebrew as advice-only observations.

#### Background services and login items

SafeSweep inventories `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, and the read-only macOS Background Task Management report. A launch item is reported only when its configured executable is an absolute path that no longer exists.

Cleanup is offered only when all of the following are true:

1. The plist is directly inside the current user's `~/Library/LaunchAgents`.
2. The plist is owned by the current non-root user.
3. The missing executable belongs to a top-level app bundle that is also absent from `/Applications` or `~/Applications`.
4. No app bundle with the same name is found within two levels of `/Applications` or `~/Applications`.
5. The plist identity, contents, missing app evidence, and current launchd state pass preflight again.

The item is classified as Review and is never preselected. Execution uses `/bin/launchctl bootout` for that exact user plist, verifies the label is no longer loaded, and then moves the plist to Trash. System agents/daemons, missing custom scripts, shared updaters, and stale background-database registrations remain Advice because app ownership is not proven or removal requires an app-specific uninstaller.

Moving an app to Trash does not terminate a helper that is already running: macOS can keep its executable mappings alive even when no launch plist exists. SafeSweep does not kill arbitrary processes; inspect the named process in Activity Monitor, stop it or log out, then rescan its registrations and residue.

### Windows

- Stale `%TEMP%` children, crash dumps, and Windows Error Reporting data.
- DirectX shader, Visual Studio, NuGet, browser, and Electron caches.
- Windows Update, Delivery Optimization, and system temporary storage as advice-only observations.
- Docker Desktop and WSL virtual disks as advice-only observations.
- Hibernation, paging, swap, and optional `Windows.old` storage as system-managed advice.

SafeSweep does not directly remove system snapshots, operating-system assets, cloud files, application databases, credentials, VHDX files, Windows servicing data, or protected production artifacts.

## Recommendation levels

| Level | Meaning | Default selection |
| --- | --- | --- |
| Recommended | Rebuildable cache with limited next-run cost | Selected only for recoverable Trash/Recycle Bin actions |
| Review | Rebuildable but potentially expensive or state-removing | Not selected |
| Advice | Important or system-managed storage | Never selectable |
| Keep | Evidence indicates the item should remain | Never selectable |

A directory name such as `cache`, `temp`, `staging`, or `backup` is not sufficient evidence by itself. Cleanup targets come from the built-in catalog or from verified Git-ignored project output.

## Configuration

Show the active configuration:

```bash
./safesweep config show
```

Print the default configuration path or create a new configuration file:

```bash
./safesweep config path
./safesweep config init
```

Use a specific configuration file:

```bash
./safesweep --config /path/to/config.toml
```

Example:

```toml
[scan]
minimum_bytes = 1048576
workers = 4
stale_temp_days = 7
stale_log_days = 30
deep = false
projects = false
excluded_paths = ["/path/to/excluded"]
project_roots = ["/path/to/projects"]
```

Configuration can narrow scans, change thresholds, add exclusions, or specify project roots. It cannot add cleanup targets or commands, and it cannot disable safety checks.

## Cleanup receipts

Show the latest receipt:

```bash
./safesweep report
```

Print it as JSON or list retained receipt files:

```bash
./safesweep report --json
./safesweep report --list
```

Receipts are stored locally with restricted permissions. The newest 20 receipts are retained.

## Troubleshooting

- **Interactive mode needs a terminal:** use `./safesweep scan` for redirected or automated output.
- **Permission denied or incomplete measurement:** SafeSweep reports a scan gap and blocks cleanup for that target; it does not elevate itself.
- **Running-process blocker:** close the named application and run a fresh scan.
- **Broken background item:** Review the missing executable and owning app shown in details. Only confirmed current-user LaunchAgents are selectable; system and ambiguous entries require the app's uninstaller or manual review.
- **First-run dependency failure:** confirm network access and rerun the same platform entrypoint.
- **Trash did not increase free space immediately:** empty Trash/Recycle Bin manually after reviewing its contents.

## Development

Create the development environment and run the checks:

```bash
uv sync --all-groups
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

Run the package directly during development:

```bash
uv run safesweep --help
uv run safesweep scan --json --redact-home
```

Tests use isolated temporary trees and injected Trash/command adapters. They do not clean the development machine.

## Known limitations

- Reported size is an estimate. Details and JSON identify allocated bytes belonging to hard-linked files; APFS clones are not detected. Shared links or clone blocks, compression, sparse files, live writes, and Trash retention can reduce reclaimed space.
- Folders requiring Full Disk Access or administrator privileges may be incomplete and remain blocked.
- Browser and Electron scanning is limited to known cache subdirectories.
- Windows-owned cleanup remains advice-only.
- Cloud placeholders and download state must be managed through Finder, OneDrive, or the relevant cloud provider.
