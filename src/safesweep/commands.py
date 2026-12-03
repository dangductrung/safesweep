from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

MACOS_LAUNCHCTL = "/bin/launchctl"
MACOS_LSOF = "/usr/sbin/lsof"
MACOS_SFLTOOL = "/usr/bin/sfltool"
MACOS_XCRUN = "/usr/bin/xcrun"


@dataclass(frozen=True, slots=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.not_found


class CommandRunner(Protocol):
    def __call__(
        self,
        args: Sequence[str],
        *,
        timeout: float = 10.0,
        parse_locale: bool = False,
    ) -> CommandResult: ...


def run_command(
    args: Sequence[str],
    *,
    timeout: float = 10.0,
    parse_locale: bool = False,
) -> CommandResult:
    """Run an argv vector without a shell; optional C locale stabilizes parsers."""

    argv = tuple(str(arg) for arg in args)
    if not argv or not argv[0]:
        raise ValueError("command must have an executable")
    env = os.environ.copy()
    if parse_locale and os.name != "nt":
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
    try:
        completed = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError as error:
        return CommandResult(argv, 127, "", str(error), not_found=True)
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout.decode(errors="replace") if isinstance(error.stdout, bytes) else ""
        stderr = error.stderr.decode(errors="replace") if isinstance(error.stderr, bytes) else ""
        return CommandResult(argv, 124, stdout or "", stderr or "", timed_out=True)
    return CommandResult(argv, completed.returncode, completed.stdout, completed.stderr)


def git_argv(*args: str) -> tuple[str, ...]:
    return ("git", "-c", "core.fsmonitor=false", *args)
