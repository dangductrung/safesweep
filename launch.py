#!/usr/bin/env python3
"""One-command SafeSweep bootstrapper for macOS and Windows.

Run this file with Python. It creates an isolated, project-owned runtime,
installs the locked dependencies when needed, and launches SafeSweep.
"""

import hashlib
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_RUNTIME_ROOT = _ROOT / ".safesweep-runtime"
_VENV = _RUNTIME_ROOT / "venv"
_OWNER_FILE = _RUNTIME_ROOT / "OWNER"
_INSTALL_MARKER = _RUNTIME_ROOT / "installed.sha256"
_INSTALL_LOCK = _RUNTIME_ROOT / "install.lock"
_OWNER_TEXT = "SafeSweep managed runtime; safe to rebuild.\n"
_MINIMUM_PYTHON = (3, 11)
_INSTALL_SCHEMA = b"safesweep-bootstrap-v2\n"


class LaunchError(RuntimeError):
    """A bootstrap failure that can be shown without a traceback."""


def _target_python():
    if os.name == "nt":
        return _VENV / "Scripts" / "python.exe"
    return _VENV / "bin" / "python"


def _runtime_env():
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(_ROOT / "src")
    environment["PYTHONNOUSERSITE"] = "1"
    return environment


def _is_link_or_reparse(path):
    try:
        item_stat = path.stat(follow_symlinks=False)
    except OSError as error:
        raise LaunchError(f"Cannot inspect launcher-managed path {path}: {error}") from error
    attributes = getattr(item_stat, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(item_stat.st_mode) or bool(attributes & reparse_flag)


def _check_platform():
    system = platform.system()
    if system not in {"Darwin", "Windows"}:
        raise LaunchError("SafeSweep supports macOS and Windows only.")


def _ensure_owned_runtime():
    if os.path.lexists(_RUNTIME_ROOT):
        if _is_link_or_reparse(_RUNTIME_ROOT) or not _RUNTIME_ROOT.is_dir():
            raise LaunchError(
                "Refusing to use .safesweep-runtime because it is a link, "
                "reparse point, or non-directory."
            )
        if not _OWNER_FILE.is_file() or _is_link_or_reparse(_OWNER_FILE):
            raise LaunchError(
                "Refusing to use .safesweep-runtime because it is not marked as "
                "SafeSweep-owned. Rename that directory and run this file again."
            )
        try:
            owner = _OWNER_FILE.read_text(encoding="utf-8")
        except OSError as error:
            raise LaunchError(f"Cannot verify the SafeSweep runtime directory: {error}") from error
        if owner != _OWNER_TEXT:
            raise LaunchError(
                "Refusing to modify .safesweep-runtime because its ownership marker does not match."
            )
        return
    try:
        _RUNTIME_ROOT.mkdir(mode=0o700)
        _OWNER_FILE.write_text(_OWNER_TEXT, encoding="utf-8")
    except OSError as error:
        raise LaunchError(f"Cannot create the isolated SafeSweep runtime: {error}") from error


def _run_checked(command, purpose, env=None):
    try:
        subprocess.run(command, cwd=str(_ROOT), env=env, check=True)
    except FileNotFoundError as error:
        raise LaunchError(f"Cannot {purpose}: executable not found: {error.filename}") from error
    except subprocess.CalledProcessError as error:
        raise LaunchError(f"Cannot {purpose} (exit code {error.returncode}).") from error


def _python_works(python):
    if not python.is_file():
        return False
    try:
        result = subprocess.run(
            [str(python), "-c", "import sys; raise SystemExit(sys.version_info < (3, 11))"],
            cwd=str(_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _create_environment(uv):
    python = _target_python()
    if os.path.lexists(_VENV) and (_is_link_or_reparse(_VENV) or not _VENV.is_dir()):
        raise LaunchError(
            "Refusing to use the managed virtual environment because it is a link, "
            "reparse point, or non-directory."
        )
    if _VENV.exists() and not _python_works(python):
        shutil.rmtree(_VENV)
    if _python_works(python):
        return python

    if uv:
        requested = sys.executable if sys.version_info >= _MINIMUM_PYTHON else "3.12"
        clean_env = dict(os.environ)
        clean_env.pop("VIRTUAL_ENV", None)
        _run_checked(
            [uv, "venv", "--python", requested, str(_VENV)],
            "create the isolated Python environment",
            env=clean_env,
        )
    else:
        if sys.version_info < _MINIMUM_PYTHON:
            raise LaunchError(
                "Python 3.11 or newer is required. Install it, or install uv so this "
                "launcher can provision Python 3.12 automatically."
            )
        _run_checked(
            [sys.executable, "-m", "venv", str(_VENV)],
            "create the isolated Python environment",
        )

    if not _python_works(python):
        raise LaunchError("The isolated Python environment was created but is not usable.")
    return python


def _runtime_version(python):
    try:
        return subprocess.check_output(
            [str(python), "-c", "import sys; print(sys.version)"],
            cwd=str(_ROOT),
            text=True,
            timeout=15,
        ).strip()
    except (OSError, subprocess.SubprocessError) as error:
        raise LaunchError(f"Cannot inspect the isolated Python runtime: {error}") from error


def _install_fingerprint(python):
    digest = hashlib.sha256(_INSTALL_SCHEMA)
    for name in ("pyproject.toml", "requirements.lock"):
        path = _ROOT / name
        try:
            payload = path.read_bytes()
        except OSError as error:
            raise LaunchError(
                f"Required launcher input is unavailable ({name}): {error}"
            ) from error
        digest.update(name.encode("utf-8") + b"\0" + payload + b"\0")
    digest.update(_runtime_version(python).encode("utf-8"))
    return digest.hexdigest()


def _installation_works(python):
    try:
        result = subprocess.run(
            [
                str(python),
                "-c",
                (
                    "import platformdirs, psutil, rich, safesweep, send2trash, textual; "
                    "print(safesweep.__version__)"
                ),
            ],
            cwd=str(_ROOT),
            env=_runtime_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _install_dependencies(python, uv):
    requirements = str(_ROOT / "requirements.lock")
    if uv:
        clean_env = dict(os.environ)
        clean_env.pop("VIRTUAL_ENV", None)
        _run_checked(
            [
                uv,
                "pip",
                "install",
                "--require-hashes",
                "--python",
                str(python),
                "--requirement",
                requirements,
            ],
            "install SafeSweep's locked dependencies",
            env=clean_env,
        )
    else:
        _run_checked(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--require-hashes",
                "--requirement",
                requirements,
            ],
            "install SafeSweep's locked dependencies",
        )
    if not _installation_works(python):
        raise LaunchError("Dependency installation completed, but SafeSweep cannot be imported.")


def _read_install_marker():
    try:
        return _INSTALL_MARKER.read_text(encoding="ascii").strip()
    except OSError:
        return ""


def _write_install_marker(value):
    temporary = _INSTALL_MARKER.with_suffix(".tmp")
    temporary.write_text(value + "\n", encoding="ascii")
    temporary.replace(_INSTALL_MARKER)


def _acquire_install_lock():
    deadline = time.monotonic() + 600
    while True:
        try:
            descriptor = os.open(str(_INSTALL_LOCK), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            try:
                age = time.time() - _INSTALL_LOCK.stat().st_mtime
            except OSError:
                age = 0
            if age > 900:
                with suppress(OSError):
                    _INSTALL_LOCK.unlink()
                continue
            if time.monotonic() >= deadline:
                raise LaunchError(
                    "Another SafeSweep setup is still running after 10 minutes."
                ) from None
            time.sleep(0.25)
            continue
        os.write(descriptor, (str(os.getpid()) + "\n").encode("ascii"))
        return descriptor


def _release_install_lock(descriptor):
    try:
        os.close(descriptor)
    finally:
        with suppress(OSError):
            _INSTALL_LOCK.unlink()


def _prepare_runtime():
    _ensure_owned_runtime()
    lock = _acquire_install_lock()
    try:
        uv = shutil.which("uv")
        python = _create_environment(uv)
        fingerprint = _install_fingerprint(python)
        if _read_install_marker() != fingerprint or not _installation_works(python):
            _install_dependencies(python, uv)
            _write_install_marker(fingerprint)
        return python
    finally:
        _release_install_lock(lock)


def main():
    _check_platform()
    python = _prepare_runtime()
    command = [str(python), "-m", "safesweep", *sys.argv[1:]]
    environment = _runtime_env()
    if os.name != "nt":
        os.execve(str(python), command, environment)
    completed = subprocess.run(command, cwd=str(_ROOT), env=environment, check=False)
    raise SystemExit(completed.returncode)


if __name__ == "__main__":
    try:
        main()
    except LaunchError as error:
        print(f"SafeSweep launcher error: {error}", file=sys.stderr)
        raise SystemExit(2) from None
    except KeyboardInterrupt:
        print("\nSafeSweep setup cancelled.", file=sys.stderr)
        raise SystemExit(130) from None
