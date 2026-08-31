@echo off
setlocal
set "ROOT=%~dp0"
set "LAUNCHER=%ROOT%launch.py"

if not exist "%LAUNCHER%" (
    >&2 echo SafeSweep launcher error: launch.py is missing. Keep the release files together.
    exit /b 2
)

where py >nul 2>nul
if errorlevel 1 goto try_python
py -3 "%LAUNCHER%" %*
exit /b %errorlevel%

:try_python
where python >nul 2>nul
if errorlevel 1 goto try_uv
python "%LAUNCHER%" %*
exit /b %errorlevel%

:try_uv
where uv >nul 2>nul
if errorlevel 1 goto missing_runtime
uv run --no-project --python 3.12 python "%LAUNCHER%" %*
exit /b %errorlevel%

:missing_runtime
>&2 echo SafeSweep launcher error: Python 3 or uv is required.
>&2 echo Install Python 3.11+ from https://www.python.org/downloads/ or install uv,
>&2 echo then run safesweep.cmd again. No environment activation is needed.
exit /b 2
