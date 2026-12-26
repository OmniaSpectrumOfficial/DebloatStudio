@echo off
setlocal
rem DebloatStudio launcher - starts the local dashboard (127.0.0.1 only).
rem Double-click this file, or run from a terminal. Add --no-browser to keep the window closed.
set "ROOT=%~dp0"
set "PYTHONPATH=%ROOT%src"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 "%ROOT%run_studio.py" %*
  goto :eof
)
where python >nul 2>nul
if %errorlevel%==0 (
  python "%ROOT%run_studio.py" %*
  goto :eof
)
echo Python 3.10+ was not found on PATH.
echo Install Python, or build the standalone exe with scripts\build_exe.cmd.
pause
exit /b 1