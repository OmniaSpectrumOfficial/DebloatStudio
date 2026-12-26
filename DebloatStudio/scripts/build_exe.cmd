@echo off
setlocal
rem Build the standalone DebloatStudio.exe (PyInstaller, onedir).
rem Output: dist\DebloatStudio\DebloatStudio.exe
set "ROOT=%~dp0.."
pushd "%ROOT%"
py -3 -m PyInstaller --noconfirm --clean --name DebloatStudio --console ^
  --paths src ^
  --hidden-import debloat_studio ^
  --hidden-import debloat_studio.__main__ ^
  --hidden-import debloat_studio.server ^
  --hidden-import debloat_studio.orchestrator ^
  --hidden-import debloat_studio.config ^
  --exclude-module tkinter ^
  --add-data "ui;ui" ^
  --add-data "engine\tools;engine\tools" ^
  run_studio.py
set "RC=%errorlevel%"
popd
if not "%RC%"=="0" (
  echo Build FAILED with exit code %RC%.
  exit /b %RC%
)
echo.
echo Build OK: dist\DebloatStudio\DebloatStudio.exe
echo Note: run the exe from a user-writable folder (it writes data\logs\submissions\backups next to itself),
echo       or set DEBLOAT_STUDIO_HOME to point runtime data somewhere else.
endlocal