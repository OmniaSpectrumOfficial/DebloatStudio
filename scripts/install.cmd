@echo off
setlocal
rem Install DebloatStudio shortcuts (Start Menu + Desktop).
rem Prefers the built exe; falls back to the source launcher.
set "ROOT=%~dp0.."
set "TARGET=%ROOT%dist\DebloatStudio\DebloatStudio.exe"
if not exist "%TARGET%" set "TARGET=%ROOT%DebloatStudio.cmd"
if not exist "%TARGET%" (
  echo Nothing to install yet. Build first with scripts\build_exe.cmd, or use DebloatStudio.cmd directly.
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell;" ^
  "$sm = [Environment]::GetFolderPath('Programs');" ^
  "$lnk = $ws.CreateShortcut((Join-Path $sm 'DebloatStudio.lnk'));" ^
  "$lnk.TargetPath = '%TARGET%';" ^
  "$lnk.WorkingDirectory = '%ROOT%';" ^
  "$lnk.Description = 'DebloatStudio - local-first Windows debloat studio';" ^
  "$lnk.Save();" ^
  "$dk = [Environment]::GetFolderPath('Desktop');" ^
  "$lnk2 = $ws.CreateShortcut((Join-Path $dk 'DebloatStudio.lnk'));" ^
  "$lnk2.TargetPath = '%TARGET%';" ^
  "$lnk2.WorkingDirectory = '%ROOT%';" ^
  "$lnk2.Description = 'DebloatStudio - local-first Windows debloat studio';" ^
  "$lnk2.Save();" ^
  "Write-Host ('Shortcuts created for: ' + '%TARGET%')"
echo.
echo DebloatStudio listens on 127.0.0.1 only - no firewall rule or inbound access is needed.
endlocal