@echo off
setlocal
rem Remove DebloatStudio shortcuts (Start Menu + Desktop). Your data is NOT touched.
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$sm = [Environment]::GetFolderPath('Programs');" ^
  "$dk = [Environment]::GetFolderPath('Desktop');" ^
  "foreach ($p in @((Join-Path $sm 'DebloatStudio.lnk'), (Join-Path $dk 'DebloatStudio.lnk'))) {" ^
  "  if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force; Write-Host ('Removed ' + $p) }" ^
  "}"
echo Shortcuts removed. Runtime data (data/logs/submissions/backups) was left in place.
endlocal