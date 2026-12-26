#requires -Version 5.1
<#
Rollback helper for a debloat apply run.

Placement: each apply run copies this script into its backup folder as rollback.ps1,
next to backup-manifest.json and the per-item backup files.

Run from an ELEVATED PowerShell prompt:
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<backup folder>\rollback.ps1"

What it restores:
  * startup_disable          -> previous StartupApproved value and Run command
  * startup_shortcut_remove  -> copies the saved .lnk back to the Startup folder
  * startup_runonce_remove   -> re-creates the removed HKCU RunOnce value from the recorded
                                name/kind/command (or imports the saved RunOnce.reg)
  * task_disable             -> re-registers the exported task XML
  * appx_remove              -> re-registers the package if it is still staged for any user;
                                otherwise prints the Microsoft Store reinstall step.
                                Use -RestoreAppData to also copy the saved app data back.
  * program_uninstall        -> prints the vendor reinstall step (registry export is kept for reference)
  * service_startmode_manual -> restores the previous service start type (and DelayedAutoStart);
                                the running instance was never stopped, so nothing else to undo
  * cleanup_temp_user        -> irreversible; prints the removed/skipped manifest paths
  * cleanup_wu_download      -> irreversible by design; Windows re-downloads payloads on demand;
                                prints the removed/skipped manifest paths
#>
[CmdletBinding()]
param(
    [string]$BackupDir = $PSScriptRoot,
    [switch]$RestoreAppData
)

$ErrorActionPreference = 'Stop'
$manifestPath = Join-Path $BackupDir 'backup-manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    Write-Host "backup-manifest.json not found in $BackupDir"
    exit 2
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Rollback must be run from an elevated (Administrator) PowerShell prompt.'
    exit 2
}
$manifest = Get-Content -Raw -Encoding UTF8 -LiteralPath $manifestPath | ConvertFrom-Json
Write-Host "Debloat rollback for $($manifest.runId) (submission $($manifest.submissionId))"
Write-Host "Manifest: $manifestPath"
Write-Host ''

$restored = 0
$manual = 0
$failed = 0

foreach ($item in @($manifest.items)) {
    if ($item.backupStatus -ne 'ok' -or $null -eq $item.rollback) { continue }
    $rb = $item.rollback
    try {
        switch ([string]$item.actionType) {
            'startup_disable' {
                $key = [string]$rb.approvedKey
                $name = [string]$rb.valueName
                if ($rb.approvedExisted) {
                    $hex = ([string]$rb.approvedRawHex) -split '-'
                    $bytes = New-Object byte[] $hex.Length
                    for ($i = 0; $i -lt $hex.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex[$i], 16) }
                    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                    New-ItemProperty -LiteralPath $key -Name $name -Value ([byte[]]$bytes) -PropertyType Binary -Force | Out-Null
                } else {
                    if (Test-Path -LiteralPath $key) {
                        $k = Get-Item -LiteralPath $key
                        if (@($k.GetValueNames()) -contains $name) { Remove-ItemProperty -LiteralPath $key -Name $name -Force }
                    }
                }
                if (-not (Test-Path -LiteralPath ([string]$rb.runKey))) { New-Item -Path ([string]$rb.runKey) -Force | Out-Null }
                New-ItemProperty -LiteralPath ([string]$rb.runKey) -Name $name -Value ([string]$rb.runValue) -PropertyType String -Force | Out-Null
                Write-Host "[RESTORED] startup_disable : $name"
                $restored++
            }
            'startup_shortcut_remove' {
                $src = [string]$rb.backupLnkFile
                $dst = [string]$rb.lnkPath
                if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "Saved shortcut not found: $src" }
                $dir = Split-Path -Parent $dst
                if (-not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
                Copy-Item -LiteralPath $src -Destination $dst -Force
                Write-Host "[RESTORED] startup_shortcut_remove : $dst"
                $restored++
            }
            'task_disable' {
                $xmlFile = [string]$rb.xmlFile
                if (-not (Test-Path -LiteralPath $xmlFile -PathType Leaf)) { throw "Task XML backup not found: $xmlFile" }
                $xml = Get-Content -Raw -LiteralPath $xmlFile -Encoding Unicode
                Register-ScheduledTask -Xml $xml -TaskName ([string]$rb.taskName) -TaskPath ([string]$rb.taskPath) -Force | Out-Null
                Write-Host "[RESTORED] task_disable : $($rb.fullName)"
                $restored++
            }
            'appx_remove' {
                $pkgName = [string]$rb.packageName
                $fullName = [string]$rb.packageFullName
                $pkg = Get-AppxPackage -AllUsers -Name $pkgName -ErrorAction SilentlyContinue | Where-Object { $_.PackageFullName -eq $fullName } | Select-Object -First 1
                if ($pkg -and $pkg.InstallLocation) {
                    $manifestFile = Join-Path ([string]$pkg.InstallLocation) 'AppxManifest.xml'
                    if (Test-Path -LiteralPath $manifestFile -PathType Leaf) {
                        Add-AppxPackage -DisableDevelopmentMode -Register $manifestFile -ErrorAction Stop
                        Write-Host "[RE-REGISTERED] appx_remove : $fullName"
                        $restored++
                    } else {
                        Write-Host "[MANUAL] Reinstall $($item.name) from Microsoft Store (staged files not found)."
                        $manual++
                    }
                } else {
                    Write-Host "[MANUAL] Reinstall $($item.name) from Microsoft Store (package no longer staged on this PC)."
                    $manual++
                }
                if ($rb.appDataBackup -and (Test-Path -LiteralPath ([string]$rb.appDataBackup) -PathType Container)) {
                    $dataDir = Join-Path $env:LOCALAPPDATA ('Packages\' + [string]$rb.packageFamilyName)
                    if ($RestoreAppData) {
                        if (-not (Test-Path -LiteralPath $dataDir)) { New-Item -ItemType Directory -Force -Path $dataDir | Out-Null }
                        & robocopy.exe ([string]$rb.appDataBackup) $dataDir /E /COPY:DAT /DCOPY:DAT /XJ /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
                        Write-Host "[RESTORED-DATA] appdata for $($rb.packageFamilyName) -> $dataDir (robocopy exit $LASTEXITCODE)"
                    } else {
                        Write-Host "  App data backup: $($rb.appDataBackup) (rerun with -RestoreAppData after reinstalling to copy it to $dataDir)"
                    }
                }
            }
            'program_uninstall' {
                Write-Host "[MANUAL] Reinstall $($item.name) from the vendor installer/support site."
                if ($rb.registryExportFile) { Write-Host "  Registry export for reference: $($rb.registryExportFile)" }
                $manual++
            }
            'cleanup_temp_user' {
                Write-Host "[IRREVERSIBLE] cleanup_temp_user : temp files were deleted permanently."
                if ($rb.removedManifest) { Write-Host "  Removed manifest: $($rb.removedManifest)" }
                if ($rb.skippedManifest) { Write-Host "  Skipped manifest: $($rb.skippedManifest)" }
                $manual++
            }
            'startup_runonce_remove' {
                $key = [string]$rb.runKey
                $name = [string]$rb.valueName
                $already = $false
                if (Test-Path -LiteralPath $key) {
                    $k = Get-Item -LiteralPath $key
                    if (@($k.GetValueNames()) -contains $name) { $already = $true }
                }
                if ($already) {
                    Write-Host "[SKIP] startup_runonce_remove : $name already exists in RunOnce."
                    $manual++
                    break
                }
                if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                $kind = [string]$rb.valueKind
                if (-not $kind -or $kind -eq 'String') {
                    New-ItemProperty -LiteralPath $key -Name $name -Value ([string]$rb.runValue) -PropertyType String -Force | Out-Null
                } else {
                    if (-not $rb.regFile -or -not (Test-Path -LiteralPath ([string]$rb.regFile) -PathType Leaf)) { throw "RunOnce registry backup not found: $($rb.regFile)" }
                    & reg.exe import ([string]$rb.regFile) | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "reg.exe import failed with exit code $LASTEXITCODE" }
                }
                Write-Host "[RESTORED] startup_runonce_remove : $name"
                $restored++
            }
            'cleanup_wu_download' {
                Write-Host '[IRREVERSIBLE] cleanup_wu_download : update cache files were deleted; Windows re-downloads payloads on demand.'
                if ($rb.removedManifest) { Write-Host "  Removed manifest: $($rb.removedManifest)" }
                if ($rb.skippedManifest) { Write-Host "  Skipped manifest: $($rb.skippedManifest)" }
                $manual++
            }
            'service_startmode_manual' {
                $name = [string]$rb.name
                $svc = Get-Service -Name $name -ErrorAction Stop
                $prev = [string]$rb.previousStartType
                if ($prev -eq 'Automatic') {
                    Set-Service -Name $name -StartupType Automatic -ErrorAction Stop
                } elseif ($prev -eq 'Manual') {
                    Set-Service -Name $name -StartupType Manual -ErrorAction Stop
                } else {
                    if (-not $rb.regFile -or -not (Test-Path -LiteralPath ([string]$rb.regFile) -PathType Leaf)) { throw "Service registry backup not found: $($rb.regFile)" }
                    & reg.exe import ([string]$rb.regFile) | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "reg.exe import failed with exit code $LASTEXITCODE" }
                }
                if ($null -ne $rb.previousDelayedAutoStart) {
                    $regKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $name
                    if ([int]$rb.previousDelayedAutoStart -eq 1) {
                        New-ItemProperty -LiteralPath $regKey -Name 'DelayedAutoStart' -Value 1 -PropertyType DWord -Force | Out-Null
                    } elseif ((Get-Item -LiteralPath $regKey).GetValueNames() -contains 'DelayedAutoStart') {
                        Remove-ItemProperty -LiteralPath $regKey -Name 'DelayedAutoStart' -Force
                    }
                }
                Write-Host "[RESTORED] service_startmode_manual : $name -> $prev"
                $restored++
            }
            default {
                Write-Host "[SKIP] Unsupported actionType '$($item.actionType)' for $($item.name)"
            }
        }
    } catch {
        Write-Host "[FAILED] $($item.actionType) :: $($item.name) :: $($_.Exception.Message)"
        $failed++
    }
}

Write-Host ''
Write-Host "Rollback pass finished: restored=$restored manual/irreversible=$manual failed=$failed"
if ($failed -gt 0) { exit 1 }
exit 0
