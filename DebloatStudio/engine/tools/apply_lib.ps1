#requires -Version 5.1
# Helper library for apply_submission.ps1. Dot-sourced; expects script-scoped config set by the entry script.

function Write-JsonFile {
    param([string]$Path, $Object)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $json = ($Object | ConvertTo-Json -Depth 14) + "`r`n"
    [IO.File]::WriteAllText($Path, $json, $script:Utf8NoBom)
}

function Write-Log {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK'), $Message
    if ($script:LogPath) {
        try { [IO.File]::AppendAllText($script:LogPath, $line + "`r`n", $script:Utf8NoBom) } catch { }
    }
    Write-Host $line
}

function Test-ApplyCancelled {
    # Cooperative cancellation: returns $true when the user asked to stop.
    # Checked only at safe boundaries (between items / between cleanup files),
    # never in the middle of an item, so no action is ever left half-done.
    if (-not $script:CancelFlagPath) { return $false }
    try { return (Test-Path -LiteralPath $script:CancelFlagPath -PathType Leaf) } catch { return $false }
}

function Get-FileSha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function ConvertTo-SafeToken {
    param([string]$Text, [int]$MaxLen = 60)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in ([string]$Text).ToCharArray()) {
        if ([char]::IsLetterOrDigit($ch) -or $ch -eq '.' -or $ch -eq '-' -or $ch -eq '_') {
            [void]$sb.Append($ch)
        } else {
            [void]$sb.Append('_')
        }
    }
    $s = $sb.ToString().Trim('_', '.', '-')
    if (-not $s) { $s = 'item' }
    if ($s.Length -gt $MaxLen) { $s = $s.Substring(0, $MaxLen).TrimEnd('_', '.', '-') }
    if (-not $s) { $s = 'item' }
    return $s
}

function Format-ByteSize {
    param([int64]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return ('{0:N0} B' -f $Bytes)
}

function Convert-RegistryNativeToPsPath {
    param([string]$NativePath)
    if ($NativePath -match '^(?i)HKEY_LOCAL_MACHINE\\(.+)$') { return 'HKLM:\' + $Matches[1] }
    if ($NativePath -match '^(?i)HKEY_CURRENT_USER\\(.+)$') { return 'HKCU:\' + $Matches[1] }
    throw "Unsupported registry hive in path: $NativePath"
}

function Export-RegistryKey {
    param([string]$NativePath, [string]$FilePath)
    $out = (& reg.exe export $NativePath $FilePath /y 2>&1 | Out-String).Trim()
    $code = $LASTEXITCODE
    $exists = Test-Path -LiteralPath $FilePath -PathType Leaf
    $len = 0
    if ($exists) { $len = (Get-Item -LiteralPath $FilePath).Length }
    return @{ ok = ($code -eq 0 -and $exists -and $len -gt 0); exitCode = $code; bytes = $len; output = $out }
}

function Copy-DirectoryBackup {
    param([string]$Source, [string]$Destination)
    if (-not (Test-Path -LiteralPath $Destination -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    }
    try {
        $srcCount = @(Get-ChildItem -LiteralPath $Source -Recurse -File -Force -ErrorAction SilentlyContinue).Count
    } catch { $srcCount = -1 }
    $out = (& robocopy.exe $Source $Destination /E /COPY:DAT /DCOPY:DAT /XJ /R:1 /W:1 /NFL /NDL /NJH /NJS /NP 2>&1 | Out-String)
    $code = $LASTEXITCODE
    try {
        $dstCount = @(Get-ChildItem -LiteralPath $Destination -Recurse -File -Force -ErrorAction SilentlyContinue).Count
    } catch { $dstCount = -1 }
    $ok = ($code -lt 8) -and ($srcCount -ge 0) -and ($dstCount -ge $srcCount)
    $tail = ($out -replace '\s+', ' ').Trim()
    if ($tail.Length -gt 300) { $tail = $tail.Substring($tail.Length - 300) }
    return @{ ok = $ok; exitCode = $code; srcFiles = $srcCount; dstFiles = $dstCount; tail = $tail }
}

# ---------------------------------------------------------------------------
# Live-state checks (read-only)
# ---------------------------------------------------------------------------

function Get-LiveAppx {
    param($ri)
    $d = $ri.details
    $pf = [string]$d.packageFullName
    $pkg = Get-AppxPackage -PackageTypeFilter All -ErrorAction SilentlyContinue | Where-Object { $_.PackageFullName -eq $pf -and -not $_.IsFramework } | Select-Object -First 1
    if (-not $pkg) { return @{ status = 'skip-not-found'; reason = 'AppX package is not installed for the current user.'; data = @{ packageFullName = $pf } } }
    if ([string]$pkg.PackageFamilyName -ne [string]$d.packageFamilyName) {
        return @{ status = 'skip-drift'; reason = 'Live package family name differs from the report.'; data = @{ packageFullName = $pf } }
    }
    $dataDir = Join-Path (Join-Path $script:LocalAppData 'Packages') ([string]$d.packageFamilyName)
    $exists = Test-Path -LiteralPath $dataDir -PathType Container
    return @{
        status = 'ready'
        reason = "Installed for current user (Status=$($pkg.Status))."
        data = @{
            packageFullName = [string]$pkg.PackageFullName
            packageFamilyName = [string]$pkg.PackageFamilyName
            packageName = [string]$pkg.Name
            version = [string]$pkg.Version
            publisher = [string]$pkg.Publisher
            installLocation = [string]$pkg.InstallLocation
            isFramework = [bool]$pkg.IsFramework
            status = [string]$pkg.Status
            dataDir = $dataDir
            dataDirExists = [bool]$exists
        }
    }
}

function Get-LiveProgram {
    param($ri)
    $d = $ri.details
    $native = [string]$d.registryKey
    $regPath = Convert-RegistryNativeToPsPath $native
    if (-not (Test-Path -LiteralPath $regPath -PathType Container)) {
        return @{ status = 'skip-not-found'; reason = 'Uninstall registry key is no longer present.'; data = @{ registryKeyNative = $native } }
    }
    try {
        $props = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
    } catch {
        return @{ status = 'skip-drift'; reason = 'Uninstall registry key could not be read: ' + $_.Exception.Message; data = @{ registryKeyNative = $native } }
    }
    if ([string]$props.DisplayName -ne [string]$ri.name) {
        return @{ status = 'skip-drift'; reason = 'DisplayName differs from the report.'; data = @{ registryKeyNative = $native; displayName = [string]$props.DisplayName } }
    }
    if ($null -eq $props.WindowsInstaller -or [int]$props.WindowsInstaller -ne 1) {
        return @{ status = 'skip-drift'; reason = 'Registry entry is not marked as a Windows Installer (MSI) product.'; data = @{ registryKeyNative = $native } }
    }
    $uninstall = [string]$props.UninstallString
    $m = [regex]::Match($uninstall, '(?i)MsiExec\.exe\s+/I(\{[0-9A-Fa-f\-]{36}\})')
    if (-not $m.Success) {
        return @{ status = 'skip-drift'; reason = 'Registered uninstall command is not the expected MSI product command.'; data = @{ registryKeyNative = $native; uninstallString = $uninstall } }
    }
    $productCode = $m.Groups[1].Value.ToUpperInvariant()
    $leaf = Split-Path -Leaf $regPath
    if ($leaf -ne $productCode) {
        return @{ status = 'skip-drift'; reason = 'MSI product code does not match the registry key.'; data = @{ registryKeyNative = $native; productCode = $productCode } }
    }
    return @{
        status = 'ready'
        reason = "MSI product $productCode still registered."
        data = @{
            registryKeyNative = $native
            registryKeyPs = $regPath
            productCode = $productCode
            displayName = [string]$props.DisplayName
            displayVersion = [string]$props.DisplayVersion
            uninstallString = $uninstall
            quietUninstallString = [string]$props.QuietUninstallString
            estimatedSizeKB = $props.EstimatedSize
        }
    }
}

function Get-LiveStartupShortcut {
    param($ri)
    $d = $ri.details
    $expectedDir = (Join-Path $script:AppData 'Microsoft\Windows\Start Menu\Programs\Startup').TrimEnd('\')
    $reportedDir = ([string]$d.location).TrimEnd('\')
    if ($reportedDir -ne $expectedDir) {
        return @{ status = 'skip-drift'; reason = 'Startup folder location differs from the current user Startup folder.'; data = @{ reportedDir = $reportedDir; expectedDir = $expectedDir } }
    }
    $fileName = [string]$d.name + '.lnk'
    $lnkPath = Join-Path $expectedDir $fileName
    if (-not (Test-Path -LiteralPath $lnkPath -PathType Leaf)) {
        return @{ status = 'skip-not-found'; reason = 'Startup shortcut no longer exists.'; data = @{ lnkPath = $lnkPath } }
    }
    try {
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($lnkPath)
        $target = [string]$sc.TargetPath
        $arguments = [string]$sc.Arguments
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sc)
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($wsh)
    } catch {
        return @{ status = 'skip-drift'; reason = 'Shortcut could not be read: ' + $_.Exception.Message; data = @{ lnkPath = $lnkPath } }
    }
    $targetExists = $false
    if ($target) { $targetExists = Test-Path -LiteralPath $target -PathType Leaf -ErrorAction SilentlyContinue }
    if ($target -and $targetExists) {
        return @{ status = 'skip-drift'; reason = 'Shortcut target now exists; the shortcut is no longer broken.'; data = @{ lnkPath = $lnkPath; target = $target; targetExists = $true } }
    }
    return @{
        status = 'ready'
        reason = 'Dead Startup shortcut still present (empty or missing target).'
        data = @{ lnkPath = $lnkPath; fileName = $fileName; target = $target; arguments = $arguments; targetExists = [bool]$targetExists }
    }
}

function Get-LiveStartupDisable {
    param($ri)
    $d = $ri.details
    $name = [string]$d.name
    $runKey = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    $reportedRunKey = ([string]$d.location).TrimEnd('\')
    if ([string]$d.scope -ne 'HKLM' -or [string]$d.view -ne '32-bit' -or [string]$d.kind -ne 'Run' -or $reportedRunKey -ne $runKey) {
        return @{ status = 'skip-drift'; reason = 'Startup location does not match the expected HKLM 32-bit Run key.'; data = @{ name = $name; reportedRunKey = $reportedRunKey } }
    }
    $runKeyItem = Get-Item -LiteralPath $runKey -ErrorAction SilentlyContinue
    if (-not $runKeyItem) { return @{ status = 'skip-drift'; reason = 'HKLM Run32 key could not be opened.'; data = @{ name = $name } } }
    if (@($runKeyItem.GetValueNames()) -notcontains $name) {
        return @{ status = 'skip-not-found'; reason = 'Run value is no longer present.'; data = @{ name = $name; runKey = $runKey } }
    }
    $runValue = [string]$runKeyItem.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($runValue -ne [string]$d.command) {
        return @{ status = 'skip-drift'; reason = 'Run command differs from the report.'; data = @{ name = $name; runKey = $runKey; currentCommand = $runValue } }
    }
    $approvedKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32'
    $approvedExisted = $false
    $approvedRawHex = $null
    if (Test-Path -LiteralPath $approvedKey -PathType Container) {
        $ak = Get-Item -LiteralPath $approvedKey
        if (@($ak.GetValueNames()) -contains $name) {
            $kind = [string]$ak.GetValueKind($name)
            if ($kind -ne 'Binary') {
                return @{ status = 'skip-drift'; reason = "StartupApproved value is $kind, expected Binary."; data = @{ name = $name; approvedKey = $approvedKey } }
            }
            $raw = [byte[]]$ak.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $approvedExisted = $true
            $approvedRawHex = [BitConverter]::ToString($raw)
            if ($raw.Length -ge 1 -and (($raw[0] -band 1) -eq 1)) {
                return @{ status = 'skip-already-disabled'; reason = 'Startup entry is already disabled in StartupApproved.'; data = @{ name = $name; approvedRawHex = $approvedRawHex } }
            }
        }
    }
    return @{
        status = 'ready'
        reason = 'Run value matches report and StartupApproved is enabled (or absent).'
        data = @{
            name = $name
            valueName = $name
            runKey = $runKey
            runKeyNative = 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            runValue = $runValue
            approvedKey = $approvedKey
            approvedKeyNative = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32'
            approvedExisted = [bool]$approvedExisted
            approvedRawHex = $approvedRawHex
        }
    }
}

function Get-LiveTask {
    param($ri)
    $d = $ri.details
    $taskPath = [string]$d.taskPath
    $taskName = [string]$d.taskName
    $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction SilentlyContinue
    if (-not $task) { return @{ status = 'skip-not-found'; reason = 'Scheduled task no longer exists.'; data = @{ taskPath = $taskPath; taskName = $taskName } } }
    $computed = if ($taskPath -eq '\') { '\' + $taskName } else { $taskPath.TrimEnd('\') + '\' + $taskName }
    if ($computed -ne [string]$d.fullName) {
        return @{ status = 'skip-drift'; reason = 'Scheduled task full name differs from the report.'; data = @{ fullName = $computed } }
    }
    $enabled = [bool]$task.Settings.Enabled
    $state = [string]$task.State
    if (-not $enabled -or $state -eq 'Disabled') {
        return @{ status = 'skip-already-disabled'; reason = 'Scheduled task is already disabled.'; data = @{ fullName = $computed; state = $state; enabled = $enabled } }
    }
    return @{
        status = 'ready'
        reason = "Task present and enabled (State=$state)."
        data = @{
            taskPath = $taskPath
            taskName = $taskName
            fullName = $computed
            state = $state
            enabled = $enabled
            hidden = [bool]$task.Settings.Hidden
            author = [string]$task.Author
            principal = [string]$task.Principal.UserId
        }
    }
}

function Get-LiveCleanup {
    param($ri)
    $d = $ri.details
    $reportUser = [string]$script:Report.host.system.userName
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (-not $me.EndsWith('\' + $reportUser, [StringComparison]::OrdinalIgnoreCase)) {
        return @{ status = 'skip-drift'; reason = "Current identity ($me) does not match report user ($reportUser)."; data = @{} }
    }
    $expectedTemp = Join-Path $script:LocalAppData 'Temp'
    if (-not (Test-Path -LiteralPath $expectedTemp -PathType Container)) {
        return @{ status = 'skip-not-found'; reason = 'Current user Temp folder not found.'; data = @{ tempPath = $expectedTemp } }
    }
    $expectedFull = [IO.Path]::GetFullPath($expectedTemp).TrimEnd('\')
    $reportPath = [string]$d.path
    $reportItem = Get-Item -LiteralPath $reportPath -ErrorAction SilentlyContinue
    if (-not $reportItem -or -not $reportItem.PSIsContainer) {
        return @{ status = 'skip-drift'; reason = 'Reported Temp path is no longer accessible as a folder.'; data = @{ reportPath = $reportPath; tempPath = $expectedFull } }
    }
    $resolvedReport = $reportItem.FullName.TrimEnd('\')
    if ($resolvedReport -ne $expectedFull) {
        return @{ status = 'skip-drift'; reason = 'Reported Temp path does not resolve to the current user LocalAppData Temp folder.'; data = @{ resolvedReport = $resolvedReport; tempPath = $expectedFull } }
    }
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-7)
    return @{
        status = 'ready'
        reason = "Current user Temp folder matched; cutoff UTC $($cutoff.ToString('o'))."
        data = @{
            tempPath = $expectedFull
            reportPath = $reportPath
            cutoffUtc = $cutoff.ToString('o')
            reportUserName = $reportUser
            currentUser = $me
            reportedFileCount = $d.fileCount
            reportedSizeMB = $d.sizeMB
        }
    }
}

function Get-LiveRunOnce {
    param($ri)
    $d = $ri.details
    $name = [string]$d.name
    $runKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    $reported = ([string]$d.location).TrimEnd('\')
    if ([string]$d.scope -ne 'HKCU' -or [string]$d.kind -ne 'RunOnce' -or $reported -ne $runKey.TrimEnd('\')) {
        return @{ status = 'skip-drift'; reason = 'RunOnce location does not match the expected HKCU RunOnce key.'; data = @{ name = $name; reportedLocation = $reported } }
    }
    $key = Get-Item -LiteralPath $runKey -ErrorAction SilentlyContinue
    if (-not $key) { return @{ status = 'skip-not-found'; reason = 'HKCU RunOnce key no longer exists.'; data = @{ name = $name } } }
    if (@($key.GetValueNames()) -notcontains $name) {
        return @{ status = 'skip-not-found'; reason = 'RunOnce value is no longer present (it may have already run or been removed).'; data = @{ name = $name; runKey = $runKey } }
    }
    $value = [string]$key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($value -ne [string]$d.command) {
        return @{ status = 'skip-drift'; reason = 'RunOnce command differs from the report.'; data = @{ name = $name; runKey = $runKey; currentCommand = $value } }
    }
    return @{
        status = 'ready'
        reason = 'RunOnce value matches the report and is still queued for the next logon.'
        data = @{
            name = $name
            runKey = $runKey
            runKeyNative = 'HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
            valueKind = [string]$key.GetValueKind($name)
            runValue = $value
            executablePath = [string]$d.executablePath
        }
    }
}

function Get-LiveWuDownload {
    param($ri)
    $d = $ri.details
    $expected = Join-Path $env:SystemRoot 'SoftwareDistribution\Download'
    $expectedFull = [IO.Path]::GetFullPath($expected).TrimEnd('\')
    $reportedItem = Get-Item -LiteralPath ([string]$d.path) -ErrorAction SilentlyContinue
    if (-not $reportedItem -or -not $reportedItem.PSIsContainer) {
        return @{ status = 'skip-drift'; reason = 'Reported download cache path is no longer accessible as a folder.'; data = @{ reportPath = [string]$d.path } }
    }
    $resolved = [IO.Path]::GetFullPath($reportedItem.FullName).TrimEnd('\')
    if ($resolved -ne $expectedFull) {
        return @{ status = 'skip-drift'; reason = 'Reported path does not resolve to the canonical Windows Update download folder.'; data = @{ resolved = $resolved; expected = $expectedFull } }
    }
    return @{
        status = 'ready'
        reason = 'Windows Update download cache folder present; deleted payloads are re-downloaded by Windows on demand.'
        data = @{
            downloadPath = $expectedFull
            reportPath = [string]$d.path
            reportedFileCount = $d.fileCount
            reportedSizeMB = $d.sizeMB
        }
    }
}

function Get-LiveServiceStart {
    param($ri)
    $d = $ri.details
    $name = [string]$d.name
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $svc) { return @{ status = 'skip-not-found'; reason = 'Service no longer exists.'; data = @{ name = $name } } }
    $startType = [string]$svc.StartType
    if ($startType -eq 'Manual' -or $startType -eq 'Disabled') {
        return @{ status = 'skip-already-changed'; reason = "Service start type is already $startType (not Automatic)."; data = @{ name = $name; startType = $startType } }
    }
    if ($startType -ne 'Automatic') {
        return @{ status = 'skip-drift'; reason = "Service start type is '$startType', expected Automatic."; data = @{ name = $name; startType = $startType } }
    }
    $regKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $name
    $startDword = $null
    $delayed = $null
    if (Test-Path -LiteralPath $regKey) {
        $k = Get-ItemProperty -LiteralPath $regKey -ErrorAction SilentlyContinue
        if ($null -ne $k.Start) { $startDword = [int]$k.Start }
        if ($null -ne $k.DelayedAutoStart) { $delayed = [int]$k.DelayedAutoStart }
    }
    $procId = 0
    try { $procId = [int]$svc.ProcessId } catch { $procId = 0 }
    return @{
        status = 'ready'
        reason = "Service present with Automatic start (Status=$($svc.Status)); setting Manual will not touch the running instance."
        data = @{
            name = $name
            displayName = [string]$svc.DisplayName
            state = [string]$svc.Status
            startType = $startType
            processId = $procId
            regKey = $regKey
            regKeyNative = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\' + $name
            startDword = $startDword
            delayedAutoStart = $delayed
            reportStartMode = [string]$d.startMode
        }
    }
}

function Get-LiveItem {
    param($ri)
    switch ([string]$ri.actionType) {
        'appx_remove' { return Get-LiveAppx $ri }
        'program_uninstall' { return Get-LiveProgram $ri }
        'startup_shortcut_remove' { return Get-LiveStartupShortcut $ri }
        'startup_disable' { return Get-LiveStartupDisable $ri }
        'startup_runonce_remove' { return Get-LiveRunOnce $ri }
        'task_disable' { return Get-LiveTask $ri }
        'cleanup_temp_user' { return Get-LiveCleanup $ri }
        'cleanup_wu_download' { return Get-LiveWuDownload $ri }
        'service_startmode_manual' { return Get-LiveServiceStart $ri }
        default { return @{ status = 'skip-invalid'; reason = "Unsupported action type: $($ri.actionType)"; data = @{} } }
    }
}

# ---------------------------------------------------------------------------
# Temp cleanup planning
# ---------------------------------------------------------------------------

function Get-TempCleanupPlan {
    param([string]$Root, [datetime]$CutoffUtc)
    $candidates = New-Object 'System.Collections.Generic.List[object]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $reparseSkipped = 0
    $allFiles = 0
    $newerFiles = 0
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try {
            $entries = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)
        } catch {
            [void]$errors.Add(('DIR {0} :: {1}' -f $dir, $_.Exception.Message))
            continue
        }
        foreach ($e in $entries) {
            $attr = [IO.FileAttributes]$e.Attributes
            if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $reparseSkipped++; continue }
            if ($e.PSIsContainer) { $stack.Push($e.FullName); continue }
            $allFiles++
            if ($e.LastWriteTimeUtc -lt $CutoffUtc) {
                [void]$candidates.Add([pscustomobject]@{
                    path = [string]$e.FullName
                    length = [int64]$e.Length
                    lastWriteUtc = $e.LastWriteTimeUtc.ToString('o')
                })
            } else {
                $newerFiles++
            }
        }
    }
    $bytes = [int64]0
    foreach ($c in $candidates) { $bytes += [int64]$c.length }
    return @{
        root = $Root
        cutoffUtc = $CutoffUtc.ToString('o')
        cutoffDate = $CutoffUtc
        candidateFiles = $candidates.Count
        candidateBytes = $bytes
        allFiles = $allFiles
        newerFiles = $newerFiles
        reparseSkipped = $reparseSkipped
        scanErrors = @($errors)
        candidates = $candidates
    }
}

# ---------------------------------------------------------------------------
# Full file inventory (used by the Windows Update download cache cleanup)
# ---------------------------------------------------------------------------

function Get-FileInventory {
    param([string]$Root, [int]$MaxFiles = 50000)
    $files = New-Object 'System.Collections.Generic.List[object]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $reparseSkipped = 0
    $truncated = $false
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try {
            $entries = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)
        } catch {
            [void]$errors.Add(('DIR {0} :: {1}' -f $dir, $_.Exception.Message))
            continue
        }
        foreach ($e in $entries) {
            $attr = [IO.FileAttributes]$e.Attributes
            if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $reparseSkipped++; continue }
            if ($e.PSIsContainer) { $stack.Push($e.FullName); continue }
            if ($files.Count -ge $MaxFiles) { $truncated = $true; break }
            [void]$files.Add([pscustomobject]@{
                path = [string]$e.FullName
                length = [int64]$e.Length
                lastWriteUtc = $e.LastWriteTimeUtc.ToString('o')
            })
        }
        if ($truncated) { break }
    }
    $bytes = [int64]0
    foreach ($f in $files) { $bytes += [int64]$f.length }
    return @{
        root = $Root
        files = $files
        fileCount = $files.Count
        totalBytes = $bytes
        reparseSkipped = $reparseSkipped
        truncated = [bool]$truncated
        scanErrors = @($errors)
    }
}

# ---------------------------------------------------------------------------
# Backup phase (no mutations)
# ---------------------------------------------------------------------------

function Backup-AppxItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.reportItem.details
    $pf = [string]$d.packageFullName
    $infoFile = Join-Path $itemDir 'package-info.json'
    Write-JsonFile -Path $infoFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        live = $state.live.data
        reportDetails = $d
    }
    [void]$files.Add($infoFile)

    $manifestOk = $false
    $manifestFile = Join-Path $itemDir 'AppxManifest.xml'
    try {
        $manifest = Get-AppxPackageManifest -Package $pf -ErrorAction Stop
        [IO.File]::WriteAllText($manifestFile, [string]$manifest.OuterXml, $script:Utf8NoBom)
        [void]$files.Add($manifestFile)
        $manifestOk = $true
    } catch {
        [void]$errors.Add('Package manifest export failed: ' + $_.Exception.Message)
    }

    $appDataOk = $true
    $appDataDir = [string]$state.live.data.dataDir
    $appDataBackup = $null
    if ($state.live.data.dataDirExists -and (Test-Path -LiteralPath $appDataDir -PathType Container)) {
        $appDataBackup = Join-Path $itemDir 'appdata'
        $copy = Copy-DirectoryBackup -Source $appDataDir -Destination $appDataBackup
        if ($copy.ok) {
            [void]$files.Add($appDataBackup)
            [void]$notes.Add(("AppData copied: {0} source files, {1} backup files (robocopy exit {2})." -f $copy.srcFiles, $copy.dstFiles, $copy.exitCode))
        } else {
            $appDataOk = $false
            [void]$errors.Add(("AppData backup failed (robocopy exit {0}, source files {1}, backup files {2}): {3}" -f $copy.exitCode, $copy.srcFiles, $copy.dstFiles, $copy.tail))
        }
    } else {
        [void]$notes.Add('No app data folder present at backup time.')
    }

    $rollback = @{
        packageName = [string]$state.live.data.packageName
        packageFullName = $pf
        packageFamilyName = [string]$state.live.data.packageFamilyName
        appDataDir = $appDataDir
        appDataBackup = $appDataBackup
        manifestFile = if ($manifestOk) { $manifestFile } else { $null }
        infoFile = $infoFile
        reinstallHint = [string]$state.reportItem.rollback
    }
    return @{
        ok = ($manifestOk -and $appDataOk)
        files = @($files)
        errors = @($errors)
        notes = ($notes -join ' ')
        rollback = $rollback
    }
}

function Backup-ProgramItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.reportItem.details
    $native = [string]$state.live.data.registryKeyNative
    $regFile = Join-Path $itemDir 'uninstall-key.reg'
    $reg = Export-RegistryKey -NativePath $native -FilePath $regFile
    if ($reg.ok) { [void]$files.Add($regFile) } else { [void]$errors.Add(("Registry export failed (reg.exe exit {0}): {1}" -f $reg.exitCode, $reg.output)) }
    $infoFile = Join-Path $itemDir 'program-info.json'
    Write-JsonFile -Path $infoFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        live = $state.live.data
        reportDetails = $d
        plannedUninstall = @{
            tool = 'msiexec.exe'
            arguments = @('/x', [string]$state.live.data.productCode, '/qn', '/norestart', 'REBOOT=ReallySuppress', 'MSIRESTARTMANAGERCONTROL=Disable')
            noRestart = $true
        }
    }
    [void]$files.Add($infoFile)
    $rollback = @{
        productCode = [string]$state.live.data.productCode
        displayName = [string]$state.live.data.displayName
        registryKeyNative = $native
        registryExportFile = if ($reg.ok) { $regFile } else { $null }
        infoFile = $infoFile
        reinstallHint = [string]$state.reportItem.rollback
    }
    return @{
        ok = [bool]$reg.ok
        files = @($files)
        errors = @($errors)
        notes = 'Uninstall registry key exported for rollback reference; reinstall from vendor if needed.'
        rollback = $rollback
    }
}

function Backup-StartupShortcutItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $src = [string]$state.live.data.lnkPath
    $leaf = [IO.Path]::GetFileName($src)
    $backupFile = Join-Path $itemDir $leaf
    $copyOk = $false
    $srcHash = $null
    $dstHash = $null
    try {
        $srcInfo = Get-Item -LiteralPath $src -Force -ErrorAction Stop
        $srcHash = Get-FileSha256 -Path $src
        Copy-Item -LiteralPath $src -Destination $backupFile -Force -ErrorAction Stop
        $dstInfo = Get-Item -LiteralPath $backupFile -Force -ErrorAction Stop
        $dstHash = Get-FileSha256 -Path $backupFile
        if ($dstInfo.Length -ne $srcInfo.Length -or $dstHash -ne $srcHash) { throw 'Backup copy hash/length mismatch.' }
        $copyOk = $true
        [void]$files.Add($backupFile)
    } catch {
        [void]$errors.Add('Shortcut backup failed: ' + $_.Exception.Message)
    }
    $infoFile = Join-Path $itemDir 'shortcut-info.json'
    Write-JsonFile -Path $infoFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        live = $state.live.data
        backupFile = $backupFile
        sourceSha256 = $srcHash
        backupSha256 = $dstHash
    }
    [void]$files.Add($infoFile)
    $rollback = @{
        lnkPath = $src
        backupLnkFile = if ($copyOk) { $backupFile } else { $null }
        infoFile = $infoFile
    }
    return @{
        ok = $copyOk
        files = @($files)
        errors = @($errors)
        notes = 'Original .lnk copied (SHA-256 verified) before deletion.'
        rollback = $rollback
    }
}

function Backup-StartupDisableItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.live.data
    $approvedReg = Join-Path $itemDir 'StartupApproved-Run32.reg'
    $runReg = Join-Path $itemDir 'Run32.reg'
    $a = Export-RegistryKey -NativePath ([string]$d.approvedKeyNative) -FilePath $approvedReg
    if ($a.ok) { [void]$files.Add($approvedReg) } else { [void]$errors.Add(("StartupApproved registry export failed (reg.exe exit {0}): {1}" -f $a.exitCode, $a.output)) }
    $r = Export-RegistryKey -NativePath ([string]$d.runKeyNative) -FilePath $runReg
    if ($r.ok) { [void]$files.Add($runReg) } else { [void]$errors.Add(("Run registry export failed (reg.exe exit {0}): {1}" -f $r.exitCode, $r.output)) }
    $infoFile = Join-Path $itemDir 'startup-state.json'
    Write-JsonFile -Path $infoFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        live = $d
        plannedWrite = @{
            key = [string]$d.approvedKey
            valueName = [string]$d.valueName
            format = '12-byte REG_BINARY: 03 00 00 00 + current UTC FILETIME (low bit 1 = disabled)'
        }
    }
    [void]$files.Add($infoFile)
    $rollback = @{
        approvedKey = [string]$d.approvedKey
        approvedKeyNative = [string]$d.approvedKeyNative
        valueName = [string]$d.valueName
        approvedExisted = [bool]$d.approvedExisted
        approvedRawHex = $d.approvedRawHex
        runKey = [string]$d.runKey
        runKeyNative = [string]$d.runKeyNative
        runValue = [string]$d.runValue
        approvedRegFile = if ($a.ok) { $approvedReg } else { $null }
        runRegFile = if ($r.ok) { $runReg } else { $null }
        infoFile = $infoFile
    }
    return @{
        ok = ([bool]$a.ok -and [bool]$r.ok)
        files = @($files)
        errors = @($errors)
        notes = 'Both Run32 and StartupApproved\Run32 exported; exact previous raw bytes recorded.'
        rollback = $rollback
    }
}

function Backup-TaskItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.live.data
    $xmlFile = Join-Path $itemDir 'task.xml'
    $xmlOk = $false
    try {
        $xml = Export-ScheduledTask -TaskName ([string]$d.taskName) -TaskPath ([string]$d.taskPath) -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace([string]$xml)) { throw 'Export-ScheduledTask returned empty XML.' }
        [xml]$check = [string]$xml
        if (-not $check.DocumentElement -or $check.DocumentElement.Name -ne 'Task') { throw 'Exported XML root is not <Task>.' }
        [IO.File]::WriteAllText($xmlFile, [string]$xml, [Text.Encoding]::Unicode)
        [void]$files.Add($xmlFile)
        $xmlOk = $true
    } catch {
        [void]$errors.Add('Task XML export failed: ' + $_.Exception.Message)
    }
    $infoFile = Join-Path $itemDir 'task-state.json'
    Write-JsonFile -Path $infoFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        live = $d
        xmlFile = $xmlFile
    }
    [void]$files.Add($infoFile)
    $rollback = @{
        taskPath = [string]$d.taskPath
        taskName = [string]$d.taskName
        fullName = [string]$d.fullName
        previousState = [string]$d.state
        previousEnabled = [bool]$d.enabled
        xmlFile = if ($xmlOk) { $xmlFile } else { $null }
        infoFile = $infoFile
    }
    return @{
        ok = $xmlOk
        files = @($files)
        errors = @($errors)
        notes = 'Full scheduled task XML exported before disabling.'
        rollback = $rollback
    }
}

function Backup-CleanupItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.live.data
    $cutoff = [DateTime]::Parse([string]$d.cutoffUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    $plan = Get-TempCleanupPlan -Root ([string]$d.tempPath) -CutoffUtc $cutoff
    $state.cleanupPlan = $plan
    $candFile = Join-Path $itemDir 'candidates.tsv'
    $sw = New-Object IO.StreamWriter($candFile, $false, $script:Utf8NoBom)
    try {
        [void]$sw.WriteLine("lastWriteUtc`tlength`tpath")
        foreach ($c in $plan.candidates) {
            [void]$sw.WriteLine(("{0}`t{1}`t{2}" -f $c.lastWriteUtc, $c.length, ([string]$c.path -replace "`t", ' ')))
        }
    } finally {
        $sw.Close()
    }
    [void]$files.Add($candFile)
    $preFile = Join-Path $itemDir 'cleanup-pre-state.json'
    Write-JsonFile -Path $preFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        tempPath = $d.tempPath
        cutoffUtc = $plan.cutoffUtc
        candidateFiles = $plan.candidateFiles
        candidateBytes = $plan.candidateBytes
        allFiles = $plan.allFiles
        newerFiles = $plan.newerFiles
        reparseSkipped = $plan.reparseSkipped
        scanErrors = @($plan.scanErrors)
        candidatesFile = $candFile
        rollbackNote = 'Temp file contents are permanently deleted; no file content backup by design (accepted in report rollback note).'
        reportedFileCount = $d.reportedFileCount
        reportedSizeMB = $d.reportedSizeMB
    }
    [void]$files.Add($preFile)
    $rollback = @{
        tempPath = [string]$d.tempPath
        cutoffUtc = $plan.cutoffUtc
        preStateFile = $preFile
        candidatesFile = $candFile
        removedManifest = $null
        skippedManifest = $null
        irreversible = $true
    }
    $warn = ''
    if ($plan.scanErrors.Count -gt 0) { $warn = ("{0} directory scan error(s); inaccessible directories will be skipped." -f $plan.scanErrors.Count) }
    return @{
        ok = $true
        files = @($files)
        errors = @($errors)
        notes = ("Pre-cleanup scan: {0} candidate files, {1} ({2}); {3} newer files left untouched. {4}" -f $plan.candidateFiles, (Format-ByteSize -Bytes $plan.candidateBytes), $plan.candidateBytes, $plan.newerFiles, $warn).Trim()
        rollback = $rollback
    }
}

function Backup-RunOnceItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.live.data
    $regFile = Join-Path $itemDir 'RunOnce.reg'
    $reg = Export-RegistryKey -NativePath ([string]$d.runKeyNative) -FilePath $regFile
    if ($reg.ok) { [void]$files.Add($regFile) } else { [void]$errors.Add(("RunOnce registry export failed (reg.exe exit {0}): {1}" -f $reg.exitCode, $reg.output)) }
    $infoFile = Join-Path $itemDir 'runonce-state.json'
    Write-JsonFile -Path $infoFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        live = $d
        plannedAction = 'Remove only this RunOnce value (Remove-ItemProperty); all other RunOnce values are untouched. No process is stopped.'
    }
    [void]$files.Add($infoFile)
    $rollback = @{
        runKey = [string]$d.runKey
        runKeyNative = [string]$d.runKeyNative
        valueName = [string]$d.name
        valueKind = [string]$d.valueKind
        runValue = [string]$d.runValue
        regFile = if ($reg.ok) { $regFile } else { $null }
        infoFile = $infoFile
    }
    return @{
        ok = [bool]$reg.ok
        files = @($files)
        errors = @($errors)
        notes = 'HKCU RunOnce key exported; exact value name, kind and command recorded.'
        rollback = $rollback
    }
}

function Backup-WuDownloadItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.live.data
    $plan = Get-FileInventory -Root ([string]$d.downloadPath)
    $state.wuPlan = $plan
    $candFile = Join-Path $itemDir 'wu-candidates.tsv'
    $sw = New-Object IO.StreamWriter($candFile, $false, $script:Utf8NoBom)
    try {
        [void]$sw.WriteLine("lastWriteUtc`tlength`tpath")
        foreach ($c in $plan.files) {
            [void]$sw.WriteLine(("{0}`t{1}`t{2}" -f $c.lastWriteUtc, $c.length, ([string]$c.path -replace "`t", ' ')))
        }
    } finally {
        $sw.Close()
    }
    [void]$files.Add($candFile)
    $preFile = Join-Path $itemDir 'wu-pre-state.json'
    Write-JsonFile -Path $preFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        downloadPath = $d.downloadPath
        fileCount = $plan.fileCount
        totalBytes = $plan.totalBytes
        reparseSkipped = $plan.reparseSkipped
        truncated = $plan.truncated
        scanErrors = @($plan.scanErrors)
        candidatesFile = $candFile
        rollbackNote = 'Update payloads are deleted permanently but Windows re-downloads them on demand; no content backup by design (manifest only).'
        reportedFileCount = $d.reportedFileCount
        reportedSizeMB = $d.reportedSizeMB
    }
    [void]$files.Add($preFile)
    $rollback = @{
        downloadPath = [string]$d.downloadPath
        preStateFile = $preFile
        candidatesFile = $candFile
        removedManifest = $null
        skippedManifest = $null
        irreversible = $true
    }
    $warn = ''
    if ($plan.scanErrors.Count -gt 0) { $warn = ("{0} directory scan error(s); inaccessible directories will be skipped." -f $plan.scanErrors.Count) }
    if ($plan.truncated) { $warn = ($warn + ' Inventory truncated at 50000 files; only inventoried files are candidates.').Trim() }
    return @{
        ok = $true
        files = @($files)
        errors = @($errors)
        notes = ("Pre-clear scan: {0} files, {1}; files in use are never deleted; Windows re-downloads payloads on demand. {2}" -f $plan.fileCount, (Format-ByteSize -Bytes $plan.totalBytes), $warn).Trim()
        rollback = $rollback
    }
}

function Backup-ServiceStartItem {
    param($state, [string]$itemDir)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $d = $state.live.data
    $regFile = Join-Path $itemDir 'service-key.reg'
    $reg = Export-RegistryKey -NativePath ([string]$d.regKeyNative) -FilePath $regFile
    if ($reg.ok) { [void]$files.Add($regFile) } else { [void]$errors.Add(("Service registry export failed (reg.exe exit {0}): {1}" -f $reg.exitCode, $reg.output)) }
    $infoFile = Join-Path $itemDir 'service-state.json'
    Write-JsonFile -Path $infoFile -Object @{
        capturedAt = (Get-Date).ToString('o')
        live = $d
        plannedAction = 'Set-Service -StartupType Manual only; the running service instance is NOT stopped.'
    }
    [void]$files.Add($infoFile)
    $rollback = @{
        name = [string]$d.name
        regKeyNative = [string]$d.regKeyNative
        previousStartDword = $d.startDword
        previousDelayedAutoStart = $d.delayedAutoStart
        previousStartType = [string]$d.startType
        regFile = if ($reg.ok) { $regFile } else { $null }
        infoFile = $infoFile
    }
    return @{
        ok = [bool]$reg.ok
        files = @($files)
        errors = @($errors)
        notes = 'Service registry key exported; previous Start/DelayedAutoStart values recorded.'
        rollback = $rollback
    }
}

function Invoke-BackupForItem {
    param($state)
    $folder = '{0:D2}-{1}-{2}' -f [int]$state.index, (ConvertTo-SafeToken ([string]$state.actionType) 30), (ConvertTo-SafeToken ([string]$state.name) 50)
    $itemDir = Join-Path (Join-Path $script:BackupDir 'items') $folder
    New-Item -ItemType Directory -Force -Path $itemDir | Out-Null
    $state.backupItemDir = $itemDir
    try {
        switch ([string]$state.actionType) {
            'appx_remove' { $res = Backup-AppxItem -state $state -itemDir $itemDir }
            'program_uninstall' { $res = Backup-ProgramItem -state $state -itemDir $itemDir }
            'startup_shortcut_remove' { $res = Backup-StartupShortcutItem -state $state -itemDir $itemDir }
            'startup_disable' { $res = Backup-StartupDisableItem -state $state -itemDir $itemDir }
            'task_disable' { $res = Backup-TaskItem -state $state -itemDir $itemDir }
            'cleanup_temp_user' { $res = Backup-CleanupItem -state $state -itemDir $itemDir }
            'startup_runonce_remove' { $res = Backup-RunOnceItem -state $state -itemDir $itemDir }
            'cleanup_wu_download' { $res = Backup-WuDownloadItem -state $state -itemDir $itemDir }
            'service_startmode_manual' { $res = Backup-ServiceStartItem -state $state -itemDir $itemDir }
            default { $res = @{ ok = $false; files = @(); errors = @('Unsupported action type for backup.'); notes = ''; rollback = $null } }
        }
    } catch {
        $res = @{ ok = $false; files = @(); errors = @('Backup exception: ' + $_.Exception.Message); notes = ''; rollback = $null }
    }
    $state.backupFiles = @($res.files)
    $state.backupErrors = @($res.errors)
    $state.backupNotes = [string]$res.notes
    $state.rollbackData = $res.rollback
    $state.backupStatus = if ($res.ok) { 'ok' } else { 'failed' }
    if ($res.ok) {
        Write-Log ("BACKUP_OK idx={0} type={1} name={2} files={3} notes={4}" -f $state.index, $state.actionType, $state.name, @($res.files).Count, $state.backupNotes)
    } else {
        Write-Log ("BACKUP_FAILED idx={0} type={1} name={2} errors={3}" -f $state.index, $state.actionType, $state.name, (@($res.errors) -join ' | '))
    }
    return $state
}

# ---------------------------------------------------------------------------
# Apply phase (mutations; only called after backups are written)
# ---------------------------------------------------------------------------

function Invoke-ApplyAppx {
    param($state)
    $pf = [string]$state.live.data.packageFullName
    Remove-AppxPackage -Package $pf -ErrorAction Stop
    $after = $null
    for ($i = 0; $i -lt 8; $i++) {
        $after = Get-AppxPackage -PackageTypeFilter All -ErrorAction SilentlyContinue | Where-Object { $_.PackageFullName -eq $pf } | Select-Object -First 1
        if (-not $after) { break }
        Start-Sleep -Milliseconds 400
    }
    if ($after) { throw "Package is still registered for the current user after Remove-AppxPackage: $pf" }
    return @{ message = "AppX package removed for current user: $pf"; verification = @{ installedAfter = $false; packageFullName = $pf } }
}

function Invoke-ApplyProgram {
    param($state)
    $productCode = [string]$state.live.data.productCode
    $msiLog = Join-Path $script:LogDir ($script:RunId + '-msi.log')
    $msiExe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $msiArgs = '/x {0} /qn /norestart REBOOT=ReallySuppress MSIRESTARTMANAGERCONTROL=Disable /L*v "{1}"' -f $productCode, $msiLog
    $p = Start-Process -FilePath $msiExe -ArgumentList $msiArgs -PassThru -WindowStyle Hidden
    Wait-Process -Id $p.Id -Timeout 600 -ErrorAction SilentlyContinue
    $p.Refresh()
    if (-not $p.HasExited) {
        throw "msiexec uninstall still running after 600 seconds (PID $($p.Id)); left running, not terminated."
    }
    $code = [int]$p.ExitCode
    if ($code -ne 0 -and $code -ne 3010) { throw "msiexec /x returned exit code $code (see $msiLog)" }
    $regPath = [string]$state.live.data.registryKeyPs
    if (Test-Path -LiteralPath $regPath) { throw "msiexec exited $code but uninstall registry key is still present." }
    return @{
        message = "MSI uninstall completed (exit $code, no restart requested)."
        verification = @{ exitCode = $code; rebootRequired = ($code -eq 3010); msiLog = $msiLog; registryKeyPresentAfter = $false; productCode = $productCode }
    }
}

function Invoke-ApplyStartupShortcut {
    param($state)
    $lnk = [string]$state.live.data.lnkPath
    if (-not (Test-Path -LiteralPath $lnk -PathType Leaf)) {
        return @{ message = "Startup shortcut already absent: $lnk"; verification = @{ existsAfter = $false; alreadyAbsent = $true } }
    }
    Remove-Item -LiteralPath $lnk -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $lnk) { throw "Startup shortcut still exists after Remove-Item: $lnk" }
    return @{ message = "Deleted dead Startup shortcut: $lnk"; verification = @{ existsAfter = $false } }
}

function Invoke-ApplyStartupDisable {
    param($state)
    $d = $state.live.data
    $approvedKey = [string]$d.approvedKey
    $name = [string]$d.valueName
    $ft = [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc())
    $bytes = New-Object byte[] 12
    $bytes[0] = 3
    for ($i = 0; $i -lt 8; $i++) { $bytes[4 + $i] = $ft[$i] }
    if (-not (Test-Path -LiteralPath $approvedKey -PathType Container)) { New-Item -Path $approvedKey -Force | Out-Null }
    New-ItemProperty -LiteralPath $approvedKey -Name $name -Value ([byte[]]$bytes) -PropertyType Binary -Force -ErrorAction Stop | Out-Null
    $ak = Get-Item -LiteralPath $approvedKey -ErrorAction Stop
    $raw = [byte[]]$ak.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if (-not $raw -or $raw.Length -lt 1 -or (($raw[0] -band 1) -ne 1)) {
        throw 'StartupApproved write verification failed (low bit is not 1).'
    }
    $runKeyItem = Get-Item -LiteralPath ([string]$d.runKey) -ErrorAction Stop
    $runAfter = [string]$runKeyItem.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($runAfter -ne [string]$d.runValue) { throw 'Run value changed unexpectedly during StartupApproved write.' }
    return @{
        message = "StartupApproved disabled value written for $name (Run value untouched)."
        verification = @{
            approvedRawHexAfter = [BitConverter]::ToString($raw)
            approvedKey = $approvedKey
            runValue = $runAfter
            runValueUnchanged = $true
        }
    }
}

function Invoke-ApplyTask {
    param($state)
    $taskPath = [string]$state.live.data.taskPath
    $taskName = [string]$state.live.data.taskName
    Disable-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop | Out-Null
    $after = $null
    for ($i = 0; $i -lt 8; $i++) {
        $after = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop
        if ($after -and (-not [bool]$after.Settings.Enabled) -and ([string]$after.State -eq 'Disabled')) { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $after -or [bool]$after.Settings.Enabled -or ([string]$after.State -ne 'Disabled')) {
        throw 'Task disable verification failed (task is not in Disabled state).'
    }
    return @{
        message = "Scheduled task disabled: $($state.live.data.fullName)"
        verification = @{ stateAfter = [string]$after.State; enabledAfter = [bool]$after.Settings.Enabled }
    }
}

function Invoke-ApplyTempCleanup {
    param($state)
    $plan = $state.cleanupPlan
    if (-not $plan) { throw 'Cleanup plan is missing; refusing to delete Temp files without pre-state.' }
    $removedLog = Join-Path $script:LogDir ($script:RunId + '-temp-removed.tsv')
    $skippedLog = Join-Path $script:LogDir ($script:RunId + '-temp-skipped.tsv')
    $removed = 0
    $removedBytes = [int64]0
    $skippedLocked = 0
    $skippedOther = 0
    $skippedGone = 0
    $cancelled = $false
    $cutoff = [datetime]$plan.cutoffDate
    $rw = New-Object IO.StreamWriter($removedLog, $false, $script:Utf8NoBom)
    $sw = New-Object IO.StreamWriter($skippedLog, $false, $script:Utf8NoBom)
    try {
        [void]$rw.WriteLine("removedUtc`tsizeBytes`tlastWriteUtc`tpath")
        [void]$sw.WriteLine("detectedUtc`treason`tpath")
        $fileIdx = 0
        foreach ($cand in $plan.candidates) {
            $fileIdx++
            if ((($fileIdx -band 127) -eq 0) -and (Test-ApplyCancelled)) {
                $cancelled = $true
                Write-Log ("CLEANUP_CANCELLED idx={0} stopped after {1} file(s) processed" -f $state.index, ($fileIdx - 1))
                break
            }
            $p = [string]$cand.path
            $fi = $null
            try {
                if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $skippedGone++; [void]$sw.WriteLine(("{0}`tvanished`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p)); continue }
                $fi = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                if (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $skippedOther++; [void]$sw.WriteLine(("{0}`treparse-point`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p)); continue }
                if (-not ($fi.LastWriteTimeUtc -lt $cutoff)) { continue }
            } catch {
                $skippedOther++
                [void]$sw.WriteLine(("{0}`tmetadata-error:{1}`t{2}" -f (Get-Date).ToUniversalTime().ToString('o'), ($_.Exception.Message -replace "[`t`r`n]+", ' '), $p))
                continue
            }
            $probe = $null
            $inUse = $false
            try {
                $probe = [IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
            } catch [IO.IOException] {
                $inUse = $true
            } catch [UnauthorizedAccessException] {
                $inUse = $true
            } catch {
                $inUse = $true
            } finally {
                if ($probe) { try { $probe.Close(); $probe.Dispose() } catch { } }
            }
            if ($inUse) {
                $skippedLocked++
                [void]$sw.WriteLine(("{0}`tin-use-or-locked`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p))
                continue
            }
            $deleted = $false
            $failure = $null
            try {
                Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                $deleted = $true
            } catch {
                $failure = $_.Exception.Message
                try {
                    $fi2 = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                    if (($fi2.Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) {
                        $fi2.Attributes = ($fi2.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly))
                        Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                        $deleted = $true
                    }
                } catch {
                    $failure = $_.Exception.Message
                }
            }
            if (-not $deleted) {
                if (-not (Test-Path -LiteralPath $p)) {
                    $skippedGone++
                    [void]$sw.WriteLine(("{0}`tvanished`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p))
                } else {
                    $skippedOther++
                    [void]$sw.WriteLine(("{0}`tdelete-failed:{1}`t{2}" -f (Get-Date).ToUniversalTime().ToString('o'), ([string]$failure -replace "[`t`r`n]+", ' '), $p))
                }
                continue
            }
            $removed++
            $removedBytes += [int64]$cand.length
            [void]$rw.WriteLine(("{0}`t{1}`t{2}`t{3}" -f (Get-Date).ToUniversalTime().ToString('o'), [int64]$cand.length, $cand.lastWriteUtc, $p))
            if ($script:Options.logLevel -eq 'verbose') { Write-Log ("TEMP_FILE_REMOVED {0}" -f $p) }
        }
    } finally {
        $rw.Close()
        $sw.Close()
    }
    $script:LastTempRemoved = $removedLog
    $script:LastTempSkipped = $skippedLog
    if ($state.rollbackData) {
        $state.rollbackData.removedManifest = $removedLog
        $state.rollbackData.skippedManifest = $skippedLog
    }
    $cancelNote = if ($cancelled) { ' CANCELLATION REQUESTED: stopped at a safe point; remaining files untouched.' } else { '' }
    return @{
        message = ("Temp cleanup finished: removed {0} files ({1}); skipped locked/in-use {2}, other {3}, vanished {4}.{5} Removed manifest: {6}" -f $removed, (Format-ByteSize -Bytes $removedBytes), $skippedLocked, $skippedOther, $skippedGone, $cancelNote, $removedLog)
        cancelled = [bool]$cancelled
        verification = @{
            removed = $removed
            removedBytes = $removedBytes
            removedBytesLabel = Format-ByteSize -Bytes $removedBytes
            skippedLocked = $skippedLocked
            skippedOther = $skippedOther
            skippedGone = $skippedGone
            candidates = $plan.candidateFiles
            candidateBytes = $plan.candidateBytes
            removedManifest = $removedLog
            skippedManifest = $skippedLog
            scanErrors = @($plan.scanErrors)
            cancelled = [bool]$cancelled
        }
    }
}

function Invoke-ApplyRunOnce {
    param($state)
    $d = $state.live.data
    $name = [string]$d.name
    $key = [string]$d.runKey
    $ki = Get-Item -LiteralPath $key -ErrorAction Stop
    if (@($ki.GetValueNames()) -notcontains $name) {
        return @{ message = "RunOnce value already absent: $name"; verification = @{ presentAfter = $false; alreadyAbsent = $true }; cancelled = $false }
    }
    $cur = [string]$ki.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($cur -ne [string]$d.runValue) { throw "RunOnce value changed since backup; refusing to remove: $name" }
    Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction Stop
    $ki2 = Get-Item -LiteralPath $key
    if (@($ki2.GetValueNames()) -contains $name) { throw "RunOnce value still present after removal: $name" }
    return @{
        message = "Removed pending RunOnce value: $name (no process was stopped; other RunOnce values untouched)."
        verification = @{ presentAfter = $false; valueName = $name }
        cancelled = $false
    }
}

function Invoke-ApplyWuCleanup {
    param($state)
    $d = $state.live.data
    # Fresh inventory at apply time (mirrors the temp-cleanup re-plan); the backup-time
    # plan is only a pre-state record. Deletion logic intentionally mirrors
    # Invoke-ApplyTempCleanup: probe for exclusive access, skip locked/in-use/reparse.
    $plan = Get-FileInventory -Root ([string]$d.downloadPath)
    $state.wuPlan = $plan
    Write-Log ("WU_REPLAN idx={0} files={1} bytes={2} reparseSkipped={3} scanErrors={4}" -f $state.index, $plan.fileCount, $plan.totalBytes, $plan.reparseSkipped, @($plan.scanErrors).Count)
    $removedLog = Join-Path $script:LogDir ($script:RunId + '-wu-removed.tsv')
    $skippedLog = Join-Path $script:LogDir ($script:RunId + '-wu-skipped.tsv')
    $removed = 0
    $removedBytes = [int64]0
    $skippedLocked = 0
    $skippedOther = 0
    $skippedGone = 0
    $cancelled = $false
    $rw = New-Object IO.StreamWriter($removedLog, $false, $script:Utf8NoBom)
    $sw = New-Object IO.StreamWriter($skippedLog, $false, $script:Utf8NoBom)
    try {
        [void]$rw.WriteLine("removedUtc`tsizeBytes`tlastWriteUtc`tpath")
        [void]$sw.WriteLine("detectedUtc`treason`tpath")
        $fileIdx = 0
        foreach ($cand in $plan.files) {
            $fileIdx++
            if ((($fileIdx -band 127) -eq 0) -and (Test-ApplyCancelled)) {
                $cancelled = $true
                Write-Log ("CLEANUP_CANCELLED idx={0} stopped after {1} file(s) processed" -f $state.index, ($fileIdx - 1))
                break
            }
            $p = [string]$cand.path
            $fi = $null
            try {
                if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $skippedGone++; [void]$sw.WriteLine(("{0}`tvansished`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p)); continue }
                $fi = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                if (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $skippedOther++; [void]$sw.WriteLine(("{0}`treparse-point`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p)); continue }
            } catch {
                $skippedOther++
                [void]$sw.WriteLine(("{0}`tmetadata-error:{1}`t{2}" -f (Get-Date).ToUniversalTime().ToString('o'), ($_.Exception.Message -replace "[`t`r`n]+", ' '), $p))
                continue
            }
            $probe = $null
            $inUse = $false
            try {
                $probe = [IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
            } catch [IO.IOException] {
                $inUse = $true
            } catch [UnauthorizedAccessException] {
                $inUse = $true
            } catch {
                $inUse = $true
            } finally {
                if ($probe) { try { $probe.Close(); $probe.Dispose() } catch { } }
            }
            if ($inUse) {
                $skippedLocked++
                [void]$sw.WriteLine(("{0}`tin-use-or-locked`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p))
                continue
            }
            $deleted = $false
            $failure = $null
            try {
                Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                $deleted = $true
            } catch {
                $failure = $_.Exception.Message
                try {
                    $fi2 = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                    if (($fi2.Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) {
                        $fi2.Attributes = ($fi2.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly))
                        Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                        $deleted = $true
                    }
                } catch {
                    $failure = $_.Exception.Message
                }
            }
            if (-not $deleted) {
                if (-not (Test-Path -LiteralPath $p)) {
                    $skippedGone++
                    [void]$sw.WriteLine(("{0}`tvansished`t{1}" -f (Get-Date).ToUniversalTime().ToString('o'), $p))
                } else {
                    $skippedOther++
                    [void]$sw.WriteLine(("{0}`tdelete-failed:{1}`t{2}" -f (Get-Date).ToUniversalTime().ToString('o'), ([string]$failure -replace "[`t`r`n]+", ' '), $p))
                }
                continue
            }
            $removed++
            $removedBytes += [int64]$cand.length
            [void]$rw.WriteLine(("{0}`t{1}`t{2}`t{3}" -f (Get-Date).ToUniversalTime().ToString('o'), [int64]$cand.length, $cand.lastWriteUtc, $p))
            if ($script:Options.logLevel -eq 'verbose') { Write-Log ("WU_FILE_REMOVED {0}" -f $p) }
        }
    } finally {
        $rw.Close()
        $sw.Close()
    }
    $script:LastWuRemoved = $removedLog
    $script:LastWuSkipped = $skippedLog
    if ($state.rollbackData) {
        $state.rollbackData.removedManifest = $removedLog
        $state.rollbackData.skippedManifest = $skippedLog
    }
    $cancelNote = if ($cancelled) { ' CANCELLATION REQUESTED: stopped at a safe point; remaining files untouched.' } else { '' }
    return @{
        message = ("Windows Update download cache cleared: removed {0} files ({1}); skipped in-use/locked {2}, other {3}, vanished {4}.{5} Removed manifest: {6}" -f $removed, (Format-ByteSize -Bytes $removedBytes), $skippedLocked, $skippedOther, $skippedGone, $cancelNote, $removedLog)
        cancelled = [bool]$cancelled
        verification = @{
            removed = $removed
            removedBytes = $removedBytes
            removedBytesLabel = Format-ByteSize -Bytes $removedBytes
            skippedLocked = $skippedLocked
            skippedOther = $skippedOther
            skippedGone = $skippedGone
            inventoryFiles = $plan.fileCount
            inventoryBytes = $plan.totalBytes
            reparseSkipped = $plan.reparseSkipped
            truncated = $plan.truncated
            serviceStopped = $false
            removedManifest = $removedLog
            skippedManifest = $skippedLog
            scanErrors = @($plan.scanErrors)
            cancelled = [bool]$cancelled
        }
    }
}

function Invoke-ApplyServiceStart {
    param($state)
    $d = $state.live.data
    $name = [string]$d.name
    $svc = Get-Service -Name $name -ErrorAction Stop
    if ([string]$svc.StartType -ne 'Automatic') {
        throw "Service start type changed since backup ($($svc.StartType)); refusing to modify: $name"
    }
    Set-Service -Name $name -StartupType Manual -ErrorAction Stop
    $after = $null
    for ($i = 0; $i -lt 8; $i++) {
        $after = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($after -and [string]$after.StartType -eq 'Manual') { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $after -or [string]$after.StartType -ne 'Manual') {
        throw 'Service start mode verification failed (start type is not Manual after Set-Service).'
    }
    return @{
        message = "Service start mode set to Manual: $name (running instance was not stopped; only next-boot autostart changed)."
        verification = @{
            startTypeAfter = [string]$after.StartType
            statusAfter = [string]$after.Status
            processStopped = $false
        }
        cancelled = $false
    }
}

function Invoke-ApplyForItem {
    param($state)
    try {
        switch ([string]$state.actionType) {
            'appx_remove' { $res = Invoke-ApplyAppx -state $state }
            'program_uninstall' { $res = Invoke-ApplyProgram -state $state }
            'startup_shortcut_remove' { $res = Invoke-ApplyStartupShortcut -state $state }
            'startup_disable' { $res = Invoke-ApplyStartupDisable -state $state }
            'startup_runonce_remove' { $res = Invoke-ApplyRunOnce -state $state }
            'task_disable' { $res = Invoke-ApplyTask -state $state }
            'cleanup_temp_user' { $res = Invoke-ApplyTempCleanup -state $state }
            'cleanup_wu_download' { $res = Invoke-ApplyWuCleanup -state $state }
            'service_startmode_manual' { $res = Invoke-ApplyServiceStart -state $state }
            default { throw "Unsupported action type: $($state.actionType)" }
        }
        if ($res.cancelled) {
            $state.applyStatus = 'cancelled'
            $state.applied = $false
            $state.applyMessage = [string]$res.message
            $state.verification = $res.verification
            Write-Log ("ITEM_CANCELLED idx={0} type={1} name={2} message={3}" -f $state.index, $state.actionType, $state.name, $state.applyMessage)
        } else {
            $state.applyStatus = 'applied'
            $state.applied = $true
            $state.applyMessage = [string]$res.message
            $state.verification = $res.verification
            Write-Log ("ITEM_APPLIED idx={0} type={1} name={2} message={3}" -f $state.index, $state.actionType, $state.name, $state.applyMessage)
        }
    } catch {
        $state.applyStatus = 'failed'
        $state.applied = $false
        $state.applyMessage = $_.Exception.Message
        $state.error = $_.Exception.Message
        Write-Log ("ITEM_FAILED idx={0} type={1} name={2} error={3}" -f $state.index, $state.actionType, $state.name, $state.applyMessage)
    }
    return $state
}
