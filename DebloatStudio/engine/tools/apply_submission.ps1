#requires -Version 5.1
<#
.SYNOPSIS
Applies the user's submitted debloat selection safely: validate submission, re-validate live state,
write backups/rollback artifacts, then elevate through UAC and apply only the approved actions.

.DESCRIPTION
Normal run (non-elevated):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<app>\engine\tools\apply_submission.ps1"
    - Reads the newest <home>\submissions\submission-*.json (or -SubmissionPath) and <home>\data\report.json.
    - Strictly validates the submission (schema, status, report timestamp, counts, item fields, caution confirmation).
    - Re-validates every selected item against live state.
    - Writes backups + rollback artifacts under <home>\backups\run-<runId>\ (nothing is changed yet).
    - Only then requests elevation (UAC) and runs this script's -ApplyFrom worker, waits for it, and logs the result.

Prepare only (no elevation, no system changes; backups are still written for inspection):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<app>\engine\tools\apply_submission.ps1" -PrepareOnly

Elevated worker (invoked automatically; do not run non-elevated):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<app>\engine\tools\apply_submission.ps1" -ApplyFrom "<backup run dir>"

<home> resolves to DEBLOAT_STUDIO_HOME (or DEBLOAT_STUDIO_PROGRAM), otherwise to the app root
(two levels above engine\tools). Pre-apply options (logLevel, prepareOnly, keepRecentRuns,
openLogsAfterApply) are read from the submission's optional "options" block; defaults are used
when absent. Cancellation is cooperative: <home>\data\cancel-apply.flag is checked at safe
boundaries (between items / between cleanup files) and never interrupts an action mid-flight.

Exit codes:
    0  completed; all items that were ready at prepare time applied
    1  completed but one or more items failed to apply
    2  usage / elevated-worker precondition error
    3  submission/report validation failed or no submission found (no backups, no changes)
    4  UAC elevation was cancelled or failed to start (backups exist, no changes)
    5  prepare/backup fatal error (no changes)
    6  apply aborted by safety check (hash/identity/path drift), no changes made by that phase
    7  cancelled by the user at a safe boundary (already-applied items are kept; all remaining
       items are marked skipped-cancelled; scan report, selections and settings are untouched)
#>
[CmdletBinding()]
param(
    [string]$SubmissionPath,
    [string]$ApplyFrom,
    [switch]$PrepareOnly
)

$ErrorActionPreference = 'Stop'

$script:Utf8NoBom = New-Object System.Text.UTF8Encoding -ArgumentList @($false)
$script:ToolDir = $PSScriptRoot
$script:ScriptPath = if ($PSCommandPath) { $PSCommandPath } else { Join-Path $PSScriptRoot 'apply_submission.ps1' }
$script:EngineDir = Split-Path -Parent $PSScriptRoot
if ($env:DEBLOAT_STUDIO_HOME) {
    $script:Root = $env:DEBLOAT_STUDIO_HOME
} elseif ($env:DEBLOAT_STUDIO_PROGRAM) {
    $script:Root = $env:DEBLOAT_STUDIO_PROGRAM
} else {
    $script:Root = Split-Path -Parent $script:EngineDir
}
$script:SubmissionsDir = Join-Path $script:Root 'submissions'
$script:LogsDir = Join-Path $script:Root 'logs'
$script:BackupsDir = Join-Path $script:Root 'backups'
$script:ReportPath = Join-Path $script:Root 'data\report.json'
$script:CancelFlagPath = Join-Path $script:Root 'data\cancel-apply.flag'
. (Join-Path $PSScriptRoot 'apply_lib.ps1')
$script:Options = [ordered]@{ logLevel = 'standard'; prepareOnly = $false; keepRecentRuns = 10; openLogsAfterApply = $false }

function Convert-RollbackToHashtable {
    param($Object)
    if ($null -eq $Object) { return $null }
    $h = @{}
    foreach ($p in $Object.PSObject.Properties) { $h[$p.Name] = $p.Value }
    return $h
}

function Add-ElevationFailureToManifest {
    param($Manifest, [string]$ManifestPath, [string]$Message)
    try {
        $Manifest.status = 'elevation-failed'
        $Manifest.elevation = [ordered]@{
            ok = $false
            error = $Message
            at = (Get-Date).ToString('o')
        }
        Write-JsonFile -Path $ManifestPath -Object $Manifest
    } catch {
        # best effort only; the log still records the failure
    }
}

# ===========================================================================
# PREPARE PHASE (non-elevated; backup artifacts only, zero system changes)
# ===========================================================================

function Invoke-PreparePhase {
    $runId = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupDir = Join-Path $script:BackupsDir ("run-{0}" -f $runId)
    $suffix = 1
    while (Test-Path -LiteralPath $backupDir) {
        $suffix++
        $backupDir = Join-Path $script:BackupsDir ("run-{0}-{1}" -f $runId, $suffix)
    }
    if ($suffix -gt 1) { $runId = "$runId-$suffix" }

    if (-not (Test-Path -LiteralPath $script:LogsDir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $script:LogsDir | Out-Null
    }
    $script:RunId = $runId
    $script:LogDir = $script:LogsDir
    $script:BackupDir = $backupDir
    $script:LogPath = Join-Path $script:LogsDir ("apply-{0}-prepare.txt" -f $runId)
    $startedAt = (Get-Date).ToString('o')
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    Write-Log ("PREPARE_START runId={0} identity={1} elevated={2} pid={3} host={4}" -f $runId, $identity, $isAdmin, $PID, $env:COMPUTERNAME)

    # ---- Resolve inputs ---------------------------------------------------
    if ([string]::IsNullOrWhiteSpace($SubmissionPath)) {
        if (-not (Test-Path -LiteralPath $script:SubmissionsDir -PathType Container)) {
            Write-Log ("PREPARE_ABORT submissions directory not found: {0}" -f $script:SubmissionsDir)
            exit 3
        }
        $candidate = Get-ChildItem -LiteralPath $script:SubmissionsDir -Filter 'submission-*.json' -File |
            Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if (-not $candidate) {
            Write-Log ("PREPARE_ABORT no submission-*.json found in {0}" -f $script:SubmissionsDir)
            exit 3
        }
        $SubmissionPath = $candidate.FullName
    }
    if (-not (Test-Path -LiteralPath $SubmissionPath -PathType Leaf)) {
        Write-Log ("PREPARE_ABORT submission file not found: {0}" -f $SubmissionPath)
        exit 3
    }
    if (-not (Test-Path -LiteralPath $script:ReportPath -PathType Leaf)) {
        Write-Log ("PREPARE_ABORT report file not found: {0}" -f $script:ReportPath)
        exit 3
    }
    $SubmissionPath = (Resolve-Path -LiteralPath $SubmissionPath).Path
    Write-Log ("INPUT submission={0}" -f $SubmissionPath)
    Write-Log ("INPUT report={0}" -f $script:ReportPath)

    # ---- Load & validate submission against report ------------------------
    try {
        $sub = Get-Content -Raw -LiteralPath $SubmissionPath -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-Log ("PREPARE_ABORT submission JSON could not be parsed: {0}" -f $_.Exception.Message)
        exit 3
    }
    try {
        $rep = Get-Content -Raw -LiteralPath $script:ReportPath -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-Log ("PREPARE_ABORT report JSON could not be parsed: {0}" -f $_.Exception.Message)
        exit 3
    }
    $script:Report = $rep

    # ---- Pre-apply options (all optional; sane defaults when absent) -------
    try {
        $opts = $sub.options
        if ($null -ne $opts) {
            if ($opts.PSObject.Properties['logLevel'] -and @('standard', 'verbose') -contains ([string]$opts.logLevel).ToLowerInvariant()) {
                $script:Options.logLevel = ([string]$opts.logLevel).ToLowerInvariant()
            }
            if ($opts.PSObject.Properties['prepareOnly']) { $script:Options.prepareOnly = [bool]$opts.prepareOnly }
            if ($opts.PSObject.Properties['keepRecentRuns']) {
                $kr = 0
                if ([int]::TryParse([string]$opts.keepRecentRuns, [ref]$kr) -and $kr -ge 1 -and $kr -le 100) { $script:Options.keepRecentRuns = $kr }
            }
            if ($opts.PSObject.Properties['openLogsAfterApply']) { $script:Options.openLogsAfterApply = [bool]$opts.openLogsAfterApply }
        }
    } catch { }
    Write-Log ("OPTIONS logLevel={0} prepareOnly={1} keepRecentRuns={2} openLogsAfterApply={3}" -f $script:Options.logLevel, $script:Options.prepareOnly, $script:Options.keepRecentRuns, $script:Options.openLogsAfterApply)

    $errs = New-Object 'System.Collections.Generic.List[string]'
    if ([int]$sub.schemaVersion -ne 1) { [void]$errs.Add("schemaVersion is '$($sub.schemaVersion)', expected 1") }
    if ([string]$sub.kind -ne 'debloat-selection-submission') { [void]$errs.Add("kind is '$($sub.kind)'") }
    if ([string]$sub.status -ne 'pending-application') { [void]$errs.Add("status is '$($sub.status)', expected pending-application") }
    if ([string]::IsNullOrWhiteSpace([string]$sub.submissionId)) { [void]$errs.Add('submissionId is empty') }
    if ([string]$sub.reportGeneratedAt -ne [string]$rep.generatedAt) {
        [void]$errs.Add("reportGeneratedAt drift: submission='$($sub.reportGeneratedAt)' report='$($rep.generatedAt)'")
    }
    $subItems = @($sub.items)
    if ($subItems.Count -eq 0) { [void]$errs.Add('submission has no items') }
    $sel = $sub.selection
    if ($null -eq $sel) {
        [void]$errs.Add('selection block missing')
    } else {
        $recCount = @($subItems | Where-Object { [string]$_.verdict -eq 'BLOAT-RECOMMENDED' }).Count
        $cauCount = @($subItems | Where-Object { [string]$_.verdict -eq 'BLOAT-CAUTION' }).Count
        $cauConfCount = @($subItems | Where-Object { [string]$_.verdict -eq 'BLOAT-CAUTION' -and $_.confirmed -eq $true }).Count
        if ([int]$sel.total -ne $subItems.Count) { [void]$errs.Add("selection.total=$($sel.total) but items=$($subItems.Count)") }
        if ([int]$sel.recommended -ne $recCount) { [void]$errs.Add("selection.recommended=$($sel.recommended) but items=$recCount") }
        if ([int]$sel.caution -ne $cauCount) { [void]$errs.Add("selection.caution=$($sel.caution) but items=$cauCount") }
        if ([int]$sel.cautionConfirmed -ne $cauConfCount) { [void]$errs.Add("selection.cautionConfirmed=$($sel.cautionConfirmed) but items=$cauConfCount") }
    }

    $byId = @{}
    foreach ($ri in @($rep.items)) { $byId[[string]$ri.id] = $ri }
    $supportedActions = @('appx_remove', 'program_uninstall', 'startup_shortcut_remove', 'startup_disable', 'startup_runonce_remove', 'task_disable', 'cleanup_temp_user', 'cleanup_wu_download', 'service_startmode_manual')
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $knownSizeSum = 0.0
    $pos = 0
    foreach ($it in $subItems) {
        $pos++
        $id = [string]$it.id
        if ([string]::IsNullOrWhiteSpace($id)) { [void]$errs.Add("[$pos] empty item id"); continue }
        if (-not $seen.Add($id)) { [void]$errs.Add("[$pos] duplicate id: $id") }
        if (-not $byId.ContainsKey($id)) { [void]$errs.Add("[$pos] id not found in report: $id"); continue }
        $ri = $byId[$id]
        if ([string]$ri.category -ne [string]$it.category) { [void]$errs.Add("[$pos] category mismatch for $id") }
        if ([string]$ri.name -ne [string]$it.name) { [void]$errs.Add("[$pos] name mismatch for $id") }
        if ([string]$ri.verdict -ne [string]$it.verdict) { [void]$errs.Add("[$pos] verdict mismatch for $id") }
        if ([string]$ri.actionType -ne [string]$it.actionType) { [void]$errs.Add("[$pos] actionType mismatch for $id") }
        if ([string]$ri.status -ne 'actionable') { [void]$errs.Add("[$pos] report status '$($ri.status)' is not actionable for $id") }
        if ($ri.selectable -ne $true) { [void]$errs.Add("[$pos] not selectable in report: $id") }
        if ($ri.locked -eq $true) { [void]$errs.Add("[$pos] locked in report: $id") }
        if ($ri.alreadyDisabled -eq $true) { [void]$errs.Add("[$pos] alreadyDisabled in report: $id") }
        if (@('BLOAT-RECOMMENDED', 'BLOAT-CAUTION') -notcontains [string]$it.verdict) { [void]$errs.Add("[$pos] unsupported verdict '$($it.verdict)'") }
        if ([string]$it.verdict -eq 'BLOAT-CAUTION' -and $it.confirmed -ne $true) { [void]$errs.Add("[$pos] caution item not confirmed: $id") }
        if ($ri.confirmRequired -eq $true -and $it.confirmed -ne $true) { [void]$errs.Add("[$pos] confirmRequired item not confirmed: $id") }
        if ($supportedActions -notcontains [string]$ri.actionType) { [void]$errs.Add("[$pos] unsupported actionType '$($ri.actionType)' for $id") }
        if ($null -eq $ri.details) { [void]$errs.Add("[$pos] report item has no details: $id") }
        if ($null -ne $ri.sizeMB) { $knownSizeSum += [double]$ri.sizeMB }
    }
    if ($null -ne $sel -and $null -ne $sel.knownSizeMB) {
        $expectedKnown = [math]::Round($knownSizeSum, 1)
        if ([math]::Abs([double]$sel.knownSizeMB - $expectedKnown) -gt 0.051) {
            [void]$errs.Add("selection.knownSizeMB=$($sel.knownSizeMB) does not match report sum $expectedKnown")
        }
    }
    if ($errs.Count -gt 0) {
        foreach ($e in $errs) { Write-Log ("VALIDATION_ERROR {0}" -f $e) }
        Write-Log ("PREPARE_ABORT validation failed with {0} error(s); no backups were written and no changes were made." -f $errs.Count)
        exit 3
    }
    $subSha = Get-FileSha256 -Path $SubmissionPath
    $repSha = Get-FileSha256 -Path $script:ReportPath
    Write-Log ("VALIDATION_OK submissionId={0} items={1} recommended={2} caution={3} cautionConfirmed={4} submissionSha256={5} reportSha256={6}" -f $sub.submissionId, $subItems.Count, $sel.recommended, $sel.caution, $sel.cautionConfirmed, $subSha, $repSha)

    # ---- Prepare backup folder & rollback helper --------------------------
    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    $rollbackSrc = Join-Path $PSScriptRoot 'rollback_apply.ps1'
    $rollbackDst = Join-Path $backupDir 'rollback.ps1'
    if (-not (Test-Path -LiteralPath $rollbackSrc -PathType Leaf)) {
        Write-Log ("PREPARE_ABORT rollback helper missing: {0}" -f $rollbackSrc)
        exit 5
    }
    Copy-Item -LiteralPath $rollbackSrc -Destination $rollbackDst -Force
    $rbSrcHash = Get-FileSha256 -Path $rollbackSrc
    $rbDstHash = Get-FileSha256 -Path $rollbackDst
    if ($rbSrcHash -ne $rbDstHash) {
        Write-Log 'PREPARE_ABORT rollback helper copy hash mismatch'
        exit 5
    }
    Write-Log ("BACKUP_DIR {0}" -f $backupDir)
    Write-Log ("ROLLBACK_HELPER {0} sha256={1}" -f $rollbackDst, $rbDstHash)

    $script:LocalAppData = [Environment]::GetFolderPath('LocalApplicationData')
    $script:AppData = [Environment]::GetFolderPath('ApplicationData')
    Write-Log ("PATHS localAppData={0} appData={1}" -f $script:LocalAppData, $script:AppData)
    if (-not $script:LocalAppData -or -not $script:AppData) {
        Write-Log 'PREPARE_ABORT user profile paths could not be resolved'
        exit 5
    }
    $envLocal = [Environment]::ExpandEnvironmentVariables('%LOCALAPPDATA%')
    $envRoaming = [Environment]::ExpandEnvironmentVariables('%APPDATA%')
    if (-not $script:LocalAppData.Equals($envLocal, [StringComparison]::OrdinalIgnoreCase) -or -not $script:AppData.Equals($envRoaming, [StringComparison]::OrdinalIgnoreCase)) {
        Write-Log ("PREPARE_ABORT profile env mismatch: GetFolderPath=({0},{1}) env=({2},{3})" -f $script:LocalAppData, $script:AppData, $envLocal, $envRoaming)
        exit 5
    }

    # ---- Re-validate live state & write backups (no mutations) ------------
    $states = New-Object 'System.Collections.Generic.List[object]'
    $seq = 0
    $prepareCancelled = $false
    foreach ($it in $subItems) {
        if (Test-ApplyCancelled) {
            $prepareCancelled = $true
            Write-Log 'CANCEL_REQUESTED prepare phase; stopping before further items (no elevation, no changes).'
            break
        }
        $seq++
        $ri = $byId[[string]$it.id]
        $state = [ordered]@{
            index = $seq
            id = [string]$it.id
            category = [string]$it.category
            name = [string]$it.name
            verdict = [string]$it.verdict
            actionType = [string]$it.actionType
            confirmed = [bool]$it.confirmed
            reportItem = $ri
            liveStatus = $null
            liveReason = $null
            live = $null
            backupStatus = 'not-run'
            backupItemDir = $null
            backupFiles = @()
            backupErrors = @()
            backupNotes = $null
            rollbackData = $null
            applyStatus = 'pending'
            applied = $false
            applyMessage = $null
            verification = $null
            error = $null
        }
        $live = Get-LiveItem -ri $ri
        $state.liveStatus = [string]$live.status
        $state.liveReason = [string]$live.reason
        $state.live = $live
        Write-Log ("LIVE idx={0:D2} type={1} name={2} status={3} reason={4}" -f $seq, $state.actionType, $state.name, $state.liveStatus, $state.liveReason)
        if ($state.liveStatus -eq 'ready') {
            [void](Invoke-BackupForItem -state $state)
            if ($state.backupStatus -ne 'ok') {
                $state.applyStatus = 'skipped-backup-failed'
                Write-Log ("PREPARE_ITEM_NOT_APPLICABLE idx={0:D2} name={1} reason=backup-failed" -f $seq, $state.name)
            }
        } else {
            $state.backupStatus = 'not-run'
            $state.applyStatus = 'skipped-live:' + $state.liveStatus
            Write-Log ("PREPARE_ITEM_SKIPPED idx={0:D2} name={1} liveStatus={2} reason={3}" -f $seq, $state.name, $state.liveStatus, $state.liveReason)
        }
        [void]$states.Add($state)
    }

    # ---- Write backup manifest BEFORE any elevation / mutation ------------
    $manifestItems = New-Object 'System.Collections.Generic.List[object]'
    foreach ($s in $states) {
        [void]$manifestItems.Add([ordered]@{
            index = [int]$s.index
            id = [string]$s.id
            category = [string]$s.category
            name = [string]$s.name
            verdict = [string]$s.verdict
            actionType = [string]$s.actionType
            confirmed = [bool]$s.confirmed
            liveStatus = [string]$s.liveStatus
            liveReason = [string]$s.liveReason
            live = $s.live
            backupStatus = [string]$s.backupStatus
            backupItemDir = $s.backupItemDir
            backupFiles = @($s.backupFiles)
            backupErrors = @($s.backupErrors)
            backupNotes = $s.backupNotes
            rollback = $s.rollbackData
            applyStatus = [string]$s.applyStatus
            applied = $false
            applyMessage = $null
            verification = $null
            error = $null
        })
    }
    $pendingStates = @($states | Where-Object { $_.applyStatus -eq 'pending' -and $_.backupStatus -eq 'ok' })
    $skippedLiveStates = @($states | Where-Object { ([string]$_.applyStatus).StartsWith('skipped-live:') })
    $backupFailedStates = @($states | Where-Object { $_.backupStatus -eq 'failed' })
    $pendingCount = $pendingStates.Count

    $applyLog = Join-Path $script:LogsDir ("apply-{0}-apply.txt" -f $runId)
    $resultsFile = Join-Path $backupDir 'apply-results.json'
    $manifestPath = Join-Path $backupDir 'backup-manifest.json'
    $manifest = [ordered]@{
        schemaVersion = 1
        kind = 'debloat-apply-manifest'
        runId = $runId
        submissionId = [string]$sub.submissionId
        submissionPath = $SubmissionPath
        submissionSha256 = $subSha
        reportPath = $script:ReportPath
        reportSha256 = $repSha
        reportGeneratedAt = [string]$rep.generatedAt
        createdAt = (Get-Date).ToString('o')
        status = 'prepared'
        host = [ordered]@{
            computerName = [string]$env:COMPUTERNAME
            userName = [string]$rep.host.system.userName
            osCaption = [string]$rep.host.system.osCaption
            osVersion = [string]$rep.host.system.osVersion
        }
        paths = [ordered]@{
            backupDir = $backupDir
            rollbackScript = $rollbackDst
            logDir = $script:LogsDir
            prepareLog = $script:LogPath
            applyLog = $applyLog
            resultsFile = $resultsFile
            localAppData = $script:LocalAppData
            appData = $script:AppData
        }
        prepare = [ordered]@{
            identity = $identity
            elevated = $isAdmin
            pid = $PID
            startedAt = $startedAt
            manifestWrittenAt = (Get-Date).ToString('o')
        }
        options = $script:Options
        elevation = $null
        apply = $null
        counts = [ordered]@{
            total = $states.Count
            readyForApply = $pendingCount
            skippedLive = $skippedLiveStates.Count
            backupFailed = $backupFailedStates.Count
        }
        items = $manifestItems.ToArray()
    }
    try {
        Write-JsonFile -Path $manifestPath -Object $manifest
        $check = Get-Content -Raw -LiteralPath $manifestPath -Encoding UTF8 | ConvertFrom-Json
        if ([string]$check.kind -ne 'debloat-apply-manifest' -or @($check.items).Count -ne $states.Count) {
            throw 'manifest verification failed (kind/item count mismatch)'
        }
    } catch {
        Write-Log ("PREPARE_ABORT manifest write/verify failed: {0}" -f $_.Exception.Message)
        exit 5
    }
    Write-Log ("MANIFEST_WRITTEN {0} readyForApply={1} skippedLive={2} backupFailed={3}" -f $manifestPath, $pendingCount, $skippedLiveStates.Count, $backupFailedStates.Count)

    if ($prepareCancelled) {
        $manifest.status = 'cancelled'
        $manifest.cancelled = $true
        $manifest.counts.notProcessed = [math]::Max(0, $subItems.Count - $states.Count)
        Write-JsonFile -Path $manifestPath -Object $manifest
        Write-Log 'PREPARE_DONE cancelled by user during prepare; no elevation requested, no system changes made.'
        exit 7
    }

    if ($pendingCount -eq 0) {
        $manifest.status = 'nothing-to-apply'
        $manifest.prepare.finishedAt = (Get-Date).ToString('o')
        Write-JsonFile -Path $manifestPath -Object $manifest
        Write-Log 'PREPARE_DONE nothing to apply; no elevation requested, no system changes made.'
        exit 0
    }

    if ($PrepareOnly -or $script:Options.prepareOnly) {
        $manifest.prepare.finishedAt = (Get-Date).ToString('o')
        Write-JsonFile -Path $manifestPath -Object $manifest
        Write-Log 'PREPARE_ONLY_DONE backups written, no elevation requested, no system changes made.'
        exit 0
    }

    # ---- Request UAC elevation only AFTER backups exist -------------------
    Write-Log 'ELEVATION_REQUESTING User Account Control prompt should appear; backups are already written.'
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -ApplyFrom "{1}"' -f $script:ScriptPath, $backupDir
    $elev = $null
    try {
        $elev = Start-Process -FilePath $psExe -ArgumentList $argLine -Verb RunAs -PassThru -ErrorAction Stop
    } catch {
        $msg = $_.Exception.Message
        Write-Log ("ELEVATION_FAILED {0}" -f $msg)
        Add-ElevationFailureToManifest -Manifest $manifest -ManifestPath $manifestPath -Message $msg
        Write-Log 'PREPARE_DONE elevation was not granted; no system changes were made.'
        exit 4
    }
    if ($null -eq $elev) {
        Write-Log 'ELEVATION_FAILED Start-Process returned no process object'
        Add-ElevationFailureToManifest -Manifest $manifest -ManifestPath $manifestPath -Message 'Start-Process returned no process object'
        exit 4
    }
    Write-Log ("ELEVATED_PROCESS_STARTED pid={0}" -f $elev.Id)
    $elev.WaitForExit()
    $elevExit = $null
    try { $elev.Refresh(); $elevExit = $elev.ExitCode } catch { $elevExit = $null }
    Write-Log ("ELEVATED_PROCESS_EXITED pid={0} exitCode={1}" -f $elev.Id, $elevExit)

    if (-not (Test-Path -LiteralPath $resultsFile -PathType Leaf)) {
        Write-Log ("APPLY_RESULTS_MISSING {0}" -f $resultsFile)
        Write-Log 'PREPARE_DONE elevated phase produced no results file; inspect the apply log.'
        exit 1
    }
    try {
        $results = Get-Content -Raw -LiteralPath $resultsFile -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-Log ("APPLY_RESULTS_UNREADABLE {0}" -f $_.Exception.Message)
        exit 1
    }
    Write-Log ("APPLY_RESULTS status={0} applied={1} failed={2} skippedLive={3} skippedBackup={4}" -f $results.status, $results.summary.applied, $results.summary.failed, $results.summary.skippedLive, $results.summary.skippedBackup)
    foreach ($r in @($results.items)) {
        Write-Log ("RESULT idx={0:D2} type={1} name={2} status={3} applied={4} message={5}" -f [int]$r.index, $r.actionType, $r.name, $r.applyStatus, $r.applied, $r.applyMessage)
    }
    Write-Log ("RUN_DIR {0}" -f $backupDir)
    Write-Log ("PREPARE_LOG {0}" -f $script:LogPath)
    Write-Log ("APPLY_LOG {0}" -f $applyLog)
    if ([string]$results.status -eq 'aborted') {
        Write-Log 'PREPARE_DONE apply phase aborted by safety check; see apply log.'
        exit 6
    }
    if ([int]$results.summary.failed -gt 0) {
        Write-Log 'PREPARE_DONE completed with item failures.'
        exit 1
    }
    Write-Log 'PREPARE_DONE completed.'
    exit 0
}

# ===========================================================================
# APPLY PHASE (elevated worker; re-validates fresh state before each action)
# ===========================================================================

function Write-ApplyAbort {
    param([string]$Message, $Manifest, [string]$ApplyStartedAt, [string]$Identity)
    Write-Log ("APPLY_ABORT {0}" -f $Message)
    if ($script:BackupDir) {
        $abortDoc = [ordered]@{
            schemaVersion = 1
            kind = 'debloat-apply-results'
            runId = $script:RunId
            submissionId = if ($Manifest) { [string]$Manifest.submissionId } else { $null }
            status = 'aborted'
            error = $Message
            startedAt = $ApplyStartedAt
            finishedAt = (Get-Date).ToString('o')
            identity = $Identity
            elevated = $true
            pid = $PID
            backupDir = $script:BackupDir
            logFile = $script:LogPath
            summary = [ordered]@{ total = 0; applied = 0; failed = 0; skippedLive = 0; skippedBackup = 0; cancelled = 0; pending = 0 }
            items = @()
        }
        try { Write-JsonFile -Path (Join-Path $script:BackupDir 'apply-results.json') -Object $abortDoc } catch { }
        if ($Manifest) {
            try {
                $Manifest.status = 'aborted'
                $Manifest.apply = [ordered]@{
                    identity = $Identity
                    elevated = $true
                    pid = $PID
                    startedAt = $ApplyStartedAt
                    finishedAt = (Get-Date).ToString('o')
                    logFile = $script:LogPath
                    error = $Message
                    status = 'aborted'
                }
                Write-JsonFile -Path (Join-Path $script:BackupDir 'backup-manifest.json') -Object $Manifest
            } catch { }
        }
    }
}

function Invoke-ApplyPhase {
    param([string]$BackupDirIn)

    $applyStartedAt = (Get-Date).ToString('o')
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Host 'Apply phase refused: process is not elevated. No changes made.'
        exit 2
    }
    if (-not (Test-Path -LiteralPath $BackupDirIn -PathType Container)) {
        Write-Host "Apply phase refused: backup directory not found: $BackupDirIn"
        exit 2
    }
    $backupDirFull = (Resolve-Path -LiteralPath $BackupDirIn).Path
    $manifestPath = Join-Path $backupDirFull 'backup-manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        Write-Host "Apply phase refused: manifest not found: $manifestPath"
        exit 2
    }
    try {
        $manifest = Get-Content -Raw -LiteralPath $manifestPath -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-Host "Apply phase refused: manifest unreadable: $($_.Exception.Message)"
        exit 2
    }
    if ([int]$manifest.schemaVersion -ne 1 -or [string]$manifest.kind -ne 'debloat-apply-manifest') {
        Write-Host 'Apply phase refused: manifest kind/schema invalid.'
        exit 2
    }
    if ([string]$manifest.status -ne 'prepared') {
        Write-Host "Apply phase refused: manifest status is '$($manifest.status)', expected 'prepared'."
        exit 2
    }

    if ($null -ne $manifest.options) {
        try {
            if ($manifest.options.PSObject.Properties['logLevel'] -and @('standard', 'verbose') -contains ([string]$manifest.options.logLevel).ToLowerInvariant()) {
                $script:Options.logLevel = ([string]$manifest.options.logLevel).ToLowerInvariant()
            }
            if ($manifest.options.PSObject.Properties['openLogsAfterApply']) { $script:Options.openLogsAfterApply = [bool]$manifest.options.openLogsAfterApply }
        } catch { }
    }

    $script:RunId = [string]$manifest.runId
    $script:BackupDir = $backupDirFull
    $script:LogDir = [string]$manifest.paths.logDir
    $script:LogPath = [string]$manifest.paths.applyLog
    if (-not (Test-Path -LiteralPath $script:LogDir -PathType Container)) { New-Item -ItemType Directory -Force -Path $script:LogDir | Out-Null }
    Write-Log ("APPLY_START runId={0} identity={1} elevated={2} pid={3} backupDir={4}" -f $script:RunId, $identity, $isAdmin, $PID, $script:BackupDir)

    # ---- Safety checks before touching anything ---------------------------
    $prepIdentity = [string]$manifest.prepare.identity
    if ($identity -ne $prepIdentity) {
        Write-ApplyAbort -Message "Elevated identity '$identity' differs from prepare identity '$prepIdentity'." -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
        exit 6
    }
    $curLocal = [Environment]::GetFolderPath('LocalApplicationData')
    $curApp = [Environment]::GetFolderPath('ApplicationData')
    $envLocal = [Environment]::ExpandEnvironmentVariables('%LOCALAPPDATA%')
    $envRoaming = [Environment]::ExpandEnvironmentVariables('%APPDATA%')
    $prepLocal = [string]$manifest.paths.localAppData
    $prepApp = [string]$manifest.paths.appData
    if (-not $curLocal.Equals($prepLocal, [StringComparison]::OrdinalIgnoreCase) -or
        -not $curApp.Equals($prepApp, [StringComparison]::OrdinalIgnoreCase) -or
        -not $envLocal.Equals($prepLocal, [StringComparison]::OrdinalIgnoreCase) -or
        -not $envRoaming.Equals($prepApp, [StringComparison]::OrdinalIgnoreCase)) {
        Write-ApplyAbort -Message ("Profile paths changed under elevation: current=({0},{1}) env=({2},{3}) prepare=({4},{5})" -f $curLocal, $curApp, $envLocal, $envRoaming, $prepLocal, $prepApp) -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
        exit 6
    }
    $script:LocalAppData = $curLocal
    $script:AppData = $curApp

    $reportPath = [string]$manifest.reportPath
    $subPath = [string]$manifest.submissionPath
    if (-not (Test-Path -LiteralPath $reportPath -PathType Leaf) -or -not (Test-Path -LiteralPath $subPath -PathType Leaf)) {
        Write-ApplyAbort -Message 'Report or submission file is missing since prepare.' -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
        exit 6
    }
    $curReportSha = Get-FileSha256 -Path $reportPath
    $curSubSha = Get-FileSha256 -Path $subPath
    if ($curReportSha -ne [string]$manifest.reportSha256) {
        Write-ApplyAbort -Message 'report.json hash changed since backups were written.' -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
        exit 6
    }
    if ($curSubSha -ne [string]$manifest.submissionSha256) {
        Write-ApplyAbort -Message 'Submission file hash changed since backups were written.' -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
        exit 6
    }
    try {
        $script:Report = Get-Content -Raw -LiteralPath $reportPath -Encoding UTF8 | ConvertFrom-Json
        $sub = Get-Content -Raw -LiteralPath $subPath -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-ApplyAbort -Message ("Could not reload report/submission: {0}" -f $_.Exception.Message) -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
        exit 6
    }
    $byId = @{}
    foreach ($ri in @($script:Report.items)) { $byId[[string]$ri.id] = $ri }
    $subById = @{}
    foreach ($si in @($sub.items)) { $subById[[string]$si.id] = $si }

    # Verify every manifest item still matches the report, the submission and its backup.
    $supportedActions = @('appx_remove', 'program_uninstall', 'startup_shortcut_remove', 'startup_disable', 'startup_runonce_remove', 'task_disable', 'cleanup_temp_user', 'cleanup_wu_download', 'service_startmode_manual')
    foreach ($mi in @($manifest.items)) {
        $id = [string]$mi.id
        if (-not $byId.ContainsKey($id) -or -not $subById.ContainsKey($id)) {
            Write-ApplyAbort -Message "Manifest item missing from report or submission: $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
            exit 6
        }
        $ri = $byId[$id]
        $si = $subById[$id]
        if ([string]$ri.actionType -ne [string]$mi.actionType -or [string]$si.actionType -ne [string]$mi.actionType -or [string]$ri.name -ne [string]$mi.name) {
            Write-ApplyAbort -Message "Manifest item does not match report/submission: $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
            exit 6
        }
        if ([string]$ri.status -ne 'actionable' -or $ri.selectable -ne $true -or $ri.locked -eq $true -or $ri.alreadyDisabled -eq $true) {
            Write-ApplyAbort -Message "Report item is no longer actionable/selectable: $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
            exit 6
        }
        if ($supportedActions -notcontains [string]$ri.actionType) {
            Write-ApplyAbort -Message "Unsupported action type in manifest: $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
            exit 6
        }
        if ([string]$si.verdict -eq 'BLOAT-CAUTION' -and $si.confirmed -ne $true) {
            Write-ApplyAbort -Message "Caution item lacks confirmation: $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
            exit 6
        }
        if ([string]$mi.applyStatus -eq 'pending') {
            if ([string]$mi.backupStatus -ne 'ok' -or $null -eq $mi.rollback) {
                Write-ApplyAbort -Message "Pending item has no completed backup: $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
                exit 6
            }
            $rb = $mi.rollback
            switch ([string]$mi.actionType) {
                'appx_remove' {
                    if (-not $rb.packageFullName -or -not $rb.manifestFile -or -not $rb.infoFile) { Write-ApplyAbort -Message "Incomplete appx backup for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 }
                    if ([bool]$mi.live.data.dataDirExists) {
                        if (-not $rb.appDataBackup -or -not (Test-Path -LiteralPath ([string]$rb.appDataBackup) -PathType Container)) { Write-ApplyAbort -Message "AppData backup folder missing for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 }
                    }
                }
                'program_uninstall' { if (-not $rb.productCode -or -not $rb.registryExportFile) { Write-ApplyAbort -Message "Incomplete program backup for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
                'startup_shortcut_remove' { if (-not $rb.backupLnkFile) { Write-ApplyAbort -Message "Incomplete shortcut backup for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
                'startup_disable' { if (-not $rb.approvedRegFile -or -not $rb.runRegFile) { Write-ApplyAbort -Message "Incomplete startup registry backup for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
                'task_disable' { if (-not $rb.xmlFile) { Write-ApplyAbort -Message "Incomplete task backup for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
                'cleanup_temp_user' { if (-not $rb.preStateFile -or -not $rb.candidatesFile) { Write-ApplyAbort -Message "Incomplete cleanup pre-state for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
                'startup_runonce_remove' { if (-not $rb.regFile -or -not $rb.valueName -or -not $rb.runValue) { Write-ApplyAbort -Message "Incomplete RunOnce backup for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
                'cleanup_wu_download' { if (-not $rb.preStateFile -or -not $rb.candidatesFile) { Write-ApplyAbort -Message "Incomplete WU cleanup pre-state for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
                'service_startmode_manual' { if (-not $rb.regFile -or $null -eq $rb.previousStartDword) { Write-ApplyAbort -Message "Incomplete service backup for $id" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity; exit 6 } }
            }
            $rbFiles = @()
            switch ([string]$mi.actionType) {
                'appx_remove' { $rbFiles = @($rb.manifestFile, $rb.infoFile) }
                'program_uninstall' { $rbFiles = @($rb.registryExportFile, $rb.infoFile) }
                'startup_shortcut_remove' { $rbFiles = @($rb.backupLnkFile, $rb.infoFile) }
                'startup_disable' { $rbFiles = @($rb.approvedRegFile, $rb.runRegFile, $rb.infoFile) }
                'task_disable' { $rbFiles = @($rb.xmlFile, $rb.infoFile) }
                'cleanup_temp_user' { $rbFiles = @($rb.preStateFile, $rb.candidatesFile) }
                'startup_runonce_remove' { $rbFiles = @($rb.regFile, $rb.infoFile) }
                'cleanup_wu_download' { $rbFiles = @($rb.preStateFile, $rb.candidatesFile) }
                'service_startmode_manual' { $rbFiles = @($rb.regFile, $rb.infoFile) }
            }
            foreach ($bf in $rbFiles) {
                if (-not $bf -or -not (Test-Path -LiteralPath ([string]$bf) -PathType Leaf)) {
                    Write-ApplyAbort -Message "Backup file missing for $id : $bf" -Manifest $manifest -ApplyStartedAt $applyStartedAt -Identity $identity
                    exit 6
                }
            }
        }
    }
    Write-Log ("APPLY_PRECHECK_OK items={0} pending={1}" -f @($manifest.items).Count, @($manifest.items | Where-Object { $_.applyStatus -eq 'pending' }).Count)

    # ---- Apply loop -------------------------------------------------------
    $results = New-Object 'System.Collections.Generic.List[object]'
    $cancelSeen = $false
    foreach ($mi in @($manifest.items)) {
        $idx = [int]$mi.index
        $id = [string]$mi.id
        if ((-not $cancelSeen) -and (Test-ApplyCancelled)) {
            $cancelSeen = $true
            Write-Log ("CANCEL_REQUESTED apply phase at idx={0:D2}; remaining pending items will be skipped at this safe boundary." -f $idx)
        }
        $state = @{
            index = $idx
            id = $id
            category = [string]$mi.category
            name = [string]$mi.name
            verdict = [string]$mi.verdict
            actionType = [string]$mi.actionType
            confirmed = [bool]$mi.confirmed
            reportItem = $byId[$id]
            liveStatus = [string]$mi.liveStatus
            liveReason = [string]$mi.liveReason
            live = $null
            backupStatus = [string]$mi.backupStatus
            backupItemDir = [string]$mi.backupItemDir
            backupFiles = @($mi.backupFiles)
            backupErrors = @($mi.backupErrors)
            backupNotes = [string]$mi.backupNotes
            rollbackData = Convert-RollbackToHashtable -Object $mi.rollback
            applyStatus = [string]$mi.applyStatus
            applied = $false
            applyMessage = $null
            verification = $null
            error = $null
            cleanupPlan = $null
        }
        $liveStatusAtApply = $null

        if ($cancelSeen -and $state.applyStatus -eq 'pending') {
            $state.applyStatus = 'skipped-cancelled'
            $state.applyMessage = 'Not applied: cancellation requested before this item started (cooperative stop at an item boundary).'
            Write-Log ("ITEM_SKIPPED_CANCELLED idx={0:D2} type={1} name={2}" -f $idx, $state.actionType, $state.name)
        }
        elseif ($state.applyStatus -ne 'pending') {
            $state.applyMessage = "Not applied (prepare decision: $($state.applyStatus); live status: $($state.liveStatus); $($state.liveReason))"
            Write-Log ("ITEM_SKIPPED_PREDECIDED idx={0:D2} type={1} name={2} applyStatus={3} liveStatus={4}" -f $idx, $state.actionType, $state.name, $state.applyStatus, $state.liveStatus)
        }
        elseif ($state.backupStatus -ne 'ok') {
            $state.applyStatus = 'skipped-backup-failed'
            $state.applyMessage = "Not applied: backup did not complete ($(@($state.backupErrors) -join ' | '))"
            Write-Log ("ITEM_SKIPPED_BACKUP idx={0:D2} type={1} name={2}" -f $idx, $state.actionType, $state.name)
        }
        else {
            # Fresh re-validation immediately before applying this item.
            $fresh = Get-LiveItem -ri $state.reportItem
            $liveStatusAtApply = [string]$fresh.status
            $state.liveStatus = $liveStatusAtApply
            $state.liveReason = [string]$fresh.reason
            $state.live = $fresh
            if ($liveStatusAtApply -ne 'ready') {
                $state.applyStatus = 'skipped-changed:' + $liveStatusAtApply
                $state.applyMessage = "Not applied: live state changed since backup ($liveStatusAtApply): $($fresh.reason)"
                Write-Log ("ITEM_SKIPPED_CHANGED idx={0:D2} type={1} name={2} liveStatus={3} reason={4}" -f $idx, $state.actionType, $state.name, $liveStatusAtApply, $fresh.reason)
            } else {
                Write-Log ("ITEM_APPLYING idx={0:D2} type={1} name={2}" -f $idx, $state.actionType, $state.name)
                if ($state.actionType -eq 'cleanup_temp_user') {
                    $cut = [DateTime]::Parse([string]$fresh.data.cutoffUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
                    $plan = Get-TempCleanupPlan -Root ([string]$fresh.data.tempPath) -CutoffUtc $cut
                    $state.cleanupPlan = $plan
                    Write-Log ("CLEANUP_REPLAN idx={0:D2} candidates={1} bytes={2} allFiles={3} newer={4} reparseSkipped={5} scanErrors={6}" -f $idx, $plan.candidateFiles, $plan.candidateBytes, $plan.allFiles, $plan.newerFiles, $plan.reparseSkipped, @($plan.scanErrors).Count)
                }
                $state = Invoke-ApplyForItem -state $state
                if ($state.applied) {
                    Write-Log ("ITEM_DONE idx={0:D2} type={1} name={2} result=applied message={3}" -f $idx, $state.actionType, $state.name, $state.applyMessage)
                } else {
                    Write-Log ("ITEM_DONE idx={0:D2} type={1} name={2} result=failed error={3}" -f $idx, $state.actionType, $state.name, $state.error)
                }
            }
        }

        [void]$results.Add([ordered]@{
            index = $idx
            id = $id
            category = $state.category
            name = $state.name
            verdict = $state.verdict
            actionType = $state.actionType
            confirmed = [bool]$state.confirmed
            liveStatusAtBackup = [string]$mi.liveStatus
            liveStatusAtApply = $liveStatusAtApply
            backupStatus = [string]$state.backupStatus
            backupItemDir = $state.backupItemDir
            backupFiles = @($state.backupFiles)
            backupErrors = @($state.backupErrors)
            applyStatus = [string]$state.applyStatus
            applied = [bool]$state.applied
            applyMessage = $state.applyMessage
            error = $state.error
            verification = $state.verification
            rollback = $state.rollbackData
        })
    }

    $appliedCount = @($results | Where-Object { $_.applied -eq $true }).Count
    $failedCount = @($results | Where-Object { $_.applyStatus -eq 'failed' }).Count
    $skippedLiveCount = @($results | Where-Object { ([string]$_.applyStatus).StartsWith('skipped-live:') -or ([string]$_.applyStatus).StartsWith('skipped-changed:') }).Count
    $skippedBackupCount = @($results | Where-Object { ([string]$_.applyStatus).StartsWith('skipped-backup') }).Count
    $cancelledCount = @($results | Where-Object { ([string]$_.applyStatus) -eq 'cancelled' -or ([string]$_.applyStatus) -eq 'skipped-cancelled' }).Count
    $pendingLeft = @($results | Where-Object { $_.applyStatus -eq 'pending' }).Count
    $finalStatus = if ($cancelSeen) { 'cancelled' } elseif ($failedCount -gt 0) { 'completed-with-failures' } else { 'completed' }
    $summary = [ordered]@{
        total = $results.Count
        applied = $appliedCount
        failed = $failedCount
        skippedLive = $skippedLiveCount
        skippedBackup = $skippedBackupCount
        cancelled = $cancelledCount
        pending = $pendingLeft
    }
    $finishedAt = (Get-Date).ToString('o')
    $resultsFile = Join-Path $script:BackupDir 'apply-results.json'
    $resultDoc = [ordered]@{
        schemaVersion = 1
        kind = 'debloat-apply-results'
        runId = $script:RunId
        submissionId = [string]$manifest.submissionId
        status = $finalStatus
        startedAt = $applyStartedAt
        finishedAt = $finishedAt
        identity = $identity
        elevated = $true
        pid = $PID
        backupDir = $script:BackupDir
        logFile = $script:LogPath
        summary = $summary
        items = $results.ToArray()
    }
    Write-JsonFile -Path $resultsFile -Object $resultDoc

    $manifest.status = $finalStatus
    $manifest.apply = [ordered]@{
        identity = $identity
        elevated = $true
        pid = $PID
        startedAt = $applyStartedAt
        finishedAt = $finishedAt
        logFile = $script:LogPath
        resultsFile = $resultsFile
        status = $finalStatus
        summary = $summary
    }
    $manifest.items = $results.ToArray()
    Write-JsonFile -Path $manifestPath -Object $manifest

    Write-Log ("APPLY_DONE status={0} total={1} applied={2} failed={3} skippedLive={4} skippedBackup={5} pending={6}" -f $finalStatus, $summary.total, $summary.applied, $summary.failed, $summary.skippedLive, $summary.skippedBackup, $summary.pending)
    Write-Log ("APPLY_RESULTS_FILE {0}" -f $resultsFile)
    if ($cancelSeen) { exit 7 }
    if ($failedCount -gt 0) { exit 1 }
    exit 0
}

# ===========================================================================
# Entry point
# ===========================================================================

try {
    if (-not [string]::IsNullOrWhiteSpace($ApplyFrom)) {
        Invoke-ApplyPhase -BackupDirIn $ApplyFrom
    } else {
        Invoke-PreparePhase
    }
} catch {
    $msg = $_.Exception.Message
    $stack = $_.ScriptStackTrace
    if ($script:LogPath) {
        try {
            Write-Log ("FATAL {0}" -f $msg)
            if ($stack) { Write-Log ("FATAL_STACK {0}" -f (($stack -replace "`r?`n", ' | '))) }
        } catch { }
    }
    Write-Host ("FATAL: {0}" -f $msg)
    if ($stack) { Write-Host ("STACK: {0}" -f (($stack -replace "`r?`n", ' | '))) }
    exit 5
}
