param(
    [string]$OutDir
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    # Default output: <app root>\data\raw. The app root is two levels above this
    # script (engine\tools -> engine -> root), unless DEBLOAT_STUDIO_HOME overrides it.
    $engineDir = Split-Path -Parent $PSScriptRoot
    $appRoot = Split-Path -Parent $engineDir
    if ($env:DEBLOAT_STUDIO_HOME) { $appRoot = $env:DEBLOAT_STUDIO_HOME }
    $OutDir = Join-Path $appRoot 'data\raw'
}
$script:Started = Get-Date
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }

function Write-JsonFile {
    param($Object, [string]$Name)
    $path = Join-Path $OutDir $Name
    $json = $Object | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

$script:FileCache = @{}
function Get-FileMeta {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Exists = $false; Path = $null; SizeKB = $null; Signer = $null; SignatureStatus = 'MissingPath'; Company = $null; Product = $null; Description = $null; FileVersion = $null; IsMicrosoft = $false }
    }
    $key = $Path.ToLowerInvariant()
    if ($script:FileCache.ContainsKey($key)) { return $script:FileCache[$key] }
    $result = [ordered]@{
        Exists = $false; Path = $Path; SizeKB = $null; Signer = $null; SignatureStatus = 'NotFound';
        Company = $null; Product = $null; Description = $null; FileVersion = $null; IsMicrosoft = $false
    }
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            $result.Exists = $true
            $result.Path = $item.FullName
            $result.SizeKB = [math]::Round($item.Length / 1KB, 1)
            $vi = $item.VersionInfo
            $result.Company = $vi.CompanyName
            $result.Product = $vi.ProductName
            $result.Description = $vi.FileDescription
            $result.FileVersion = $vi.FileVersion
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $item.FullName -ErrorAction Stop
                $result.SignatureStatus = $sig.Status.ToString()
                if ($sig.SignerCertificate) {
                    $result.Signer = $sig.SignerCertificate.Subject
                }
            } catch {
                $result.SignatureStatus = 'Error'
            }
            $msCompany = ($result.Company -match '^Microsoft Corporation$')
            $msSigner = ($result.Signer -match 'O=Microsoft Corporation')
            $msPath = ($item.FullName -match '^[A-Za-z]:\\Windows\\(System32|SysWOW64|WinSxS)\\' -and [string]::IsNullOrWhiteSpace($result.Company) -and [string]::IsNullOrWhiteSpace($result.Signer))
            $result.IsMicrosoft = [bool]($msCompany -or $msSigner -or $msPath)
        }
    } catch {
        $result.SignatureStatus = 'Error'
    }
    $obj = [pscustomobject]$result
    $script:FileCache[$key] = $obj
    return $obj
}

function Resolve-ExecutablePath {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = $Command.Trim()
    try { $c = [Environment]::ExpandEnvironmentVariables($c) } catch {}
    $candidate = $null
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { $candidate = $c.Substring(1, $end - 1) }
    }
    if (-not $candidate -and $c -match '^\\\?\?\\(.+)') {
        $candidate = $matches[1]
    }
    if (-not $candidate -and $c -match '^(\\SystemRoot\\[^\s"]+)') {
        $candidate = $matches[1] -replace '^\\SystemRoot\\', "$env:SystemRoot\"
    }
    if (-not $candidate -and $c -match '^([A-Za-z]:\\[^"]*?\.(?:exe|com|bat|cmd|sys|dll))(?=\s|$|"|'')') {
        $candidate = $matches[1]
    }
    if (-not $candidate) {
        $first = ($c -split '\s+', 2)[0]
        if ($first -match '\.(?:exe|com|bat|cmd|sys|dll)$') {
            $candidate = $first.Trim('"')
        }
    }
    if (-not $candidate) { return $null }
    $candidate = $candidate.Trim('"')
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        try { return (Resolve-Path -LiteralPath $candidate).Path } catch { return $candidate }
    }
    if ($candidate -notmatch '^[A-Za-z]:\\' -and $candidate -notmatch '^\\\\') {
        foreach ($base in @("$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64", "$env:SystemRoot")) {
            $try = Join-Path $base $candidate
            if (Test-Path -LiteralPath $try -PathType Leaf) { return $try }
        }
        try {
            $cmd = Get-Command -Name $candidate -CommandType Application -ErrorAction Stop | Select-Object -First 1
            if ($cmd -and $cmd.Source) { return $cmd.Source }
        } catch {}
    }
    return $candidate
}

function Protect-CommandLine {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Text }
    $t = $Text -replace '(?i)((?:--?|/)(?:token|password|passwd|secret|api[-_]?key|apikey|auth|bearer|cookie|access[-_]?token|refresh[-_]?token)(?:\s+|=))([^\s"'']+)', '$1<redacted>'
    return $t
}

function Get-CommandArgs {
    param([string]$Command, [string]$ExePath)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 0 -and $c.Length -gt ($end + 1)) { return $c.Substring($end + 1).Trim() }
        return $null
    }
    if ($ExePath) {
        $leaf = Split-Path -Leaf $ExePath
        if ($leaf -and $c -match ('(?i)^' + [regex]::Escape($leaf) + '\s+(.*)$')) {
            if ($matches.Count -gt 1) { return $matches[1] }
        }
    }
    return $c
}

Write-Output 'Collecting system + hardware...'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$uptime = if ($os.LastBootUpTime) { [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 2) } else { $null }
$system = [ordered]@{
    collectedAt = (Get-Date).ToString('o')
    computerName = $cs.Name
    userName = $env:USERNAME
    userDomain = $cs.UserDomain
    osCaption = $os.Caption
    osVersion = $os.Version
    osBuild = $os.BuildNumber
    osArchitecture = $os.OSArchitecture
    osInstallDate = if ($os.InstallDate) { $os.InstallDate.ToString('o') } else { $null }
    lastBootUpTime = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString('o') } else { $null }
    uptimeHours = $uptime
    systemDrive = $env:SystemDrive
    isAdmin = [bool]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    timeZone = (Get-TimeZone).Id
    culture = [System.Globalization.CultureInfo]::CurrentUICulture.Name
    powerShellVersion = $PSVersionTable.PSVersion.ToString()
    biosVendor = $bios.Manufacturer
    biosVersion = $bios.SMBIOSBIOSVersion
    biosDate = $bios.ReleaseDate
}
Write-JsonFile $system 'system.json'

$cpus = @(Get-CimInstance Win32_Processor | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; Cores = $_.NumberOfCores; LogicalProcessors = $_.NumberOfLogicalProcessors; MaxClockMHz = $_.MaxClockSpeed; Manufacturer = $_.Manufacturer }
})
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; DriverVersion = $_.DriverVersion; DriverDate = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { $null }; AdapterRAM_MB = if ($_.AdapterRAM) { [math]::Round($_.AdapterRAM / 1MB, 0) } else { $null }; Status = $_.Status }
})
$memory = [ordered]@{ TotalGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2); Modules = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { [pscustomobject]@{ Bank = $_.BankLabel; Slot = $_.DeviceLocator; SizeGB = [math]::Round($_.Capacity / 1GB, 1); SpeedMHz = $_.Speed; Manufacturer = $_.Manufacturer; PartNumber = $_.PartNumber } }) }
$physicalDisks = @(Get-PhysicalDisk | ForEach-Object {
    [pscustomobject]@{ FriendlyName = $_.FriendlyName; MediaType = "$($_.MediaType)"; BusType = "$($_.BusType)"; SizeGB = [math]::Round($_.Size / 1GB, 1); HealthStatus = "$($_.HealthStatus)"; OperationalStatus = "$($_.OperationalStatus)"; FirmwareVersion = $_.FirmwareVersion; SerialNumber = $_.SerialNumber }
})
$volumes = @(Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object {
    [pscustomobject]@{ DriveLetter = "$($_.DriveLetter):"; FileSystem = $_.FileSystemType; DriveType = "$($_.DriveType)"; Health = "$($_.HealthStatus)"; SizeGB = [math]::Round($_.Size / 1GB, 1); FreeGB = [math]::Round($_.SizeRemaining / 1GB, 1) }
})
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; InterfaceDescription = $_.InterfaceDescription; Status = "$($_.Status)"; LinkSpeed = "$($_.LinkSpeed)"; MacAddress = $_.MacAddress }
})
$hardware = [ordered]@{ cpus = $cpus; gpus = $gpus; memory = $memory; physicalDisks = $physicalDisks; volumes = $volumes; networkAdapters = $adapters }
Write-JsonFile $hardware 'hardware.json'

Write-Output 'Collecting printers + present PnP devices...'
$printers = @(Get-Printer -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.Name; DriverName = $_.DriverName; PortName = $_.PortName; Shared = $_.Shared; Type = "$($_.Type)"; PrinterStatus = "$($_.PrinterStatus)" } })
$printerDrivers = @(Get-PrinterDriver -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Manufacturer = $_.Manufacturer; DriverPath = $_.DriverPath } })
$pnp = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.Class -in @('AudioEndpoint','MEDIA','Mouse','Keyboard','HIDClass','USB','Bluetooth','PrintQueue','Display','Camera','Image','AudioProcessingObject') } | ForEach-Object { [pscustomobject]@{ Class = $_.Class; FriendlyName = $_.FriendlyName; Manufacturer = $_.Manufacturer; Status = "$($_.Status)" } })
Write-JsonFile ([ordered]@{ printers = $printers; printerDrivers = $printerDrivers; presentDevices = $pnp }) 'devices.json'

Write-Output 'Collecting installed Win32 programs...'
$uninstallKeys = @(
    @{ Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'; Hive = 'HKLM'; View = '64-bit' },
    @{ Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Hive = 'HKLM'; View = '32-bit' },
    @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'; Hive = 'HKCU'; View = '64-bit' }
)
$apps = New-Object System.Collections.ArrayList
$seenAppKeys = @{}
foreach ($k in $uninstallKeys) {
    Get-ItemProperty -Path $k.Path -ErrorAction SilentlyContinue | ForEach-Object {
        $dn = $_.DisplayName
        if ([string]::IsNullOrWhiteSpace($dn)) { return }
        $keyId = "$($k.Hive)|$($k.View)|$($dn)|$($_.DisplayVersion)"
        if ($seenAppKeys.ContainsKey($keyId)) { return }
        $seenAppKeys[$keyId] = $true
        [void]$apps.Add([pscustomobject]@{
            DisplayName = $dn
            DisplayVersion = $_.DisplayVersion
            Publisher = $_.Publisher
            InstallDate = $_.InstallDate
            InstallLocation = $_.InstallLocation
            UninstallString = $_.UninstallString
            QuietUninstallString = $_.QuietUninstallString
            EstimatedSizeKB = $_.EstimatedSize
            URLInfoAbout = $_.URLInfoAbout
            SystemComponent = $_.SystemComponent
            WindowsInstaller = $_.WindowsInstaller
            ReleaseType = $_.ReleaseType
            ParentKeyName = $_.ParentKeyName
            RegistryKey = ($_.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', '')
            RegistryHive = $k.Hive
            RegistryView = $k.View
        })
    }
}
Write-JsonFile ([ordered]@{ count = $apps.Count; items = @($apps) }) 'installed_apps.json'
Write-Output "  installed apps: $($apps.Count)"

Write-Output 'Collecting AppX packages...'
$appx = @()
try {
    $appx = @(Get-AppxPackage -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            Name = $_.Name
            PackageFullName = $_.PackageFullName
            PackageFamilyName = $_.PackageFamilyName
            Publisher = $_.Publisher
            PublisherDisplayName = $_.PublisherDisplayName
            Version = $_.Version
            Architecture = "$($_.Architecture)"
            InstallLocation = $_.InstallLocation
            IsFramework = $_.IsFramework
            SignatureKind = "$($_.SignatureKind)"
            Status = "$($_.Status)"
            IsBundle = $_.IsBundle
            Dependencies = @($_.Dependencies | ForEach-Object { $_.Name })
        }
    })
} catch { $appx = @() }
$provisioned = @()
$provErr = $null
try { $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop | Select-Object DisplayName, PackageName, Version, Architecture) } catch { $provErr = $_.Exception.Message }
Write-JsonFile ([ordered]@{ currentUserCount = $appx.Count; currentUser = $appx; provisionedCount = $provisioned.Count; provisioned = $provisioned; provisionedError = $provErr }) 'appx.json'
Write-Output "  appx: $($appx.Count)"

Write-Output 'Collecting services...'
$services = New-Object System.Collections.ArrayList
$svcList = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
foreach ($s in $svcList) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
    $delayed = $false
    $dependOn = @()
    try {
        $rp = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
        if ($rp.DelayedAutoStart -eq 1) { $delayed = $true }
        if ($rp.DependOnService) { $dependOn = @($rp.DependOnService) }
    } catch {}
    $exe = Resolve-ExecutablePath $s.PathName
    $meta = Get-FileMeta $exe
    [void]$services.Add([pscustomobject]@{
        Name = $s.Name; DisplayName = $s.DisplayName; State = "$($s.State)"; StartMode = "$($s.StartMode)"; DelayedAutoStart = $delayed
        ProcessId = $s.ProcessId; StartName = $s.StartName; PathName = $s.PathName; ExecutablePath = $meta.Path; TargetExists = $meta.Exists
        Description = $s.Description; DependsOn = $dependOn; Signer = $meta.Signer; SignatureStatus = $meta.SignatureStatus
        Company = $meta.Company; Product = $meta.Product; FileDescription = $meta.Description; FileVersion = $meta.FileVersion
        SizeKB = $meta.SizeKB; IsMicrosoft = $meta.IsMicrosoft; IsDriver = $false
    })
}
Write-JsonFile ([ordered]@{ count = $services.Count; items = @($services) }) 'services.json'
Write-Output "  services: $($services.Count)"

Write-Output 'Collecting drivers...'
$drivers = New-Object System.Collections.ArrayList
$drvList = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
foreach ($d in $drvList) {
    $exe = Resolve-ExecutablePath $d.PathName
    $meta = Get-FileMeta $exe
    [void]$drivers.Add([pscustomobject]@{
        Name = $d.Name; DisplayName = $d.DisplayName; State = "$($d.State)"; StartMode = "$($d.StartMode)"; ServiceType = "$($d.ServiceType)"
        PathName = $d.PathName; ExecutablePath = $meta.Path; TargetExists = $meta.Exists; Description = $d.Description
        Signer = $meta.Signer; SignatureStatus = $meta.SignatureStatus; Company = $meta.Company; Product = $meta.Product
        FileVersion = $meta.FileVersion; SizeKB = $meta.SizeKB; IsMicrosoft = $meta.IsMicrosoft
    })
}
Write-JsonFile ([ordered]@{ count = $drivers.Count; items = @($drivers) }) 'drivers.json'
Write-Output "  drivers: $($drivers.Count)"

Write-Output 'Collecting startup entries...'
$startup = New-Object System.Collections.ArrayList
$runKeys = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Scope = 'HKLM'; View = '64-bit'; Kind = 'Run'; Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Scope = 'HKLM'; View = '64-bit'; Kind = 'RunOnce'; Approved = $null },
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Scope = 'HKLM'; View = '32-bit'; Kind = 'Run'; Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32' },
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; Scope = 'HKLM'; View = '32-bit'; Kind = 'RunOnce'; Approved = $null },
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Scope = 'HKCU'; View = '64-bit'; Kind = 'Run'; Approved = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' },
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Scope = 'HKCU'; View = '64-bit'; Kind = 'RunOnce'; Approved = $null },
    @{ Path = 'HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Scope = 'HKCU'; View = '32-bit'; Kind = 'Run'; Approved = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32' }
)
foreach ($rk in $runKeys) {
    $props = Get-ItemProperty -Path $rk.Path -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($prop in $props.PSObject.Properties) {
        if ($prop.Name -match '^PS') { continue }
        $cmd = [string]$prop.Value
        $exe = Resolve-ExecutablePath $cmd
        $meta = Get-FileMeta $exe
        $approved = 'Unknown'
        $approvedRaw = $null
        if ($rk.Approved) {
            try {
                $av = (Get-ItemProperty -LiteralPath $rk.Approved -Name $prop.Name -ErrorAction Stop).($prop.Name)
                if ($av -is [byte[]] -and $av.Length -gt 0) {
                    $approvedRaw = (($av | ForEach-Object { $_.ToString('x2') }) -join '')
                    if (($av[0] -band 1) -eq 1) { $approved = 'Disabled' } else { $approved = 'Enabled' }
                }
            } catch { $approved = 'Enabled' }
        }
        [void]$startup.Add([pscustomobject]@{
            Name = $prop.Name; Scope = $rk.Scope; View = $rk.View; Kind = $rk.Kind; SourceType = 'Registry'; Location = ($rk.Path -replace '^Microsoft\.PowerShell\.Core\\Registry::', '')
            Command = $cmd; ExecutablePath = $meta.Path; Arguments = (Get-CommandArgs $cmd $meta.Path); TargetExists = $meta.Exists
            Signer = $meta.Signer; SignatureStatus = $meta.SignatureStatus; Company = $meta.Company; FileDescription = $meta.Description; IsMicrosoft = $meta.IsMicrosoft
            ApprovedState = $approved; ApprovedRaw = $approvedRaw
        })
    }
}
$startupFolders = @(
    @{ Path = [Environment]::GetFolderPath('Startup'); Scope = 'User'; Approved = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' },
    @{ Path = [Environment]::GetFolderPath('CommonStartup'); Scope = 'Machine'; Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' }
)
$wsh = New-Object -ComObject WScript.Shell
foreach ($sf in $startupFolders) {
    if (-not $sf.Path -or -not (Test-Path -LiteralPath $sf.Path)) { continue }
    Get-ChildItem -LiteralPath $sf.Path -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Name -ieq 'desktop.ini') { return }
        $target = $_.FullName; $args = $null
        if ($_.Extension -ieq '.lnk') {
            try { $sc = $wsh.CreateShortcut($_.FullName); $target = $sc.TargetPath; $args = $sc.Arguments } catch {}
        }
        $meta = Get-FileMeta $target
        $approved = 'Enabled'
        $approvedRaw = $null
        try {
            $av = (Get-ItemProperty -LiteralPath $sf.Approved -Name $_.Name -ErrorAction Stop).($_.Name)
            if ($av -is [byte[]] -and $av.Length -gt 0) {
                $approvedRaw = (($av | ForEach-Object { $_.ToString('x2') }) -join '')
                if (($av[0] -band 1) -eq 1) { $approved = 'Disabled' }
            }
        } catch {}
        [void]$startup.Add([pscustomobject]@{
            Name = $_.BaseName; Scope = $sf.Scope; View = 'n/a'; Kind = 'StartupFolder'; SourceType = 'StartupFolder'; Location = $sf.Path
            Command = $(if ($args) { "`"$target`" $args" } else { $target }); ExecutablePath = $meta.Path; Arguments = $args; TargetExists = $meta.Exists
            Signer = $meta.Signer; SignatureStatus = $meta.SignatureStatus; Company = $meta.Company; FileDescription = $meta.Description; IsMicrosoft = $meta.IsMicrosoft
            ApprovedState = $approved; ApprovedRaw = $approvedRaw
        })
    }
}
$wmiStartup = @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Command = $_.Command; Location = $_.Location; User = $_.User } })
Write-JsonFile ([ordered]@{ count = $startup.Count; items = @($startup); wmiStartupCommands = $wmiStartup }) 'startup.json'
Write-Output "  startup entries: $($startup.Count) (WMI view: $($wmiStartup.Count))"

Write-Output 'Collecting scheduled tasks...'
$tasks = New-Object System.Collections.ArrayList
$taskList = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
foreach ($t in $taskList) {
    $ti = $null
    try { $ti = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch {}
    $acts = @()
    foreach ($a in @($t.Actions)) {
        if (-not $a) { continue }
        $exeRaw = $a.Execute
        $exe = Resolve-ExecutablePath $exeRaw
        $meta = Get-FileMeta $exe
        $acts += [pscustomobject]@{ Execute = $exeRaw; Arguments = $a.Arguments; WorkingDirectory = $a.WorkingDirectory; ExecutablePath = $meta.Path; TargetExists = $meta.Exists; Signer = $meta.Signer; IsMicrosoft = $meta.IsMicrosoft; Company = $meta.Company }
    }
    $trigs = @()
    foreach ($tr in @($t.Triggers)) {
        if (-not $tr) { continue }
        $trigs += [pscustomobject]@{ Type = ($tr.CimClass.CimClassName -replace '^MSFT_Task', '' -replace 'Trigger$', ''); Enabled = $tr.Enabled; StartBoundary = $tr.StartBoundary; EndBoundary = $tr.EndBoundary }
    }
    $firstExe = if ($acts.Count -gt 0) { $acts[0].ExecutablePath } else { $null }
    $firstMeta = Get-FileMeta $firstExe
    $isMs = ($t.TaskPath -like '\Microsoft\*') -and ($t.Author -match 'Microsoft|^$' -or $firstMeta.IsMicrosoft)
    $neverRan = $false
    if ($ti -and $ti.LastRunTime -and $ti.LastRunTime.Year -lt 2000) { $neverRan = $true }
    [void]$tasks.Add([pscustomobject]@{
        TaskName = $t.TaskName; TaskPath = $t.TaskPath; FullName = "$($t.TaskPath)$($t.TaskName)"; State = "$($t.State)"; Author = $t.Author; Description = $t.Description
        Actions = $acts; Triggers = $trigs; PrincipalUser = "$($t.Principal.UserId)"; PrincipalLogonType = "$($t.Principal.LogonType)"; RunLevel = "$($t.Principal.RunLevel)"
        Hidden = [bool]$t.Settings.Hidden; Enabled = [bool]$t.Settings.Enabled
        LastRunTime = if ($ti -and -not $neverRan) { $ti.LastRunTime.ToString('o') } else { $null }
        NextRunTime = if ($ti -and $ti.NextRunTime -and $ti.NextRunTime.Year -gt 2000) { $ti.NextRunTime.ToString('o') } else { $null }
        LastTaskResult = if ($ti) { $ti.LastTaskResult } else { $null }
        IsMicrosoftTask = [bool]$isMs; ExecutablePath = $firstExe; TargetExists = $firstMeta.Exists; Signer = $firstMeta.Signer; SignatureStatus = $firstMeta.SignatureStatus
    })
}
Write-JsonFile ([ordered]@{ count = $tasks.Count; items = @($tasks) }) 'scheduled_tasks.json'
Write-Output "  scheduled tasks: $($tasks.Count)"

Write-Output 'Collecting running processes (read-only, nothing will be closed)...'
$procCim = @{}
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $procCim[[int]$_.ProcessId] = $_ }
$procList = New-Object System.Collections.ArrayList
foreach ($p in @(Get-Process -ErrorAction SilentlyContinue | Sort-Object Name)) {
    $id = [int]$p.Id
    $cim = $procCim[$id]
    $path = $null; $cmd = $null; $ppid = $null; $created = $null; $owner = $null
    if ($cim) {
        $path = $cim.ExecutablePath
        $cmd = Protect-CommandLine $cim.CommandLine
        $ppid = $cim.ParentProcessId
        if ($cim.CreationDate) { $created = $cim.CreationDate.ToString('o') }
        try { $owner = ($cim.GetOwner()).User } catch {}
    }
    if (-not $path) { try { $path = $p.Path } catch {} }
    $meta = Get-FileMeta $path
    $startTime = $null
    try { if ($p.StartTime) { $startTime = $p.StartTime.ToString('o') } } catch {}
    $hasWindow = $false; $title = $null
    try { $hasWindow = ($p.MainWindowHandle -ne [IntPtr]::Zero); if ($hasWindow) { $title = $p.MainWindowTitle } } catch {}
    [void]$procList.Add([pscustomobject]@{
        Name = $p.ProcessName; Id = $id; ParentId = $ppid; ExecutablePath = $meta.Path; RawPath = $path; Company = $meta.Company; Product = $meta.Product
        Description = $meta.Description; FileVersion = $meta.FileVersion; Signer = $meta.Signer; SignatureStatus = $meta.SignatureStatus; IsMicrosoft = $meta.IsMicrosoft
        WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1); PrivateMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1); StartTime = $startTime; CreatedAt = $created
        Threads = $p.Threads.Count; Handles = $p.HandleCount; SessionId = $p.SessionId; HasVisibleWindow = $hasWindow; MainWindowTitle = $title
        CommandLine = $cmd; Owner = $owner
    })
}
Write-JsonFile ([ordered]@{ count = $procList.Count; items = @($procList) }) 'processes.json'
Write-Output "  processes: $($procList.Count)"

Write-Output 'Collecting optional features...'
$features = @(); $featErr = $null
try { $features = @(Get-WindowsOptionalFeature -Online -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ FeatureName = $_.FeatureName; State = "$($_.State)"; DisplayName = $_.DisplayName; Description = $_.Description } }) } catch { $featErr = $_.Exception.Message }
Write-JsonFile ([ordered]@{ count = $features.Count; error = $featErr; items = $features }) 'optional_features.json'

Write-Output 'Collecting disk residue footprints (read-only)...'
function Get-Footprint {
    param([string]$LiteralPath)
    $res = [ordered]@{ Path = $LiteralPath; Exists = $false; SizeMB = 0; FileCount = 0; AccessDenied = $false; Truncated = $false }
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) { return [pscustomobject]$res }
    try {
        $pathExists = Test-Path -LiteralPath $LiteralPath -ErrorAction Stop
    } catch {
        $res.Exists = $true; $res.AccessDenied = $true
        return [pscustomobject]$res
    }
    if (-not $pathExists) { return [pscustomobject]$res }
    $res.Exists = $true
    $item = $null
    try { $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop } catch { $res.AccessDenied = $true; return [pscustomobject]$res }
    if ($item -and -not $item.PSIsContainer) { $res.SizeMB = [math]::Round($item.Length / 1MB, 1); $res.FileCount = 1; return [pscustomobject]$res }
    $stack = New-Object System.Collections.Stack
    $stack.Push($LiteralPath)
    $total = [long]0; $count = 0
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try {
            foreach ($f in [System.IO.Directory]::EnumerateFiles($dir)) {
                try { $fi = New-Object System.IO.FileInfo($f); $total += $fi.Length; $count++; if ($count -ge 200000) { $res.Truncated = $true; break } } catch {}
            }
            if ($res.Truncated) { break }
            foreach ($d in [System.IO.Directory]::EnumerateDirectories($dir)) {
                try { $di = New-Object System.IO.DirectoryInfo($d); if (-not ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $stack.Push($d) } } catch {}
            }
        } catch { $res.AccessDenied = $true }
    }
    $res.SizeMB = [math]::Round($total / 1MB, 1); $res.FileCount = $count
    return [pscustomobject]$res
}
$residueTargets = @(
    @{ Id = 'RES-TEMP-USER'; Label = 'User temporary files'; Path = $env:TEMP; Note = 'Current user Temp folder (files in use are skipped by cleanup).' },
    @{ Id = 'RES-TEMP-WIN'; Label = 'Windows temporary files'; Path = "$env:SystemRoot\Temp"; Note = 'System Temp folder; some files require elevation.' },
    @{ Id = 'RES-WU-DOWNLOAD'; Label = 'Windows Update download cache'; Path = "$env:SystemRoot\SoftwareDistribution\Download"; Note = 'Downloaded update payloads; Windows redownloads when needed.' },
    @{ Id = 'RES-DO-CACHE'; Label = 'Delivery Optimization cache'; Path = "$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"; Note = 'Update delivery cache; may require elevation.' },
    @{ Id = 'RES-WER-QUEUE'; Label = 'Windows Error Reporting queue'; Path = "$env:ProgramData\Microsoft\Windows\WER\ReportQueue"; Note = 'Queued error reports.' },
    @{ Id = 'RES-WER-ARCHIVE'; Label = 'Windows Error Reporting archive'; Path = "$env:ProgramData\Microsoft\Windows\WER\ReportArchive"; Note = 'Archived error reports.' },
    @{ Id = 'RES-MINIDUMP'; Label = 'System minidumps'; Path = "$env:SystemRoot\Minidump"; Note = 'Kernel crash dumps.' },
    @{ Id = 'RES-MEMORYDMP'; Label = 'Kernel memory dump'; Path = "$env:SystemRoot\MEMORY.DMP"; Note = 'Full kernel crash dump file.' },
    @{ Id = 'RES-LIVEKERNEL'; Label = 'Live kernel reports'; Path = "$env:SystemRoot\LiveKernelReports"; Note = 'Live kernel dump reports.' },
    @{ Id = 'RES-USER-CRASH'; Label = 'Application crash dumps'; Path = "$env:LOCALAPPDATA\CrashDumps"; Note = 'User-mode application crash dumps.' },
    @{ Id = 'RES-WINDOWS-OLD'; Label = 'Previous Windows installation (Windows.old)'; Path = "$env:SystemDrive\Windows.old"; Note = 'Previous Windows installation; size not traversed.' }
)
$residue = @()
foreach ($rt in $residueTargets) {
    if ($rt.Id -eq 'RES-WINDOWS-OLD') {
        $exists = Test-Path -LiteralPath $rt.Path
        $residue += [pscustomobject]@{ Id = $rt.Id; Label = $rt.Label; Path = $rt.Path; Note = $rt.Note; Exists = $exists; SizeMB = $null; FileCount = $null; AccessDenied = $false; Truncated = $false }
    } else {
        $fp = Get-Footprint $rt.Path
        $residue += [pscustomobject]@{ Id = $rt.Id; Label = $rt.Label; Path = $rt.Path; Note = $rt.Note; Exists = $fp.Exists; SizeMB = $fp.SizeMB; FileCount = $fp.FileCount; AccessDenied = $fp.AccessDenied; Truncated = $fp.Truncated }
    }
}
Write-JsonFile ([ordered]@{ collectedAt = (Get-Date).ToString('o'); items = $residue }) 'disk_residue.json'

Write-Output 'Collecting context hints (top-level names only)...'
$pfX86 = ${env:ProgramFiles(x86)}
$documents = [Environment]::GetFolderPath('MyDocuments')
$context = [ordered]@{
    collectedAt = (Get-Date).ToString('o')
    systemDrive = $env:SystemDrive
    systemDriveRootFolders = @(Get-ChildItem -LiteralPath ($env:SystemDrive + '\') -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^\$' } | Select-Object -ExpandProperty Name)
    programFilesFolders = @(Get-ChildItem -LiteralPath $env:ProgramFiles -Directory -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    programFilesX86Folders = $(if ($pfX86) { @(Get-ChildItem -LiteralPath $pfX86 -Directory -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) } else { @() })
    documentsFolders = $(if ($documents) { @(Get-ChildItem -LiteralPath $documents -Directory -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) } else { @() })
}
Write-JsonFile $context 'context.json'

Write-Output 'Collecting hotfix/update summary...'
$hotfix = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 12 | ForEach-Object { [pscustomobject]@{ HotFixID = $_.HotFixID; Description = $_.Description; InstalledOn = if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { $null }; InstalledBy = $_.InstalledBy } })
Write-JsonFile ([ordered]@{ recentHotfixes = $hotfix }) 'updates.json'

$meta = [ordered]@{
    startedAt = $script:Started.ToString('o'); finishedAt = (Get-Date).ToString('o'); durationSeconds = [math]::Round(((Get-Date) - $script:Started).TotalSeconds, 1)
    appCount = $apps.Count; appxCount = $appx.Count; serviceCount = $services.Count; driverCount = $drivers.Count; startupCount = $startup.Count; taskCount = $tasks.Count; processCount = $procList.Count; residueCount = $residue.Count
    errors = @($featErr | Where-Object { $_ })
}
Write-JsonFile $meta '_meta.json'
Write-Output "SCAN_COMPLETE $($meta | ConvertTo-Json -Compress)"
