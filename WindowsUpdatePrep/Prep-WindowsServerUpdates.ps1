#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    OS-aware Windows Server update preparation for ScreenConnect / sc-batch.

.DESCRIPTION
    Run this ahead of normal patching. Windows Server 2016 (build 14393) gets
    the full prep path: SSU first, stuck Windows Update service reset, stale
    SoftwareDistribution\Download and Catroot2 cleanup, CBS/WU reboot flags,
    TiWorker CPU sampling, and conditional WinSxS cleanup. Server 2019
    (17763), 2022 (20348), and 2025 (26100) get a lighter health and hygiene
    pass and skip the 2016-only slow workarounds.

    -CheckOnly audits and never mutates. Heavier work (WinSxS cleanup, .msu
    pre-staging, forced cache reset) is opt-in. -Reboot restarts only when
    that switch is present.

    Logs: %ProgramData%\WindowsUpdatePrep\Logs\ (keeps the last 30).
    Live status lines start with PHASE:. The last console line is RESULT:.
    When -ProgressUrl and -ProgressToken are set (or SC_BATCH_PROGRESS_URL /
    SC_BATCH_PROGRESS_TOKEN), each PHASE also POSTs a best-effort JSON
    callback for sc-batch live progress. The token is never logged.

    Exit codes: 0 ready, 3 reboot needed, 2 attention / unsupported, 1 error.

.PARAMETER CheckOnly
    Audit and preflight only. No service resets, cache clears, installs,
    cleanup, staging, or reboot.

.PARAMETER Reboot
    Restart when a reboot is pending or this run staged one. Uses
    Win32_Process Create of shutdown.exe and checks System Event ID 1074.

.PARAMETER CleanupWinSxS
    Run DISM StartComponentCleanup even when AnalyzeComponentStore does not
    recommend it. Without this switch, cleanup runs only when the store looks
    bloated or superseded packages are reclaimable.

.PARAMETER StageMsu
    Download and verify .msu packages (SSU when relevant, plus the current
    cumulative update) into %ProgramData%\WindowsUpdatePrep\Staging.
    Invalid Authenticode, SHA1, or size fails closed and the file is discarded.

.PARAMETER ResetWuCache
    Force a SoftwareDistribution\Download and Catroot2 reset even when the
    cache is not wedged or oversized.

.PARAMETER HttpTimeoutSec
    Timeout in seconds for catalog search and other HTTP requests. Default 60.

.PARAMETER DownloadTimeoutSec
    Timeout in seconds for each .msu download. Default 1800.

.PARAMETER ProgressUrl
    Optional sc-batch progress callback URL. Falls back to
    $env:SC_BATCH_PROGRESS_URL. Query strings are stripped. Used only when
    a progress token is also present.

.PARAMETER ProgressToken
    Optional sc-batch bearer token. Falls back to
    $env:SC_BATCH_PROGRESS_TOKEN. Never written to logs or console output.

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage).

.PARAMETER Exit
    Always exit with the result code (ScreenConnect Commands / sc-batch).

.EXAMPLE
    .\Prep-WindowsServerUpdates.ps1 -CheckOnly

.EXAMPLE
    .\Prep-WindowsServerUpdates.ps1

.EXAMPLE
    .\Prep-WindowsServerUpdates.ps1 -CleanupWinSxS -StageMsu

.EXAMPLE
    .\Prep-WindowsServerUpdates.ps1 -Reboot
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Reboot,
    [switch]$CleanupWinSxS,
    [switch]$StageMsu,
    [switch]$ResetWuCache,
    [int]$HttpTimeoutSec = 60,
    [int]$DownloadTimeoutSec = 1800,
    [string]$ProgressUrl = '',
    [string]$ProgressToken = '',
    [switch]$NoExit,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'

$ScriptVersion = '1.0.1'
$WorkDir = Join-Path $env:ProgramData 'WindowsUpdatePrep'
$LogFolder = Join-Path $WorkDir 'Logs'
$StageDir = Join-Path $WorkDir 'Staging'
$CatalogBase = 'https://www.catalog.update.microsoft.com'

# Server 2016 Dec 2026 SSU. Direct x64 Catalog URL is the fallback when search fails.
$Server2016SsuKb = '5134638'
$Server2016SsuDirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu'
$Server2016July2025CuKb = '5062560'
$Server2016July2025CuUbr = 8246
$Server2016LcuKb = '5143581'

# Server 2019 SSU KB5005112 / CBS stack >= 10.0.17763.2108. Older 17763.737 stacks
# fail later LCUs with 0x80240017 until the stack is current.
$Server2019SsuKb = '5005112'
$Server2019SsuMinRev = 2108
$Server2019SsuDirectX64Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2021/08/windows10.0-kb5005112-x64_81d09dc6978520e1a6d44b3b15567667f83eba2c.msu'
$Server2019LcuKb = '5143582'
$Server2022LcuKb = '5143584'
$Server2025LcuKb = '5143580'

$CacheOversizedBytes = 2GB
$WindowsTempReportBytes = 200MB
$DiskNeedGb2016 = 8.0
$DiskNeedGbOther = 6.0
$DiskCriticalGb = 4.0
$TiWorkerSampleMs = 4000
$TiWorkerIdleCpuSeconds = 0.25

$script:WupLogFile = $null
$script:WupLogWriter = $null
$script:WupAttention = $false
$script:WupError = $false
$script:WupRebootNeeded = $false
$script:WupActions = New-Object 'System.Collections.Generic.List[string]'
$script:WupNotes = New-Object 'System.Collections.Generic.List[string]'
$script:WupProgressUrl = ''
$script:WupProgressToken = ''
$script:WupProgressTimeoutSec = 5

function Write-WupLog {
    param(
        [string]$Message,
        [string]$Level = 'INFO',
        [switch]$Console,
        [switch]$FileOnly
    )
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = '[{0}][{1}] {2}' -f $ts, $Level, $Message
    if ($script:WupLogWriter) {
        try {
            $script:WupLogWriter.WriteLine($line)
            $script:WupLogWriter.Flush()
        }
        catch { }
    }
    if ($FileOnly) { return }
    $show = $Console -or ($Level -in @('ERROR', 'WARN', 'PHASE', 'RESULT')) -or (-not $script:WupQuietInfo)
    if ($show) {
        Write-Host $line
        try { [Console]::Out.Flush() } catch { }
    }
}

function Get-WupProgressUrlWithoutQuery {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return '' }
    $trimmed = $Url.Trim()
    $q = $trimmed.IndexOf('?')
    if ($q -ge 0) { $trimmed = $trimmed.Substring(0, $q) }
    $h = $trimmed.IndexOf('#')
    if ($h -ge 0) { $trimmed = $trimmed.Substring(0, $h) }
    return $trimmed.Trim()
}

function Test-WupProgressPhase {
    param([string]$Phase)
    if ([string]::IsNullOrWhiteSpace($Phase)) { return $false }
    return [bool]($Phase -match '^[A-Za-z][A-Za-z0-9._-]{0,39}$')
}

function ConvertTo-WupProgressMessage {
    param([string]$Message)
    if ($null -eq $Message) { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Message.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 32 -or $code -gt 126) { continue }
        if ($ch -eq '<' -or $ch -eq '>' -or $ch -eq '&') { continue }
        [void]$sb.Append($ch)
        if ($sb.Length -ge 240) { break }
    }
    return $sb.ToString()
}

function ConvertTo-WupProgressJson {
    param(
        [string]$Phase,
        [string]$Message
    )
    $safePhase = [string]$Phase
    $safeMessage = ConvertTo-WupProgressMessage -Message $Message
    $escapedPhase = $safePhase.Replace('\', '\\').Replace('"', '\"')
    $escapedMessage = $safeMessage.Replace('\', '\\').Replace('"', '\"')
    return ('{{"phase":"{0}","message":"{1}"}}' -f $escapedPhase, $escapedMessage)
}

function Resolve-WupProgressSettings {
    param(
        [string]$Url = '',
        [string]$Token = ''
    )
    if ([string]::IsNullOrWhiteSpace($Url)) { $Url = [string]$env:SC_BATCH_PROGRESS_URL }
    if ([string]::IsNullOrWhiteSpace($Token)) { $Token = [string]$env:SC_BATCH_PROGRESS_TOKEN }
    $script:WupProgressUrl = Get-WupProgressUrlWithoutQuery -Url $Url
    if ([string]::IsNullOrWhiteSpace($Token)) {
        $script:WupProgressToken = ''
    }
    else {
        $script:WupProgressToken = $Token.Trim()
    }
    if ($script:WupProgressUrl -and $script:WupProgressToken) {
        $env:SC_BATCH_PROGRESS_URL = $script:WupProgressUrl
        $env:SC_BATCH_PROGRESS_TOKEN = $script:WupProgressToken
    }
}

function Test-WupProgressEnabled {
    return (-not [string]::IsNullOrWhiteSpace($script:WupProgressUrl)) -and
        (-not [string]::IsNullOrWhiteSpace($script:WupProgressToken))
}

function Send-WupProgressCallback {
    param(
        [string]$Phase,
        [string]$Message
    )
    if (-not (Test-WupProgressEnabled)) { return }
    if (-not (Test-WupProgressPhase -Phase $Phase)) { return }
    $json = ConvertTo-WupProgressJson -Phase $Phase -Message $Message
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($json)
    $req = $null
    $resp = $null
    $stream = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($script:WupProgressUrl)
        $req.Method = 'POST'
        $req.Timeout = [Math]::Max(1, [int]$script:WupProgressTimeoutSec) * 1000
        $req.ReadWriteTimeout = [Math]::Max(1, [int]$script:WupProgressTimeoutSec) * 1000
        $req.ContentType = 'application/json'
        $req.Accept = 'application/json'
        $req.Headers.Add('Authorization', ('Bearer {0}' -f $script:WupProgressToken))
        $req.ContentLength = $bytes.Length
        $req.AllowAutoRedirect = $false
        $stream = $req.GetRequestStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $stream.Dispose()
        $stream = $null
        $resp = $req.GetResponse()
    }
    catch {
        # Best-effort only. Never surface callback failures or the token.
    }
    finally {
        if ($stream) { try { $stream.Dispose() } catch { } }
        if ($resp) { try { $resp.Dispose() } catch { } }
    }
}

function Write-WupPhase {
    param([string]$Name, [string]$Detail = '')
    $msg = if ($Detail) { 'PHASE: {0} {1}' -f $Name, $Detail } else { 'PHASE: {0}' -f $Name }
    Write-Host $msg
    try { [Console]::Out.Flush() } catch { }
    if ($script:WupLogWriter) {
        try {
            $script:WupLogWriter.WriteLine(('[{0}][PHASE] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg))
            $script:WupLogWriter.Flush()
        }
        catch { }
    }
    $progressMessage = if ($Detail) { $Detail } else { $Name }
    Send-WupProgressCallback -Phase $Name -Message $progressMessage
}

function Initialize-WupLog {
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) {
            New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
        }
        $logName = 'WindowsUpdatePrep-{0}-{1:yyyyMMdd-HHmmss}.log' -f $env:COMPUTERNAME, (Get-Date)
        $script:WupLogFile = Join-Path $LogFolder $logName
        $script:WupLogWriter = New-Object System.IO.StreamWriter($script:WupLogFile, $true, [System.Text.Encoding]::ASCII)
        $script:WupLogWriter.AutoFlush = $true
        $old = @(Get-ChildItem -LiteralPath $LogFolder -Filter 'WindowsUpdatePrep-*.log' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -Skip 30)
        foreach ($f in $old) {
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } catch { }
        }
        return $script:WupLogFile
    }
    catch {
        $script:WupLogFile = $null
        $script:WupLogWriter = $null
        return $null
    }
}

function Close-WupLog {
    if ($script:WupLogWriter) {
        try {
            $script:WupLogWriter.Flush()
            $script:WupLogWriter.Dispose()
        }
        catch { }
        $script:WupLogWriter = $null
    }
}

function Test-WupShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Wup {
    param([int]$Code)
    $global:LASTEXITCODE = $Code
    Close-WupLog
    if (Test-WupShouldExitProcess) { exit $Code }
    Write-Host ('Done. ResultCode={0} (PowerShell host kept open).' -f $Code)
}

function Get-WupOsProfile {
    param([int]$Build)
    switch ($Build) {
        14393 {
            return [pscustomobject]@{
                Supported         = $true
                Name              = 'WindowsServer2016'
                Mode              = 'Full'
                SlowWorkarounds   = $true
                SsuKb             = $Server2016SsuKb
                SsuMinRev         = $Server2016July2025CuUbr
                SsuDirectX64Url   = $Server2016SsuDirectX64Url
                LcuKb             = $Server2016LcuKb
                DiskNeedGb        = $DiskNeedGb2016
            }
        }
        17763 {
            return [pscustomobject]@{
                Supported         = $true
                Name              = 'WindowsServer2019'
                Mode              = 'Light'
                SlowWorkarounds   = $false
                SsuKb             = $Server2019SsuKb
                SsuMinRev         = $Server2019SsuMinRev
                SsuDirectX64Url   = $Server2019SsuDirectX64Url
                LcuKb             = $Server2019LcuKb
                DiskNeedGb        = $DiskNeedGbOther
            }
        }
        20348 {
            return [pscustomobject]@{
                Supported         = $true
                Name              = 'WindowsServer2022'
                Mode              = 'Light'
                SlowWorkarounds   = $false
                SsuKb             = ''
                SsuMinRev         = 0
                SsuDirectX64Url   = ''
                LcuKb             = $Server2022LcuKb
                DiskNeedGb        = $DiskNeedGbOther
            }
        }
        26100 {
            return [pscustomobject]@{
                Supported         = $true
                Name              = 'WindowsServer2025'
                Mode              = 'Light'
                SlowWorkarounds   = $false
                SsuKb             = ''
                SsuMinRev         = 0
                SsuDirectX64Url   = ''
                LcuKb             = $Server2025LcuKb
                DiskNeedGb        = $DiskNeedGbOther
            }
        }
        default {
            return [pscustomobject]@{
                Supported         = $false
                Name              = 'Unsupported'
                Mode              = 'None'
                SlowWorkarounds   = $false
                SsuKb             = ''
                SsuMinRev         = 0
                SsuDirectX64Url   = ''
                LcuKb             = ''
                DiskNeedGb        = $DiskNeedGbOther
            }
        }
    }
}

function Get-WupOsState {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $nativeArch = $null
    try { $nativeArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    $build = [int]$cv.CurrentBuildNumber
    $profile = Get-WupOsProfile -Build $build
    [pscustomobject]@{
        Caption   = [string]$os.Caption
        Build     = $build
        Ubr       = [int]$cv.UBR
        IsServer  = ([int]$os.ProductType -ne 1)
        Arch      = $(if ($nativeArch -match '^ARM64$') { 'arm64' } elseif ($nativeArch -match '^x86$') { 'x86' } else { 'x64' })
        Profile   = $profile
        Product   = $profile.Name
    }
}

function Get-WupTickCount64 {
    try {
        if (-not ('WupNativeTick' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WupNativeTick {
    [DllImport("kernel32.dll")]
    public static extern ulong GetTickCount64();
}
'@
        }
        return [uint64][WupNativeTick]::GetTickCount64()
    }
    catch {
        $tc = [Environment]::TickCount
        if ($tc -lt 0) { return [uint64]([int64]$tc + 4294967296L) }
        return [uint64]$tc
    }
}

function Get-WupUptimeSeconds {
    $ticks = Get-WupTickCount64
    return [int64]([math]::Floor($ticks / 1000.0))
}

function Get-WupLastBootTime {
    try {
        return [datetime](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    }
    catch {
        try { return [datetime](Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { return $null }
    }
}

function Get-WupPendingRebootState {
    $cbs = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $wu = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    $pfro = $false
    try {
        $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
        if ($sm.PendingFileRenameOperations) { $pfro = $true }
    }
    catch { }
    $cbsPackagesPending = $false
    try {
        $pend = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending'
        if (Test-Path -LiteralPath $pend) {
            $kids = @(Get-ChildItem -LiteralPath $pend -ErrorAction SilentlyContinue)
            if ($kids.Count -gt 0) { $cbsPackagesPending = $true }
        }
    }
    catch { }
    [pscustomobject]@{
        Cbs                 = [bool]$cbs
        WindowsUpdate       = [bool]$wu
        PendingFileRename   = [bool]$pfro
        PackagesPending     = [bool]$cbsPackagesPending
        Pending             = [bool]($cbs -or $wu -or $cbsPackagesPending)
    }
}

function Get-WupTiWorkerState {
    param(
        [int]$SampleMilliseconds = 4000,
        [double]$MaxCpuDeltaSeconds = 0.25
    )
    $reboot = Get-WupPendingRebootState
    $installers = @()
    foreach ($name in @('wusa', 'dism', 'msiexec', 'pkgmgr')) {
        if (Get-Process -Name $name -ErrorAction SilentlyContinue) { $installers += $name }
    }
    $beforeProcs = @(Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue)
    if ($beforeProcs.Count -eq 0) {
        return [pscustomobject]@{
            Present     = $false
            Active      = $false
            IdleWaiting = $false
            CpuDelta    = 0.0
            Installers  = $installers
        }
    }
    $beforeCpu = @{}
    foreach ($p in $beforeProcs) {
        try { $beforeCpu[[int]$p.Id] = [double]$p.TotalProcessorTime.TotalSeconds }
        catch { $beforeCpu[[int]$p.Id] = 0 }
    }
    if ($SampleMilliseconds -gt 0) {
        Start-Sleep -Milliseconds $SampleMilliseconds
    }
    $afterProcs = @(Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue)
    $maxDelta = 0.0
    $newPid = $false
    foreach ($p in $afterProcs) {
        $id = [int]$p.Id
        if (-not $beforeCpu.ContainsKey($id)) { $newPid = $true; continue }
        try { $now = [double]$p.TotalProcessorTime.TotalSeconds } catch { $now = 0 }
        $delta = $now - [double]$beforeCpu[$id]
        if ($delta -gt $maxDelta) { $maxDelta = $delta }
    }
    $idle = $false
    if ($reboot.Pending -and $installers.Count -eq 0 -and -not $newPid -and $afterProcs.Count -gt 0 -and $maxDelta -le $MaxCpuDeltaSeconds) {
        $idle = $true
    }
    $active = (-not $idle) -and ($afterProcs.Count -gt 0 -or $installers.Count -gt 0)
    [pscustomobject]@{
        Present     = ($afterProcs.Count -gt 0)
        Active      = [bool]$active
        IdleWaiting = [bool]$idle
        CpuDelta    = [math]::Round($maxDelta, 3)
        Installers  = $installers
    }
}

function Get-WupFolderSizeBytes {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return [int64]0 }
    $sum = [int64]0
    try {
        $files = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)
        foreach ($f in $files) { $sum += [int64]$f.Length }
    }
    catch { }
    return $sum
}

function Test-WupCacheShouldReset {
    param(
        [bool]$Wedged,
        [int64]$DownloadBytes,
        [int64]$CatrootBytes,
        [int64]$ThresholdBytes,
        [bool]$Force
    )
    if ($Force) { return $true }
    if ($Wedged) { return $true }
    if ($DownloadBytes -ge $ThresholdBytes) { return $true }
    if ($CatrootBytes -ge $ThresholdBytes) { return $true }
    return $false
}

function Get-WupServicingStackRev {
    param([int]$Build)
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    $best = 0
    if (-not (Test-Path -LiteralPath $cbs)) { return 0 }
    try {
        $pkgs = @(Get-ChildItem -LiteralPath $cbs -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match 'Package_for_ServicingStack' })
        foreach ($pkg in $pkgs) {
            $pattern = 'Package_for_ServicingStack.*?~~10\.0\.{0}\.(\d+)' -f $Build
            if ($pkg.PSChildName -match $pattern) {
                $rev = [int]$Matches[1]
                if ($rev -gt $best) { $best = $rev }
            }
        }
    }
    catch { }
    return $best
}

function Test-WupSsuCurrent {
    param($Os, $Profile)
    if (-not $Profile.SsuKb) {
        return [pscustomobject]@{ Needed = $false; Installed = $true; Kb = ''; Source = 'n/a'; Rev = 0 }
    }
    $kb = [string]$Profile.SsuKb
    $rev = Get-WupServicingStackRev -Build ([int]$Os.Build)
    $installed = $false
    $source = 'missing'
    if ($rev -ge [int]$Profile.SsuMinRev -and [int]$Profile.SsuMinRev -gt 0) {
        $installed = $true
        $source = ('CBS-ServicingStack-rev{0}' -f $rev)
    }
    if (-not $installed) {
        try {
            foreach ($h in @(Get-HotFix -ErrorAction SilentlyContinue)) {
                if (([string]$h.HotFixID) -match ('(?i)^KB{0}$' -f $kb)) {
                    $installed = $true
                    $source = 'Get-HotFix'
                    break
                }
            }
        }
        catch { }
    }
    if (-not $installed) {
        $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
        if (Test-Path -LiteralPath $cbs) {
            try {
                $hit = @(Get-ChildItem -LiteralPath $cbs -ErrorAction SilentlyContinue |
                    Where-Object { $_.PSChildName -match ('KB{0}' -f $kb) })
                if ($hit.Count -gt 0) {
                    $installed = $true
                    $source = 'CBS-Packages'
                }
            }
            catch { }
        }
    }
    # Server 2019 SSU is only required on older stacks (for example 17763.737).
    $needed = -not $installed
    if ([int]$Os.Build -eq 17763 -and $rev -ge [int]$Profile.SsuMinRev) {
        $needed = $false
        $installed = $true
        if ($source -eq 'missing') { $source = ('CBS-ServicingStack-rev{0}' -f $rev) }
    }
    if ([int]$Os.Build -eq 17763 -and [int]$Os.Ubr -ge [int]$Profile.SsuMinRev) {
        $needed = $false
        $installed = $true
        if ($source -eq 'missing') { $source = ('UBR-{0}' -f $Os.Ubr) }
    }
    return [pscustomobject]@{ Needed = $needed; Installed = $installed; Kb = $kb; Source = $source; Rev = $rev }
}

function Get-WupDiskState {
    param($Profile)
    $needGb = [double]$Profile.DiskNeedGb
    try {
        $letter = $env:SystemDrive.TrimEnd('\', ':')
        $drive = Get-PSDrive -Name $letter -ErrorAction Stop
        $freeGb = [math]::Round(([int64]$drive.Free) / 1GB, 2)
        $ok = $freeGb -ge $needGb
        $critical = $freeGb -lt $DiskCriticalGb
        return [pscustomobject]@{ Ok = $ok; Critical = $critical; FreeGb = $freeGb; NeedGb = $needGb }
    }
    catch {
        return [pscustomobject]@{ Ok = $true; Critical = $false; FreeGb = -1; NeedGb = $needGb }
    }
}

function Get-WupServiceSnapshot {
    $names = @('wuauserv', 'bits', 'cryptsvc', 'TrustedInstaller')
    $rows = @()
    foreach ($n in $names) {
        $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $svc) {
            $rows += [pscustomobject]@{ Name = $n; Status = 'Missing'; StartType = ''; Stuck = $true }
            continue
        }
        $stuck = $false
        if ($svc.StartType -eq 'Disabled') { $stuck = $true }
        if ([string]$svc.Status -in @('StartPending', 'StopPending', 'PausePending', 'ContinuePending')) { $stuck = $true }
        $rows += [pscustomobject]@{ Name = $n; Status = [string]$svc.Status; StartType = [string]$svc.StartType; Stuck = $stuck }
    }
    return $rows
}

function Test-WupWuCom {
    param([int]$TimeoutSec = 45)
    $probe = @'
$ErrorActionPreference = "Stop"
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $null = $searcher.GetTotalHistoryCount()
    Write-Output "OK"
    exit 0
}
catch {
    $hr = 0
    try { $hr = [int]$_.Exception.HResult } catch { }
    Write-Output ("FAIL 0x{0:X8} {1}" -f ($hr -band 0xFFFFFFFF), $_.Exception.Message)
    exit 2
}
'@
    $tmp = Join-Path $WorkDir ('wu-com-probe-{0}.ps1' -f [guid]::NewGuid().ToString('N'))
    try {
        if (-not (Test-Path -LiteralPath $WorkDir)) {
            New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
        }
        [IO.File]::WriteAllText($tmp, $probe, [System.Text.Encoding]::ASCII)
        $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $p = Start-Process -FilePath $ps -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tmp) -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $WorkDir 'wu-com-probe.out') -RedirectStandardError (Join-Path $WorkDir 'wu-com-probe.err')
        if (-not $p) {
            return [pscustomobject]@{ Ok = $false; Hung = $false; Code = 'start-failed'; Detail = 'probe process did not start' }
        }
        $null = $p.Handle
        $done = $p.WaitForExit([Math]::Max(5, $TimeoutSec) * 1000)
        if (-not $done) {
            try { $p.Kill() } catch { }
            return [pscustomobject]@{ Ok = $false; Hung = $true; Code = 'timeout'; Detail = 'Windows Update COM probe timed out' }
        }
        $out = ''
        try { $out = [IO.File]::ReadAllText((Join-Path $WorkDir 'wu-com-probe.out')) } catch { }
        $text = ([string]$out).Trim()
        if ($p.ExitCode -eq 0 -and $text -match '^OK') {
            return [pscustomobject]@{ Ok = $true; Hung = $false; Code = '0'; Detail = 'ok' }
        }
        $code = 'fail'
        if ($text -match '0x80080005') { $code = '0x80080005' }
        elseif ($text -match '0x[0-9A-Fa-f]+') { $code = $Matches[0] }
        return [pscustomobject]@{ Ok = $false; Hung = $false; Code = $code; Detail = $text }
    }
    catch {
        return [pscustomobject]@{ Ok = $false; Hung = $false; Code = 'exception'; Detail = $_.Exception.Message }
    }
    finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $WorkDir 'wu-com-probe.out') -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $WorkDir 'wu-com-probe.err') -Force -ErrorAction SilentlyContinue
    }
}

function Start-WupProcessWithTimeout {
    param([string]$FilePath, [string[]]$ArgumentList, [int]$TimeoutSeconds = 3600)
    $p = $null
    try {
        $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -WindowStyle Hidden
    }
    catch {
        Write-WupLog ('Start-Process failed for {0}: {1}' -f $FilePath, $_.Exception.Message) 'ERROR' -Console
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $false; Completed = $false }
    }
    if ($null -eq $p) {
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $false; Completed = $false }
    }
    $null = $p.Handle
    $completed = $p.WaitForExit($TimeoutSeconds * 1000)
    if (-not $completed) {
        Write-WupLog ('Process timed out after {0} seconds: {1}' -f $TimeoutSeconds, $FilePath) 'ERROR' -Console
        try { $p.Kill(); $null = $p.WaitForExit(5000) } catch { }
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $true; Completed = $false }
    }
    $code = -1
    try { $code = [int]$p.ExitCode } catch { }
    return [pscustomobject]@{ ExitCode = $code; TimedOut = $false; Completed = $true }
}

function Get-WupNativeExe {
    param([string]$Name)
    $sysnative = Join-Path $env:windir ('SysNative\{0}' -f $Name)
    if (Test-Path -LiteralPath $sysnative) { return $sysnative }
    return (Join-Path $env:windir ('System32\{0}' -f $Name))
}

function Stop-WupServiceSafe {
    param([string]$Name, [int]$TimeoutSec = 60)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    if ($svc.Status -eq 'Stopped') { return $true }
    try {
        Stop-Service -Name $Name -Force -ErrorAction Stop
    }
    catch {
        Write-WupLog ('Stop-Service {0} failed: {1}' -f $Name, $_.Exception.Message) 'WARN' -Console
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $svc.Refresh()
        if ($svc.Status -eq 'Stopped') { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Start-WupServiceSafe {
    param([string]$Name, [int]$TimeoutSec = 60)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    if ($svc.StartType -eq 'Disabled') {
        try { Set-Service -Name $Name -StartupType Manual -ErrorAction Stop } catch { }
    }
    try { Start-Service -Name $Name -ErrorAction Stop } catch { }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $svc.Refresh()
        if ($svc.Status -eq 'Running') { return $true }
        Start-Sleep -Seconds 2
    }
    $svc.Refresh()
    return ($svc.Status -eq 'Running')
}

function Reset-WupUpdateServices {
    param([switch]$IncludeTrustedInstaller)
    $orderStop = @('wuauserv', 'bits', 'cryptsvc')
    if ($IncludeTrustedInstaller) { $orderStop += 'TrustedInstaller' }
    foreach ($n in $orderStop) {
        Write-WupLog ('Stopping {0}' -f $n) -FileOnly
        [void](Stop-WupServiceSafe -Name $n)
    }
    $orderStart = @('cryptsvc', 'bits', 'wuauserv')
    foreach ($n in $orderStart) {
        Write-WupLog ('Starting {0}' -f $n) -FileOnly
        [void](Start-WupServiceSafe -Name $n)
    }
}

function Rename-WupCacheFolder {
    param([string]$Path, [string]$Label)
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-WupLog ('Cache folder not present: {0}' -f $Path) -FileOnly
        return $true
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $dest = '{0}.wupbak-{1}' -f $Path, $stamp
    try {
        Rename-Item -LiteralPath $Path -NewName (Split-Path $dest -Leaf) -ErrorAction Stop
        Write-WupLog ('Renamed {0} to {1}' -f $Label, $dest) -Console
        $script:WupActions.Add(('renamed-{0}' -f $Label))
        return $true
    }
    catch {
        Write-WupLog ('Could not rename {0}: {1}' -f $Path, $_.Exception.Message) 'WARN' -Console
        return $false
    }
}

function Get-WupSha1FromMsuName {
    param([string]$Name)
    if ($Name -match '_([0-9a-fA-F]{40})\.msu$') { return $Matches[1].ToUpperInvariant() }
    return ''
}

function Test-WupMsuPackage {
    param(
        [string]$Path,
        [int64]$MinBytes = 1024
    )
    $result = [pscustomobject]@{
        Ok       = $false
        Reason   = ''
        Sha1     = ''
        Bytes    = [int64]0
        Signer   = ''
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        $result.Reason = 'missing'
        return $result
    }
    $item = Get-Item -LiteralPath $Path -Force
    $result.Bytes = [int64]$item.Length
    if ($item.Length -lt $MinBytes) {
        $result.Reason = 'too-small'
        return $result
    }
    $want = Get-WupSha1FromMsuName -Name $item.Name
    try {
        $got = (Get-FileHash -LiteralPath $Path -Algorithm SHA1 -ErrorAction Stop).Hash
        $result.Sha1 = $got
        if ($want -and ($got -ne $want)) {
            $result.Reason = 'sha1-mismatch'
            return $result
        }
    }
    catch {
        $result.Reason = 'sha1-error'
        return $result
    }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $Path
        $result.Signer = [string]$sig.SignerCertificate.Subject
        if ($sig.Status -ne 'Valid') {
            $result.Reason = ('authenticode-{0}' -f $sig.Status)
            return $result
        }
        if ($result.Signer -notmatch 'Microsoft') {
            $result.Reason = 'authenticode-not-microsoft'
            return $result
        }
    }
    catch {
        $result.Reason = 'authenticode-error'
        return $result
    }
    $result.Ok = $true
    $result.Reason = 'ok'
    return $result
}

function Save-WupHttpFile {
    param(
        [string]$Uri,
        [string]$OutFile,
        [int]$TimeoutSec = 1800
    )
    $dir = Split-Path $OutFile -Parent
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $req = [System.Net.HttpWebRequest]::Create($Uri)
    $req.Method = 'GET'
    $req.Timeout = [Math]::Max(5, $TimeoutSec) * 1000
    $req.ReadWriteTimeout = [Math]::Max(5, $TimeoutSec) * 1000
    $req.UserAgent = 'WindowsUpdatePrep/{0}' -f $ScriptVersion
    $req.AllowAutoRedirect = $true
    $resp = $null
    $inStream = $null
    $outStream = $null
    try {
        $resp = $req.GetResponse()
        $expected = [int64]$resp.ContentLength
        $inStream = $resp.GetResponseStream()
        $outStream = [IO.File]::Create($OutFile)
        $buf = New-Object byte[] 81920
        $total = [int64]0
        while (($n = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
            $outStream.Write($buf, 0, $n)
            $total += $n
        }
        $outStream.Flush()
        if ($expected -gt 0 -and $total -ne $expected) {
            throw ('size mismatch: got {0} expected {1}' -f $total, $expected)
        }
        if ($total -le 0) { throw 'download wrote 0 bytes' }
        return $total
    }
    finally {
        if ($outStream) { $outStream.Dispose() }
        if ($inStream) { $inStream.Dispose() }
        if ($resp) { $resp.Dispose() }
    }
}

function ConvertFrom-WupCatalogSearch {
    param([string]$Html)
    $items = @()
    foreach ($m in [regex]::Matches($Html, 'id="([0-9a-fA-F-]{36})_link"[^>]*>([^<]+)<')) {
        $items += [pscustomobject]@{ Id = $m.Groups[1].Value; Title = $m.Groups[2].Value.Trim() }
    }
    return $items
}

function Select-WupCatalogItems {
    param($Items, $Os, [string]$Kb)
    $keep = @($Items | Where-Object { $_.Title -notmatch '(?i)hotpatch|dynamic|preview|delta' })
    if ($Kb) {
        $keep = @($keep | Where-Object { $_.Title -match ('KB{0}' -f $Kb) -or $_.Title -match $Kb })
    }
    $keep = @($keep | Where-Object { $_.Title -match ('(?i)\b{0}-based' -f $Os.Arch) -or $_.Title -notmatch '(?i)\b(x86|x64|arm64)-based' })
    $exact = @($keep | Where-Object { $_.Title -match ('\({0}\.\d+\)' -f $Os.Build) -or $_.Title -match [string]$Os.Build })
    if ($exact.Count) { $keep = $exact }
    $edition = @($keep | Where-Object { ($_.Title -match '(?i)server') -eq $Os.IsServer -or $_.Title -notmatch '(?i)windows 10|windows 11|server' })
    if ($edition.Count) { $keep = $edition }
    return $keep
}

function Select-WupCatalogFiles {
    param([string]$Html, $Os)
    $all = @{}
    foreach ($m in [regex]::Matches($Html, 'https?://[^''"\s]+\.msu')) {
        $name = ($m.Value -split '/')[-1]
        if (-not $all.ContainsKey($name)) { $all[$name] = $m.Value }
    }
    $urls = @{}
    $pattern = '(?i)-{0}[-_]' -f [regex]::Escape($Os.Arch)
    foreach ($name in $all.Keys) { if ($name -match $pattern) { $urls[$name] = $all[$name] } }
    if ($urls.Count -eq 0) {
        foreach ($name in $all.Keys) {
            if ($name -notmatch '(?i)-(x86|x64|arm64|arm)[-_]') { $urls[$name] = $all[$name] }
        }
    }
    return $urls
}

function Get-WupCatalogUrls {
    param([string]$Kb, $Os, [string]$Query = '')
    $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) WindowsUpdatePrep/{0}' -f $ScriptVersion
    $hdr = @{ 'Accept-Language' = 'en-US,en;q=0.9' }
    $queries = @()
    if ($Query) { $queries += $Query }
    if ($Kb) { $queries += @("KB$Kb", "$Kb") }
    $items = @()
    foreach ($q in $queries) {
        $uri = '{0}/Search.aspx?q={1}' -f $CatalogBase, [uri]::EscapeDataString($q)
        try {
            $search = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec $HttpTimeoutSec -UserAgent $ua -Headers $hdr
        }
        catch {
            Write-WupLog ('Catalog search failed for {0}: {1}' -f $q, $_.Exception.Message) 'WARN' -FileOnly
            continue
        }
        $found = @(ConvertFrom-WupCatalogSearch -Html ([string]$search.Content))
        $items = @(Select-WupCatalogItems -Items $found -Os $Os -Kb $Kb)
        if ($items.Count) { break }
    }
    $urls = @{}
    foreach ($it in $items) {
        Write-WupLog ('Catalog: {0}' -f $it.Title) -FileOnly
        $body = @{ updateIDs = ('[{{"size":0,"languages":"","uidInfo":"{0}","updateID":"{0}"}}]' -f $it.Id) }
        $dialog = $null
        try {
            $dialog = Invoke-WebRequest -Uri ('{0}/DownloadDialog.aspx' -f $CatalogBase) -Method Post -Body $body -UseBasicParsing -TimeoutSec $HttpTimeoutSec -UserAgent $ua -Headers $hdr
        }
        catch {
            Write-WupLog ('Catalog download dialog failed: {0}' -f $_.Exception.Message) 'WARN' -FileOnly
            continue
        }
        $files = Select-WupCatalogFiles -Html ([string]$dialog.Content) -Os $Os
        foreach ($name in $files.Keys) { if (-not $urls.ContainsKey($name)) { $urls[$name] = $files[$name] } }
        if ($urls.Count) { break }
    }
    return $urls
}

function Save-WupVerifiedMsu {
    param(
        [string]$Url,
        [string]$DestDir
    )
    $name = ($Url -split '/')[-1]
    $dest = Join-Path $DestDir $name
    if (Test-Path -LiteralPath $dest) {
        $existing = Test-WupMsuPackage -Path $dest
        if ($existing.Ok) {
            Write-WupLog ('Reusing verified package {0}' -f $name) -Console
            return $dest
        }
        Write-WupLog ('Discarding invalid cached package {0} ({1})' -f $name, $existing.Reason) 'WARN' -Console
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    }
    Write-WupLog ('Downloading {0}' -f $Url) -Console
    try {
        [void](Save-WupHttpFile -Uri $Url -OutFile $dest -TimeoutSec $DownloadTimeoutSec)
    }
    catch {
        Write-WupLog ('Download failed: {0}' -f $_.Exception.Message) 'ERROR' -Console
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
        return $null
    }
    $check = Test-WupMsuPackage -Path $dest
    if (-not $check.Ok) {
        Write-WupLog ('Package {0} failed verification ({1}). Discarding.' -f $name, $check.Reason) 'ERROR' -Console
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
        return $null
    }
    Write-WupLog ('Verified {0} SHA1={1} bytes={2} signer={3}' -f $name, $check.Sha1, $check.Bytes, $check.Signer) -FileOnly
    return $dest
}

function Get-WupSsuPackagePath {
    param($Os, $Profile)
    if (-not (Test-Path -LiteralPath $StageDir)) {
        New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
    }
    $urls = Get-WupCatalogUrls -Kb $Profile.SsuKb -Os $Os
    if ($urls.Count -eq 0 -and $Profile.SsuDirectX64Url -and $Os.Arch -eq 'x64') {
        Write-WupLog 'Catalog search returned no SSU URL. Using the pinned Microsoft x64 link.' 'WARN' -Console
        $urls = @{ (($Profile.SsuDirectX64Url -split '/')[-1]) = $Profile.SsuDirectX64Url }
    }
    foreach ($name in $urls.Keys) {
        $path = Save-WupVerifiedMsu -Url $urls[$name] -DestDir $StageDir
        if ($path) { return $path }
    }
    return $null
}

function Install-WupSsuPackage {
    param([string]$PackagePath, [string]$Kb)
    $wusa = Get-WupNativeExe -Name 'wusa.exe'
    $dism = Get-WupNativeExe -Name 'Dism.exe'
    Write-WupLog ('Installing SSU KB{0} with wusa /quiet /norestart' -f $Kb) -Console
    $result = Start-WupProcessWithTimeout -FilePath $wusa -ArgumentList @(('"{0}"' -f $PackagePath), '/quiet', '/norestart') -TimeoutSeconds 1800
    $code = 0
    if ($result.Completed) { $code = [int64]$result.ExitCode -band 0xFFFFFFFFL }
    $needFallback = $false
    if ($result.TimedOut -or -not $result.Completed) { $needFallback = $true }
    if ($code -eq 0x80080005L) { $needFallback = $true }
    if ($code -eq 0) {
        return [pscustomobject]@{ Ok = $true; Reboot = $false; Code = $code; Method = 'wusa' }
    }
    if ($code -eq 3010 -or $code -eq 0x00000BC2L -or $code -eq 0x80070BC2L) {
        return [pscustomobject]@{ Ok = $true; Reboot = $true; Code = $code; Method = 'wusa' }
    }
    if (-not $needFallback -and $result.Completed) {
        Write-WupLog ('wusa exit 0x{0:X8}; trying 64-bit DISM /Add-Package fallback.' -f $code) 'WARN' -Console
        $needFallback = $true
    }
    if ($needFallback) {
        Write-WupLog ('SSU fallback: {0} /Online /Add-Package /PackagePath:... /Quiet /NoRestart' -f $dism) 'WARN' -Console
        $dismResult = Start-WupProcessWithTimeout -FilePath $dism -ArgumentList @('/Online', '/Add-Package', ('/PackagePath:"{0}"' -f $PackagePath), '/Quiet', '/NoRestart') -TimeoutSeconds 3600
        $dcode = 0
        if ($dismResult.Completed) { $dcode = [int64]$dismResult.ExitCode -band 0xFFFFFFFFL }
        if ($dismResult.TimedOut -or -not $dismResult.Completed) {
            return [pscustomobject]@{ Ok = $false; Reboot = $false; Code = $dcode; Method = 'dism-timeout' }
        }
        if ($dcode -eq 0) {
            return [pscustomobject]@{ Ok = $true; Reboot = $false; Code = $dcode; Method = 'dism' }
        }
        if ($dcode -eq 3010 -or $dcode -eq 0x00000BC2L -or $dcode -eq 0x80070BC2L) {
            return [pscustomobject]@{ Ok = $true; Reboot = $true; Code = $dcode; Method = 'dism' }
        }
        return [pscustomobject]@{ Ok = $false; Reboot = $false; Code = $dcode; Method = 'dism' }
    }
    return [pscustomobject]@{ Ok = $false; Reboot = $false; Code = $code; Method = 'wusa' }
}

function Get-WupComponentStoreAdvice {
    param([int]$TimeoutSec = 600)
    $dism = Get-WupNativeExe -Name 'Dism.exe'
    $outFile = Join-Path $WorkDir 'dism-analyze.txt'
    $p = $null
    try {
        $p = Start-Process -FilePath $dism -ArgumentList @('/Online', '/Cleanup-Image', '/AnalyzeComponentStore') -PassThru -WindowStyle Hidden -RedirectStandardOutput $outFile
    }
    catch {
        return [pscustomobject]@{ Ok = $false; Recommended = $false; Detail = $_.Exception.Message; Raw = '' }
    }
    if (-not $p) {
        return [pscustomobject]@{ Ok = $false; Recommended = $false; Detail = 'dism start failed'; Raw = '' }
    }
    $null = $p.Handle
    $done = $p.WaitForExit($TimeoutSec * 1000)
    if (-not $done) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ Ok = $false; Recommended = $false; Detail = 'analyze timeout'; Raw = '' }
    }
    $raw = ''
    try { $raw = [IO.File]::ReadAllText($outFile) } catch { }
    $recommended = $false
    if ($raw -match '(?i)Component Store Cleanup Recommended\s*:\s*Yes') { $recommended = $true }
    if ($raw -match '(?i)Number of Reclaimable Packages\s*:\s*([1-9]\d*)') { $recommended = $true }
    return [pscustomobject]@{ Ok = ($p.ExitCode -eq 0 -or $raw.Length -gt 0); Recommended = $recommended; Detail = 'analyzed'; Raw = $raw }
}

function Invoke-WupComponentCleanup {
    $dism = Get-WupNativeExe -Name 'Dism.exe'
    Write-WupLog 'Running DISM /Online /Cleanup-Image /StartComponentCleanup' -Console
    $result = Start-WupProcessWithTimeout -FilePath $dism -ArgumentList @('/Online', '/Cleanup-Image', '/StartComponentCleanup') -TimeoutSeconds 7200
    if ($result.TimedOut -or -not $result.Completed) {
        return [pscustomobject]@{ Ok = $false; Code = -1 }
    }
    $code = [int64]$result.ExitCode -band 0xFFFFFFFFL
    $ok = ($code -eq 0 -or $code -eq 3010)
    return [pscustomobject]@{ Ok = $ok; Code = $code }
}

function Get-WupWindowsTempLeftovers {
    $root = Join-Path $env:windir 'Temp'
    $hits = @()
    if (-not (Test-Path -LiteralPath $root)) { return $hits }
    try {
        $files = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer -and ($_.Name -match '(?i)\.(msu|cab)$' -or $_.Name -match '(?i)(windows10\.0-kb|WindowsUpdate|CBS)') })
        foreach ($f in $files) {
            if ([int64]$f.Length -ge 1MB) {
                $hits += [pscustomobject]@{ Path = $f.FullName; Bytes = [int64]$f.Length }
            }
        }
        $dirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '(?i)(WindowsUpdate|CBS|TrustedInstaller|wup-)' })
        foreach ($d in $dirs) {
            $sz = Get-WupFolderSizeBytes -Path $d.FullName
            if ($sz -ge $WindowsTempReportBytes) {
                $hits += [pscustomobject]@{ Path = $d.FullName; Bytes = $sz }
            }
        }
    }
    catch { }
    return $hits
}

function Clear-WupStaleStageFolders {
    $removed = 0
    $roots = @($StageDir, (Join-Path $env:windir 'Temp'))
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        try {
            $dirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^(WindowsUpdatePrep-|wup-stage-|wu-com-probe-)' })
            foreach ($d in $dirs) {
                try {
                    Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction Stop
                    $removed++
                    Write-WupLog ('Removed stale stage folder {0}' -f $d.FullName) -FileOnly
                }
                catch {
                    Write-WupLog ('Could not remove {0}: {1}' -f $d.FullName, $_.Exception.Message) 'WARN' -FileOnly
                }
            }
            $files = @(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^(WindowsUpdatePrep-|wup-stage-|wu-com-probe-)' })
            foreach ($f in $files) {
                try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $removed++ } catch { }
            }
        }
        catch { }
    }
    return $removed
}

function Get-WupHotFixIds {
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($h in @(Get-HotFix -ErrorAction Stop)) {
            [void]$ids.Add((([string]$h.HotFixID) -replace '(?i)^KB', ''))
        }
    }
    catch { }
    return $ids
}

function Get-WupCbsPackageHits {
    param([string]$Kb)
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    if (-not $Kb -or -not (Test-Path -LiteralPath $cbs)) { return 0 }
    try {
        return @(Get-ChildItem -LiteralPath $cbs -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match ('KB{0}' -f $Kb) }).Count
    }
    catch { return 0 }
}

function Get-WupSetupEventSummary {
    $hits = @()
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 40 -ErrorAction SilentlyContinue)
        foreach ($e in $ev) {
            $hits += ('{0:yyyy-MM-dd HH:mm:ss} id={1} {2}' -f $e.TimeCreated, $e.Id, (($e.Message -split "`n")[0]))
        }
    }
    catch { }
    try {
        $cbsEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Servicing'; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 20 -ErrorAction SilentlyContinue)
        foreach ($e in $cbsEv) {
            $hits += ('{0:yyyy-MM-dd HH:mm:ss} servicing id={1}' -f $e.TimeCreated, $e.Id)
        }
    }
    catch { }
    return $hits
}

function Write-WupPostRebootVerification {
    param($Os, $Profile)
    Write-WupPhase 'POST-REBOOT' 'CBS registry, Setup log, Get-HotFix'
    $uptime = Get-WupUptimeSeconds
    $boot = Get-WupLastBootTime
    Write-WupLog ('TickCount uptime seconds={0}; LastBootUpTime={1}' -f $uptime, $boot) -Console
    $ssu = Test-WupSsuCurrent -Os $Os -Profile $Profile
    Write-WupLog ('SSU current={0} source={1} stackRev={2}' -f $ssu.Installed, $ssu.Source, $ssu.Rev) -Console
    $hotfix = Get-WupHotFixIds
    if ($Profile.SsuKb) {
        $inHotfix = $hotfix.Contains([string]$Profile.SsuKb)
        $cbsHits = Get-WupCbsPackageHits -Kb $Profile.SsuKb
        Write-WupLog ('SSU KB{0} Get-HotFix={1} CBS-Packages={2}' -f $Profile.SsuKb, $inHotfix, $cbsHits) -Console
    }
    if ($Profile.LcuKb) {
        $inHotfix = $hotfix.Contains([string]$Profile.LcuKb)
        $cbsHits = Get-WupCbsPackageHits -Kb $Profile.LcuKb
        Write-WupLog ('LCU KB{0} Get-HotFix={1} CBS-Packages={2}' -f $Profile.LcuKb, $inHotfix, $cbsHits) -FileOnly
    }
    $reboot = Get-WupPendingRebootState
    Write-WupLog ('Pending reboot CBS={0} WU={1} PFRO={2} PackagesPending={3}' -f $reboot.Cbs, $reboot.WindowsUpdate, $reboot.PendingFileRename, $reboot.PackagesPending) -Console
    foreach ($line in @(Get-WupSetupEventSummary | Select-Object -First 8)) {
        Write-WupLog ('Setup/Servicing: {0}' -f $line) -FileOnly
    }
}

function Test-WupRecentRebootEvent {
    param([datetime]$Since)
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1074; StartTime = $Since } -MaxEvents 5 -ErrorAction Stop)
        return ($ev.Count -gt 0)
    }
    catch { return $false }
}

function Invoke-WupReboot {
    Write-WupPhase 'REBOOT' 'shutdown /r /t 10 /f via Win32_Process.Create'
    $since = Get-Date
    try {
        $created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = 'shutdown.exe /r /t 10 /f /c "WindowsUpdatePrep requested restart"'
        }
        Write-WupLog ('Win32_Process.Create ReturnValue={0} ProcessId={1}' -f $created.ReturnValue, $created.ProcessId) -Console
        if ([int]$created.ReturnValue -ne 0) {
            Write-WupLog 'Failed to create shutdown.exe process.' 'ERROR' -Console
            return $false
        }
    }
    catch {
        Write-WupLog ('Invoke-CimMethod Win32_Process Create failed: {0}' -f $_.Exception.Message) 'ERROR' -Console
        return $false
    }
    $deadline = (Get-Date).AddSeconds(20)
    $seen = $false
    while ((Get-Date) -lt $deadline) {
        if (Test-WupRecentRebootEvent -Since $since.AddMinutes(-1)) { $seen = $true; break }
        Start-Sleep -Seconds 2
    }
    if ($seen) {
        Write-WupLog 'System Event ID 1074 recorded for the restart request.' -Console
    }
    else {
        Write-WupLog 'Restart was requested but System Event ID 1074 was not seen yet.' 'WARN' -Console
    }
    return $true
}

function Get-WupResultLine {
    param(
        [string]$Status,
        [string]$Mode,
        $Os,
        [string]$Ssu,
        [string]$Cache,
        [string]$DiskGb,
        [bool]$RebootPending,
        [int]$ExitCode
    )
    $build = 0
    $ubr = 0
    $product = 'unknown'
    if ($Os) {
        $build = [int]$Os.Build
        $ubr = [int]$Os.Ubr
        $product = [string]$Os.Product
    }
    return ('RESULT: Status={0} Mode={1} Os={2} Build={3} Ubr={4} Ssu={5} Cache={6} DiskGb={7} RebootPending={8} Exit={9}' -f `
        $Status, $Mode, $product, $build, $ubr, $Ssu, $Cache, $DiskGb, $RebootPending, $ExitCode)
}

function Get-WupExitCode {
    param(
        [bool]$ErrorState,
        [bool]$Attention,
        [bool]$RebootNeeded
    )
    if ($ErrorState) { return 1 }
    if ($RebootNeeded) { return 3 }
    if ($Attention) { return 2 }
    return 0
}

# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
$script:WupQuietInfo = $true
Resolve-WupProgressSettings -Url $ProgressUrl -Token $ProgressToken

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'PHASE: INIT not elevated'
    Write-Host 'RESULT: Status=ERROR Mode=Init Os=unknown Build=0 Ubr=0 Ssu=n/a Cache=n/a DiskGb=-1 RebootPending=False Exit=1'
    Complete-Wup 1
    return
}

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps64)) {
        Write-Host 'PHASE: INIT 32-bit PowerShell cannot relaunch'
        Write-Host 'RESULT: Status=ERROR Mode=Init Os=unknown Build=0 Ubr=0 Ssu=n/a Cache=n/a DiskGb=-1 RebootPending=False Exit=1'
        Complete-Wup 1
        return
    }
    $id = [guid]::NewGuid().ToString('N')
    if (-not (Test-Path -LiteralPath $StageDir)) {
        New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
    }
    $self = $PSCommandPath
    $tmp = @()
    if (-not $self) {
        $self = Join-Path $StageDir ('Prep-WindowsServerUpdates-{0}.ps1' -f $id)
        [IO.File]::WriteAllText($self, $MyInvocation.MyCommand.ScriptBlock.ToString(), [System.Text.Encoding]::ASCII)
        $tmp += $self
    }
    $quote = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
    $cmd = '$global:LASTEXITCODE = 1; & ' + (& $quote $self)
    foreach ($k in @($PSBoundParameters.Keys)) {
        # Progress token stays in the process environment so the wrapper file
        # and 64-bit command line never carry the secret.
        if ($k -in @('Exit', 'NoExit', 'ProgressUrl', 'ProgressToken')) { continue }
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { $cmd += ' -{0}:${1}' -f $k, [bool]$v }
        else { $cmd += ' -{0} {1}' -f $k, (& $quote $v) }
    }
    $cmd += ' -Exit; exit $LASTEXITCODE'
    $wrapper = Join-Path $StageDir ('Prep-WindowsServerUpdates-run-{0}.ps1' -f $id)
    [IO.File]::WriteAllText($wrapper, $cmd, [System.Text.Encoding]::ASCII)
    $tmp += $wrapper
    try {
        & $ps64 -NoProfile -ExecutionPolicy Bypass -File $wrapper
        $code = $LASTEXITCODE
    }
    finally {
        foreach ($f in $tmp) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    Complete-Wup $code
    return
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch { }

if (-not (Test-Path -LiteralPath $WorkDir)) {
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
}
[void](Initialize-WupLog)

$modeName = $(if ($CheckOnly) { 'CheckOnly' } else { 'Prep' })
Write-WupPhase 'INIT' ('WindowsUpdatePrep {0} mode={1}' -f $ScriptVersion, $modeName)
Write-WupLog ('Computer={0} User={1} Log={2}' -f $env:COMPUTERNAME, $env:USERNAME, $script:WupLogFile) -Console
Write-WupLog ('TickCount uptime seconds={0}' -f (Get-WupUptimeSeconds)) -FileOnly

Write-WupPhase 'OS-DETECT'
$os = $null
try { $os = Get-WupOsState }
catch {
    Write-WupLog ('Could not read OS state: {0}' -f $_.Exception.Message) 'ERROR' -Console
    $line = Get-WupResultLine -Status 'ERROR' -Mode $modeName -Os $null -Ssu 'n/a' -Cache 'n/a' -DiskGb '-1' -RebootPending $false -ExitCode 1
    Write-Host $line
    Complete-Wup 1
    return
}
Write-WupLog ('OS={0} Build={1} UBR={2} Arch={3} Server={4} Profile={5}/{6}' -f $os.Caption, $os.Build, $os.Ubr, $os.Arch, $os.IsServer, $os.Profile.Name, $os.Profile.Mode) -Console
if (-not $os.IsServer) {
    Write-WupLog 'This host is not Windows Server. Continuing with the matching build profile.' 'WARN' -Console
}
if (-not $os.Profile.Supported) {
    Write-WupLog ('Build {0} is outside Server 2016/2019/2022/2025. No prep actions will run.' -f $os.Build) 'WARN' -Console
    $script:WupAttention = $true
    $line = Get-WupResultLine -Status 'UNSUPPORTED' -Mode $modeName -Os $os -Ssu 'n/a' -Cache 'n/a' -DiskGb '-1' -RebootPending $false -ExitCode 2
    Write-Host $line
    Complete-Wup 2
    return
}

$uptimeSec = Get-WupUptimeSeconds
if ($uptimeSec -lt 1800) {
    Write-WupPostRebootVerification -Os $os -Profile $os.Profile
}

Write-WupPhase 'DISK'
$disk = Get-WupDiskState -Profile $os.Profile
Write-WupLog ('Free space on {0}: {1} GB (need ~{2} GB)' -f $env:SystemDrive, $disk.FreeGb, $disk.NeedGb) -Console
if ($disk.Critical) {
    Write-WupLog 'Critical: system drive has under 4 GB free.' 'ERROR' -Console
    $script:WupError = $true
}
elseif (-not $disk.Ok) {
    Write-WupLog 'Low disk space for cumulative updates.' 'WARN' -Console
    $script:WupAttention = $true
}

Write-WupPhase 'REBOOT-FLAGS'
$rebootState = Get-WupPendingRebootState
Write-WupLog ('CBS RebootPending={0} WU RebootRequired={1} PendingFileRename={2} PackagesPending={3}' -f $rebootState.Cbs, $rebootState.WindowsUpdate, $rebootState.PendingFileRename, $rebootState.PackagesPending) -Console
if ($rebootState.Pending) { $script:WupRebootNeeded = $true }

Write-WupPhase 'TIWORKER'
$ti = Get-WupTiWorkerState -SampleMilliseconds $TiWorkerSampleMs -MaxCpuDeltaSeconds $TiWorkerIdleCpuSeconds
if ($ti.IdleWaiting) {
    Write-WupLog ('TiWorker is idle-waiting for reboot (CPU delta {0}s). Not treating as active servicing.' -f $ti.CpuDelta) -Console
}
elseif ($ti.Active) {
    Write-WupLog ('Servicing looks active. TiWorker present={0} CPU delta={1}s installers={2}' -f $ti.Present, $ti.CpuDelta, ($ti.Installers -join ',')) 'WARN' -Console
    $script:WupAttention = $true
}
else {
    Write-WupLog 'TiWorker is not running.' -Console
}

Write-WupPhase 'SERVICES'
$svcRows = @(Get-WupServiceSnapshot)
$svcStuck = $false
foreach ($row in $svcRows) {
    Write-WupLog ('{0}: {1} ({2})' -f $row.Name, $row.Status, $row.StartType) -Console
    if ($row.Stuck) { $svcStuck = $true }
}
$com = Test-WupWuCom -TimeoutSec 45
Write-WupLog ('WU COM probe ok={0} hung={1} code={2}' -f $com.Ok, $com.Hung, $com.Code) -Console
$wedged = $svcStuck -or (-not $com.Ok)
if ($wedged) {
    Write-WupLog 'Windows Update stack looks wedged (stuck service, COM failure, or hung probe).' 'WARN' -Console
    $script:WupAttention = $true
}

$downloadPath = Join-Path $env:windir 'SoftwareDistribution\Download'
$catrootPath = Join-Path $env:windir 'System32\catroot2'
$downloadBytes = Get-WupFolderSizeBytes -Path $downloadPath
$catrootBytes = Get-WupFolderSizeBytes -Path $catrootPath
Write-WupLog ('SoftwareDistribution\\Download size={0:N1} MB; Catroot2 size={1:N1} MB' -f ($downloadBytes / 1MB), ($catrootBytes / 1MB)) -Console

$doCacheReset = $false
if ($os.Profile.SlowWorkarounds) {
    $doCacheReset = Test-WupCacheShouldReset -Wedged $wedged -DownloadBytes $downloadBytes -CatrootBytes $catrootBytes -ThresholdBytes $CacheOversizedBytes -Force ([bool]$ResetWuCache)
}
else {
    # Newer servers: reset only when wedged or the operator forced it. Skip oversized-only churn.
    $doCacheReset = Test-WupCacheShouldReset -Wedged $wedged -DownloadBytes 0 -CatrootBytes 0 -ThresholdBytes $CacheOversizedBytes -Force ([bool]$ResetWuCache)
}

$cacheStatus = 'Ok'
if ($doCacheReset) {
    $cacheStatus = 'ResetNeeded'
    if ($CheckOnly) { $script:WupAttention = $true }
}

if ($CheckOnly) {
    Write-WupPhase 'CHECKONLY' 'no mutations'
}
else {
    if ($wedged -or $svcStuck) {
        Write-WupPhase 'SERVICE-RESET'
        $includeTi = $false
        foreach ($row in $svcRows) {
            if ($row.Name -eq 'TrustedInstaller' -and $row.Stuck) { $includeTi = $true }
        }
        Reset-WupUpdateServices -IncludeTrustedInstaller:$includeTi
        $script:WupActions.Add('service-reset')
        $com = Test-WupWuCom -TimeoutSec 45
        Write-WupLog ('WU COM probe after reset ok={0} code={1}' -f $com.Ok, $com.Code) -Console
        if (-not $com.Ok) { $script:WupAttention = $true }
    }

    if ($doCacheReset) {
        Write-WupPhase 'CACHE-RESET'
        [void](Stop-WupServiceSafe -Name 'wuauserv')
        [void](Stop-WupServiceSafe -Name 'bits')
        [void](Stop-WupServiceSafe -Name 'cryptsvc')
        $ok1 = Rename-WupCacheFolder -Path $downloadPath -Label 'SoftwareDistribution-Download'
        $ok2 = Rename-WupCacheFolder -Path $catrootPath -Label 'Catroot2'
        [void](Start-WupServiceSafe -Name 'cryptsvc')
        [void](Start-WupServiceSafe -Name 'bits')
        [void](Start-WupServiceSafe -Name 'wuauserv')
        if ($ok1 -and $ok2) { $cacheStatus = 'Reset' } else { $cacheStatus = 'ResetPartial'; $script:WupAttention = $true }
    }
}

Write-WupPhase 'SSU'
$ssu = Test-WupSsuCurrent -Os $os -Profile $os.Profile
$ssuStatus = $(if (-not $os.Profile.SsuKb) { 'n/a' } elseif ($ssu.Installed) { 'Current' } else { 'Missing' })
Write-WupLog ('SSU kb={0} installed={1} needed={2} source={3} stackRev={4}' -f $ssu.Kb, $ssu.Installed, $ssu.Needed, $ssu.Source, $ssu.Rev) -Console
if ([int]$os.Build -eq 14393 -and [int]$os.Ubr -lt $Server2016July2025CuUbr) {
    Write-WupLog ('Server 2016 UBR {0} is below {1}. Standalone LCUs may need July 2025 CU KB{2} first.' -f $os.Ubr, $Server2016July2025CuUbr, $Server2016July2025CuKb) 'WARN' -Console
}

if ($ssu.Needed) {
    if ($CheckOnly) {
        $script:WupAttention = $true
        Write-WupLog ('SSU KB{0} is missing. Prep mode will install it before later cumulative updates.' -f $ssu.Kb) 'WARN' -Console
    }
    elseif ($ti.Active) {
        $script:WupAttention = $true
        Write-WupLog 'Skipping SSU install while servicing is active.' 'WARN' -Console
    }
    else {
        Write-WupPhase 'SSU-INSTALL' ('KB{0}' -f $ssu.Kb)
        $pkg = Get-WupSsuPackagePath -Os $os -Profile $os.Profile
        if (-not $pkg) {
            Write-WupLog ('Could not download a verified SSU KB{0} package.' -f $ssu.Kb) 'ERROR' -Console
            $script:WupError = $true
        }
        else {
            $inst = Install-WupSsuPackage -PackagePath $pkg -Kb $ssu.Kb
            Write-WupLog ('SSU install method={0} ok={1} reboot={2} code=0x{3:X8}' -f $inst.Method, $inst.Ok, $inst.Reboot, $inst.Code) -Console
            if ($inst.Ok) {
                $script:WupActions.Add(('ssu-kb{0}' -f $ssu.Kb))
                $ssuStatus = 'Installed'
                if ($inst.Reboot) { $script:WupRebootNeeded = $true }
                $ssu = Test-WupSsuCurrent -Os $os -Profile $os.Profile
                if ($ssu.Installed) { $ssuStatus = 'Current' }
                elseif ($inst.Reboot) { $ssuStatus = 'Installed' }
                else { $script:WupAttention = $true }
            }
            else {
                $script:WupError = $true
                $ssuStatus = 'Failed'
            }
        }
    }
}

Write-WupPhase 'WINSXS'
$analyze = $null
$runCleanup = [bool]$CleanupWinSxS
$analyzeTimeout = $(if ($os.Profile.SlowWorkarounds) { 600 } else { 300 })
$analyze = Get-WupComponentStoreAdvice -TimeoutSec $analyzeTimeout
Write-WupLog ('Component store analyze ok={0} cleanupRecommended={1}' -f $analyze.Ok, $analyze.Recommended) -Console
if ($analyze.Recommended) { $runCleanup = $true }

if ($runCleanup) {
    if ($CheckOnly) {
        Write-WupLog 'WinSxS cleanup is warranted or requested. CheckOnly will not run StartComponentCleanup.' 'WARN' -Console
        $script:WupAttention = $true
    }
    elseif ($ti.Active) {
        Write-WupLog 'Skipping WinSxS cleanup while servicing is active.' 'WARN' -Console
    }
    else {
        Write-WupPhase 'WINSXS-CLEANUP'
        $clean = Invoke-WupComponentCleanup
        Write-WupLog ('StartComponentCleanup ok={0} code=0x{1:X8}' -f $clean.Ok, $clean.Code) -Console
        if ($clean.Ok) { $script:WupActions.Add('winsxs-cleanup') }
        else { $script:WupAttention = $true }
        if ($clean.Code -eq 3010) { $script:WupRebootNeeded = $true }
    }
}
else {
    Write-WupLog 'WinSxS cleanup not warranted on this run.' -Console
}

Write-WupPhase 'TEMP'
if (-not $CheckOnly) {
    $removed = Clear-WupStaleStageFolders
    Write-WupLog ('Removed {0} stale WindowsUpdatePrep temp item(s).' -f $removed) -FileOnly
}
$leftovers = @(Get-WupWindowsTempLeftovers)
if ($leftovers.Count -eq 0) {
    Write-WupLog 'No large Windows\Temp update leftovers reported.' -Console
}
else {
    foreach ($hit in $leftovers) {
        Write-WupLog ('Windows\\Temp leftover: {0} ({1:N1} MB)' -f $hit.Path, ($hit.Bytes / 1MB)) 'WARN' -Console
    }
}

if ($StageMsu) {
    Write-WupPhase 'STAGE-MSU'
    if ($CheckOnly) {
        Write-WupLog 'CheckOnly: would stage verified .msu packages under Staging.' -Console
    }
    else {
        if (-not (Test-Path -LiteralPath $StageDir)) {
            New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
        }
        if ($os.Profile.SsuKb) {
            $ssuPkg = Get-WupSsuPackagePath -Os $os -Profile $os.Profile
            if ($ssuPkg) { $script:WupActions.Add('staged-ssu') }
            else { $script:WupAttention = $true }
        }
        if ($os.Profile.LcuKb) {
            $lcuUrls = Get-WupCatalogUrls -Kb $os.Profile.LcuKb -Os $os
            $stagedLcu = $false
            foreach ($name in $lcuUrls.Keys) {
                $p = Save-WupVerifiedMsu -Url $lcuUrls[$name] -DestDir $StageDir
                if ($p) { $stagedLcu = $true; $script:WupActions.Add('staged-lcu'); break }
            }
            if (-not $stagedLcu) {
                Write-WupLog ('Could not stage a verified LCU KB{0} package.' -f $os.Profile.LcuKb) 'WARN' -Console
                $script:WupAttention = $true
            }
        }
    }
}

if ($os.Profile.SlowWorkarounds) {
    Write-WupPhase 'EXPRESS'
    $useWsus = $false
    try {
        $wuPol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop
        if ([int]$wuPol.UseWUServer -eq 1) { $useWsus = $true }
    }
    catch { }
    if ($useWsus) {
        Write-WupLog 'WSUS client: Server 2016 Express packages can stall if the last full update is older than KB4048953. Prefer a full CU from WSUS when Express loops.' 'WARN' -Console
    }
    else {
        Write-WupLog 'Not a WSUS client. Express stall note skipped.' -FileOnly
    }
}

$rebootState = Get-WupPendingRebootState
if ($rebootState.Pending) { $script:WupRebootNeeded = $true }

if ($Reboot -and -not $CheckOnly -and $script:WupRebootNeeded) {
    if ($ti.Active) {
        Write-WupLog 'Refusing -Reboot while servicing still looks active.' 'WARN' -Console
        $script:WupAttention = $true
    }
    else {
        [void](Invoke-WupReboot)
        $script:WupActions.Add('reboot-requested')
    }
}
elseif ($Reboot -and $CheckOnly) {
    Write-WupLog 'CheckOnly ignores -Reboot.' 'WARN' -Console
}

$exitCode = Get-WupExitCode -ErrorState $script:WupError -Attention $script:WupAttention -RebootNeeded $script:WupRebootNeeded
$status = 'READY'
if ($exitCode -eq 1) { $status = 'ERROR' }
elseif ($exitCode -eq 3) { $status = 'REBOOT_NEEDED' }
elseif ($exitCode -eq 2) { $status = 'ATTENTION' }
if ($CheckOnly -and $exitCode -eq 0) { $status = 'CHECK_OK' }

Write-WupPhase 'DONE' ('actions={0}' -f ($(if ($script:WupActions.Count) { $script:WupActions -join ',' } else { 'none' })))
$diskGb = [string]$disk.FreeGb
$result = Get-WupResultLine -Status $status -Mode $modeName -Os $os -Ssu $ssuStatus -Cache $cacheStatus -DiskGb $diskGb -RebootPending $script:WupRebootNeeded -ExitCode $exitCode
Write-Host $result
try { [Console]::Out.Flush() } catch { }
Write-WupLog $result 'RESULT' -FileOnly
Complete-Wup $exitCode
