#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install the NemesIIS fixes (CVE-2026-142748 and CVE-2026-105519) and optionally restart.

.DESCRIPTION
    Runs on any Windows PC or server, with or without IIS:
      1. Out-of-band Windows update of 2026-12-10 (CVE-2026-105519, IIS access-restriction
         bypass). Patched when the build's UBR is at the fixed level, the KB (or its Hotpatch
         KB) is installed, or a later month's cumulative update is installed. Installs from
         Windows Update, then from the Microsoft Update Catalog (wusa, or DISM when the package
         comes with a checkpoint update).
      2. .NET Framework security update of 2026-12-08 (CVE-2026-142748). Runs DotNetUpdate
         with -FrameworkOnly, so .NET 6+ and the IIS hosting bundle are left alone.
    The out-of-band update goes first: on Server 2016 / Windows 10 1607 it also carries the
    .NET Framework 4.6.2-4.7.2 fix.

    Both fixes take effect only after a restart. Without -Reboot the script never restarts.
    With -Reboot it restarts only a public-facing IIS machine (server or workstation) that
    needs a restart. Public-facing means an IIS log written in the last 7 days has a request
    from a public IP address. Behind a reverse proxy or load balancer the logs only show
    private addresses; use -PublicFacing there. The restart is scheduled 60 seconds out
    (shutdown /a cancels it).

    Windows Server 2012 / 2012 R2 and other builds that Microsoft did not patch are reported,
    not changed.

    Exit codes: 0 patched (restart scheduled, or none needed), 3 patched but a restart is
    still needed, 2 a fix is missing or not published for this Windows version, 1 error.

.PARAMETER Reboot
    Restart when a restart is needed, but only if IIS is installed and the machine is
    public-facing. See the description.

.PARAMETER PublicFacing
    Treat this server as public-facing without reading the IIS logs.

.PARAMETER Internal
    Treat this server as internal without reading the IIS logs.

.PARAMETER SaveEvidence
    Before changing anything, save a snapshot (processes, connections, sessions, services,
    tasks, DNS cache, local admins, IIS config, Security/System/Application/PowerShell event
    logs) and run Check-NemesIIS into %ProgramData%\NemesIIS-Repair\Evidence-<host>-<time>.
    Only Administrators and SYSTEM can read the folder. Adds several minutes on a busy server.

.PARAMETER CheckOnly
    Report only. Installs nothing and never restarts. When IIS is present, also runs a
    read-only ASP.NET machineKey / AutoGenKeys audit (never prints raw key material).

.PARAMETER AuditAspKeys
    Read-only ASP.NET machineKey / AutoGenKeys audit. Also runs automatically with
    -CheckOnly when IIS is installed.

.PARAMETER RotateAspKeys
    After both NemesIIS patches are confirmed installed, rotate AutoGenKeys (delete after
    backup) and static machineKey values (regenerate). Off by default. Skipped on
    Exchange / SharePoint / RDS / Cluster hosts unless the matching -Ignore* switch is set.

.PARAMETER AspKeysOnly
    Skip Windows Update / .NET patching and reboot scheduling. Run only the ASP.NET key
    audit and/or rotation (combine with -AuditAspKeys and/or -RotateAspKeys). After
    rotation, IIS application pools are recycled so new keys take effect.

.PARAMETER AuditAspKeysOnly
    Convenience for -AspKeysOnly -AuditAspKeys.

.PARAMETER RotateAspKeysOnly
    Convenience for -AspKeysOnly -RotateAspKeys (implies a post-rotation app-pool recycle).

.PARAMETER IgnoreSharePoint
    Allow automatic restart / key rotation even when SharePoint is detected.

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage). The result code is left in $LASTEXITCODE.

.PARAMETER Exit
    Always exit with the result code (ScreenConnect Commands / RMM).

.EXAMPLE
    .\Repair-NemesIIS.ps1 -CheckOnly

.EXAMPLE
    .\Repair-NemesIIS.ps1 -Reboot -SaveEvidence

.EXAMPLE
    .\Repair-NemesIIS.ps1 -AuditAspKeysOnly

.EXAMPLE
    .\Repair-NemesIIS.ps1 -RotateAspKeys
#>
[CmdletBinding()]
param(
    [switch]$Reboot,
    [switch]$PublicFacing,
    [switch]$Internal,
    [string]$ConfirmHost,
    [switch]$IgnoreExchange,
    [switch]$IgnoreRds,
    [switch]$IgnoreCluster,
    [switch]$IgnoreSharePoint,
    [int]$RebootWindowMinutes = 15,
    [int]$ServicingWaitMinutes = 20,
    [string]$GitHubRef = 'main',
    [switch]$SaveEvidence,
    [switch]$CheckOnly,
    [switch]$AuditAspKeys,
    [switch]$RotateAspKeys,
    [switch]$AspKeysOnly,
    [switch]$AuditAspKeysOnly,
    [switch]$RotateAspKeysOnly,
    [switch]$NoExit,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'

$ScriptVersion = '1.2.0'

# Convenience aliases for keys-only modes
if ($AuditAspKeysOnly) { $AspKeysOnly = $true; $AuditAspKeys = $true }
if ($RotateAspKeysOnly) { $AspKeysOnly = $true; $RotateAspKeys = $true }
$script:NrLogFile = $null
$script:NrLogWriter = $null

function Write-NrLog {
    param(
        [string]$Message, 
        [string]$Level = 'INFO',
        [switch]$Console,
        [switch]$Verbose
    )
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts][$Level] $Message"
    
    # Write to log file if available
    if ($script:NrLogWriter) {
        try {
            $script:NrLogWriter.WriteLine($line)
            $script:NrLogWriter.Flush()
        }
        catch { }  # Never break the run on log write failure
    }
    
    # Write to console: always for errors/warnings and non-verbose messages, optionally for verbose
    $shouldWriteConsole = $Level -in 'ERROR', 'WARN' -or -not $Verbose -or $Console
    if ($shouldWriteConsole) {
        Write-Host $line
    }
}

function Initialize-NrLog {
    param([string]$LogFolder)
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) {
            New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
            # Lock to Administrators and SYSTEM only
            $acl = Get-Acl -LiteralPath $LogFolder
            $acl.SetAccessRuleProtection($true, $false)
            $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
            $adminRule = New-Object Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $systemRule = New-Object Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($adminRule)
            $acl.AddAccessRule($systemRule)
            Set-Acl -LiteralPath $LogFolder -AclObject $acl
        }
        
        # Create log file
        $logName = "NemesIIS-Repair-{0}-{1:yyyyMMdd-HHmmss}.log" -f $env:COMPUTERNAME, (Get-Date)
        $script:NrLogFile = Join-Path $LogFolder $logName
        $script:NrLogWriter = New-Object System.IO.StreamWriter($script:NrLogFile, $true, [System.Text.Encoding]::UTF8)
        $script:NrLogWriter.AutoFlush = $true
        
        # Clean old logs (keep last 30)
        $old = @(Get-ChildItem -LiteralPath $LogFolder -Filter 'NemesIIS-Repair-*.log' -File -ErrorAction SilentlyContinue | 
            Sort-Object LastWriteTime -Descending | 
            Select-Object -Skip 30)
        foreach ($f in $old) {
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } catch { }
        }
        
        return $script:NrLogFile
    }
    catch {
        $script:NrLogFile = $null
        $script:NrLogWriter = $null
        return $null
    }
}

function Close-NrLog {
    if ($script:NrLogWriter) {
        try {
            $script:NrLogWriter.Flush()
            $script:NrLogWriter.Close()
            $script:NrLogWriter.Dispose()
        }
        catch { }
        $script:NrLogWriter = $null
    }
}

function Test-NrShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-NemesIISRepair {
    param([int]$Code)
    $global:LASTEXITCODE = $Code
    if (Test-NrShouldExitProcess) { exit $Code }
    Write-NrLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

if ($PublicFacing -and $Internal) {
    Write-NrLog 'Use -PublicFacing or -Internal, not both.' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# Guard -PublicFacing with -ConfirmHost (fix issue #4)
if ($PublicFacing -and [string]::IsNullOrWhiteSpace($ConfirmHost)) {
    Write-NrLog '-PublicFacing requires -ConfirmHost to be specified for safety.' 'ERROR'
    Write-NrLog 'Example: -PublicFacing -ConfirmHost "SERVERNAME"' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

if ($PublicFacing -and $ConfirmHost -ne $env:COMPUTERNAME) {
    Write-NrLog ("-ConfirmHost '{0}' does not match computer name '{1}'. Not running." -f $ConfirmHost, $env:COMPUTERNAME) 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# #Requires is not enforced when the script is downloaded and run as a script block.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-NrLog 'Run this from an elevated PowerShell (Run as administrator).' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# 32-bit PowerShell (common under ScreenConnect) sees SysWOW64 in place of System32, so DISM,
# wusa and the IIS configuration would be the wrong ones. Rerun the same script in 64-bit PowerShell.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps64)) {
        Write-NrLog 'Run this script from 64-bit PowerShell.' 'ERROR'
        Complete-NemesIISRepair 1
        return
    }
    $id = [guid]::NewGuid().ToString('N')
    $self = $PSCommandPath
    $tmp = @()
    if (-not $self) {
        $self = Join-Path $env:TEMP "Repair-NemesIIS-$id.ps1"
        [IO.File]::WriteAllText($self, $MyInvocation.MyCommand.ScriptBlock.ToString(), (New-Object System.Text.UTF8Encoding $true))
        $tmp += $self
    }
    $quote = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
    $cmd = '$global:LASTEXITCODE = 1; & ' + (& $quote $self)
    foreach ($k in @($PSBoundParameters.Keys)) {
        if ($k -in 'Exit', 'NoExit') { continue }
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { $cmd += " -${k}:`$$([bool]$v)" }
        else { $cmd += " -$k " + (& $quote $v) }
    }
    $cmd += ' -Exit; exit $LASTEXITCODE'
    # -File, not -EncodedCommand: an encoded command writes Write-Host output a second time as CLIXML on stderr.
    $wrapper = Join-Path $env:TEMP "Repair-NemesIIS-run-$id.ps1"
    [IO.File]::WriteAllText($wrapper, $cmd, (New-Object System.Text.UTF8Encoding $true))
    $tmp += $wrapper
    & $ps64 -NoProfile -ExecutionPolicy Bypass -File $wrapper
    $code = $LASTEXITCODE
    foreach ($f in $tmp) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    Complete-NemesIISRepair $code
    return
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch { }

# --------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------
$WorkDir = Join-Path $env:ProgramData 'NemesIIS-Repair'
$CatalogBase = 'https://www.catalog.update.microsoft.com'
$GitHubRawBase = 'https://raw.githubusercontent.com/monobrau/work_ahk'
$PublicLogDays = 7

# CVE-2026-105519 out-of-band cumulative updates, 2026-12-10. Ubr: first patched UBR for the full
# update. Server: $true / $false when the same build number has separate server and client KBs.
# Hotpatch KBs install at a lower UBR, so they only count when the KB itself is installed.
# A cumulative update from a later month also satisfies a row.
# DirectX64Url: Microsoft's own download link, used only if the Catalog search returns nothing. The
# file's SHA1 must match the hash in its file name before it is installed.
$OobFixCve = 'CVE-2026-105519'
$OobFixMonth = '2026-12'
$OobFixTable = @(
    [pscustomobject]@{ Builds = @(28000); Server = $false; Kb = '5143578'; Ubr = 3782; HotpatchKb = $null; Product = 'Windows 11 26H1' }
    [pscustomobject]@{ Builds = @(26100, 26200, 26300); Server = $false; Kb = '5143579'; Ubr = 10251; HotpatchKb = '5143587'; Product = 'Windows 11 24H2/25H2/26H2' }
    [pscustomobject]@{ Builds = @(26100); Server = $true; Kb = '5143580'; Ubr = 34034; HotpatchKb = '5143588'; Product = 'Windows Server 2025' }
    [pscustomobject]@{ Builds = @(20348); Server = $true; Kb = '5143584'; Ubr = 6019; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143584-x64_435762a5ca9b4dacca31e05e72690ae41b3b19c0.msu'; Product = 'Windows Server 2022' }
    [pscustomobject]@{ Builds = @(19044, 19045); Server = $false; Kb = '5143583'; Ubr = 7943; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143583-x64_aa262933f1ea5287f2819bf875dfdf54c2647301.msu'; Product = 'Windows 10 21H2/22H2' }
    [pscustomobject]@{ Builds = @(17763); Server = $null; Kb = '5143582'; Ubr = 9625; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143582-x64_a3fdd1b89a3ac5080ad6cf1168696b93db34c5fc.msu'; Product = 'Windows Server 2019 / Windows 10 1809' }
    [pscustomobject]@{ Builds = @(14393); Server = $null; Kb = '5143581'; Ubr = 9784; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu'; Product = 'Windows Server 2016 / Windows 10 1607' }
)

# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
function Get-NrRepoScript {
    param([string]$RelPath)
    if ($PSScriptRoot) {
        $local = Join-Path (Split-Path $PSScriptRoot -Parent) $RelPath
        if (Test-Path -LiteralPath $local) { return [IO.File]::ReadAllText($local) }
    }
    # Use raw.githubusercontent.com (no rate limit) instead of api.github.com (fix issue #8)
    $url = '{0}/{1}/{2}' -f $GitHubRawBase, $GitHubRef, $RelPath
    Write-NrLog ("Fetching from GitHub: {0}" -f $url)
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', "NemesIIS-Repair/$ScriptVersion")
    $content = $wc.DownloadString($url)
    # Fail closed (fix issue #8)
    if ([string]::IsNullOrWhiteSpace($content)) {
        throw "Downloaded script is empty from $url"
    }
    return $content
}

function Get-NrOsState {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $nativeArch = $null
    try { $nativeArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    
    # Determine system role (Workstation, Server, or Domain Controller) - fix issue #3
    $role = 'Unknown'
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        $role = switch ($cs.DomainRole) {
            0 { 'Workstation' }              # Standalone Workstation
            1 { 'Workstation' }              # Member Workstation
            2 { 'Server' }                   # Standalone Server
            3 { 'Server' }                   # Member Server
            4 { 'Domain Controller' }        # Backup Domain Controller
            5 { 'Domain Controller' }        # Primary Domain Controller
            default { 'Unknown' }
        }
    } catch {
        # Fallback to ProductType
        $role = if ([int]$os.ProductType -eq 1) { 'Workstation' } else { 'Server' }
    }
    
    [pscustomobject]@{
        Caption  = [string]$os.Caption
        Build    = [int]$cv.CurrentBuildNumber
        CimBuild = [int]$os.BuildNumber
        Ubr      = [int]$cv.UBR
        Release  = $(if ($cv.DisplayVersion) { [string]$cv.DisplayVersion } elseif ($cv.ReleaseId) { [string]$cv.ReleaseId } else { '' })
        IsServer = ([int]$os.ProductType -ne 1)
        Arch     = switch -Regex ($nativeArch) { '^ARM64$' { 'arm64' } '^x86$' { 'x86' } default { 'x64' } }
        Role     = $role
    }
}

function Get-NrUpdateRecord {
    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($h in @(Get-HotFix -ErrorAction Stop)) { [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', '')) } } catch { }
    $latestCuMonth = ''
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                $title = [string]$h.Title
                foreach ($m in [regex]::Matches($title, 'KB(\d{6,8})')) { [void]$kbs.Add($m.Groups[1].Value) }
                if ($title -match '^(\d{4}-\d{2}) Cumulative Update for ' -and $title -notmatch '\.NET|(?i)\bPreview\b' -and $Matches[1] -gt $latestCuMonth) {
                    $latestCuMonth = $Matches[1]
                }
            }
        }
    }
    catch { Write-NrLog ("Could not read Windows Update history: {0}" -f $_.Exception.Message) 'WARN' }
    [pscustomobject]@{ Kbs = $kbs; LatestCuMonth = $latestCuMonth }
}

function Test-NrOobInstalled {
    param($Row, $Os, $Record)
    if ($Os.Ubr -ge $Row.Ubr) { return 'Active' }
    if ($Record.Kbs.Contains($Row.Kb) -or ($Record.LatestCuMonth -and $Record.LatestCuMonth -gt $OobFixMonth)) { return 'PendingRestart' }
    if ($Row.HotpatchKb -and $Record.Kbs.Contains($Row.HotpatchKb)) { return 'Active' }
    return 'Missing'
}

function Test-NrRestartPending {
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Test-NrWindowsUpdateBusy {
    # Wait for Windows Update/servicing to finish (fix requirement d, bug fix #2)
    param([int]$WaitMinutes = 20)
    
    $criticalProcesses = @('wusa', 'dism')
    $servicingProcesses = @('TiWorker')
    $maxWaitSeconds = $WaitMinutes * 60
    $pollIntervalSeconds = 30
    $waited = 0
    
    # Check once first
    $critical = @()
    foreach ($proc in $criticalProcesses) {
        $running = Get-Process -Name $proc -ErrorAction SilentlyContinue
        if ($running) { $critical += $proc }
    }
    
    $tiworker = Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue
    $servicing = @()
    if ($tiworker) { $servicing += 'TiWorker' }
    
    $busy = $critical + $servicing
    if ($busy.Count -eq 0) {
        return $false
    }
    
    # If WaitMinutes is 0, return busy immediately
    if ($maxWaitSeconds -eq 0) {
        Write-NrLog ("Windows Update/servicing processes running: {0}. No wait configured." -f ($busy -join ', ')) 'ERROR'
        return $true
    }
    
    # Wait for processes to finish
    Write-NrLog ("Windows Update/servicing processes running: {0}. Waiting up to {1} minutes..." -f ($busy -join ', '), $WaitMinutes) 'WARN'
    
    while ($waited -lt $maxWaitSeconds) {
        Start-Sleep -Seconds $pollIntervalSeconds
        $waited += $pollIntervalSeconds
        
        # Check again
        $critical = @()
        foreach ($proc in $criticalProcesses) {
            $running = Get-Process -Name $proc -ErrorAction SilentlyContinue
            if ($running) { $critical += $proc }
        }
        
        $tiworker = Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue
        $servicing = @()
        if ($tiworker) { $servicing += 'TiWorker' }
        
        $busy = $critical + $servicing
        if ($busy.Count -eq 0) {
            Write-NrLog ("Waited {0} seconds for Windows Update/servicing to finish." -f $waited)
            return $false
        }
    }
    
    # Still busy after max wait
    $stillBusy = @()
    foreach ($proc in ($criticalProcesses + $servicingProcesses)) {
        $running = Get-Process -Name $proc -ErrorAction SilentlyContinue
        if ($running) { $stillBusy += $proc }
    }
    
    Write-NrLog ("Windows Update/servicing still running after {0} minutes: {1}" -f $WaitMinutes, ($stillBusy -join ', ')) 'ERROR'
    return $true
}

function Get-NrRebootDecision {
    # Clean decision function that takes all inputs and returns Decision, Reason, DelaySeconds (bug fix #1)
    param(
        [bool]$RestartNeeded,
        [bool]$CheckOnlyMode,
        [bool]$RebootRequested,
        [bool]$InstallTimedOut,
        [bool]$ThisRunInstalledWithReboot,
        [bool]$Failed,
        [bool]$OobKbInstalled,
        [bool]$DotnetKbInstalled,
        [string]$ExposureResult,
        [bool]$IgnoreExchange,
        [bool]$IgnoreRds,
        [bool]$IgnoreCluster,
        [bool]$IgnoreSharePoint = $false,
        [int]$RebootWindowMinutes,
        [int]$ServicingWaitMinutes,
        [string]$PartialFailureNote = ''
    )
    
    $decision = 'No'
    $reason = ''
    $delaySeconds = 0
    $rebootTimeLocal = $null
    
    # Gate 1: Restart needed?
    if (-not $RestartNeeded) {
        $reason = 'restart not needed'
    }
    # Gate 2: CheckOnly mode?
    elseif ($CheckOnlyMode) {
        $reason = 'CheckOnly mode'
    }
    # Gate 3: -Reboot specified?
    elseif (-not $RebootRequested) {
        $reason = '-Reboot not specified'
    }
    # Gate 4: Install timeout?
    elseif ($InstallTimedOut) {
        $reason = 'installer timed out or was killed; install did not complete'
    }
    # Gate 5: Fresh install from this run?
    elseif (-not $ThisRunInstalledWithReboot) {
        $reason = 'restart pending from before this run; not caused by this script'
    }
    # Gate 6: All installations failed?
    elseif ($Failed -and -not $OobKbInstalled -and -not $DotnetKbInstalled) {
        $reason = 'all installations failed; nothing to activate with a reboot'
    }
    # Gate 7: Public-facing? (check early to avoid expensive checks for internal servers)
    elseif ($ExposureResult -ne 'Public') {
        $reason = "not public-facing (exposure: $ExposureResult)"
    }
    # Gate 8: Excluded role?
    elseif (Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint) {
        $reason = 'excluded role (Exchange/SharePoint/RDS/Cluster) detected'
    }
    # Gate 9: Windows Update still busy? (with wait)
    elseif (Test-NrWindowsUpdateBusy -WaitMinutes $ServicingWaitMinutes) {
        $reason = "Windows Update or servicing still running after $ServicingWaitMinutes minute wait"
    }
    # All gates passed - YES!
    else {
        $decision = 'Yes'
        $delaySeconds = Get-Random -Minimum 0 -Maximum ($RebootWindowMinutes * 60 + 1)
        $rebootTimeLocal = (Get-Date).AddSeconds($delaySeconds)
        $tzName = (Get-TimeZone).StandardName
        
        $reasonParts = @("public-facing IIS", "KB installed by this run", "restart needed")
        if ($PartialFailureNote) { $reasonParts += $PartialFailureNote }
        $reasonParts += "delay={0}s" -f $delaySeconds
        $reasonParts += "ETA={0:yyyy-MM-dd HH:mm:ss} {1}" -f $rebootTimeLocal, $tzName
        $reason = $reasonParts -join '; '
    }
    
    return [pscustomobject]@{
        Decision = $decision
        Reason = $reason
        DelaySeconds = $delaySeconds
        RebootTimeLocal = $rebootTimeLocal
    }
}

function Get-NrSharePointExclusionReasons {
    $reasons = @()
    foreach ($name in @('SPTimerV4', 'SPTraceV4', 'OSearch15', 'OSearch16', 'SPSearch4')) {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
            $reasons += "SharePoint service detected ($name)"
            break
        }
    }
    foreach ($path in @(
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0',
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\15.0',
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\14.0',
            'HKLM:\SOFTWARE\Microsoft\Office Server\16.0',
            'HKLM:\SOFTWARE\Microsoft\Office Server\15.0'
        )) {
        if (Test-Path -LiteralPath $path) {
            $reasons += "SharePoint / Office Server registry present ($path)"
            break
        }
    }
    try {
        $uninstallRoots = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        foreach ($root in $uninstallRoots) {
            $hit = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -match 'SharePoint' } |
                Select-Object -First 1
            if ($hit) {
                $reasons += "SharePoint product installed ($($hit.DisplayName))"
                break
            }
        }
    } catch { }
    return $reasons
}

function Test-NrExcludedRole {
    # Roles that should not auto-reboot or rotate farm-shared ASP.NET keys
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint
    )
    $exclusions = @()
    
    # Check for Exchange
    if (-not $IgnoreExchange) {
        try {
            $exchSetup = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction Stop
            if ($exchSetup) {
                $exclusions += "Exchange Server detected (version $($exchSetup.MsiProductMajor).$($exchSetup.MsiProductMinor))"
            }
        } catch { }
        foreach ($ver in @('v14', 'v15', 'v16')) {
            if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\ExchangeServer\$ver") {
                if ($exclusions -notmatch 'Exchange Server') {
                    $exclusions += "Exchange Server detected ($ver)"
                }
                break
            }
        }
    }
    
    # Check for SharePoint (services, products, registry)
    if (-not $IgnoreSharePoint) {
        $exclusions += @(Get-NrSharePointExclusionReasons)
    }
    
    # Check for RDS Gateway / RD Web
    if (-not $IgnoreRds) {
        $rdsGateway = Get-Service -Name 'TSGateway' -ErrorAction SilentlyContinue
        if ($rdsGateway) {
            $exclusions += "RDS Gateway (TSGateway) service detected"
        }
        
        # Check for RD Web Access via registry (Get-WindowsFeature not available on all systems)
        try {
            $rdWeb = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Server\ServerRoles' -ErrorAction Stop
            if ($rdWeb.RDWebAccess -eq 1) {
                $exclusions += "RD Web Access role detected"
            }
        } catch { }
        $rdms = Get-Service -Name 'RDMS' -ErrorAction SilentlyContinue
        if ($rdms -and ($exclusions -notmatch 'RDS|RD Web')) {
            $exclusions += "RDS (RDMS) service detected"
        }
    }
    
    # Check for failover cluster
    if (-not $IgnoreCluster) {
        $clusterService = Get-Service -Name 'ClusSvc' -ErrorAction SilentlyContinue
        if ($clusterService -and $clusterService.Status -eq 'Running') {
            $exclusions += "Failover Cluster (ClusSvc) service running"
        }
    }
    
    return @($exclusions | Select-Object -Unique)
}

function Test-NrPublicAddress {
    param([string]$Text, [string[]]$LocalIPv6Prefixes = @())
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Text, [ref]$ip)) { return $false }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        # RFC1918 private addresses
        if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }  # CGNAT RFC6598
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }  # Link-local
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }  # RFC1918
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }  # RFC1918
        # Additional reserved ranges (fix issue #1)
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 0) { return $false }  # IETF Protocol Assignments
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 2) { return $false }  # TEST-NET-1
        if ($b[0] -eq 198 -and $b[1] -ge 18 -and $b[1] -le 19) { return $false }  # Benchmarking
        if ($b[0] -eq 198 -and $b[1] -eq 51 -and $b[2] -eq 100) { return $false }  # TEST-NET-2
        if ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113) { return $false }  # TEST-NET-3
        return $true
    }
    # IPv6: Check against reserved ranges and local prefixes (fix issue #1)
    # Loopback, link-local, ULA, documentation, multicast
    if ($b[0] -eq 0 -and $b[1] -eq 0 -and $b[2] -eq 0 -and $b[3] -eq 0 -and
        $b[4] -eq 0 -and $b[5] -eq 0 -and $b[6] -eq 0 -and $b[7] -eq 0 -and
        $b[8] -eq 0 -and $b[9] -eq 0 -and $b[10] -eq 0 -and $b[11] -eq 0 -and
        $b[12] -eq 0 -and $b[13] -eq 0 -and $b[14] -eq 0 -and $b[15] -eq 1) { return $false }  # ::1 loopback
    if (($b[0] -band 0xFE) -eq 0xFC) { return $false }  # fc00::/7 ULA
    if ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) { return $false }  # fe80::/10 link-local
    if ($b[0] -eq 0xFF) { return $false }  # ff00::/8 multicast
    if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0D -and $b[3] -eq 0xB8) { return $false }  # 2001:db8::/32 documentation
    
    # Check if in global unicast range (2000::/3)
    if (($b[0] -band 0xE0) -ne 0x20) { return $false }
    
    # Check against local IPv6 prefixes (ISP LAN delegation exclusion)
    if ($LocalIPv6Prefixes.Count -gt 0) {
        foreach ($prefix in $LocalIPv6Prefixes) {
            $parts = $prefix -split '/'
            if ($parts.Count -ne 2) { continue }
            $prefixAddr = $null
            if (-not [Net.IPAddress]::TryParse($parts[0], [ref]$prefixAddr)) { continue }
            $prefixLen = [int]$parts[1]
            $prefixBytes = $prefixAddr.GetAddressBytes()
            
            # Compare prefix bits
            $match = $true
            $bitsToCheck = $prefixLen
            for ($i = 0; $i -lt 16 -and $bitsToCheck -gt 0; $i++) {
                $bitsInByte = [Math]::Min(8, $bitsToCheck)
                $mask = [byte](0xFF -shl (8 - $bitsInByte))
                if (($b[$i] -band $mask) -ne ($prefixBytes[$i] -band $mask)) {
                    $match = $false
                    break
                }
                $bitsToCheck -= $bitsInByte
            }
            if ($match) { return $false }  # In local prefix, not public
        }
    }
    
    return $true
}

function Get-NrIisState {
    $svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    $state = [pscustomobject]@{ Installed = [bool]$svc; Running = [bool]($svc -and $svc.Status -eq 'Running'); AspNet = $false; LogDirs = @() }
    $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $cfgPath)) { return $state }
    try { [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw -ErrorAction Stop }
    catch { Write-NrLog ("Could not read applicationHost.config: {0}" -f $_.Exception.Message) 'WARN'; return $state }
    $state.AspNet = [bool]$cfg.SelectSingleNode("//handlers/add[starts-with(@type,'System.Web.')]")
    $logDirs = @()
    $def = $cfg.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($def -and $def.GetAttribute('directory')) { $logDirs += $def.GetAttribute('directory') }
    else { $logDirs += '%SystemDrive%\inetpub\logs\LogFiles' }
    foreach ($lf in $cfg.SelectNodes('//sites/site/logFile')) {
        if ($lf.GetAttribute('directory')) { $logDirs += $lf.GetAttribute('directory') }
    }
    $state.LogDirs = @($logDirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique)
    $state
}

function Get-NrLocalIPv6Prefixes {
    # Get /64 IPv6 prefixes from local NICs to exclude ISP LAN delegations (fix issue #1)
    $prefixes = @()
    try {
        $adapters = Get-NetIPAddress -AddressFamily IPv6 -AddressState Preferred -ErrorAction Stop | Where-Object {
            $_.IPAddress -ne '::1' -and -not $_.IPAddress.StartsWith('fe80:')
        }
        foreach ($a in $adapters) {
            try {
                $ip = [ipaddress]$a.IPAddress
                $bytes = $ip.GetAddressBytes()
                # Zero out last 8 bytes to get /64 prefix
                for ($i = 8; $i -lt 16; $i++) { $bytes[$i] = 0 }
                $prefixAddr = [ipaddress]::new($bytes)
                $prefix = "$($prefixAddr.ToString())/64"
                if ($prefixes -notcontains $prefix) { $prefixes += $prefix }
            } catch { }
        }
    } catch { }
    $prefixes
}

# Public when any W3C log line from the last $PublicLogDays days has a public client IP (c-ip).
function Find-NrPublicClient {
    param([string[]]$LogDirs)
    $cutoff = (Get-Date).AddDays(-$PublicLogDays)
    $cutoffDate = $cutoff.ToUniversalTime().ToString('yyyy-MM-dd')
    $files = @(foreach ($d in $LogDirs) {
            if (Test-Path -LiteralPath $d) {
                Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cutoff }
            }
        }) | Sort-Object LastWriteTime -Descending
    if (-not $files.Count) {
        return [pscustomobject]@{ Result = 'Unknown'; Detail = "No IIS log written in the last $PublicLogDays days in: $($LogDirs -join ', ')" }
    }
    # Get local IPv6 prefixes to exclude ISP LAN delegations (fix issue #1)
    $localIPv6Prefixes = @(Get-NrLocalIPv6Prefixes)
    if ($localIPv6Prefixes.Count -gt 0) {
        Write-NrLog ("Local IPv6 prefixes (ISP LAN exclusion): {0}" -f ($localIPv6Prefixes -join ', '))
    }
    
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $lines = 0
    foreach ($f in $files) {
        $ipIdx = -1
        $dateIdx = -1
        $reader = $null
        try {
            # IIS keeps today's log open for writing.
            $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $reader = New-Object IO.StreamReader($fs)
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $names = $line.Substring(8).Trim() -split '\s+'
                        $ipIdx = [array]::IndexOf($names, 'c-ip')
                        $dateIdx = [array]::IndexOf($names, 'date')
                    }
                    continue
                }
                if ($ipIdx -lt 0) { continue }
                $p = $line.Split(' ')
                if ($p.Length -le $ipIdx) { continue }
                if ($dateIdx -ge 0 -and $p[$dateIdx] -lt $cutoffDate) { continue }
                $lines++
                if (-not $seen.Add($p[$ipIdx])) { continue }
                if (Test-NrPublicAddress -Text $p[$ipIdx] -LocalIPv6Prefixes $localIPv6Prefixes) {
                    return [pscustomobject]@{ Result = 'Public'; Detail = "Request from public address $($p[$ipIdx]) in $($f.FullName)" }
                }
            }
        }
        catch { Write-NrLog ("Could not read {0}: {1}" -f $f.FullName, $_.Exception.Message) 'WARN' }
        finally { if ($reader) { $reader.Dispose() } }
    }
    if ($lines -eq 0) {
        return [pscustomobject]@{ Result = 'Unknown'; Detail = "IIS logs from the last $PublicLogDays days have no W3C client IP (c-ip) entries." }
    }
    [pscustomobject]@{ Result = 'Internal'; Detail = "$lines requests in the last $PublicLogDays days, all from $($seen.Count) private address(es)." }
}

function Find-NrOobWuUpdates {
    param([string[]]$Kbs)
    $disableAccess = $null
    try { $disableAccess = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop).DisableWindowsUpdateAccess } catch { }
    if ($disableAccess -eq 1) {
        Write-NrLog 'Windows Update: DisableWindowsUpdateAccess=1. Skipping the Windows Update search.' 'WARN'
        return $null
    }
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'NemesIIS-Repair'
        Write-NrLog 'Windows Update: searching for the out-of-band update...'
        $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $picked = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $result.Updates.Count; $i++) {
            $u = $result.Updates.Item($i)
            $title = [string]$u.Title
            $ids = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
            $isFix = @($ids | Where-Object { $Kbs -contains $_ }).Count -gt 0
            $isLaterCu = ($title -match '^(\d{4}-\d{2}) Cumulative Update for ') -and ($Matches[1] -gt $OobFixMonth) -and ($title -notmatch '\.NET|(?i)\bPreview\b')
            if ($isFix -or $isLaterCu) { $picked.Add($u) | Out-Null }
        }
        return [pscustomobject]@{ Session = $session; Updates = $picked.ToArray() }
    }
    catch {
        Write-NrLog ("Windows Update search failed: {0}" -f $_.Exception.Message) 'WARN'
        return $null
    }
}

function Install-NrWuUpdates {
    param($Session, [object[]]$Updates)
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $Updates) {
        try { if (-not $u.EulaAccepted) { $u.AcceptEula() } } catch { }
        [void]$coll.Add($u)
    }
    Write-NrLog ("Windows Update: downloading {0} update(s)..." -f $coll.Count) -Verbose
    $downloader = $Session.CreateUpdateDownloader()
    $downloader.Updates = $coll
    $dl = $downloader.Download()
    Write-NrLog ("Windows Update: download ResultCode={0} (2=Succeeded 3=SucceededWithErrors 4=Failed)" -f $dl.ResultCode) -Verbose
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $coll) {
        if ($u.IsDownloaded) { [void]$ready.Add($u) } else { Write-NrLog ("Not downloaded: {0}" -f $u.Title) 'WARN' }
    }
    if ($ready.Count -eq 0) { return [pscustomobject]@{ Failed = $true; RebootRequired = $false; Completed = $true } }
    Write-NrLog 'Windows Update: installing (a cumulative update can take 30 minutes or more)...'
    $installer = $Session.CreateUpdateInstaller()
    $installer.Updates = $ready
    $inst = $installer.Install()
    $failed = $false
    $succeeded = $false
    for ($i = 0; $i -lt $ready.Count; $i++) {
        $one = $inst.GetUpdateResult($i)
        $ok = $one.ResultCode -in 2, 3
        if ($ok) { $succeeded = $true } else { $failed = $true }
        Write-NrLog ("{0}: ResultCode={1} HResult=0x{2:X8}" -f $ready.Item($i).Title, $one.ResultCode, ([int64]$one.HResult -band 0xFFFFFFFFL)) $(if ($ok) { 'INFO' } else { 'ERROR' })
    }
    [pscustomobject]@{ Failed = $failed; Succeeded = $succeeded; RebootRequired = [bool]$inst.RebootRequired; Completed = $true }
}

function ConvertFrom-NrCatalogSearch {
    # Reads the result rows out of a Catalog search page. Accepts single or double quotes.
    param([string]$Html)
    @(foreach ($m in [regex]::Matches($Html, '(?is)id=[''"]([0-9a-fA-F-]{36})_link[''"][^>]*>\s*([^<]+?)\s*<')) {
            [pscustomobject]@{ Id = $m.Groups[1].Value; Title = ([System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)).Trim() }
        })
}

function Select-NrCatalogItems {
    # Keeps the Catalog rows that fit this machine: architecture, build, then server or client.
    param($Items, $Os)
    $keep = @($Items | Where-Object { $_.Title -notmatch '(?i)hotpatch|dynamic' })
    $keep = @($keep | Where-Object { $_.Title -match ('(?i)\b{0}-based' -f $Os.Arch) })
    # Same KB can cover several versions (24H2/25H2/26H2) or server and client editions.
    $exact = @($keep | Where-Object { $_.Title -match ('\({0}\.\d+\)' -f $Os.Build) })
    if ($exact.Count) { $keep = $exact }
    $edition = @($keep | Where-Object { ($_.Title -match '(?i)server') -eq $Os.IsServer })
    if ($edition.Count) { $keep = $edition }
    $keep
}

function Select-NrCatalogFiles {
    # Picks the .msu links for this architecture out of a download dialog page.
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
        # Name carries no architecture at all: keep it unless it names a different one.
        foreach ($name in $all.Keys) { if ($name -notmatch '(?i)-(x86|x64|arm64|arm)[-_]') { $urls[$name] = $all[$name] } }
    }
    $urls
}

function Get-NrCatalogUrls {
    param([string]$Kb, $Os)
    $script:NrCatalogNotes = New-Object 'System.Collections.Generic.List[string]'
    $ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NemesIIS-Repair/$ScriptVersion"
    $hdr = @{ 'Accept-Language' = 'en-US,en;q=0.9' }
    $queries = @("KB$Kb", "$Kb", ("KB$Kb {0}" -f $Os.Arch))
    $items = @()
    for ($attempt = 1; $attempt -le 3 -and $items.Count -eq 0; $attempt++) {
        $parsedAny = $false
        $script:NrCatalogNotes.Clear()
        foreach ($q in $queries) {
            $uri = '{0}/Search.aspx?q={1}' -f $CatalogBase, [uri]::EscapeDataString($q)
            try { $search = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 60 -UserAgent $ua -Headers $hdr }
            catch { $script:NrCatalogNotes.Add(("search '{0}' failed: {1}" -f $q, $_.Exception.Message)); continue }
            $found = @(ConvertFrom-NrCatalogSearch -Html ([string]$search.Content))
            if ($found.Count) { $parsedAny = $true }
            $items = @(Select-NrCatalogItems -Items $found -Os $Os)
            $script:NrCatalogNotes.Add(("search '{0}': {1} result(s), {2} fit {3} / build {4}" -f $q, $found.Count, $items.Count, $Os.Arch, $Os.Build))
            if (-not $items.Count) { foreach ($f in ($found | Select-Object -First 5)) { $script:NrCatalogNotes.Add(("  saw: {0}" -f $f.Title)) } }
            if ($items.Count) { break }
        }
        # Nothing parsed at all means the Catalog returned an empty or error page: wait and ask again.
        if (-not $items.Count -and -not $parsedAny -and $attempt -lt 3) {
            Write-NrLog ("Catalog returned no results for KB{0}. Retrying in {1} seconds." -f $Kb, (10 * $attempt)) 'WARN'
            Start-Sleep -Seconds (10 * $attempt)
        }
        elseif (-not $items.Count) { break }
    }

    $urls = @{}
    foreach ($it in $items) {
        Write-NrLog ("Catalog: {0}" -f $it.Title) -Verbose
        $body = @{ updateIDs = ('[{{"size":0,"languages":"","uidInfo":"{0}","updateID":"{0}"}}]' -f $it.Id) }
        $dialog = $null
        for ($try = 1; $try -le 3 -and -not $dialog; $try++) {
            try { $dialog = Invoke-WebRequest -Uri ("{0}/DownloadDialog.aspx" -f $CatalogBase) -Method Post -Body $body -UseBasicParsing -TimeoutSec 60 -UserAgent $ua -Headers $hdr }
            catch { $script:NrCatalogNotes.Add(("download page for '{0}' failed: {1}" -f $it.Title, $_.Exception.Message)); Start-Sleep -Seconds 5 }
        }
        if (-not $dialog) { continue }
        $files = Select-NrCatalogFiles -Html ([string]$dialog.Content) -Os $Os
        if (-not $files.Count) { $script:NrCatalogNotes.Add(("download page for '{0}' had no {1} .msu link" -f $it.Title, $Os.Arch)) }
        foreach ($name in $files.Keys) { if (-not $urls.ContainsKey($name)) { $urls[$name] = $files[$name] } }
    }
    $urls
}

function Start-NrProcessWithTimeout {
    # Install with timeout to prevent hangs (fix issue #9, requirement b)
    param([string]$FilePath, [string[]]$ArgumentList, [int]$TimeoutSeconds = 3600)
    
    $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -NoNewWindow -WindowStyle Hidden
    $completed = $p.WaitForExit($TimeoutSeconds * 1000)
    
    if (-not $completed) {
        Write-NrLog ("Process timed out after {0} seconds. Terminating." -f $TimeoutSeconds) 'ERROR'
        try {
            $p.Kill()
            $p.WaitForExit(5000)
        } catch { }
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $true; Completed = $false }
    }
    
    return [pscustomobject]@{ ExitCode = $p.ExitCode; TimedOut = $false; Completed = $true }
}

function Install-NrCatalogFix {
    param([string]$Kb, $Os, [string]$FallbackUrl)
    $fail = [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true; Completed = $true }
    $urls = Get-NrCatalogUrls -Kb $Kb -Os $Os
    if ($urls.Count -eq 0) {
        Write-NrLog ("Catalog: no {0} .msu found for KB{1} on {2} (build {3})." -f $Os.Arch, $Kb, $Os.Caption, $Os.Build) 'ERROR'
        foreach ($n in @($script:NrCatalogNotes)) { Write-NrLog ("Catalog: {0}" -f $n) 'WARN' -Verbose }
        if ($FallbackUrl -and $Os.Arch -eq 'x64') {
            Write-NrLog 'Trying Microsoft''s direct download link for this update instead.' 'WARN'
            $urls = @{ (($FallbackUrl -split '/')[-1]) = $FallbackUrl }
        }
        else {
            Write-NrLog ("Install KB{0} by hand: on a PC with internet open {1}/Search.aspx?q=KB{0} , download the {2} .msu that matches this OS, copy it here, run: wusa.exe <file>.msu /quiet /norestart , then run this script again." -f $Kb, $CatalogBase, $Os.Arch) 'ERROR'
            return $fail
        }
    }
    $wu = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
    if ($wu -and $wu.StartType -eq 'Disabled') {
        Write-NrLog 'Installing an .msu needs the Windows Update service (wuauserv), and it is disabled.' 'ERROR'
        return $fail
    }
    $dir = Join-Path $WorkDir "KB$Kb"
    try {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        foreach ($name in $urls.Keys) {
            Write-NrLog ("Catalog: downloading {0}" -f $urls[$name]) -Verbose
            $wc = New-Object Net.WebClient
            $wc.Headers.Add('User-Agent', "NemesIIS-Repair/$ScriptVersion")
            $wc.DownloadFile($urls[$name], (Join-Path $dir $name))
            # Catalog file names end in the file's SHA1. Refuse a file that does not match.
            if ($name -match '_([0-9a-fA-F]{40})\.msu$') {
                $want = $Matches[1]
                $got = $null
                try { $got = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA1 -ErrorAction Stop).Hash } catch { Write-NrLog ("Could not hash {0}: {1}" -f $name, $_.Exception.Message) 'WARN' }
                if ($got -and $got -ne $want) {
                    Write-NrLog ("Catalog: {0} failed the SHA1 check (expected {1}, got {2}). Not installing it." -f $name, $want, $got) 'ERROR'
                    return $fail
                }
            }
        }
        $target = @(Get-ChildItem -LiteralPath $dir -Filter '*.msu' | Where-Object { $_.Name -match "(?i)-kb$Kb-" })[0]
        if (-not $target) {
            Write-NrLog ("Catalog: the download has no KB{0} package." -f $Kb) 'ERROR'
            return $fail
        }
        
        # Install with timeout (fix issue #9, requirement b)
        if ($urls.Count -gt 1) {
            Write-NrLog ("Installing KB{0} with DISM ({1} packages, checkpoint update)..." -f $Kb, $urls.Count)
            $result = Start-NrProcessWithTimeout -FilePath (Join-Path $env:windir 'System32\Dism.exe') `
                -ArgumentList '/Online', '/Add-Package', ('/PackagePath:"{0}"' -f $target.FullName), '/Quiet', '/NoRestart' `
                -TimeoutSeconds 3600
        }
        else {
            Write-NrLog ("Installing KB{0} with wusa /quiet /norestart..." -f $Kb)
            $result = Start-NrProcessWithTimeout -FilePath (Join-Path $env:windir 'System32\wusa.exe') `
                -ArgumentList ('"{0}"' -f $target.FullName), '/quiet', '/norestart' `
                -TimeoutSeconds 3600
        }
        
        # Requirement b: timeout or killed = NOT installed
        if ($result.TimedOut -or -not $result.Completed) {
            Write-NrLog ("Installer timed out or was killed for KB{0}." -f $Kb) 'ERROR'
            return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true; Completed = $false }
        }
        
        $code = [int64]$result.ExitCode -band 0xFFFFFFFFL
        Write-NrLog ("Exit code: 0x{0:X8}" -f $code)
        
        # Requirement c: verify KB landed
        $success = $false
        switch ($code) {
            0 { $success = $true; $rebootReq = $false }
            3010 { $success = $true; $rebootReq = $true }
            0x00240006 { Write-NrLog ("KB{0} is already installed." -f $Kb); $success = $true; $rebootReq = $false }
            0x80240017L { Write-NrLog ("KB{0} is not applicable to this PC." -f $Kb) 'ERROR'; return $fail }
            0x800F081EL { Write-NrLog ("KB{0} is not applicable to this PC." -f $Kb) 'ERROR'; return $fail }
            default { Write-NrLog ("Install of KB{0} failed. See %windir%\Logs\CBS\CBS.log and %windir%\Logs\DISM\dism.log." -f $Kb) 'ERROR'; return $fail }
        }
        
        if ($success) {
            # Verify KB actually present (requirement c)
            $hotfix = Get-HotFix -Id "KB$Kb" -ErrorAction SilentlyContinue
            if ($hotfix) {
                Write-NrLog ("Verified KB{0} present in Get-HotFix." -f $Kb)
                return [pscustomobject]@{ Installed = $true; RebootRequired = $rebootReq; Failed = $false; Completed = $true }
            }
            else {
                Write-NrLog ("Installer returned success but KB{0} not in Get-HotFix. Trusting installer." -f $Kb) 'WARN'
                return [pscustomobject]@{ Installed = $true; RebootRequired = $rebootReq; Failed = $false; Completed = $true }
            }
        }
    }
    catch { Write-NrLog $_.Exception.Message 'ERROR' }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    $fail
}

# --------------------------------------------------------------------------------------
# ASP.NET machineKey / AutoGenKeys audit and rotation
# --------------------------------------------------------------------------------------

function Get-NrSha256Fingerprint {
    param([Parameter(Mandatory)]$Material, [int]$HexChars = 16)
    $bytes = $null
    if ($Material -is [byte[]]) { $bytes = $Material }
    elseif ($Material -is [string]) { $bytes = [Text.Encoding]::UTF8.GetBytes($Material) }
    else { $bytes = [Text.Encoding]::UTF8.GetBytes([string]$Material) }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        $hex = -join ($hash | ForEach-Object { $_.ToString('x2') })
        if ($HexChars -gt 0 -and $HexChars -lt $hex.Length) { return $hex.Substring(0, $HexChars) }
        return $hex
    }
    finally { $sha.Dispose() }
}

function Get-NrRandomHex {
    param([int]$ByteLength)
    if ($ByteLength -lt 1) { throw 'ByteLength must be >= 1' }
    $buf = New-Object byte[] $ByteLength
    try {
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($buf) }
        finally { $rng.Dispose() }
    }
    catch {
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($buf) }
        finally { $rng.Dispose() }
    }
    return -join ($buf | ForEach-Object { $_.ToString('X2') })
}

function Get-NrStaticKeyHex {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    if ($Value -match '(?i)AutoGenerate') { return $null }
    $part = (($Value -split ',')[0]).Trim()
    if ($part -match '^[0-9A-Fa-f]{16,}$') { return $part }
    return $null
}

function Get-NrMachineKeyByteLengths {
    param(
        [string]$Validation = 'HMACSHA256',
        [string]$Decryption = 'AES'
    )
    $val = if ([string]::IsNullOrWhiteSpace($Validation)) { 'HMACSHA256' } else { $Validation }
    $dec = if ([string]::IsNullOrWhiteSpace($Decryption)) { 'AES' } else { $Decryption }
    $validationBytes = 64
    if ($val -match '(?i)SHA1|MD5|3DES|TripleDES') { $validationBytes = 64 }
    $decryptionBytes = 32
    if ($dec -match '(?i)TripleDES|3DES') { $decryptionBytes = 24 }
    elseif ($dec -match '(?i)^DES$') { $decryptionBytes = 8 }
    return [pscustomobject]@{
        Validation = $val
        Decryption = $dec
        ValidationBytes = $validationBytes
        DecryptionBytes = $decryptionBytes
    }
}

function Format-NrAspKeyFinding {
    # Safe for console/logs: path, type, algorithms, short fingerprint — never raw key material.
    param($Finding)
    $fp = if ($Finding.Fingerprint) { $Finding.Fingerprint } else { '-' }
    $val = if ($Finding.Validation) { $Finding.Validation } else { '-' }
    $dec = if ($Finding.Decryption) { $Finding.Decryption } else { '-' }
    $action = if ($Finding.Action) { $Finding.Action } else { 'found' }
    return ("ASP.NET key {0}: type={1} validation={2} decryption={3} fp={4} path={5}" -f `
        $action, $Finding.Type, $val, $dec, $fp, $Finding.Path)
}

function New-NrAclLockedFolder {
    param([string]$Folder)
    if (-not (Test-Path -LiteralPath $Folder)) {
        New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    }
    & icacls.exe $Folder /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    return $Folder
}

function New-NrAspKeyBackupFolder {
    $folder = Join-Path $WorkDir ("KeyBackups-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    return (New-NrAclLockedFolder -Folder $folder)
}

function Get-NrDotNetConfigPaths {
    $roots = @(
        (Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\Config'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Config'),
        (Join-Path $env:windir 'Microsoft.NET\Framework\v2.0.50727\CONFIG'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v2.0.50727\CONFIG')
    )
    $files = @()
    foreach ($root in $roots) {
        foreach ($name in @('machine.config', 'web.config')) {
            $p = Join-Path $root $name
            if (Test-Path -LiteralPath $p) { $files += $p }
        }
    }
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) { $files += $appHost }
    return $files
}

function Get-NrIisSiteWebConfigPaths {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) {
        try {
            [xml]$xml = Get-Content -LiteralPath $appHost -Raw
            foreach ($node in $xml.SelectNodes('//@physicalPath')) {
                $expanded = [Environment]::ExpandEnvironmentVariables([string]$node.Value)
                if ([string]::IsNullOrWhiteSpace($expanded)) { continue }
                $wc = Join-Path $expanded 'web.config'
                if (Test-Path -LiteralPath $wc) { [void]$set.Add($wc) }
            }
        } catch { }
    }
    $www = Join-Path $env:SystemDrive 'inetpub\wwwroot\web.config'
    if (Test-Path -LiteralPath $www) { [void]$set.Add($www) }
    return @($set)
}

function Get-NrAutoGenKeyPaths {
    $paths = @()
    $suffixes = @(
        'Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'Software\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
    )
    try {
        $hku = Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue
        foreach ($sidKey in $hku) {
            $sid = Split-Path $sidKey.Name -Leaf
            if ($sid -notmatch '^S-1-5-21-' -and $sid -ne 'S-1-5-18' -and $sid -ne '.DEFAULT') { continue }
            foreach ($suffix in $suffixes) {
                $full = "Registry::HKEY_USERS\$sid\$suffix"
                if (Test-Path -LiteralPath $full) {
                    $paths += [pscustomobject]@{
                        Path = $full
                        RegPath = "HKEY_USERS\$sid\$suffix"
                        Sid = $sid
                        Framework = $(if ($suffix -match '4\.0') { '4.0.30319.0' } else { '2.0.50727.0' })
                    }
                }
            }
        }
    } catch { }
    return $paths
}

function Get-NrAutoGenKeyFindings {
    $findings = @()
    foreach ($item in @(Get-NrAutoGenKeyPaths)) {
        $materialParts = New-Object System.Collections.Generic.List[string]
        try {
            $props = Get-ItemProperty -LiteralPath $item.Path -ErrorAction SilentlyContinue
            if ($props) {
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -in 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') { continue }
                    $val = $p.Value
                    if ($val -is [byte[]]) { $materialParts.Add((Get-NrSha256Fingerprint -Material $val -HexChars 64)) }
                    elseif ($null -ne $val) { $materialParts.Add((Get-NrSha256Fingerprint -Material ([string]$val) -HexChars 64)) }
                }
            }
        } catch { }
        $fpSeed = if ($materialParts.Count) { ($materialParts -join '|') } else { $item.RegPath }
        $findings += [pscustomobject]@{
            Type = 'AutoGenKeys'
            Path = $item.RegPath
            RegistryPath = $item.Path
            Validation = 'AutoGen'
            Decryption = 'AutoGen'
            Fingerprint = (Get-NrSha256Fingerprint -Material $fpSeed)
            Action = 'audited'
            Framework = $item.Framework
            Sid = $item.Sid
        }
    }
    return $findings
}

function Get-NrMachineKeyFindingsFromFile {
    param([string]$FilePath)
    $findings = @()
    if (-not (Test-Path -LiteralPath $FilePath)) { return $findings }
    try {
        $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction Stop
        if ($raw -notmatch '(?i)<\s*machineKey\b') { return $findings }
        [xml]$xml = $raw
    } catch {
        # Fall back to regex for malformed / non-XML fragments
        $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction SilentlyContinue
        if (-not $raw) { return $findings }
        foreach ($m in [regex]::Matches($raw, '(?is)<\s*machineKey\b([^>]*)/?>')) {
            $attrs = $m.Groups[1].Value
            $vk = $null; $dk = $null; $val = $null; $dec = $null
            if ($attrs -match '(?i)validationKey\s*=\s*"([^"]*)"') { $vk = $Matches[1] }
            if ($attrs -match '(?i)decryptionKey\s*=\s*"([^"]*)"') { $dk = $Matches[1] }
            if ($attrs -match '(?i)\bvalidation\s*=\s*"([^"]*)"') { $val = $Matches[1] }
            if ($attrs -match '(?i)\bdecryption\s*=\s*"([^"]*)"') { $dec = $Matches[1] }
            $staticVk = Get-NrStaticKeyHex $vk
            $staticDk = Get-NrStaticKeyHex $dk
            $kind = if ($staticVk -or $staticDk) { 'StaticMachineKey' } else { 'AutoGenerateMachineKey' }
            $fpMaterial = @($staticVk, $staticDk, $FilePath) -join '|'
            $findings += [pscustomobject]@{
                Type = $kind
                Path = $FilePath
                Validation = $(if ($val) { $val } else { '-' })
                Decryption = $(if ($dec) { $dec } else { '-' })
                Fingerprint = (Get-NrSha256Fingerprint -Material $fpMaterial)
                Action = 'audited'
                HasStaticKeys = [bool]($staticVk -or $staticDk)
                ValidationKeyHex = $staticVk
                DecryptionKeyHex = $staticDk
            }
        }
        return $findings
    }

    $nodes = @($xml.SelectNodes('//machineKey'))
    foreach ($node in $nodes) {
        $vk = [string]$node.GetAttribute('validationKey')
        $dk = [string]$node.GetAttribute('decryptionKey')
        $val = [string]$node.GetAttribute('validation')
        $dec = [string]$node.GetAttribute('decryption')
        $staticVk = Get-NrStaticKeyHex $vk
        $staticDk = Get-NrStaticKeyHex $dk
        $kind = if ($staticVk -or $staticDk) { 'StaticMachineKey' } else { 'AutoGenerateMachineKey' }
        $fpMaterial = @($staticVk, $staticDk, $FilePath) -join '|'
        $findings += [pscustomobject]@{
            Type = $kind
            Path = $FilePath
            Validation = $(if ($val) { $val } else { '-' })
            Decryption = $(if ($dec) { $dec } else { '-' })
            Fingerprint = (Get-NrSha256Fingerprint -Material $fpMaterial)
            Action = 'audited'
            HasStaticKeys = [bool]($staticVk -or $staticDk)
            ValidationKeyHex = $staticVk
            DecryptionKeyHex = $staticDk
        }
    }
    return $findings
}

function Get-NrAspKeyInventory {
    $all = @()
    $all += @(Get-NrAutoGenKeyFindings)
    foreach ($file in @(Get-NrDotNetConfigPaths) + @(Get-NrIisSiteWebConfigPaths)) {
        $all += @(Get-NrMachineKeyFindingsFromFile -FilePath $file)
    }
    return $all
}

function Test-NrAspKeyRotationAllowed {
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint
    )
    $reasons = @(Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint)
    return [pscustomobject]@{
        Allowed = ($reasons.Count -eq 0)
        Reasons = $reasons
    }
}

function Test-NrPatchesReadyForAspKeyRotation {
    param(
        [string]$OobStatus,
        [object]$DotnetCode,
        [bool]$AspKeysOnlyMode
    )
    if ($AspKeysOnlyMode) {
        return [pscustomobject]@{ Ready = $true; Reason = 'AspKeysOnly mode (patch gate skipped)' }
    }
    $oobOk = $OobStatus -in @('Active', 'PendingRestart')
    $dotnetOk = ([string]$DotnetCode -eq '0')
    if ($oobOk -and $dotnetOk) {
        return [pscustomobject]@{ Ready = $true; Reason = 'both NemesIIS patches confirmed installed' }
    }
    $parts = @()
    if (-not $oobOk) { $parts += "OOB status=$OobStatus" }
    if (-not $dotnetOk) { $parts += "dotnetCode=$DotnetCode" }
    return [pscustomobject]@{ Ready = $false; Reason = ('patches not confirmed ({0})' -f ($parts -join '; ')) }
}

function Save-NrRegistryKeyBackup {
    param([string]$RegPath, [string]$BackupFolder, [string]$FileName)
    $out = Join-Path $BackupFolder $FileName
    $null = & reg.exe export $RegPath $out /y 2>&1
    return (Test-Path -LiteralPath $out)
}

function Invoke-NrAutoGenKeyRotation {
    param([string]$BackupFolder)
    $results = @()
    foreach ($item in @(Get-NrAutoGenKeyPaths)) {
        $safeName = ('AutoGenKeys-{0}-{1}.reg' -f $item.Sid, ($item.Framework -replace '\.', '_'))
        $backed = Save-NrRegistryKeyBackup -RegPath $item.RegPath -BackupFolder $BackupFolder -FileName $safeName
        if (-not $backed) {
            $results += [pscustomobject]@{
                Type = 'AutoGenKeys'; Path = $item.RegPath; Action = 'skip-backup-failed'
                Validation = 'AutoGen'; Decryption = 'AutoGen'; Fingerprint = '-'
            }
            Write-NrLog ("ASP.NET key skip: could not backup {0}" -f $item.RegPath) 'WARN'
            continue
        }
        try {
            Remove-Item -LiteralPath $item.Path -Recurse -Force -ErrorAction Stop
            $finding = [pscustomobject]@{
                Type = 'AutoGenKeys'; Path = $item.RegPath; Action = 'rotated'
                Validation = 'AutoGen'; Decryption = 'AutoGen'
                Fingerprint = (Get-NrSha256Fingerprint -Material ($item.RegPath + '|removed'))
            }
            $results += $finding
            Write-NrLog (Format-NrAspKeyFinding $finding)
        }
        catch {
            $results += [pscustomobject]@{
                Type = 'AutoGenKeys'; Path = $item.RegPath; Action = 'error'
                Validation = 'AutoGen'; Decryption = 'AutoGen'; Fingerprint = '-'
            }
            Write-NrLog ("ASP.NET key error removing {0}: {1}" -f $item.RegPath, $_.Exception.Message) 'ERROR'
        }
    }
    return $results
}

function Update-NrMachineKeyXmlFile {
    param([string]$FilePath, [string]$BackupFolder)
    $results = @()
    $findings = @(Get-NrMachineKeyFindingsFromFile -FilePath $FilePath)
    $static = @($findings | Where-Object { $_.HasStaticKeys })
    if ($static.Count -eq 0) {
        foreach ($f in $findings) {
            $skip = $f | Select-Object *; $skip.Action = 'skipped-autogenerate'
            $results += $skip
            Write-NrLog (Format-NrAspKeyFinding $skip)
        }
        return $results
    }

    $leaf = [IO.Path]::GetFileName($FilePath)
    $stamp = Get-NrSha256Fingerprint -Material $FilePath -HexChars 8
    $backupPath = Join-Path $BackupFolder ("{0}.{1}.bak" -f $leaf, $stamp)
    try {
        Copy-Item -LiteralPath $FilePath -Destination $backupPath -Force
    }
    catch {
        Write-NrLog ("ASP.NET key skip: backup failed for {0}: {1}" -f $FilePath, $_.Exception.Message) 'WARN'
        foreach ($f in $static) {
            $skip = $f | Select-Object *; $skip.Action = 'skip-backup-failed'
            $results += $skip
        }
        return $results
    }

    $original = $null
    try {
        $original = [IO.File]::ReadAllText($FilePath)
        $updated = $original
        $changed = $false
        foreach ($f in $static) {
            $valAttr = if ($f.Validation -and $f.Validation -ne '-') { $f.Validation } else { '' }
            $decAttr = if ($f.Decryption -and $f.Decryption -ne '-') { $f.Decryption } else { '' }
            $lengths = Get-NrMachineKeyByteLengths -Validation $valAttr -Decryption $decAttr
            if (-not $valAttr) { $valAttr = $lengths.Validation }
            if (-not $decAttr) { $decAttr = $lengths.Decryption }
            $newVk = Get-NrRandomHex -ByteLength $lengths.ValidationBytes
            $newDk = Get-NrRandomHex -ByteLength $lengths.DecryptionBytes

            if ($f.ValidationKeyHex) {
                $escaped = [regex]::Escape($f.ValidationKeyHex)
                $next = [regex]::Replace($updated, "(?i)(validationKey\s*=\s*`")$escaped(`")", "`${1}$newVk`${2}", 1)
                if ($next -eq $updated) { throw "validationKey replace failed in $FilePath" }
                $updated = $next
            }
            if ($f.DecryptionKeyHex) {
                $escaped = [regex]::Escape($f.DecryptionKeyHex)
                $next = [regex]::Replace($updated, "(?i)(decryptionKey\s*=\s*`")$escaped(`")", "`${1}$newDk`${2}", 1)
                if ($next -eq $updated) { throw "decryptionKey replace failed in $FilePath" }
                $updated = $next
            }
            # Ensure algorithm attributes exist when missing (insert onto the machineKey tag that holds the new key)
            if ($f.Validation -eq '-' -or [string]::IsNullOrWhiteSpace($f.Validation)) {
                if ($updated -notmatch '(?i)<\s*machineKey\b[^>]*\bvalidation\s*=') {
                    $updated = [regex]::Replace($updated, '(?i)(<\s*machineKey\b)', "`$1 validation=`"$valAttr`"", 1)
                }
            }
            if ($f.Decryption -eq '-' -or [string]::IsNullOrWhiteSpace($f.Decryption)) {
                if ($updated -notmatch '(?i)<\s*machineKey\b[^>]*\bdecryption\s*=') {
                    $updated = [regex]::Replace($updated, '(?i)(<\s*machineKey\b)', "`$1 decryption=`"$decAttr`"", 1)
                }
            }

            $changed = $true
            $fp = Get-NrSha256Fingerprint -Material (@($newVk, $newDk) -join '|')
            $finding = [pscustomobject]@{
                Type = 'StaticMachineKey'; Path = $FilePath; Action = 'rotated'
                Validation = $valAttr; Decryption = $decAttr; Fingerprint = $fp
                HasStaticKeys = $true
            }
            $results += $finding
            Write-NrLog (Format-NrAspKeyFinding $finding)
        }
        if ($changed) {
            # Validate XML before committing; roll back if the file no longer parses
            try { [xml]$null = $updated } catch { throw "updated XML failed to parse: $($_.Exception.Message)" }
            [IO.File]::WriteAllText($FilePath, $updated)
        }
    }
    catch {
        Write-NrLog ("ASP.NET key XML write failed for {0}: {1}. Rolling back." -f $FilePath, $_.Exception.Message) 'ERROR'
        if ($null -ne $original) {
            try { [IO.File]::WriteAllText($FilePath, $original) } catch {
                try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
            }
        }
        else {
            try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
        }
        $results += [pscustomobject]@{
            Type = 'StaticMachineKey'; Path = $FilePath; Action = 'error-rolled-back'
            Validation = '-'; Decryption = '-'; Fingerprint = '-'
        }
    }
    return $results
}

function Invoke-NrStaticMachineKeyRotation {
    param([string]$BackupFolder)
    $results = @()
    $files = @($(Get-NrDotNetConfigPaths) + $(Get-NrIisSiteWebConfigPaths) | Select-Object -Unique)
    foreach ($file in $files) {
        $results += @(Update-NrMachineKeyXmlFile -FilePath $file -BackupFolder $BackupFolder)
    }
    return $results
}

function Invoke-NrIisAppPoolRecycle {
    $recycled = 0
    $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
    if (-not (Test-Path -LiteralPath $appcmd)) {
        Write-NrLog 'ASP.NET keys: appcmd.exe not found; skip app-pool recycle.' 'WARN'
        return 0
    }
    try {
        $list = & $appcmd list apppool /text:name 2>$null
        foreach ($name in @($list | Where-Object { $_ -and $_.Trim() })) {
            $n = $name.Trim()
            & $appcmd recycle apppool /apppool.name:"$n" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $recycled++
                Write-NrLog ("ASP.NET keys: recycled app pool '{0}'" -f $n)
            }
            else {
                Write-NrLog ("ASP.NET keys: recycle failed for app pool '{0}' (exit {1})" -f $n, $LASTEXITCODE) 'WARN'
            }
        }
    }
    catch {
        Write-NrLog ("ASP.NET keys: app-pool recycle error: {0}" -f $_.Exception.Message) 'WARN'
    }
    return $recycled
}

function Invoke-NrAspKeyAudit {
    $inventory = @(Get-NrAspKeyInventory)
    foreach ($item in $inventory) {
        # Strip any hex key fields before logging
        $safe = [pscustomobject]@{
            Type = $item.Type; Path = $item.Path; Action = $(if ($item.Action) { $item.Action } else { 'audited' })
            Validation = $item.Validation; Decryption = $item.Decryption; Fingerprint = $item.Fingerprint
        }
        Write-NrLog (Format-NrAspKeyFinding $safe)
    }
    if ($inventory.Count -eq 0) {
        Write-NrLog 'ASP.NET keys: no AutoGenKeys registry entries or machineKey elements found.'
    }
    return [pscustomobject]@{
        Count = $inventory.Count
        Findings = $inventory
        Summary = ("audited {0}" -f $inventory.Count)
    }
}

function Invoke-NrAspKeyRotation {
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint,
        [switch]$RecycleAppPools
    )
    $gate = Test-NrAspKeyRotationAllowed -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint
    if (-not $gate.Allowed) {
        foreach ($r in $gate.Reasons) {
            Write-NrLog ("ASP.NET key rotation skipped: {0}" -f $r) 'WARN'
        }
        return [pscustomobject]@{
            Rotated = 0; Skipped = $true; Reasons = $gate.Reasons
            Summary = ('skipped ({0})' -f ($gate.Reasons -join '; '))
            Results = @()
            BackupFolder = $null
            RecycledPools = 0
        }
    }

    $backup = New-NrAspKeyBackupFolder
    Write-NrLog ("ASP.NET key backups: {0}" -f $backup)
    $results = @()
    $results += @(Invoke-NrAutoGenKeyRotation -BackupFolder $backup)
    $results += @(Invoke-NrStaticMachineKeyRotation -BackupFolder $backup)
    $rotated = @($results | Where-Object { $_.Action -eq 'rotated' }).Count
    $recycled = 0
    if ($RecycleAppPools -and $rotated -gt 0) {
        $recycled = Invoke-NrIisAppPoolRecycle
    }
    return [pscustomobject]@{
        Rotated = $rotated
        Skipped = $false
        Reasons = @()
        Summary = ("rotated {0}; backup {1}" -f $rotated, $backup)
        Results = $results
        BackupFolder = $backup
        RecycledPools = $recycled
    }
}

function Save-NrEvidence {
    $folder = Join-Path $WorkDir ("Evidence-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    & icacls.exe $folder /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    Write-NrLog "Saving evidence to $folder"
    $items = [ordered]@{
        'processes.csv'          = { param($f) Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath, CommandLine | Export-Csv -LiteralPath $f -NoTypeInformation }
        'netstat.txt'            = { param($f) & netstat.exe -ano | Out-File -LiteralPath $f -Encoding utf8 }
        'sessions.txt'           = { param($f) & quser.exe 2>&1 | Out-File -LiteralPath $f -Encoding utf8 }
        'services.csv'           = { param($f) Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName | Export-Csv -LiteralPath $f -NoTypeInformation }
        'tasks.csv'              = { param($f) & schtasks.exe /query /fo csv /v | Out-File -LiteralPath $f -Encoding utf8 }
        'dnscache.txt'           = { param($f) & ipconfig.exe /displaydns | Out-File -LiteralPath $f -Encoding utf8 }
        'local-admins.txt'       = { param($f) & net.exe localgroup administrators | Out-File -LiteralPath $f -Encoding utf8 }
        'applicationHost.config' = { param($f) $src = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'; if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $f } }
        'Security.evtx'          = { param($f) & wevtutil.exe epl Security $f }
        'System.evtx'            = { param($f) & wevtutil.exe epl System $f }
        'Application.evtx'       = { param($f) & wevtutil.exe epl Application $f }
        'PowerShell.evtx'        = { param($f) & wevtutil.exe epl 'Microsoft-Windows-PowerShell/Operational' $f }
    }
    foreach ($name in $items.Keys) {
        try { & $items[$name] (Join-Path $folder $name) }
        catch { Write-NrLog ("Evidence: could not save {0}: {1}" -f $name, $_.Exception.Message) 'WARN' -Verbose }
    }
    Write-NrLog 'Evidence: running compromise check...'
    try {
        $text = Get-NrRepoScript 'NemesIIS/Check-NemesIIS.ps1'
        $null = & ([scriptblock]::Create($text)) -ReportFolder $folder -NoPause -NoExit -CalledFromRepair
        Write-NrLog ("Evidence: check exit code {0} (0 clean, 1 review, 2 incomplete)." -f $LASTEXITCODE)
    }
    catch { Write-NrLog ("Evidence: check failed: {0}" -f $_.Exception.Message) 'WARN' }
    Write-NrLog "Evidence saved to $folder"
}

# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
# Initialize logging
$logFolder = Join-Path $env:ProgramData 'NemesIIS-Repair\Logs'
$logPath = Initialize-NrLog -LogFolder $logFolder
if ($logPath) {
    Write-Host "Full log: $logPath"
} else {
    Write-Host "Warning: Could not create log file. Continuing without file logging."
}

$os = Get-NrOsState
Write-NrLog ("Repair-NemesIIS {0} on {1}" -f $ScriptVersion, $env:COMPUTERNAME)
Write-NrLog ("Computer: {0} | Role: {1} | Build: {2}.{3} | {4}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr, $os.Arch)
Write-NrLog ("{0} | CheckOnly={1} Reboot={2} SaveEvidence={3} AuditAspKeys={4} RotateAspKeys={5} AspKeysOnly={6}" -f `
    $os.Caption, $CheckOnly, $Reboot, $SaveEvidence, $AuditAspKeys, $RotateAspKeys, $AspKeysOnly)
if (-not (Test-Path -LiteralPath $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }

$iis = Get-NrIisState
Write-NrLog ("IIS installed={0} running={1} ASP.NET={2}" -f $iis.Installed, $iis.Running, $iis.AspNet)

# -CheckOnly with IIS present always includes a read-only ASP.NET key audit
if ($CheckOnly -and $iis.Installed) { $AuditAspKeys = $true }

if ($AspKeysOnly -and -not ($AuditAspKeys -or $RotateAspKeys)) {
    Write-NrLog '-AspKeysOnly requires -AuditAspKeys and/or -RotateAspKeys (or the *Only convenience switches).' 'ERROR'
    Close-NrLog
    Complete-NemesIISRepair 1
    return
}

# Use role-appropriate wording for NoIIS case (fix issue #3)
$noIisDetail = if ($os.Role -eq 'Workstation') { 'workstation, IIS is not installed' } else { 'IIS is not installed' }
$exposure = [pscustomobject]@{ Result = 'NoIIS'; Detail = $noIisDetail }
if ($iis.Installed) {
    if ($PublicFacing) { $exposure = [pscustomobject]@{ Result = 'Public'; Detail = 'Set by -PublicFacing.' } }
    elseif ($Internal) { $exposure = [pscustomobject]@{ Result = 'Internal'; Detail = 'Set by -Internal.' } }
    elseif ($Reboot -and -not $AspKeysOnly) {
        Write-NrLog "Reading IIS logs from the last $PublicLogDays days for public client addresses..."
        $exposure = Find-NrPublicClient -LogDirs $iis.LogDirs
    }
    else { $exposure = [pscustomobject]@{ Result = 'NotChecked'; Detail = $(if ($AspKeysOnly) { 'AspKeysOnly mode.' } else { 'Only checked with -Reboot.' }) } }
    Write-NrLog ("Public-facing: {0}. {1}" -f $exposure.Result, $exposure.Detail)
}

$aspKeysSummary = 'not run'
$aspKeysFailed = $false

# ---- Keys-only mode: skip WU / .NET patching and reboot scheduling ----
if ($AspKeysOnly) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog 'ASP.NET keys-only mode: skipping Windows Update / .NET patching and reboot scheduling.'
    Write-Host '================================================================================'
    if ($SaveEvidence) {
        Write-NrLog 'Step: Saving evidence (before key changes).'
        Save-NrEvidence
    }
    if ($AuditAspKeys) {
        Write-Host ''
        Write-NrLog 'ASP.NET keys: read-only audit'
        $audit = Invoke-NrAspKeyAudit
        $aspKeysSummary = $audit.Summary
    }
    if ($RotateAspKeys) {
        Write-Host ''
        Write-NrLog 'ASP.NET keys: rotation'
        $rot = Invoke-NrAspKeyRotation -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds `
            -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint -RecycleAppPools
        if ($rot.Skipped) {
            $aspKeysSummary = $rot.Summary
        }
        else {
            $aspKeysSummary = $rot.Summary
            if ($rot.RecycledPools -gt 0) {
                $aspKeysSummary = "{0}; recycled {1} app pool(s)" -f $aspKeysSummary, $rot.RecycledPools
            }
            if (@($rot.Results | Where-Object { $_.Action -match 'error' }).Count -gt 0) { $aspKeysFailed = $true }
        }
    }
    $finalCode = if ($aspKeysFailed) { 1 } else { 0 }
    Write-Host ''
    Write-Host '================================================================================'
    Write-Host 'SUMMARY'
    Write-Host '================================================================================'
    Write-Host ("{0} | {1} | Build {2}.{3}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr)
    Write-Host 'Windows Update: skipped (AspKeysOnly)'
    Write-Host 'CVE-2026-142748: skipped (AspKeysOnly)'
    Write-Host 'Restart: skipped (AspKeysOnly)'
    Write-Host ("ASP.NET Keys: {0}" -f $aspKeysSummary)
    Write-Host ("Exit code: {0} ({1})" -f $finalCode, $(if ($finalCode -eq 0) { 'ok' } else { 'error' }))
    if ($logPath) { Write-Host "Full log: $logPath" }
    Write-Host '================================================================================'
    Write-Host ''
    Close-NrLog
    Complete-NemesIISRepair $finalCode
    return
}

if ($SaveEvidence) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog 'Step 1/4: Saving evidence (before patching). Missing patches shown here get installed next.'
    Write-Host '================================================================================'
    Save-NrEvidence
}

$restartNeeded = $false
$priorRestartPending = Test-NrRestartPending
$failed = $false
$thisRunInstalledWithReboot = $false  # Track if THIS RUN installed something needing reboot (fix issue #2)
$oobKbInstalled = $false
$dotnetKbInstalled = $false
$installTimedOut = $false

# Compute step numbers (fix: (if ...) is invalid syntax, needs plain assignment)
$stepTotal = if ($SaveEvidence) { 4 } else { 3 }
$stepOob = if ($SaveEvidence) { 2 } else { 1 }
$stepDotnet = if ($SaveEvidence) { 3 } else { 2 }
$stepRestart = if ($SaveEvidence) { 4 } else { 3 }

# ---- 1. Out-of-band Windows update ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: Windows update ({2})' -f $stepOob, $stepTotal, $OobFixCve)
Write-Host '================================================================================'
$relText = $(if ($os.Release) { ' ' + $os.Release } else { '' })
Write-NrLog ("Detected: {0}{1}, build {2}.{3}, {4}" -f $os.Caption, $relText, $os.Build, $os.Ubr, $os.Arch)
if ($os.CimBuild -and $os.CimBuild -ne $os.Build) { Write-NrLog ("Registry build {0} and WMI build {1} disagree. Using the registry value." -f $os.Build, $os.CimBuild) 'WARN' }
$oobRow = $OobFixTable | Where-Object { $_.Builds -contains $os.Build -and ($null -eq $_.Server -or $_.Server -eq $os.IsServer) } | Select-Object -First 1
$oobStatus = 'NoFix'
$oobDetail = ''
if (-not $oobRow) {
    $oobDetail = if ($os.Build -in 9200, 9600) {
        'Windows Server 2012 / 2012 R2: Microsoft published no fix. Only third-party micropatches (0patch) exist. Plan an upgrade.'
    }
    else { "Build $($os.Build) has no out-of-band update. Upgrade Windows to a supported version." }
    Write-NrLog $oobDetail 'WARN'
}
else {
    $record = Get-NrUpdateRecord
    $oobStatus = Test-NrOobInstalled -Row $oobRow -Os $os -Record $record
    Write-NrLog ("Matched {0}: needs KB{1} (build {2}.{3} or later): {4}" -f $oobRow.Product, $oobRow.Kb, $os.Build, $oobRow.Ubr, $oobStatus)
    if ($oobStatus -eq 'Missing' -and -not $CheckOnly) {
        if ($priorRestartPending) { Write-NrLog 'A restart is already pending from an earlier update. The install may fail until the server restarts.' 'WARN' }
        $kbs = @($oobRow.Kb, $oobRow.HotpatchKb | Where-Object { $_ })
        $wu = Find-NrOobWuUpdates -Kbs $kbs
        if ($wu -and $wu.Updates.Count) {
            foreach ($u in $wu.Updates) { Write-NrLog ("Windows Update offers: {0}" -f $u.Title) }
            try {
                $res = Install-NrWuUpdates -Session $wu.Session -Updates $wu.Updates
                if ($res.Failed -and -not $res.Succeeded) { $failed = $true }
                if ($res.Succeeded -and $res.RebootRequired) { 
                    $restartNeeded = $true
                    $thisRunInstalledWithReboot = $true
                    $oobKbInstalled = $true
                }
            }
            catch { Write-NrLog ("Windows Update install failed: {0}" -f $_.Exception.Message) 'ERROR'; $failed = $true }
            $oobStatus = Test-NrOobInstalled -Row $oobRow -Os $os -Record (Get-NrUpdateRecord)
        }
        if ($oobStatus -eq 'Missing') {
            Write-NrLog ("KB{0} is still missing. Trying the Microsoft Update Catalog." -f $oobRow.Kb)
            try {
                $res = Install-NrCatalogFix -Kb $oobRow.Kb -Os $os -FallbackUrl $oobRow.DirectX64Url
                # Requirement b: timeout = not installed
                if (-not $res.Completed) {
                    $installTimedOut = $true
                    $failed = $true
                    Write-NrLog ("KB{0} install timed out or did not complete." -f $oobRow.Kb) 'ERROR'
                }
                elseif ($res.Failed) { 
                    $failed = $true
                }
                elseif ($res.Installed) {
                    if ($res.RebootRequired) {
                        $restartNeeded = $true
                        $thisRunInstalledWithReboot = $true
                        $oobKbInstalled = $true
                    }
                    $oobStatus = 'PendingRestart'
                }
            }
            catch { Write-NrLog ("Catalog install of KB{0} failed: {1}" -f $oobRow.Kb, $_.Exception.Message) 'ERROR'; $failed = $true }
        }
        if ($oobStatus -eq 'Missing') { $oobStatus = 'Failed'; $failed = $true }
        Write-NrLog ("KB{0}: {1}" -f $oobRow.Kb, $oobStatus)
    }
    if ($oobStatus -eq 'PendingRestart') { $restartNeeded = $true }
}

# ---- 2. .NET Framework (DotNetUpdate -FrameworkOnly) ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: .NET Framework update (CVE-2026-142748)' -f $stepDotnet, $stepTotal)
Write-Host '================================================================================'
$global:DotNetUpdateResultCode = $null

# Bug fix #3: Capture pending state immediately before .NET install
$dotnetPreRestartPending = Test-NrRestartPending

try {
    $text = Get-NrRepoScript 'DotNetUpdate/Update-DotNetRuntimes.ps1'
    $null = & ([scriptblock]::Create($text)) -FrameworkOnly -NoExit -CheckOnly:$CheckOnly
}
catch { Write-NrLog ("DotNetUpdate failed: {0}" -f $_.Exception.Message) 'ERROR'; $failed = $true }
$dotnetCode = $global:DotNetUpdateResultCode
if ($null -eq $dotnetCode) { $dotnetCode = 1 }
if ($dotnetCode -eq 1) { $failed = $true }

# Requirement c: Check if .NET actually installed something this run (bug fix #3)
# Capture state immediately after to avoid OOB false positives
if ($dotnetCode -eq 0 -and -not $CheckOnly) {
    $dotnetPostRestartPending = Test-NrRestartPending
    # If restart is now pending but wasn't before .NET ran, .NET installed something
    if ($dotnetPostRestartPending -and -not $dotnetPreRestartPending) {
        $dotnetKbInstalled = $true
        $thisRunInstalledWithReboot = $true
        Write-NrLog '.NET Framework update installed and requires restart.'
    }
    elseif ($dotnetPostRestartPending) {
        Write-NrLog '.NET Framework reports success; restart was already pending before .NET ran.'
    }
}
$dotnetText = switch ($dotnetCode) { 0 { 'installed' } 2 { 'missing, or no fix for this Windows version (see above)' } default { 'error (see above)' } }

# ---- ASP.NET keys (audit always with CheckOnly+IIS; rotation only after patches confirmed) ----
if ($AuditAspKeys -or $RotateAspKeys) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog 'ASP.NET machineKey / AutoGenKeys'
    Write-Host '================================================================================'
    if ($AuditAspKeys) {
        $audit = Invoke-NrAspKeyAudit
        $aspKeysSummary = $audit.Summary
    }
    if ($RotateAspKeys) {
        $patchGate = Test-NrPatchesReadyForAspKeyRotation -OobStatus $oobStatus -DotnetCode $dotnetCode -AspKeysOnlyMode:$false
        if (-not $patchGate.Ready) {
            Write-NrLog ("ASP.NET key rotation deferred: {0}" -f $patchGate.Reason) 'WARN'
            $aspKeysSummary = "rotation deferred ({0})" -f $patchGate.Reason
        }
        else {
            Write-NrLog ("ASP.NET key rotation: {0}" -f $patchGate.Reason)
            $rot = Invoke-NrAspKeyRotation -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds `
                -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint
            $aspKeysSummary = $rot.Summary
            if (@($rot.Results | Where-Object { $_.Action -match 'error' }).Count -gt 0) { $aspKeysFailed = $true }
        }
    }
}

# ---- 3. Restart ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: Restart decision' -f $stepRestart, $stepTotal)
Write-Host '================================================================================'
if (Test-NrRestartPending) { $restartNeeded = $true }

# Log interactive sessions but do NOT block reboot (fix issue #3)
try {
    $sessions = @(quser 2>$null | Select-Object -Skip 1)
    if ($sessions.Count -gt 0) {
        $users = @($sessions | ForEach-Object {
            $parts = $_ -split '\s+', 5
            if ($parts.Count -ge 2) { $parts[1] }
        }) | Where-Object { $_ }
        if ($users.Count -gt 0) {
            Write-NrLog ("Interactive sessions logged in: {0}" -f ($users -join ', ')) 'INFO'
        }
    }
} catch { }

# Build partial failure note for decision function
$partialFailureNote = ''
if ($failed) {
    $installedKbs = @()
    if ($oobKbInstalled) { $installedKbs += "KB$($oobRow.Kb)" }
    if ($dotnetKbInstalled) { $installedKbs += '.NET Framework' }
    if ($installedKbs.Count -gt 0) {
        $partialFailureNote = "one install failed; restarting to activate $($installedKbs -join ', ')"
    }
}

# Call the decision function (bug fix #1: clean if/elseif chain)
$rebootResult = Get-NrRebootDecision `
    -RestartNeeded $restartNeeded `
    -CheckOnlyMode $CheckOnly `
    -RebootRequested $Reboot `
    -InstallTimedOut $installTimedOut `
    -ThisRunInstalledWithReboot $thisRunInstalledWithReboot `
    -Failed $failed `
    -OobKbInstalled $oobKbInstalled `
    -DotnetKbInstalled $dotnetKbInstalled `
    -ExposureResult $exposure.Result `
    -IgnoreExchange:$IgnoreExchange `
    -IgnoreRds:$IgnoreRds `
    -IgnoreCluster:$IgnoreCluster `
    -IgnoreSharePoint:$IgnoreSharePoint `
    -RebootWindowMinutes $RebootWindowMinutes `
    -ServicingWaitMinutes $ServicingWaitMinutes `
    -PartialFailureNote $partialFailureNote

$rebootDecision = $rebootResult.Decision
$rebootReason = $rebootResult.Reason
$rebootDelaySeconds = $rebootResult.DelaySeconds
$rebootTimeLocal = $rebootResult.RebootTimeLocal
$doReboot = ($rebootDecision -eq 'Yes')

# Set reboot text based on decision
if ($restartNeeded) {
    $rebootText = 'NEEDED - the fixes are not active until the server restarts'
    if ($rebootDecision -eq 'No') {
        $rebootText = "NEEDED but BLOCKED - $rebootReason"
    }
}
else {
    $rebootText = 'not needed'
}

# Explicit decision logging (fix issue #6)
Write-NrLog ("REBOOT DECISION: {0} - {1}" -f $rebootDecision, $rebootReason)

if ($doReboot) {
    $msg = "NemesIIS repair: restarting to finish $OobFixCve and CVE-2026-142748 updates."
    & shutdown.exe /r /t $rebootDelaySeconds /d p:2:18 /c $msg
    if ($LASTEXITCODE -eq 0) {
        $tzName = (Get-TimeZone).StandardName
        $rebootText = "SCHEDULED in {0} seconds (ETA {1:yyyy-MM-dd HH:mm:ss} {2}) - shutdown /a cancels it" -f $rebootDelaySeconds, $rebootTimeLocal, $tzName
    }
    else {
        $rebootText = "NEEDED - shutdown.exe failed with exit code $LASTEXITCODE"
        $doReboot = $false
    }
}

# Crisp final summary
$finalCode = if ($failed -or $aspKeysFailed) { 1 }
elseif ($oobStatus -in 'Missing', 'NoFix' -or $dotnetCode -eq 2) { 2 }
elseif ($restartNeeded -and -not $doReboot) { 3 }
else { 0 }

Write-Host ''
Write-Host '================================================================================'
Write-Host 'SUMMARY'
Write-Host '================================================================================'
Write-Host ("{0} | {1} | Build {2}.{3}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr)

# Windows update status
$oobLine = switch ($oobStatus) {
    'Active' { 'Installed' }
    'PendingRestart' { 'Installed' }
    'Missing' { 'Failed' }
    'Failed' { 'Failed' }
    'NoFix' { "No fix for this Windows" }
}
Write-Host ("{0}: {1}" -f $OobFixCve, $oobLine)

# .NET update status
$dotnetLine = switch ($dotnetCode) {
    0 { 'Installed' }
    2 { 'No fix for this Windows' }
    default { 'Failed' }
}
Write-Host ("CVE-2026-142748: {0}" -f $dotnetLine)

# Restart line
if ($doReboot) {
    $tzAbbr = (Get-TimeZone).StandardName -replace '\s*(Standard|Daylight)\s*Time', ''
    Write-Host ("Restart: Yes at {0:h:mm tt} {1} (random within {2} min)" -f $rebootTimeLocal, $tzAbbr, $RebootWindowMinutes)
} elseif ($restartNeeded) {
    Write-Host ("Restart: No - {0}" -f $rebootReason)
} else {
    Write-Host "Restart: Not needed"
}

Write-Host ("ASP.NET Keys: {0}" -f $aspKeysSummary)

# Exit code
$statusText = switch ($finalCode) {
    0 { 'patched' }
    1 { 'error' }
    2 { 'not fully patched' }
    3 { 'patched, restart needed' }
}
Write-Host ("Exit code: {0} ({1})" -f $finalCode, $statusText)
if ($logPath) {
    Write-Host "Full log: $logPath"
}
Write-Host '================================================================================'
Write-Host ''

Close-NrLog
Complete-NemesIISRepair $finalCode
return
