#Requires -Version 3.0
<#
.SYNOPSIS
    Silent-install ConnectSecure (CyberCNS) Windows agent.

.DESCRIPTION
    Downloads the current Windows agent from the ConnectSecure agentlink API and
    installs with -c / -e / -j / -i.

    Legacy CyberCNSAgentV2 (CyberCNS / ConnectSecure v2) is automatically wiped
    and replaced with v4 CyberCNSAgent. The same local wipe also covers
    CyberCNSAgentV2Monitor, CyberCNS_DissolvableAgent, leftover v4 services,
    ARP/MSI entries, and install folders. It does not call the portal
    uninstallservice path (async uninstall.bat race).

    Only v4 CyberCNSAgent being Running counts as already installed:
    -SkipIfRunning skips that host; without it, Normal Install bails out and
    asks for ConnectSecure agent repair. Running legacy v2 or monitor-only
    services do not block install.

    Never hardcode real company/env/token values. Pass them at run time.

.PARAMETER CompanyId
    Installer -c value (company id).

.PARAMETER EnvironmentId
    Installer -e value (environment id).

.PARAMETER InstallToken
    Installer -j value (install JWT / token). Never commit real tokens to git.

.PARAMETER SkipIfRunning
    If CyberCNSAgent is Running, report and exit 0 (no install). Use for
    client-wide scan-prep: only install on hosts that do not look healthy.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands). Omit in Backstage.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CompanyId,

    [Parameter(Mandatory = $true)]
    [string]$EnvironmentId,

    [Parameter(Mandatory = $true)]
    [string]$InstallToken,

    [switch]$SkipIfRunning,

    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'ConnectSecureInstall'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'OK'; 1 = 'ERROR'; 2 = 'ERROR'; 3 = 'ERROR'; 4 = 'ERROR' }

function Get-ScDataRoot {
    $root = $env:ProgramData
    if (-not $root) { $root = $env:TEMP }
    if (-not $root) {
        try { $root = [IO.Path]::GetTempPath() } catch { $root = '.' }
    }
    return $root
}

function Initialize-ScToolLog {
    if ($script:ScLogPath) { return }
    $root = Get-ScDataRoot
    $script:ScLogDir = Join-Path $root ($script:ScToolName + '\Logs')
    try {
        if (-not (Test-Path -LiteralPath $script:ScLogDir)) {
            New-Item -ItemType Directory -Path $script:ScLogDir -Force | Out-Null
        }
    }
    catch { }
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $hostName = $env:COMPUTERNAME
    if (-not $hostName) { $hostName = 'host' }
    $script:ScLogPath = Join-Path $script:ScLogDir ($script:ScToolName + '_' + $stamp + '_' + $hostName + '.log')
    try {
        $old = @(Get-ChildItem -LiteralPath $script:ScLogDir -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer -and $_.Name -like ($script:ScToolName + '_*.log') } |
            Sort-Object LastWriteTime -Descending)
        if ($old.Count -gt $script:ScLogKeep) {
            $old | Select-Object -Skip $script:ScLogKeep | ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
            }
        }
    }
    catch { }
}

function Write-ScToolLog {
    param([string]$Message)
    if (-not $script:ScLogPath) { Initialize-ScToolLog }
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    try { Add-Content -LiteralPath $script:ScLogPath -Value $line -Encoding ASCII -ErrorAction SilentlyContinue } catch { }
}

function Limit-ScStdoutLine {
    param([string]$Message)
    $line = ''
    if ($null -ne $Message) { $line = [string]$Message }
    $line = $line -replace '[\r\n]+', ' '
    if ($line.Length -gt $script:ScMaxStdoutLine) {
        $keep = $script:ScMaxStdoutLine - 3
        if ($keep -lt 8) { $keep = 8 }
        $line = $line.Substring(0, $keep) + '...'
    }
    return $line
}

function Write-ScHost {
    param(
        [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
        $Object,
        [switch]$NoNewline,
        $ForegroundColor,
        $BackgroundColor,
        $Separator
    )
    $msg = ''
    if ($null -eq $Object) { $msg = '' }
    elseif ($Object -is [System.Array]) {
        $msg = (@($Object) | ForEach-Object { [string]$_ }) -join ' '
    }
    else { $msg = [string]$Object }
    Write-ScToolLog $msg
    $line = Limit-ScStdoutLine $msg
    $need = $line.Length + 2
    if (($script:ScConsoleUsed + $need) -gt $script:ScConsoleBudget) { return }
    if ($NoNewline) { Write-Host $line -NoNewline }
    else { Write-Host $line }
    try { [Console]::Out.Flush() } catch { }
    $script:ScConsoleUsed += $need
}

function Write-ScResult {
    param([int]$Code)
    if ($script:ScResultPrinted) { return }
    if (-not $script:ScLogPath) { Initialize-ScToolLog }
    $headline = 'ERROR'
    if ($script:ScHeadlines.ContainsKey($Code)) { $headline = [string]$script:ScHeadlines[$Code] }
    elseif ($Code -eq 0) { $headline = 'OK' }
    if ($script:ScLogPath) {
        $logLine = Limit-ScStdoutLine ('Log: ' + $script:ScLogPath)
        Write-Host $logLine
    }
    $result = 'RESULT: {0} exit={1}' -f $headline, $Code
    Write-ScToolLog $result
    Write-Host $result
    $script:ScResultPrinted = $true
}

trap {
    try { Write-ScHost ("ERROR: {0}" -f $_.Exception.Message) } catch { }
    if (-not $script:ScResultPrinted) {
        if ($script:ScLogPath) {
            try { Write-Host (Limit-ScStdoutLine ('Log: ' + $script:ScLogPath)) } catch { }
        }
        Write-Host 'RESULT: ERROR exit=1'
        $script:ScResultPrinted = $true
    }
    $shouldExit = $false
    try { if ($Exit) { $shouldExit = $true } } catch { }
    if ($shouldExit) { exit 1 }
    break
}



Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$script:ExitCode = 0

# Known v2 + v4 + monitor names, plus leftover dissolvable agent.
# Discovery also picks up any CyberCNS* / ConnectSecure* service.
$script:KnownServiceNames = @(
    'CyberCNSAgentV2Monitor',
    'CyberCNSAgentV2',
    'CyberCNSAgentMonitor',
    'ConnectSecureAgentMonitor',
    'CyberCNSAgent',
    'CyberCNS_DissolvableAgent'
)

function Write-Section([string]$Message) {
    Write-ScHost "=== $Message ==="
}

function Write-CyberCnsServicePreview {
    param($Services)
    foreach ($svcRow in @($Services)) {
        if (-not $svcRow) { continue }
        Write-ScToolLog ("svc {0} state={1} start={2} path={3}" -f $svcRow.Name, $svcRow.State, $svcRow.StartMode, $svcRow.PathName)
        Write-ScHost ("svc {0} {1} {2}" -f $svcRow.Name, $svcRow.State, $svcRow.StartMode)
    }
}

function Write-CyberCnsProcessPreview {
    param($Processes)
    foreach ($procRow in @($Processes)) {
        if (-not $procRow) { continue }
        Write-ScToolLog ("proc {0} {1} {2}" -f $procRow.Id, $procRow.ProcessName, $procRow.Path)
        Write-ScHost ("proc {0} {1}" -f $procRow.Id, $procRow.ProcessName)
    }
}

function Get-CyberCnsServiceNames {
    $names = @($script:KnownServiceNames)
    $cim = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -like 'CyberCNS*' -or
            $_.Name -like 'ConnectSecure*' -or
            $_.PathName -like '*cybercns*'
        })
    foreach ($s in $cim) {
        if ($names -notcontains $s.Name) {
            $names += $s.Name
        }
    }
    return @($names | Sort-Object -Unique)
}

function Get-CyberCnsServices {
    $byCim = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object {
            $_.PathName -like '*cybercns*' -or
            $_.Name -like 'CyberCNS*' -or
            $_.Name -like 'ConnectSecure*'
        })
    $byName = foreach ($n in $script:KnownServiceNames) {
        Get-Service -Name $n -ErrorAction SilentlyContinue
    }
    @($byCim + $byName) | Sort-Object Name -Unique
}

function Test-CyberCnsLooksRunning {
    $agent = Get-Service -Name 'CyberCNSAgent' -ErrorAction SilentlyContinue
    return [bool]($agent -and $agent.Status -eq 'Running')
}

function Get-CyberCnsProcesses {
    Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessName -like '*cybercns*' }
}

function Write-ToolOutput([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    $skip = '(does not exist as an installed service|OpenService FAILED 1060|ControlService FAILED 106[12]|DeleteService FAILED 1060|has not been started|unable to find the specified registry key|The process .* not found|not found\.)'
    if ($Text -match $skip) { return }
    Write-ScHost $Text
}

function Invoke-Sc([string[]]$ScArgs) {
    $out = & sc.exe @ScArgs 2>&1 | Out-String
    Write-ToolOutput $out.Trim()
}

function Enable-RegDeletePrivilege {
    if (-not ('CyberCnsTokPriv' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class CyberCnsTokPriv {
  [DllImport("advapi32.dll", ExactSpelling=true, SetLastError=true)]
  static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid ntmp, int len, IntPtr prev, IntPtr relen);
  [DllImport("kernel32.dll", ExactSpelling=true)]
  static extern IntPtr GetCurrentProcess();
  [DllImport("advapi32.dll", ExactSpelling=true, SetLastError=true)]
  static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);
  [StructLayout(LayoutKind.Sequential, Pack=1)]
  struct TokPriv1Luid { public int Count; public long Luid; public int Attr; }
  public static bool Enable(string privilege) {
    IntPtr htok = IntPtr.Zero;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, ref htok)) return false;
    TokPriv1Luid tp = new TokPriv1Luid();
    tp.Count = 1; tp.Attr = 2;
    if (!LookupPrivilegeValue(null, privilege, ref tp.Luid)) return false;
    return AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
  }
}
'@
    }
    [void][CyberCnsTokPriv]::Enable('SeTakeOwnershipPrivilege')
    [void][CyberCnsTokPriv]::Enable('SeRestorePrivilege')
    [void][CyberCnsTokPriv]::Enable('SeBackupPrivilege')
}

function Test-CyberCnsServiceRegistry {
    $names = Get-CyberCnsServiceNames
    foreach ($n in $names) {
        foreach ($set in @('CurrentControlSet', 'ControlSet001', 'ControlSet002')) {
            $reg = "HKLM:\SYSTEM\$set\Services\$n"
            if (Test-Path -LiteralPath $reg) { return $true }
        }
    }
    return $false
}

function Remove-RegistryKeyForced([string]$RegPath) {
    if (-not (Test-Path -LiteralPath $RegPath)) { return }
    $winPath = ($RegPath -replace '^HKLM:\\', 'HKLM\')
    Write-ScHost ("reg delete /f {0}" -f $winPath)
    $out = & reg.exe delete $winPath /f 2>&1 | Out-String
    Write-ToolOutput $out.Trim()
    if (-not (Test-Path -LiteralPath $RegPath)) { return }

    Enable-RegDeletePrivilege
    try {
        $acl = Get-Acl -LiteralPath $RegPath
        $admins = New-Object System.Security.Principal.NTAccount('BUILTIN\Administrators')
        $acl.SetOwner($admins)
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule($admins, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $RegPath -AclObject $acl
    }
    catch {
        Write-ScHost ("ACL/owner {0}: {1}" -f $RegPath, $_.Exception.Message)
    }
    Remove-Item -LiteralPath $RegPath -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $RegPath) {
        $out2 = & reg.exe delete $winPath /f 2>&1 | Out-String
        Write-ToolOutput $out2.Trim()
    }
    if (Test-Path -LiteralPath $RegPath) {
        Write-ScHost ("ERROR: still present {0}" -f $RegPath)
    }
}

function Wait-CyberCnsServiceStopped([string]$Name, [int]$TimeoutSeconds = 10) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if (-not $svc) { return $true }
        if ($svc.Status -eq 'Stopped') { return $true }
        Start-Sleep -Seconds 1
    }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return $true }
    if ($svc.Status -eq 'Stopped') { return $true }
    Write-ScHost ("WARNING: {0} still {1} after {2}s stop wait" -f $Name, $svc.Status, $TimeoutSeconds)
    return $false
}

function Disable-CyberCnsServiceRespawn([string]$Name) {
    # Clear auto-start and SCM failure recovery so cybercnsagentv2.exe cannot be respawned
    # while we stop/kill/delete the service (production Run #19 failure mode).
    Invoke-Sc @('config', $Name, 'start=', 'disabled')
    Invoke-Sc @('failure', $Name, 'reset=', '0', 'actions=', '')
}

function Stop-CyberCnsProcessesForce([int]$TimeoutSeconds = 15) {
    $images = @(
        'cybercnsagentv2.exe',
        'cybercnsagentv2monitor.exe',
        'cybercnsagent.exe',
        'cybercnsagentmonitor.exe',
        'CyberCNS_DissolvableAgent.exe',
        'osqueryi.exe',
        'nmap.exe',
        'cyberutilities.exe'
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $procs = @(Get-CyberCnsProcesses)
        if ($procs.Count -eq 0) { return $true }

        foreach ($p in $procs) {
            Write-ScHost ("Stop-Process -Force Id={0} Name={1}" -f $p.Id, $p.ProcessName)
            try {
                Stop-Process -Id $p.Id -Force -ErrorAction Stop
            }
            catch {
                Write-ScHost ("Stop-Process {0}: {1}" -f $p.Id, $_.Exception.Message)
            }
            $tkPid = & taskkill.exe /F /T /PID $p.Id 2>&1 | Out-String
            Write-ToolOutput $tkPid.Trim()
        }

        foreach ($im in $images) {
            $tk = & taskkill.exe /F /T /IM $im 2>&1 | Out-String
            Write-ToolOutput $tk.Trim()
        }

        Start-Sleep -Seconds 1
        if (@(Get-CyberCnsProcesses).Count -eq 0) { return $true }
    }
    return (@(Get-CyberCnsProcesses).Count -eq 0)
}

function Get-CyberCnsLegacyArpEntries {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue | Where-Object {
        $dn = [string]$_.DisplayName
        $il = [string]$_.InstallLocation
        $us = [string]$_.UninstallString
        ($dn -match '(?i)CyberCNS.*V2') -or
        ($dn -match '(?i)CyberCNS Agent') -or
        ($il -match '(?i)CyberCNSAgentV2') -or
        ($us -match '(?i)CyberCNSAgentV2')
    }
}

function Invoke-CyberCnsMsiUninstall([string]$ProductCode, [int]$TimeoutSeconds = 60) {
    if ($ProductCode -notmatch '^\{[0-9A-Fa-f\-]{36}\}$') { return }
    Write-ScHost ("msiexec /x {0} /qn /norestart (timeout={1}s)" -f $ProductCode, $TimeoutSeconds)
    $msi = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $p = Start-Process -FilePath $msi -ArgumentList @('/x', $ProductCode, '/qn', '/norestart') -PassThru -NoNewWindow
    if (-not $p) {
        Write-ScHost 'WARNING: msiexec Start-Process returned nothing'
        return
    }
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { }
        Write-ScHost ("WARNING: msiexec timed out after {0}s for {1}" -f $TimeoutSeconds, $ProductCode)
        return
    }
    Write-ScHost ("msiexec exit={0}" -f $p.ExitCode)
}

function Remove-CyberCnsLegacyArp {
    Write-Section 'Legacy CyberCNS ARP / MSI uninstall'
    $entries = @(Get-CyberCnsLegacyArpEntries)
    if ($entries.Count -eq 0) {
        Write-ScHost 'No CyberCNS ARP entries found'
        return
    }
    foreach ($e in $entries) {
        $dn = [string]$e.DisplayName
        Write-ScHost ("ARP entry: {0}" -f $dn)
        $guid = $null
        if ([string]$e.PSChildName -match '^\{[0-9A-Fa-f\-]{36}\}$') {
            $guid = [string]$e.PSChildName
        }
        elseif ([string]$e.UninstallString -match '\{[0-9A-Fa-f\-]{36}\}') {
            $guid = $Matches[0]
        }
        if ($guid) {
            Invoke-CyberCnsMsiUninstall -ProductCode $guid -TimeoutSeconds 60
        }
        else {
            Write-ScHost ("No MSI ProductCode for {0}; will remove orphan key after folder wipe if needed" -f $dn)
        }
    }
}

function Remove-CyberCnsOrphanArp {
    Write-Section 'Removing orphaned CyberCNS v2 ARP keys'
    $entries = @(Get-CyberCnsLegacyArpEntries)
    foreach ($e in $entries) {
        $il = [string]$e.InstallLocation
        $us = [string]$e.UninstallString
        $pointsAtV2 = ($il -match '(?i)CyberCNSAgentV2') -or ($us -match '(?i)CyberCNSAgentV2')
        if (-not $pointsAtV2) { continue }

        $stillInstalled = $false
        if ($il) {
            $clean = $il.Trim().TrimEnd('\')
            if ($clean -and (Test-Path -LiteralPath $clean)) { $stillInstalled = $true }
        }
        if ($stillInstalled) { continue }

        $psPath = [string]$e.PSPath
        if ($psPath -match 'HKEY_LOCAL_MACHINE\\(.+)$') {
            $reg = "HKLM:\$($Matches[1])"
            Write-ScHost ("Orphan ARP -> remove {0}" -f $reg)
            Remove-RegistryKeyForced $reg
        }
        else {
            try {
                Remove-Item -LiteralPath $psPath -Recurse -Force -ErrorAction Stop
                Write-ScHost ("Orphan ARP removed via PSPath: {0}" -f $e.PSChildName)
            }
            catch {
                Write-ScHost ("Orphan ARP remove failed {0}: {1}" -f $e.PSChildName, $_.Exception.Message)
            }
        }
    }
}

function Get-CyberCnsInstallFolders {
    $pf86 = ${env:ProgramFiles(x86)}
    if (-not $pf86) { $pf86 = 'C:\Program Files (x86)' }
    $pf = $env:ProgramFiles
    if (-not $pf) { $pf = 'C:\Program Files' }
    $pd = $env:ProgramData
    if (-not $pd) { $pd = 'C:\ProgramData' }

    $folders = @(
        (Join-Path $pf86 'CyberCNSAgent'),
        (Join-Path $pf86 'CyberCNSAgentV2'),
        (Join-Path $pf 'CyberCNSAgent'),
        (Join-Path $pf 'CyberCNSAgentV2'),
        (Join-Path $pd 'CyberCNSAgent'),
        (Join-Path $pd 'CyberCNSAgentV2')
    )

    foreach ($root in @($pf86, $pf, $pd)) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $extra = @(Get-ChildItem -LiteralPath $root -Directory -Filter 'CyberCNSAgent*' -ErrorAction SilentlyContinue)
        foreach ($d in $extra) {
            if ($folders -notcontains $d.FullName) {
                $folders += $d.FullName
            }
        }
    }
    return $folders
}

function Test-CyberCnsInstallFoldersPresent {
    foreach ($folder in @(Get-CyberCnsInstallFolders)) {
        if (Test-Path -LiteralPath $folder) { return $true }
    }
    return $false
}

function Remove-CyberCnsInstallFolders {
    $folders = @(Get-CyberCnsInstallFolders)
    $deadline = (Get-Date).AddSeconds(15)
    foreach ($folder in $folders) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        Write-ScHost ("Removing folder {0}" -f $folder)
        while ((Test-Path -LiteralPath $folder) -and ((Get-Date) -lt $deadline)) {
            Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $folder) {
                Start-Sleep -Seconds 1
            }
        }
        if (Test-Path -LiteralPath $folder) {
            Write-ScHost ("ERROR: folder still present {0}" -f $folder)
        }
        else {
            Write-ScHost ("Folder removed: {0}" -f $folder)
        }
    }

    foreach ($folder in $folders) {
        if (Test-Path -LiteralPath $folder) { return $false }
    }
    return $true
}

function Remove-CyberCnsGhostServices {
    Write-Section 'Removing leftover CyberCNS service records (ghost / Failed to Read Description)'
    $names = Get-CyberCnsServiceNames

    # 1072 "marked for deletion" completes when the last SC_HANDLE is closed.
    # services.msc / Event Viewer (mmc.exe) is the usual holder - not a reboot.
    Write-ScHost 'Closing MMC (services.msc / Event Viewer) so SCM can finish the delete'
    $tk = & taskkill.exe /F /IM mmc.exe 2>&1 | Out-String
    Write-ToolOutput $tk.Trim()
    Start-Sleep -Seconds 2

    foreach ($n in $names) {
        Invoke-Sc @('stop', $n)
        Invoke-Sc @('delete', $n)
        $cim = Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
        if ($cim) {
            try { $cim | Invoke-CimMethod -MethodName Delete -ErrorAction Stop | Out-Null } catch { }
        }
        foreach ($set in @('CurrentControlSet', 'ControlSet001', 'ControlSet002')) {
            Remove-RegistryKeyForced "HKLM:\SYSTEM\$set\Services\$n"
        }
    }
    Start-Sleep -Seconds 2
}

# Local wipe only. Do NOT call cybercnsagent.exe --internalAssetArgument uninstallservice:
# that spawns uninstall.bat asynchronously (folder race under a fresh install) and can
# delete the portal agent record for a cloned image that still shares another host's agent_id.
function Invoke-CyberCnsUninstallBat {
    Write-Section 'Local CyberCNS wipe (no portal uninstallservice)'

    $stopNames = Get-CyberCnsServiceNames
    Write-ScHost ("Services targeted: {0}" -f ($stopNames -join ', '))

    # 1) Disable auto-start and clear SCM failure recovery before stop/kill.
    foreach ($n in $stopNames) {
        $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        Disable-CyberCnsServiceRespawn -Name $n
    }

    # 2) Stop services, then force-kill matching processes with retries.
    foreach ($n in $stopNames) {
        $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        try {
            Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
        }
        catch { }
        Invoke-Sc @('stop', $n)
        $null = Wait-CyberCnsServiceStopped -Name $n -TimeoutSeconds 10
    }

    $killed = Stop-CyberCnsProcessesForce -TimeoutSeconds 15
    if (-not $killed) {
        Write-ScHost 'WARNING: cybercns* process still present after kill retries'
    }

    # 3) Delete services from SCM.
    foreach ($n in $stopNames) {
        Invoke-Sc @('delete', $n)
    }

    # MSI / ARP uninstall for legacy v2 (synchronous msiexec only; no uninstallservice).
    Remove-CyberCnsLegacyArp

    # Ghost service: "Failed to Read Description" when exe is gone but SCM/registry remains.
    Remove-CyberCnsGhostServices

    $gone = Remove-CyberCnsInstallFolders
    if (-not $gone) {
        Write-ScHost 'ERROR: one or more CyberCNS install folders remain after wipe'
    }

    # Orphaned ARP keys that still point at deleted CyberCNSAgentV2 paths.
    Remove-CyberCnsOrphanArp

    return $gone
}

function Test-CyberCnsNeedsWipe {
    $existing = @(Get-CyberCnsServices)
    if ($existing.Count -gt 0) { return $true }
    if (Test-CyberCnsInstallFoldersPresent) { return $true }
    $arp = @(Get-CyberCnsLegacyArpEntries)
    if ($arp.Count -gt 0) { return $true }
    $proc = @(Get-CyberCnsProcesses)
    if ($proc.Count -gt 0) { return $true }
    return $false
}

function Ensure-CyberCnsServiceRunning([string]$Name, [int]$TimeoutSeconds = 15) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-ScHost ("{0} not installed; skipping" -f $Name)
        return
    }

    Invoke-Sc @('config', $Name, 'start=', 'auto')

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $startedOnce = $false
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-ScHost ("{0} disappeared during wait" -f $Name)
            return
        }
        if ($svc.Status -eq 'Running') {
            Write-ScHost ("{0} is Running" -f $Name)
            return
        }
        if ($svc.Status -eq 'Stopped' -and -not $startedOnce) {
            Write-ScHost ("Start-Service {0}" -f $Name)
            try {
                Start-Service -Name $Name -ErrorAction Stop
            }
            catch {
                Write-ScHost ("Start-Service {0}: {1}" -f $Name, $_.Exception.Message)
            }
            $startedOnce = $true
        }
        Start-Sleep -Seconds 1
    }

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        Write-ScHost ("WARNING: {0} status after {1}s: {2}" -f $Name, $TimeoutSeconds, $svc.Status)
    }
}

if ([string]::IsNullOrWhiteSpace($CompanyId) -or
    [string]::IsNullOrWhiteSpace($EnvironmentId) -or
    [string]::IsNullOrWhiteSpace($InstallToken)) {
    Write-ScHost 'ERROR: -CompanyId, -EnvironmentId, and -InstallToken are required.'
    $script:ExitCode = 2
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

$existing = @(Get-CyberCnsServices)
if ($SkipIfRunning -and (Test-CyberCnsLooksRunning)) {
    Write-Section 'CyberCNSAgent is Running. -SkipIfRunning: no install.'
    Write-CyberCnsServicePreview -Services $existing
    $script:ExitCode = 0
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

if (Test-CyberCnsLooksRunning) {
    Write-ScHost 'CyberCNSAgent (v4) is already Running. Use ConnectSecure agent repair to wipe + reinstall, or -SkipIfRunning for fleet skip.'
    Write-CyberCnsServicePreview -Services $existing
    $script:ExitCode = 0
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

if (Test-CyberCnsNeedsWipe) {
    Write-Section 'Leftover CyberCNS / ConnectSecure install found. Running local wipe first'
    Write-CyberCnsServicePreview -Services $existing
    $foldersGone = Invoke-CyberCnsUninstallBat
    if (-not $foldersGone) {
        Write-ScHost 'ERROR: CyberCNS install folders still present after wipe. Reboot, then run ConnectSecure agent repair.'
        $script:ExitCode = 3
        Write-ScResult -Code $script:ExitCode
        if ($Exit) { exit $script:ExitCode }
        return
    }

    $proc = @(Get-CyberCnsProcesses)
    if ($proc.Count -gt 0) {
        Write-ScHost 'ERROR: CyberCNS process still running after wipe. Kill failed; not installing.'
        Write-CyberCnsProcessPreview -Processes $proc
        $script:ExitCode = 3
        Write-ScResult -Code $script:ExitCode
        if ($Exit) { exit $script:ExitCode }
        return
    }

    if (Test-CyberCnsServiceRegistry) {
        Write-ScHost 'ERROR: Service registry keys still present after wipe. Reboot, then run ConnectSecure agent repair.'
        $script:ExitCode = 3
        Write-ScResult -Code $script:ExitCode
        if ($Exit) { exit $script:ExitCode }
        return
    }

    $left = @(Get-CyberCnsServices)
    if ($left.Count -gt 0) {
        Write-ScHost 'SCM may still list a 1072 ghost after registry delete. Proceeding to install.'
        Write-CyberCnsServicePreview -Services $left
    }
}

$installerPath = 'C:\cybercnsagent.exe'

Write-Section 'Downloading Windows agent from ConnectSecure agentlink'
$ProgressPreference = 'SilentlyContinue'
# TLS 1.2 as numeric 3072: the named Tls12 enum is missing on .NET 4.0
# (PS 3.0 on Windows 7 / Server 2008 R2 / 2012 without .NET 4.5).
try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType](3072)
    )
}
catch {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType](3072) } catch { }
}
try {
    $source = Invoke-RestMethod -Method Get -Uri 'https://configuration.myconnectsecure.com/api/v4/configuration/agentlink?ostype=windows'
    Invoke-WebRequest -Uri $source -OutFile $installerPath -UseBasicParsing
}
catch {
    Write-ScHost ("ERROR: download failed: {0}" -f $_.Exception.Message)
    $script:ExitCode = 4
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

Write-Section 'Installing agent (-c / -e / -j / -i)'
& $installerPath -c $CompanyId -e $EnvironmentId -j $InstallToken -i
$installExit = $LASTEXITCODE

Write-Section 'Ensuring CyberCNS services are Running'
# Do not blind sc stop/start right after -i: CyberCNSAgent needs ~3s to honor stop,
# so sc start often fails with 1056 and the service ends Stopped.
Ensure-CyberCnsServiceRunning -Name 'CyberCNSAgent' -TimeoutSeconds 15
Ensure-CyberCnsServiceRunning -Name 'CyberCNSAgentMonitor' -TimeoutSeconds 15

Write-Section 'Done. Checking CyberCNS services'
Write-CyberCnsServicePreview -Services @(Get-CyberCnsServices)

if ($installExit -and $installExit -ne 0) {
    $script:ExitCode = $installExit
}
else {
    $script:ExitCode = 0
}

Write-ScResult -Code $script:ExitCode
if ($Exit) { exit $script:ExitCode }
