#Requires -Version 5.1
<#
.SYNOPSIS
    Check / remediate a stuck ConnectSecure (CyberCNS) Windows agent, then optionally reinstall.

.DESCRIPTION
    Dry-run (default without -Remediate): report service/process/folder state only.

    -Remediate wipes then reinstalls. With -SkipIfRunning (fleet / scan-prep),
    skip when CyberCNSAgent is already Running. Without it, always wipe+reinstall.

.PARAMETER CheckOnly
    Report state only; make no changes.

.PARAMETER Remediate
    Local wipe (stop/kill/delete/folder remove), then download and reinstall.

.PARAMETER CompanyId
    Installer -c value (company id).

.PARAMETER EnvironmentId
    Installer -e value (environment id).

.PARAMETER InstallToken
    Installer -j value (install JWT / token). Never commit real tokens to git.

.PARAMETER SkipIfRunning
    If CyberCNSAgent is Running, report and exit 0 (no wipe/reinstall). Use for
    client-wide scan-prep: only touch hosts that do not look healthy.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands). Omit in Backstage.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Remediate,
    [string]$CompanyId,
    [string]$EnvironmentId,
    [string]$InstallToken,
    [switch]$SkipIfRunning,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$script:ExitCode = 0

function Write-Section([string]$Message) {
    Write-Output "=== $Message ==="
}

function Get-CyberCnsServices {
    $byCim = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.PathName -like '*cybercns*' -or $_.Name -like 'CyberCNS*' -or $_.Name -like 'ConnectSecure*' })
    $names = @('CyberCNSAgent', 'CyberCNSAgentMonitor', 'ConnectSecureAgentMonitor')
    $byName = foreach ($n in $names) {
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
    Write-Output $Text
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
    $names = @('CyberCNSAgent', 'CyberCNSAgentMonitor', 'ConnectSecureAgentMonitor')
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
    Write-Output ("reg delete /f {0}" -f $winPath)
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
        Write-Output ("ACL/owner {0}: {1}" -f $RegPath, $_.Exception.Message)
    }
    Remove-Item -LiteralPath $RegPath -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $RegPath) {
        $out2 = & reg.exe delete $winPath /f 2>&1 | Out-String
        Write-ToolOutput $out2.Trim()
    }
    if (Test-Path -LiteralPath $RegPath) {
        Write-Output ("ERROR: still present {0}" -f $RegPath)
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
    Write-Output ("WARNING: {0} still {1} after {2}s stop wait" -f $Name, $svc.Status, $TimeoutSeconds)
    return $false
}

function Remove-CyberCnsInstallFolders {
    $pf86 = ${env:ProgramFiles(x86)}
    if (-not $pf86) { $pf86 = 'C:\Program Files (x86)' }
    $folders = @(
        (Join-Path $pf86 'CyberCNSAgent'),
        (Join-Path $pf86 'CyberCNSAgentV2')
    )
    $pf = $env:ProgramFiles
    if ($pf -and (Test-Path -LiteralPath $pf)) {
        $extra = @(Get-ChildItem -LiteralPath $pf -Directory -Filter 'CyberCNSAgent*' -ErrorAction SilentlyContinue)
        foreach ($d in $extra) {
            if ($folders -notcontains $d.FullName) {
                $folders += $d.FullName
            }
        }
    }

    $deadline = (Get-Date).AddSeconds(10)
    foreach ($folder in $folders) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        Write-Output ("Removing folder {0}" -f $folder)
        while ((Test-Path -LiteralPath $folder) -and ((Get-Date) -lt $deadline)) {
            Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $folder) {
                Start-Sleep -Seconds 1
            }
        }
        if (Test-Path -LiteralPath $folder) {
            Write-Output ("ERROR: folder still present {0}" -f $folder)
        }
        else {
            Write-Output ("Folder removed: {0}" -f $folder)
        }
    }

    foreach ($folder in $folders) {
        if (Test-Path -LiteralPath $folder) { return $false }
    }
    return $true
}

# Local wipe only. Do NOT call cybercnsagent.exe --internalAssetArgument uninstallservice:
# that spawns uninstall.bat asynchronously (folder race under a fresh install) and can
# delete the portal agent record for a cloned image that still shares another host's agent_id.
function Invoke-CyberCnsUninstallBat {
    Write-Section 'Local CyberCNS wipe (no portal uninstallservice)'

    $stopNames = @('CyberCNSAgentMonitor', 'ConnectSecureAgentMonitor', 'CyberCNSAgent')
    foreach ($n in $stopNames) {
        Invoke-Sc @('stop', $n)
        $null = Wait-CyberCnsServiceStopped -Name $n -TimeoutSeconds 10
    }

    foreach ($im in @('cybercnsagent.exe', 'cybercnsagentmonitor.exe', 'osqueryi.exe', 'nmap.exe', 'cyberutilities.exe')) {
        $tk = & taskkill.exe /F /IM $im 2>&1 | Out-String
        Write-ToolOutput $tk.Trim()
    }

    foreach ($n in $stopNames) {
        Invoke-Sc @('delete', $n)
    }

    # Ghost service: "Failed to Read Description" when exe is gone but SCM/registry remains.
    Remove-CyberCnsGhostServices

    $gone = Remove-CyberCnsInstallFolders
    if (-not $gone) {
        Write-Output 'ERROR: one or more CyberCNS install folders remain after wipe'
    }
    return $gone
}

function Ensure-CyberCnsServiceRunning([string]$Name, [int]$TimeoutSeconds = 15) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Output ("{0} not installed; skipping" -f $Name)
        return
    }

    Invoke-Sc @('config', $Name, 'start=', 'auto')

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $startedOnce = $false
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-Output ("{0} disappeared during wait" -f $Name)
            return
        }
        if ($svc.Status -eq 'Running') {
            Write-Output ("{0} is Running" -f $Name)
            return
        }
        if ($svc.Status -eq 'Stopped' -and -not $startedOnce) {
            Write-Output ("Start-Service {0}" -f $Name)
            try {
                Start-Service -Name $Name -ErrorAction Stop
            }
            catch {
                Write-Output ("Start-Service {0}: {1}" -f $Name, $_.Exception.Message)
            }
            $startedOnce = $true
        }
        Start-Sleep -Seconds 1
    }

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Output ("WARNING: {0} status after {1}s: {2}" -f $Name, $TimeoutSeconds, $svc.Status)
    }
}

function Remove-CyberCnsGhostServices {
    Write-Section 'Removing leftover CyberCNS service records (ghost / Failed to Read Description)'
    $names = @('CyberCNSAgent', 'CyberCNSAgentMonitor', 'ConnectSecureAgentMonitor')

    # 1072 "marked for deletion" completes when the last SC_HANDLE is closed.
    # services.msc / Event Viewer (mmc.exe) is the usual holder - not a reboot.
    Write-Output 'Closing MMC (services.msc / Event Viewer) so SCM can finish the delete'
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

$installFolder = ${env:ProgramFiles(x86)}
if (-not $installFolder) { $installFolder = $env:ProgramFiles }
$installFolder = Join-Path $installFolder 'CyberCNSAgent'
$installerPath = 'C:\cybercnsagent.exe'

Write-Section 'Checking current CyberCNS service state'
$existingSvc = @(Get-CyberCnsServices)
$existingSvc | Format-Table Name, State, StartMode, PathName -AutoSize | Out-String | Write-Output

if ($SkipIfRunning -and (Test-CyberCnsLooksRunning)) {
    Write-Section 'CyberCNSAgent is Running. -SkipIfRunning: no wipe/reinstall.'
    if ($Exit) { exit 0 }
    return
}

if ($CheckOnly -or -not $Remediate) {
    Write-Section 'Services not both healthy (CheckOnly / dry-run - no changes)'
    $procs = @(Get-CyberCnsProcesses)
    if ($procs.Count -gt 0) {
        Write-Output 'Processes:'
        $procs | Format-Table Id, ProcessName, Path -AutoSize | Out-String | Write-Output
    }
    Write-Output ("Install folder present: {0}" -f (Test-Path -LiteralPath $installFolder))
    Write-Output 'Re-run with -Remediate -CompanyId ... -EnvironmentId ... -InstallToken ... to repair/reinstall.'
    $script:ExitCode = 1
    if ($Exit) { exit $script:ExitCode }
    return
}

if ([string]::IsNullOrWhiteSpace($CompanyId) -or
    [string]::IsNullOrWhiteSpace($EnvironmentId) -or
    [string]::IsNullOrWhiteSpace($InstallToken)) {
    Write-Output 'ERROR: -Remediate requires -CompanyId, -EnvironmentId, and -InstallToken.'
    $script:ExitCode = 2
    if ($Exit) { exit $script:ExitCode }
    return
}

Write-Section 'Remediate: wipe everything, then reinstall'
Set-Location C:\

$foldersGone = Invoke-CyberCnsUninstallBat
if (-not $foldersGone) {
    Write-Section 'Install folders still present after wipe. Not installing.'
    $script:ExitCode = 3
    if ($Exit) { exit $script:ExitCode }
    return
}

$proc = @(Get-CyberCnsProcesses)
if ($proc.Count -gt 0) {
    Write-Section 'CyberCNS process still running after wipe. Kill failed; not installing.'
    $proc | Format-Table Id, ProcessName, Path -AutoSize | Out-String | Write-Output
    $script:ExitCode = 3
    if ($Exit) { exit $script:ExitCode }
    return
}

if (Test-CyberCnsServiceRegistry) {
    Write-Section 'Service registry keys still present after reg delete /f. Not installing.'
    $script:ExitCode = 3
    if ($Exit) { exit $script:ExitCode }
    return
}

$svc = @(Get-CyberCnsServices)
if ($svc.Count -gt 0) {
    Write-Output 'SCM may still list a 1072 ghost after registry delete. Proceeding to reinstall.'
    $svc | Format-Table Name, State, PathName -AutoSize | Out-String | Write-Output
}

Write-Section 'Downloading fresh agent installer'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    $source = Invoke-RestMethod -Method Get -Uri 'https://configuration.myconnectsecure.com/api/v4/configuration/agentlink?ostype=windows'
    Invoke-WebRequest -Uri $source -OutFile $installerPath -UseBasicParsing
} catch {
    Write-Output ("ERROR: download failed: {0}" -f $_.Exception.Message)
    $script:ExitCode = 4
    if ($Exit) { exit $script:ExitCode }
    return
}

Write-Section 'Installing agent'
& $installerPath -c $CompanyId -e $EnvironmentId -j $InstallToken -i
$installExit = $LASTEXITCODE

Write-Section 'Ensuring CyberCNS services are Running'
# Do not blind sc stop/start right after -i: CyberCNSAgent needs ~3s to honor stop,
# so sc start often fails with 1056 and the service ends Stopped.
Ensure-CyberCnsServiceRunning -Name 'CyberCNSAgent' -TimeoutSeconds 15
Ensure-CyberCnsServiceRunning -Name 'CyberCNSAgentMonitor' -TimeoutSeconds 15

Write-Section 'Done. Verifying service state'
Get-CyberCnsServices | Format-Table Name, State, StartMode, PathName -AutoSize | Out-String | Write-Output

if ($installExit -and $installExit -ne 0) {
    $script:ExitCode = $installExit
} else {
    $script:ExitCode = 0
}

if ($Exit) { exit $script:ExitCode }
