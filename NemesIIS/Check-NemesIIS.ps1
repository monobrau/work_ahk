#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Read-only check of a Windows IIS server for NemesIIS indicators of compromise.

.DESCRIPTION
    Runs a set of checks and gives each one a status:
      CLEAN       Nothing found, and every data source the check needs was available.
      REVIEW      Something was found that a person should look at. (Not proof of compromise.)
      INCOMPLETE  Nothing found, but a data source was missing (log turned off, log rolled
                  over before the cutoff, Defender not installed...), so the check cannot
                  vouch for the server.

    The script changes nothing on the server. It writes a CSV of every result to
    -ReportFolder and exits with code 0 (all clean), 1 (something to review) or
    2 (nothing found, but incomplete), so it can be run from an RMM tool.

.PARAMETER Since
    Start of the period to examine. Default: 8 December 2026, 00:00 local time.

.PARAMETER DeploymentWindow
    Known deployment windows written as 'start/end' in yyyy-MM-dd HH:mm form, for example
    '2026-12-09 22:00/2026-12-09 23:30'. If w3wp.exe starts csc.exe or vbc.exe inside one
    of these windows, it is listed as info rather than as a finding.

.PARAMETER AllowedDefenderExclusions
    Defender exclusions that you added on purpose (paths, processes, extensions or IPs,
    written exactly as Get-MpPreference shows them). Any other exclusion is flagged.

.PARAMETER MinUriLength
    Shortest request path (with or without its query string) to flag when the request
    has no User-Agent. Default 240.

.PARAMETER MaxUriLength
    Longest request path to flag. Default 0, which means no upper limit.

.PARAMETER ReportFolder
    Folder for the CSV report. Default: C:\Users\Public\NemesIIS-Check

.PARAMETER NoPause
    Do not wait for Enter at the end. Interactive runs wait by default so the window stays open.

.PARAMETER Exit
    Always exit with the result code (ScreenConnect Commands / RMM).

.PARAMETER NoExit
    Never call exit, so the PowerShell window stays open (Backstage). The result code is left
    in $LASTEXITCODE.

.EXAMPLE
    .\Check-NemesIIS.ps1

.EXAMPLE
    .\Check-NemesIIS.ps1 -DeploymentWindow '2026-12-09 22:00/2026-12-09 23:30' `
        -AllowedDefenderExclusions 'D:\SQLData','sqlservr.exe'

.NOTES
    Author: JV
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-08',
    [string[]]$DeploymentWindow = @(),
    [string[]]$AllowedDefenderExclusions = @(),
    [int]$MinUriLength = 240,
    [int]$MaxUriLength = 0,
    [string]$ReportFolder = (Join-Path $env:PUBLIC 'NemesIIS-Check'),
    [switch]$NoPause,
    [switch]$Exit,
    [switch]$NoExit,
    [switch]$CalledFromRepair
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'

$script:CheckLogFile = $null
$script:CheckLogWriter = $null

function Write-CheckLog {
    param([string]$Message)
    if ($script:CheckLogWriter) {
        try {
            $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            $script:CheckLogWriter.WriteLine("[$ts][INFO] $Message")
            $script:CheckLogWriter.Flush()
        }
        catch { }
    }
}

function Initialize-CheckLog {
    param([string]$LogFolder)
    if ($CalledFromRepair) { return $null }  # Repair script handles logging
    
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
        
        $logName = "NemesIIS-Check-{0}-{1:yyyyMMdd-HHmmss}.log" -f $env:COMPUTERNAME, (Get-Date)
        $script:CheckLogFile = Join-Path $LogFolder $logName
        $script:CheckLogWriter = New-Object System.IO.StreamWriter($script:CheckLogFile, $true, [System.Text.Encoding]::UTF8)
        $script:CheckLogWriter.AutoFlush = $true
        
        # Clean old logs (keep last 30)
        $old = @(Get-ChildItem -LiteralPath $LogFolder -Filter 'NemesIIS-Check-*.log' -File -ErrorAction SilentlyContinue | 
            Sort-Object LastWriteTime -Descending | 
            Select-Object -Skip 30)
        foreach ($f in $old) {
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } catch { }
        }
        
        return $script:CheckLogFile
    }
    catch {
        $script:CheckLogFile = $null
        $script:CheckLogWriter = $null
        return $null
    }
}

function Close-CheckLog {
    if ($script:CheckLogWriter) {
        try {
            $script:CheckLogWriter.Flush()
            $script:CheckLogWriter.Close()
            $script:CheckLogWriter.Dispose()
        }
        catch { }
        $script:CheckLogWriter = $null
    }
}

function Complete-NemesIISRun {
    param([int]$Code)
    Close-CheckLog
    $global:LASTEXITCODE = $Code
    if ($NoExit) { return }
    if ($Exit -or $PSCommandPath) { exit $Code }
}

# #Requires is not enforced when the script is downloaded and run as a script block.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this check from an elevated PowerShell (Run as administrator). The Security log and Defender settings need admin rights.' -ForegroundColor Red
    Complete-NemesIISRun 2
    return
}

# 32-bit PowerShell (common under ScreenConnect) sees SysWOW64 in place of System32, so it would
# miss applicationHost.config and the real Tasks folder. Rerun the same script in 64-bit PowerShell.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps64)) {
        throw 'Run this script from 64-bit PowerShell. 32-bit PowerShell cannot see the IIS configuration or all of System32.'
    }
    $id = [guid]::NewGuid().ToString('N')
    $self = $PSCommandPath
    $tmp = @()
    if (-not $self) {
        $self = Join-Path $env:TEMP "Check-NemesIIS-$id.ps1"
        [IO.File]::WriteAllText($self, $MyInvocation.MyCommand.ScriptBlock.ToString(), (New-Object System.Text.UTF8Encoding $true))
        $tmp += $self
    }
    $quote = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
    $cmd = '$global:LASTEXITCODE = 2; & ' + (& $quote $self)
    foreach ($k in @($PSBoundParameters.Keys)) {
        if ($k -in 'Exit', 'NoExit') { continue }
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { $cmd += " -${k}:`$$([bool]$v)" }
        elseif ($v -is [datetime]) { $cmd += " -$k " + (& $quote $v.ToString('o')) }
        elseif ($v -is [array]) { if (@($v).Count) { $cmd += " -$k " + (@($v | ForEach-Object { & $quote $_ }) -join ',') } }
        else { $cmd += " -$k " + (& $quote $v) }
    }
    if ($Exit -and -not $PSBoundParameters.ContainsKey('NoPause')) { $cmd += ' -NoPause' }
    $cmd += '; exit $LASTEXITCODE'
    # -File, not -EncodedCommand: an encoded command writes Write-Host output a second time as CLIXML on stderr.
    $wrapper = Join-Path $env:TEMP "Check-NemesIIS-run-$id.ps1"
    [IO.File]::WriteAllText($wrapper, $cmd, (New-Object System.Text.UTF8Encoding $true))
    $tmp += $wrapper
    & $ps64 -NoProfile -ExecutionPolicy Bypass -File $wrapper
    $code = $LASTEXITCODE
    foreach ($f in $tmp) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    Complete-NemesIISRun $code
    return
}

# --------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------
$ExecExt  = '.exe','.dll','.scr','.com','.ps1','.psm1','.bat','.cmd','.vbs','.vbe','.js','.jse','.hta','.msi'
$WebExt   = '.aspx','.ashx','.asmx'
$MaxShown = 25    # findings printed per check on screen; the CSV has all of them

$Windows = @()
foreach ($w in $DeploymentWindow) {
    $parts = $w -split '/'
    if ($parts.Count -ne 2) {
        throw "Bad -DeploymentWindow value '$w'. Use 'start/end', e.g. '2026-12-09 22:00/2026-12-09 23:30'."
    }
    $Windows += [pscustomobject]@{ Start = [datetime]$parts[0].Trim(); End = [datetime]$parts[1].Trim() }
}

$Results = New-Object System.Collections.Generic.List[object]

# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
function Invoke-Check {
    param([string]$Name, [scriptblock]$Body)
    Write-Host ("Checking: {0} ..." -f $Name) -ForegroundColor Cyan
    $ctx = [pscustomobject]@{
        Findings = New-Object System.Collections.Generic.List[string]
        Gaps     = New-Object System.Collections.Generic.List[string]
        Info     = New-Object System.Collections.Generic.List[string]
    }
    try { & $Body $ctx } catch { $ctx.Gaps.Add("The check stopped with an error: $($_.Exception.Message)") }

    $findings = @($ctx.Findings | Select-Object -Unique)
    $gaps     = @($ctx.Gaps     | Select-Object -Unique)
    $info     = @($ctx.Info     | Select-Object -Unique)
    $status = if ($findings.Count) { 'REVIEW' } elseif ($gaps.Count) { 'INCOMPLETE' } else { 'CLEAN' }

    $Results.Add([pscustomobject]@{ Check = $Name; Status = $status; Findings = $findings; Gaps = $gaps; Info = $info })
}

function Get-Events {
    # Returns an object so that "no events" and "could not read the log" stay distinct.
    param([string]$LogName, [int[]]$Id, [datetime]$Start, [int]$Max = 0)
    $filter = @{ LogName = $LogName; Id = $Id; StartTime = $Start }
    try {
        if ($Max -gt 0) { $ev = Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop }
        else            { $ev = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop }
        return [pscustomobject]@{ Ok = $true; Events = @($ev); Error = $null }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            return [pscustomobject]@{ Ok = $true; Events = @(); Error = $null }
        }
        return [pscustomobject]@{ Ok = $false; Events = @(); Error = $_.Exception.Message }
    }
}

function Get-EvData {
    param($Ev)
    $h = @{}
    $x = [xml]$Ev.ToXml()
    if ($x.Event.EventData) {
        foreach ($d in @($x.Event.EventData.Data)) {
            if ($d -is [System.Xml.XmlElement] -and $d.Name) { $h[$d.Name] = [string]$d.InnerText }
        }
    }
    $h
}

function Test-LogCoverage {
    # Notes a gap if the log does not reach back to -Since (rolled over or cleared).
    param([string]$LogName, $Ctx)
    try {
        $oldest = Get-WinEvent -LogName $LogName -MaxEvents 1 -Oldest -ErrorAction Stop
        if ($oldest.TimeCreated -gt $Since) {
            $Ctx.Gaps.Add("The $LogName log only goes back to $($oldest.TimeCreated); anything before that cannot be checked.")
        }
    } catch {
        $Ctx.Gaps.Add("Could not read the $LogName log: $($_.Exception.Message)")
    }
}

function Get-TreeItems {
    # Walks a folder tree, including hidden items, without following junctions or symlinks.
    param([string]$Root)
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $items = ([System.IO.DirectoryInfo]$dir).GetFileSystemInfos() } catch { continue }
        foreach ($i in $items) {
            $i
            if ($i -is [System.IO.DirectoryInfo] -and
                (($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)) {
                $stack.Push($i.FullName)
            }
        }
    }
}

function Test-IsNew { param($Item) ($Item.CreationTime -ge $Since) -or ($Item.LastWriteTime -ge $Since) }

function Test-InDeploymentWindow {
    param([datetime]$When)
    foreach ($w in $Windows) { if ($When -ge $w.Start -and $When -le $w.End) { return $true } }
    return $false
}

function Get-Short { param([string]$Text, [int]$Len = 200) if ($Text -and $Text.Length -gt $Len) { $Text.Substring(0, $Len) + '...' } else { $Text } }

function Get-IisInfo {
    $info = [pscustomobject]@{ Found = $false; Roots = @(); LogDirs = @() }
    $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $cfgPath)) { return $info }
    [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw
    $info.Found = $true

    $roots = foreach ($vd in $cfg.SelectNodes('//sites/site/application/virtualDirectory')) {
        [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
    }
    $logDirs = @()
    $def = $cfg.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($def -and $def.GetAttribute('directory')) { $logDirs += $def.GetAttribute('directory') }
    else { $logDirs += '%SystemDrive%\inetpub\logs\LogFiles' }
    foreach ($lf in $cfg.SelectNodes('//sites/site/logFile')) {
        if ($lf.GetAttribute('directory')) { $logDirs += $lf.GetAttribute('directory') }
    }
    $info.Roots   = @($roots | Where-Object { $_ } | Select-Object -Unique)
    $info.LogDirs = @($logDirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique)
    $info
}

$Iis = Get-IisInfo

# Initialize logging
$logFolder = Join-Path $env:ProgramData 'NemesIIS-Repair\Logs'
$logPath = Initialize-CheckLog -LogFolder $logFolder
if ($logPath) {
    Write-Host "Full log: $logPath"
    Write-CheckLog "NemesIIS check starting on $env:COMPUTERNAME, since $Since"
}

Write-Host ''
Write-Host "NemesIIS check on $env:COMPUTERNAME, looking at activity since $Since" -ForegroundColor White
Write-Host ''

# --------------------------------------------------------------------------------------
# 0. Event logs cleared (other checks depend on these logs)
# --------------------------------------------------------------------------------------
Invoke-Check 'Event logs not cleared' {
    param($c)
    $r = Get-Events -LogName 'Security' -Id 1102 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("Security log: $($r.Error)") }
    foreach ($e in $r.Events) {
        $who = ''
        try { $who = [string]$e.Properties[1].Value } catch { }
        $c.Findings.Add("$($e.TimeCreated): the Security log was cleared (by $who).")
    }
    $r = Get-Events -LogName 'System' -Id 104 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("System log: $($r.Error)") }
    foreach ($e in $r.Events) {
        $c.Findings.Add("$($e.TimeCreated): $(Get-Short (($e.Message -split "`r?`n")[0]) 200)")
    }
}

# --------------------------------------------------------------------------------------
# 1. Local accounts and privileged group membership
# --------------------------------------------------------------------------------------
Invoke-Check 'New local accounts (svc_iis*) and new Administrators / Remote Desktop Users members' {
    param($c)

    $localUsers = @()
    try { $localUsers = @(Get-LocalUser -ErrorAction Stop) }
    catch { $c.Gaps.Add("Could not list local accounts: $($_.Exception.Message)") }
    foreach ($u in $localUsers) {
        if ($u.Name -like 'svc_iis*') {
            $c.Findings.Add("Account '$($u.Name)' exists (enabled: $($u.Enabled), password set: $($u.PasswordLastSet)).")
        } elseif ($u.PasswordLastSet -and $u.PasswordLastSet -ge $Since) {
            $c.Findings.Add("Account '$($u.Name)' had its password set on $($u.PasswordLastSet): a new account, or a password reset.")
        }
    }

    Test-LogCoverage 'Security' $c

    $r = Get-Events -LogName 'Security' -Id 4720 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("Security log (account creation, 4720): $($r.Error)") }
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        $c.Findings.Add("$($e.TimeCreated): account '$($d.TargetUserName)' was created by $($d.SubjectDomainName)\$($d.SubjectUserName).")
    }

    $groups = @{ 'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-555' = 'Remote Desktop Users' }
    $r = Get-Events -LogName 'Security' -Id 4732 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("Security log (group membership, 4732): $($r.Error)") }
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        if ($groups.ContainsKey($d.TargetSid)) {
            $member = if ($d.MemberName -and $d.MemberName -ne '-') { $d.MemberName } else { $d.MemberSid }
            $c.Findings.Add("$($e.TimeCreated): '$member' was added to $($groups[$d.TargetSid]) by $($d.SubjectDomainName)\$($d.SubjectUserName).")
        }
    }

    # Current members, for reference
    foreach ($sid in $groups.Keys) {
        try {
            $name = (New-Object System.Security.Principal.SecurityIdentifier $sid).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
            $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
            $members = @($grp.Invoke('Members')) | ForEach-Object {
                ($_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)) -replace '^WinNT://', '' -replace '/', '\'
            }
            $c.Info.Add("Current members of $($groups[$sid]): $(@($members) -join ', ')")
            foreach ($m in $members) {
                if ($m -match '\\svc_iis') { $c.Findings.Add("'$m' is a member of $($groups[$sid]).") }
            }
        } catch {
            $c.Info.Add("Could not list members of $($groups[$sid]): $($_.Exception.Message)")
        }
    }
}

# --------------------------------------------------------------------------------------
# 2. Defender exclusions
# --------------------------------------------------------------------------------------
Invoke-Check 'Microsoft Defender exclusions you did not add' {
    param($c)
    $mp = $null
    try { $mp = Get-MpPreference -ErrorAction Stop }
    catch { $c.Gaps.Add("Could not read Microsoft Defender settings (is a different antivirus product in use?): $($_.Exception.Message)") }

    if ($mp) {
        foreach ($p in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') {
            foreach ($v in @($mp.$p)) {
                if (-not $v) { continue }
                if ([string]$v -like 'N/A*') { $c.Gaps.Add("Defender will not show its exclusions to this session ($v)."); continue }
                if ($AllowedDefenderExclusions -notcontains [string]$v) {
                    $c.Findings.Add("Defender $p : $v (not in -AllowedDefenderExclusions).")
                }
            }
        }
        if ($mp.DisableRealtimeMonitoring) { $c.Findings.Add('Defender real-time protection is turned off.') }
    }

    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
    if (Test-Path $pol) {
        foreach ($key in Get-ChildItem $pol) {
            foreach ($v in (Get-Item $key.PSPath).Property) {
                if ($AllowedDefenderExclusions -notcontains $v) {
                    $c.Findings.Add("Defender policy exclusion ($($key.PSChildName)): $v (not in -AllowedDefenderExclusions).")
                }
            }
        }
    }

    $r = Get-Events -LogName 'Microsoft-Windows-Windows Defender/Operational' -Id 5007, 5001 -Start $Since
    if ($r.Ok) {
        foreach ($e in $r.Events) {
            if ($e.Id -eq 5001) {
                $c.Findings.Add("$($e.TimeCreated): Defender real-time protection was turned off.")
            } elseif ($e.Message -match '\\Exclusions\\') {
                $vals = ($e.Message -split "`r?`n" | Where-Object { $_ -match 'Old value|New value' } | ForEach-Object { $_.Trim() }) -join ' | '
                $c.Findings.Add("$($e.TimeCreated): a Defender exclusion was changed. $vals")
            }
        }
    }
}

# --------------------------------------------------------------------------------------
# 3. PowerShell copies outside the Windows folder
# --------------------------------------------------------------------------------------
Invoke-Check 'Copies of PowerShell outside the Windows folder' {
    param($c)
    $roots = @($env:ProgramData,
               (Join-Path $env:SystemDrive 'Users'),
               (Join-Path $env:SystemDrive 'PerfLogs'),
               (Join-Path $env:windir 'Temp')) + @($Iis.Roots)
    $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
    $psNames = 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe'
    $seen = @{}

    $candidates = @(Get-ChildItem -LiteralPath ($env:SystemDrive + '\') -File -Force -Filter *.exe -ErrorAction SilentlyContinue)
    foreach ($root in $roots) { $candidates += @(Get-TreeItems $root | Where-Object { $_ -is [System.IO.FileInfo] -and $_.Extension -eq '.exe' }) }

    foreach ($i in $candidates) {
        if ($seen.ContainsKey($i.FullName)) { continue }
        $seen[$i.FullName] = 1
        if ($i.FullName -match '\\AppData\\Local\\Microsoft\\WindowsApps\\') { continue }   # Store app aliases
        $orig = ''
        try { $orig = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($i.FullName).OriginalFilename } catch { }
        if ($psNames -contains $i.Name) {
            $c.Findings.Add("PowerShell copy: $($i.FullName) (created $($i.CreationTime)).")
        } elseif ($orig -match '^(powershell|pwsh)') {
            $c.Findings.Add("Renamed PowerShell: $($i.FullName) is really $orig (created $($i.CreationTime)).")
        }
    }
    $c.Info.Add("Searched: $($env:SystemDrive)\ (top level), $($roots -join ', ')")
}

# --------------------------------------------------------------------------------------
# 4. Scheduled tasks and services
# --------------------------------------------------------------------------------------
Invoke-Check 'Scheduled tasks and services created since the cutoff' {
    param($c)
    $taskDir = Join-Path $env:windir 'System32\Tasks'
    $reported = @{}

    foreach ($i in Get-TreeItems $taskDir) {
        if ($i -isnot [System.IO.FileInfo] -or -not (Test-IsNew $i)) { continue }
        $name = $i.FullName.Substring($taskDir.Length)
        $run = '(no program action)'
        try {
            [xml]$tx = Get-Content -LiteralPath $i.FullName -Raw -ErrorAction Stop
            $execs = @($tx.Task.Actions.Exec | Where-Object { $_ } | ForEach-Object { ("$($_.Command) $($_.Arguments)").Trim() })
            if ($execs.Count) { $run = $execs -join ' ; ' }
        } catch { }
        $msg = "Task $name  created $($i.CreationTime), modified $($i.LastWriteTime)  runs: $(Get-Short $run 250)"
        if ($i.CreationTime -ge $Since -or $name -notlike '\Microsoft\*') {
            $c.Findings.Add($msg); $reported[$name] = 1
        } else {
            $c.Info.Add("Changed Microsoft task (usually Windows Update): $msg")
        }
    }

    Test-LogCoverage 'Security' $c
    Test-LogCoverage 'System' $c

    $r = Get-Events -LogName 'Security' -Id 4698 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("Security log (task creation, 4698): $($r.Error)") }
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        if (-not $reported.ContainsKey($d.TaskName)) {
            $c.Findings.Add("$($e.TimeCreated): task $($d.TaskName) was created by $($d.SubjectDomainName)\$($d.SubjectUserName) (task may since have been deleted).")
            $reported[$d.TaskName] = 1
        }
    }
    $r = Get-Events -LogName 'Microsoft-Windows-TaskScheduler/Operational' -Id 106 -Start $Since
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        if (-not $reported.ContainsKey($d.TaskName)) {
            $c.Findings.Add("$($e.TimeCreated): task $($d.TaskName) was registered by $($d.UserContext) (task may since have been deleted).")
            $reported[$d.TaskName] = 1
        }
    }

    $r = Get-Events -LogName 'System' -Id 7045 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("System log (service install, 7045): $($r.Error)") }
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        $c.Findings.Add("$($e.TimeCreated): service '$($d.ServiceName)' was installed. Runs: $(Get-Short $d.ImagePath 250)  as $($d.AccountName)")
    }
    $r = Get-Events -LogName 'Security' -Id 4697 -Start $Since
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        $c.Findings.Add("$($e.TimeCreated): service '$($d.ServiceName)' was installed. Runs: $(Get-Short $d.ServiceFileName 250)")
    }
}

# --------------------------------------------------------------------------------------
# 5. New or changed web pages
# --------------------------------------------------------------------------------------
Invoke-Check 'New or changed .aspx / .ashx / .asmx files in website folders' {
    param($c)
    if (-not $Iis.Found) { $c.Gaps.Add('IIS configuration (applicationHost.config) not found, so website folders are unknown.'); return }
    $seen = @{}
    foreach ($root in $Iis.Roots) {
        if (-not (Test-Path -LiteralPath $root)) { $c.Gaps.Add("Website folder not reachable: $root"); continue }
        foreach ($i in Get-TreeItems $root) {
            if ($i -isnot [System.IO.FileInfo] -or $WebExt -notcontains $i.Extension) { continue }
            if ($seen.ContainsKey($i.FullName)) { continue }
            $seen[$i.FullName] = 1
            if (Test-IsNew $i) {
                $c.Findings.Add("$($i.FullName)  created $($i.CreationTime), modified $($i.LastWriteTime), $($i.Length) bytes")
            }
        }
    }
    $c.Info.Add("Website folders searched: $($Iis.Roots -join ', ')")
}

# --------------------------------------------------------------------------------------
# 6. Dropped files in Windows\Temp and hidden ProgramData folders
# --------------------------------------------------------------------------------------
Invoke-Check 'o_* files and new executables in Windows\Temp or hidden ProgramData folders' {
    param($c)
    foreach ($i in Get-TreeItems (Join-Path $env:windir 'Temp')) {
        if ($i -isnot [System.IO.FileInfo]) { continue }
        if ($i.Name -match '^o_[A-Za-z0-9]{4,}') {
            $c.Findings.Add("o_ file: $($i.FullName)  created $($i.CreationTime), $($i.Length) bytes")
        } elseif ($ExecExt -contains $i.Extension -and (Test-IsNew $i)) {
            $c.Findings.Add("New executable or script in Windows\Temp: $($i.FullName)  created $($i.CreationTime)")
        }
    }

    # Walk ProgramData once, remembering whether we are inside a hidden folder.
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push([pscustomobject]@{ Path = $env:ProgramData; Hidden = $false })
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        try { $items = ([System.IO.DirectoryInfo]$cur.Path).GetFileSystemInfos() } catch { continue }
        foreach ($i in $items) {
            $isHidden = ($i.Attributes -band [System.IO.FileAttributes]::Hidden) -ne 0
            if ($i -is [System.IO.DirectoryInfo]) {
                if (($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                if ($isHidden -and $i.CreationTime -ge $Since) {
                    $c.Findings.Add("Hidden folder created: $($i.FullName)  on $($i.CreationTime)")
                }
                $stack.Push([pscustomobject]@{ Path = $i.FullName; Hidden = ($cur.Hidden -or $isHidden) })
            } elseif (($cur.Hidden -or $isHidden) -and $ExecExt -contains $i.Extension -and (Test-IsNew $i)) {
                $c.Findings.Add("New executable or script in a hidden ProgramData location: $($i.FullName)  created $($i.CreationTime)")
            }
        }
    }
}

# --------------------------------------------------------------------------------------
# 7. Compiler started by the IIS worker process
# --------------------------------------------------------------------------------------
Invoke-Check 'csc.exe / vbc.exe started by w3wp.exe outside a deployment window' {
    param($c)
    $sources = 0
    $pending = New-Object System.Collections.Generic.List[string]

    $addHit = {
        param([datetime]$When, [string]$Image, [string]$Cmd, [string]$Src)
        $msg = "$When  $Image  (source: $Src)  $(Get-Short $Cmd 250)"
        if (Test-InDeploymentWindow $When) { $c.Info.Add("Inside a deployment window: $msg") }
        else { $c.Findings.Add("w3wp.exe started a compiler: $msg") }
    }

    # Windows process-creation auditing (Security 4688)
    $probe = Get-Events -LogName 'Security' -Id 4688 -Start $Since -Max 1
    if ($probe.Ok -and $probe.Events.Count) {
        $sources++
        Test-LogCoverage 'Security' $c
        $r = Get-Events -LogName 'Security' -Id 4688 -Start $Since
        foreach ($e in $r.Events) {
            if ($e.Properties.Count -gt 5 -and [string]$e.Properties[5].Value -notmatch '\\(csc|vbc)\.exe$') { continue }
            $d = Get-EvData $e
            if ($d.NewProcessName -notmatch '\\(csc|vbc)\.exe$') { continue }
            if (-not $d.ContainsKey('ParentProcessName')) {
                $c.Info.Add("$($e.TimeCreated): $($d.NewProcessName) ran, but this Windows version does not record the parent process.")
                $c.Gaps.Add('This Windows version does not record parent processes in event 4688.')
                continue
            }
            if ($d.ParentProcessName -match '\\w3wp\.exe$') { & $addHit $e.TimeCreated $d.NewProcessName $d.CommandLine 'Security 4688' }
        }
    } else {
        $pending.Add('No process-creation events (Security 4688) since the cutoff. Process-creation auditing appears to be off.')
    }

    # Sysmon (event 1), if installed
    $r = Get-Events -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1 -Start $Since
    if ($r.Ok) {
        $sources++
        Test-LogCoverage 'Microsoft-Windows-Sysmon/Operational' $c
        foreach ($e in $r.Events) {
            if ($e.Message -notmatch '(csc|vbc)\.exe') { continue }
            $d = Get-EvData $e
            if ($d.Image -match '\\(csc|vbc)\.exe$' -and $d.ParentImage -match '\\w3wp\.exe$') {
                & $addHit $e.TimeCreated $d.Image $d.CommandLine 'Sysmon 1'
            }
        }
    }

    if ($sources -eq 0) {
        foreach ($p in $pending) { $c.Gaps.Add($p) }
        $c.Gaps.Add('Neither process-creation auditing nor Sysmon is available, so this cannot be checked from logs. See the Temporary ASP.NET Files info below for indirect evidence.')
    }

    # Indirect evidence: ASP.NET writes compiled DLLs here whenever it compiles.
    $tmpRoots = @(Get-ChildItem (Join-Path $env:windir 'Microsoft.NET') -Directory -Filter 'Framework*' -ErrorAction SilentlyContinue |
                  ForEach-Object { Get-ChildItem $_.FullName -Directory -Filter 'v*' -ErrorAction SilentlyContinue } |
                  ForEach-Object { Join-Path $_.FullName 'Temporary ASP.NET Files' } |
                  Where-Object { Test-Path -LiteralPath $_ })
    foreach ($t in $tmpRoots) {
        $newDlls = @(Get-TreeItems $t | Where-Object { $_ -is [System.IO.FileInfo] -and $_.Extension -eq '.dll' -and $_.CreationTime -ge $Since })
        $byApp = $newDlls | Group-Object { $_.FullName.Substring($t.Length + 1).Split('\')[0] }
        foreach ($g in $byApp) {
            $newest = ($g.Group | Sort-Object CreationTime -Descending | Select-Object -First 1).CreationTime
            $c.Info.Add("Temporary ASP.NET Files ($t): $($g.Count) newly compiled DLL(s) for app '$($g.Name)', newest $newest. Compare with your deployment and app-pool recycle times.")
        }
    }
}

# --------------------------------------------------------------------------------------
# 8. IIS logs: long request paths with no User-Agent
# --------------------------------------------------------------------------------------
Invoke-Check 'IIS requests with long paths and no User-Agent' {
    param($c)
    if (-not $Iis.Found) { $c.Gaps.Add('IIS configuration (applicationHost.config) not found, so log folders are unknown.'); return }

    $files = @()
    foreach ($dir in $Iis.LogDirs) {
        if (Test-Path -LiteralPath $dir) {
            $files += @(Get-TreeItems $dir | Where-Object { $_ -is [System.IO.FileInfo] -and $_.Extension -eq '.log' -and $_.LastWriteTime -ge $Since })
        }
    }
    if (-not $files.Count) { $c.Gaps.Add("No IIS log files written since the cutoff were found in: $($Iis.LogDirs -join ', ')"); return }

    $sinceUtc = $Since.ToUniversalTime()
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $lines = 0

    foreach ($f in $files) {
        $fs = $null; $sr = $null
        try {
            $fs = New-Object System.IO.FileStream($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $sr = New-Object System.IO.StreamReader($fs)
            $idx = $null
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $names = $line.Substring(8).Trim() -split '\s+'
                        $idx = @{}
                        for ($n = 0; $n -lt $names.Count; $n++) { $idx[$names[$n]] = $n }
                        if (-not $idx.ContainsKey('cs(User-Agent)') -or -not $idx.ContainsKey('cs-uri-stem')) {
                            $c.Gaps.Add("$($f.FullName) does not log the request path and User-Agent fields, so it cannot be checked.")
                        }
                    }
                    continue
                }
                $lines++
                if ($line.Length -lt $MinUriLength) { continue }   # cannot contain a long enough path
                if (-not $idx -or -not $idx.ContainsKey('cs(User-Agent)') -or -not $idx.ContainsKey('cs-uri-stem')) { continue }

                $p = $line.Split(' ')
                $iUA = $idx['cs(User-Agent)']
                $ua = if ($p.Count -gt $iUA) { $p[$iUA] } else { '' }
                if ($ua -and $ua -ne '-') { continue }

                $stem  = [string]$p[$idx['cs-uri-stem']]
                $query = if ($idx.ContainsKey('cs-uri-query')) { [string]$p[$idx['cs-uri-query']] } else { '-' }
                $full  = if ($query -and $query -ne '-') { $stem + '?' + $query } else { $stem }
                $okStem = $stem.Length -ge $MinUriLength -and ($MaxUriLength -le 0 -or $stem.Length -le $MaxUriLength)
                $okFull = $full.Length -ge $MinUriLength -and ($MaxUriLength -le 0 -or $full.Length -le $MaxUriLength)
                if (-not ($okStem -or $okFull)) { continue }

                $date = if ($idx.ContainsKey('date')) { $p[$idx['date']] } else { '' }
                $time = if ($idx.ContainsKey('time')) { $p[$idx['time']] } else { '' }
                $when = $null
                if ($date -and $time) {
                    try { $when = [datetime]::ParseExact("$date $time", 'yyyy-MM-dd HH:mm:ss', $inv) } catch { }
                }
                if ($when -and $when -lt $sinceUtc) { continue }

                $ip = if ($idx.ContainsKey('c-ip')) { $p[$idx['c-ip']] } else { '?' }
                $st = if ($idx.ContainsKey('sc-status')) { $p[$idx['sc-status']] } else { '?' }
                $c.Findings.Add("$date $time UTC  client $ip  status $st  path length $($stem.Length) (with query $($full.Length))  $($f.Name)  $(Get-Short $full 160)")
            }
        } catch {
            $c.Gaps.Add("Could not read $($f.FullName): $($_.Exception.Message)")
        } finally {
            if ($sr) { $sr.Dispose() } elseif ($fs) { $fs.Dispose() }
        }
    }
    $range = if ($MaxUriLength -gt 0) { "$MinUriLength-$MaxUriLength" } else { "$MinUriLength+" }
    $c.Info.Add("Read $lines request line(s) from $($files.Count) log file(s); flagged paths of $range characters with no User-Agent.")
}

# --------------------------------------------------------------------------------------
# 9. CVE-2026-142748 .NET Framework patch
# --------------------------------------------------------------------------------------
# Same fix table as DotNetUpdate\Update-DotNetRuntimes.ps1; keep the two in step.
# Build 28000 stands for 26H1 and newer. Fw: 481 = 4.8.1, 48 = 4.8, 472 = 4.7.2,
# older = 4.6.2-4.7.1, 35 = .NET Framework 3.5. Cu rows are also met by any later
# month's .NET Framework update. Also: later Windows cumulative updates that include the fix.
Invoke-Check 'CVE-2026-142748 .NET Framework patch installed' {
    param($c)
    $fixMonth = '2026-12'
    $table = @(
        @{ Builds = @(26300);        Fw = @('481');                Kb = '5137299'; Cu = $true }
        @{ Builds = @(28000);        Fw = @('481');                Kb = '5137297'; Cu = $true }
        @{ Builds = @(28000);        Fw = @('35');                 Kb = '5138063'; Cu = $false }
        @{ Builds = @(26100, 26200); Fw = @('481');                Kb = '5137282'; Cu = $true }
        @{ Builds = @(20348);        Fw = @('48');                 Kb = '5137287'; Cu = $true }
        @{ Builds = @(20348);        Fw = @('481');                Kb = '5137284'; Cu = $true }
        @{ Builds = @(19044, 19045); Fw = @('48');                 Kb = '5137288'; Cu = $true }
        @{ Builds = @(19044, 19045); Fw = @('481');                Kb = '5137285'; Cu = $true }
        @{ Builds = @(17763);        Fw = @('472');                Kb = '5137290'; Cu = $true }
        @{ Builds = @(17763);        Fw = @('48');                 Kb = '5137289'; Cu = $true }
        @{ Builds = @(14393);        Fw = @('48');                 Kb = '5137295'; Cu = $true }
        @{ Builds = @(14393);        Fw = @('472', 'older', '35'); Kb = '5134786'; Cu = $false; Also = @('5143581') }
    )

    $release = 0
    try { $release = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
    $net35 = $false
    try { $net35 = ([int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop).Install -eq 1) } catch { }
    $fw = if ($release -ge 533320) { '481' } elseif ($release -ge 528040) { '48' } elseif ($release -ge 461808) { '472' } elseif ($release -gt 0) { 'older' } else { $null }
    $build = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    $key = if ($build -ge 28000) { 28000 } else { $build }
    $c.Info.Add("Windows build $build, .NET Framework 4.x release $release, .NET Framework 3.5 enabled: $net35")

    $rows = @($table | Where-Object { $_.Builds -contains $key -and (($fw -and $_.Fw -contains $fw) -or ($net35 -and $_.Fw -contains '35')) })
    if (-not $rows.Count) {
        $c.Gaps.Add("Windows build $build is not in the December 2026 fix table. Check for the CVE-2026-142748 update by hand.")
        return
    }

    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($h in @(Get-HotFix -ErrorAction Stop)) { [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', '')) } }
    catch { $c.Info.Add("Could not list installed hotfixes: $($_.Exception.Message)") }
    $latestMonth = ''
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                $title = [string]$h.Title
                foreach ($m in [regex]::Matches($title, 'KB(\d{6,8})')) { [void]$kbs.Add($m.Groups[1].Value) }
                if ($title -match '\.NET Framework' -and $title -match '^(\d{4}-\d{2}) ' -and $Matches[1] -gt $latestMonth) { $latestMonth = $Matches[1] }
            }
        }
    } catch { $c.Info.Add("Could not read Windows Update history: $($_.Exception.Message)") }

    $seen = @{}
    foreach ($r in $rows) {
        if ($seen.ContainsKey($r.Kb)) { continue }
        $seen[$r.Kb] = 1
        $also = @($r.Also | Where-Object { $_ -and $kbs.Contains($_) })
        if ($kbs.Contains($r.Kb) -or $also.Count -or ($r.Cu -and $latestMonth -and $latestMonth -ge $fixMonth)) {
            $c.Info.Add("KB$($r.Kb), or a later .NET Framework update, is installed.")
        } else {
            if ($CalledFromRepair) {
                $c.Findings.Add("KB$($r.Kb) not installed yet. Repair installs it next.")
            } else {
                $c.Findings.Add("KB$($r.Kb) not installed. Run NemesIIS repair.")
            }
        }
    }
}

# --------------------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------------------
$colors = @{ CLEAN = 'Green'; REVIEW = 'Red'; INCOMPLETE = 'Yellow' }

Write-Host ''
Write-Host '==================================== DETAILS ====================================' -ForegroundColor White
foreach ($r in $Results) {
    Write-Host ''
    Write-Host ("[{0}] {1}" -f $r.Status, $r.Check) -ForegroundColor $colors[$r.Status]
    $shown = 0
    foreach ($f in $r.Findings) {
        if ($shown -ge $MaxShown) { Write-Host ("    ... and {0} more (see the CSV report)" -f ($r.Findings.Count - $MaxShown)) -ForegroundColor Red; break }
        Write-Host "    FOUND: $f" -ForegroundColor Red
        $shown++
    }
    foreach ($g in $r.Gaps) { Write-Host "    GAP:   $g" -ForegroundColor Yellow }
    foreach ($i in $r.Info) { Write-Host "    info:  $i" -ForegroundColor DarkGray }
}

Write-Host ''
Write-Host '==================================== SUMMARY ====================================' -ForegroundColor White
foreach ($r in $Results) {
    Write-Host ("  {0,-11} {1}" -f $r.Status, $r.Check) -ForegroundColor $colors[$r.Status]
}

$reviewCount = @($Results | Where-Object { $_.Status -eq 'REVIEW' }).Count
$gapCount    = @($Results | Where-Object { $_.Status -eq 'INCOMPLETE' }).Count
Write-Host ''
if ($reviewCount) {
    $overall = 'REVIEW'; $exitCode = 1
    Write-Host "  RESULT: REVIEW - $reviewCount check(s) found items to look at. These are leads, not proof of compromise." -ForegroundColor Red
} elseif ($gapCount) {
    $overall = 'INCOMPLETE'; $exitCode = 2
    Write-Host "  RESULT: INCOMPLETE - nothing found, but $gapCount check(s) were missing data (see GAP lines)." -ForegroundColor Yellow
} else {
    $overall = 'CLEAN'; $exitCode = 0
    Write-Host "  RESULT: CLEAN - no NemesIIS indicators found since $Since." -ForegroundColor Green
}

try {
    New-Item -ItemType Directory -Path $ReportFolder -Force | Out-Null
    $csv = Join-Path $ReportFolder ("NemesIIS-{0}-{1:yyyyMMdd-HHmmss}.csv" -f $env:COMPUTERNAME, (Get-Date))
    $rows = foreach ($r in $Results) {
        $any = $false
        foreach ($f in $r.Findings) { $any = $true; [pscustomobject]@{ Computer = $env:COMPUTERNAME; Check = $r.Check; Status = $r.Status; Type = 'Finding'; Detail = $f } }
        foreach ($g in $r.Gaps)     { $any = $true; [pscustomobject]@{ Computer = $env:COMPUTERNAME; Check = $r.Check; Status = $r.Status; Type = 'Gap';     Detail = $g } }
        foreach ($i in $r.Info)     { $any = $true; [pscustomobject]@{ Computer = $env:COMPUTERNAME; Check = $r.Check; Status = $r.Status; Type = 'Info';    Detail = $i } }
        if (-not $any)              { [pscustomobject]@{ Computer = $env:COMPUTERNAME; Check = $r.Check; Status = $r.Status; Type = '';        Detail = '' } }
    }
    $rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    Write-Host "  Report saved to $csv" -ForegroundColor White
    Write-CheckLog "Report saved to $csv"
} catch {
    Write-Host "  Could not save the report: $($_.Exception.Message)" -ForegroundColor Yellow
}
if ($logPath) {
    Write-Host "  Full log: $logPath" -ForegroundColor White
}
Write-Host ''

# Keep the window open when run by a person (e.g. right-click > Run with PowerShell).
# Skipped for RMM/scheduled runs, which are non-interactive, or when -NoPause, -Exit or -NoExit is given.
if (-not $NoPause -and -not $Exit -and -not $NoExit -and [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost') {
    Write-Host '  Press Enter to close this window...' -ForegroundColor White
    [void](Read-Host)
}
Complete-NemesIISRun $exitCode
