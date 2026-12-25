#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Read-only check of a Windows IIS server for NemesIIS indicators of compromise (suite v1.3.13).

.DESCRIPTION
    Runs a set of checks and gives each one a status:
      NO_EVIDENCE_FOUND  Nothing found, and every data source the check needs was available.
      REVIEW             Something was found that a person should look at. (Not proof of compromise.)
      INCOMPLETE         Nothing found, but a data source was missing (log turned off, log rolled
                         over before the cutoff, Defender not installed...), so the check cannot
                         vouch for the server.

    The script changes nothing on the server. It writes a CSV of every result to
    -ReportFolder and exits with code 0 (no evidence + complete), 1 (something to review) or
    2 (incomplete / not elevated), so it can be run from an RMM tool.
    A NO_EVIDENCE_FOUND result does not prove the server was never compromised: machine-key
    theft leaves no process to observe.

.PARAMETER Since
    Start of the period to examine. Default: 8 December 2026, 00:00 local time.

.PARAMETER DeploymentWindow
    Known deployment windows written as 'start/end' in yyyy-MM-dd HH:mm form, for example
    '2026-12-09 22:00/2026-12-09 23:30'. If w3wp.exe starts csc.exe or vbc.exe inside one
    of these windows, it is listed as info rather than as a finding. Other child processes
    (cmd, PowerShell, whoami, certutil, ...) are always findings.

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
    [switch]$CalledFromRepair,
    # Automate-friendly bag of extra switch tokens (e.g. "-NoPause"). Empty / @Var@ leftovers ignored.
    [string]$ExtraSwitches = ''
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'

$script:CheckSuiteVersion = '1.3.13'
$script:CheckLogFile = $null
$script:CheckLogWriter = $null
$script:CheckLastResultLine = $null

function Resolve-CheckAutomateText {
    param([string]$Value, [string]$Default = '')
    if ($null -eq $Value) { return $Default }
    $t = [string]$Value
    if ([string]::IsNullOrWhiteSpace($t)) { return $Default }
    if ($t -match '^@[^@]+@$') { return $Default }
    return $t
}

function Get-CheckAutomateArgTokens {
    param([string]$Raw)
    $t = Resolve-CheckAutomateText -Value $Raw -Default ''
    if (-not $t) { return @() }
    return @($t -split '\s+' | Where-Object { $_ -and $_ -notmatch '^@[^@]+@$' })
}

function Set-CheckExtraSwitchFlags {
    # Boolean switches flip flags; valued options (e.g. -ReportFolder PATH) consume the next token.
    param([string]$Raw)
    $tokens = @(Get-CheckAutomateArgTokens -Raw $Raw)
    $i = 0
    while ($i -lt $tokens.Count) {
        $tok = $tokens[$i]
        $name = $null
        $needsValue = $false
        switch -Regex ($tok) {
            '(?i)^-?Exit$' { $name = 'Exit' }
            '(?i)^-?NoExit$' { $name = 'NoExit' }
            '(?i)^-?NoPause$' { $name = 'NoPause' }
            '(?i)^-?CalledFromRepair$' { $name = 'CalledFromRepair' }
            '(?i)^-?ReportFolder$' { $name = 'ReportFolder'; $needsValue = $true }
            '(?i)^-?MinUriLength$' { $name = 'MinUriLength'; $needsValue = $true }
            '(?i)^-?MaxUriLength$' { $name = 'MaxUriLength'; $needsValue = $true }
            default {
                Write-CheckHost ("Ignoring unknown ExtraSwitches token: {0}" -f $tok)
            }
        }
        if ($name) {
            if ($needsValue) {
                if (($i + 1) -ge $tokens.Count -or $tokens[$i + 1] -match '^-') {
                    Write-CheckHost ("ExtraSwitches {0} requires a value; ignoring." -f $tok)
                }
                else {
                    $val = $tokens[$i + 1]
                    if ($name -in @('MinUriLength', 'MaxUriLength')) {
                        $asInt = 0
                        if ([int]::TryParse($val, [ref]$asInt)) {
                            Set-Variable -Name $name -Value $asInt -Scope Script
                        }
                        else {
                            Write-CheckHost ("ExtraSwitches {0} value '{1}' is not an integer; ignoring." -f $tok, $val)
                        }
                    }
                    else {
                        Set-Variable -Name $name -Value $val -Scope Script
                    }
                    $i++
                }
            }
            else {
                Set-Variable -Name $name -Value $true -Scope Script
            }
        }
        $i++
    }
}

Set-CheckExtraSwitchFlags -Raw $ExtraSwitches
$ReportFolder = Resolve-CheckAutomateText -Value $ReportFolder -Default (Join-Path $env:PUBLIC 'NemesIIS-Check')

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

$script:CheckConsoleBudget = 3200
$script:CheckConsoleUsed = 0

function Write-CheckHost {
    param(
        [Parameter(Position = 0)]
        [string]$Message,
        $ForegroundColor
    )
    $line = ''
    if ($null -ne $Message) { $line = [string]$Message }
    $line = $line -replace '[\r\n]+', ' '
    if ($line.Length -gt 100) { $line = $line.Substring(0, 97) + '...' }
    Write-CheckLog $line
    $need = $line.Length + 2
    if (($script:CheckConsoleUsed + $need) -gt $script:CheckConsoleBudget) { return }
    if ($PSBoundParameters.ContainsKey('ForegroundColor')) {
        Write-Host $line -ForegroundColor $ForegroundColor
    }
    else {
        Write-Host $line
    }
    $script:CheckConsoleUsed += $need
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

function Write-CheckLastResultJson {
    param(
        [System.Collections.IDictionary]$Data,
        [string]$Folder = $(Join-Path $env:ProgramData 'NemesIIS-Repair')
    )
    try {
        if (-not (Test-Path -LiteralPath $Folder)) {
            New-Item -ItemType Directory -Path $Folder -Force | Out-Null
        }
        $path = Join-Path $Folder 'last-result.json'
        $json = ($Data | ConvertTo-Json -Compress -Depth 6)
        [IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding $false))
        return $path
    }
    catch {
        return $null
    }
}

function Write-CheckAutomateFooter {
    param(
        [string]$ResultLine,
        [System.Collections.IDictionary]$Summary,
        [string]$LogPath
    )
    $script:CheckLastResultLine = $ResultLine
    if ($LogPath) { Write-Host ("Full log: {0}" -f $LogPath) }
    if (-not $CalledFromRepair) {
        $jsonPath = Write-CheckLastResultJson -Data $Summary
        if ($jsonPath) { Write-Host ("Result JSON: {0}" -f $jsonPath) }
    }
    Write-Host $ResultLine
}

function Complete-NemesIISRun {
    param([int]$Code)
    Close-CheckLog
    $global:LASTEXITCODE = $Code
    if ($NoExit) { return }
    if ($Exit -or $PSCommandPath) { exit $Code }
}

# #Requires is not enforced when the script is downloaded and run as a script block.
try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
catch {
    $isAdmin = $false
}
if (-not $isAdmin) {
    Write-CheckHost 'Run this check from an elevated PowerShell (Run as administrator). The Security log and Defender settings need admin rights.' -ForegroundColor Red
    Write-CheckAutomateFooter -ResultLine 'RESULT: INCOMPLETE - not elevated' -LogPath $null -Summary ([ordered]@{
            Timestamp = (Get-Date).ToString('o')
            Computer  = $env:COMPUTERNAME
            Script    = 'Check-NemesIIS'
            Result    = 'INCOMPLETE'
            ExitCode  = 2
        })
    Complete-NemesIISRun 2
    return
}

# 32-bit PowerShell (common under ScreenConnect) sees SysWOW64 in place of System32, so it would
# miss applicationHost.config and the real Tasks folder. Rerun the same script in 64-bit PowerShell.
# Stage under %ProgramData%\NemesIIS-Repair\Staging (not %TEMP%/Windows\Temp): SYSTEM's TEMP is
# C:\Windows\Temp, and the 64-bit child would otherwise flag its own relaunch wrapper.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps64)) {
        throw 'Run this script from 64-bit PowerShell. 32-bit PowerShell cannot see the IIS configuration or all of System32.'
    }
    $id = [guid]::NewGuid().ToString('N')
    $stageDir = Join-Path $env:ProgramData 'NemesIIS-Repair\Staging'
    if (-not (Test-Path -LiteralPath $stageDir)) {
        New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    }
    $self = $PSCommandPath
    $tmp = @()
    if (-not $self) {
        $self = Join-Path $stageDir "Check-NemesIIS-$id.ps1"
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
    # -File, not -EncodedCommand: an encoded command writes Write-CheckHost output a second time as CLIXML on stderr.
    $wrapper = Join-Path $stageDir "Check-NemesIIS-run-$id.ps1"
    [IO.File]::WriteAllText($wrapper, $cmd, (New-Object System.Text.UTF8Encoding $true))
    $tmp += $wrapper
    # Child excludes its own staging wrapper path if any leftover matches Windows\Temp heuristics.
    $env:NEMESIIS_CHECK_RELAUNCH_WRAPPER = $wrapper
    try {
        & $ps64 -NoProfile -ExecutionPolicy Bypass -File $wrapper
        $code = $LASTEXITCODE
    } finally {
        Remove-Item -Path Env:\NEMESIIS_CHECK_RELAUNCH_WRAPPER -ErrorAction SilentlyContinue
        foreach ($f in $tmp) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    Complete-NemesIISRun $code
    return
}

# --------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------
$ExecExt  = '.exe','.dll','.scr','.com','.ps1','.psm1','.bat','.cmd','.vbs','.vbe','.js','.jse','.hta','.msi'
$WebExt   = '.aspx','.ashx','.asmx'
$MaxShown = 3     # findings printed per check on screen; the CSV and log have all of them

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
    Write-CheckHost ("Checking: {0} ..." -f $Name) -ForegroundColor Cyan
    $ctx = [pscustomobject]@{
        Findings = New-Object System.Collections.Generic.List[string]
        Gaps     = New-Object System.Collections.Generic.List[string]
        Info     = New-Object System.Collections.Generic.List[string]
    }
    try { & $Body $ctx } catch { $ctx.Gaps.Add("The check stopped with an error: $($_.Exception.Message)") }

    $findings = @($ctx.Findings | Select-Object -Unique)
    $gaps     = @($ctx.Gaps     | Select-Object -Unique)
    $info     = @($ctx.Info     | Select-Object -Unique)
    $status = if ($findings.Count) { 'REVIEW' } elseif ($gaps.Count) { 'INCOMPLETE' } else { 'NO_EVIDENCE_FOUND' }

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

function Test-IsMachineAccountName {
    # AD computer accounts end with $ (routine DC machine-password rotations).
    param([string]$Name)
    if (-not $Name) { return $false }
    return ($Name -match '\$$')
}

function Test-CheckPrivateClientIp {
    # RFC1918, loopback, link-local, and documentation ranges are internal scanner noise.
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip) -or $Ip -eq '?' -or $Ip -eq '-') { return $false }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$parsed)) { return $false }
    if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $parsed.GetAddressBytes()
        if ($b[0] -eq 10) { return $true }
        if ($b[0] -eq 127) { return $true }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $true }
        return $false
    }
    if ($parsed.IsIPv6LinkLocal -or $parsed.IsIPv6SiteLocal) { return $true }
    if ($Ip -eq '::1') { return $true }
    return $false
}

function Test-CheckMicrosoftIisModulePath {
    param([string]$Image)
    if (-not $Image) { return $false }
    if ($Image -match '(?i)\\Windows\\System32\\inetsrv\\') { return $true }
    if ($Image -match '(?i)\\Windows\\SysWOW64\\inetsrv\\') { return $true }
    if ($Image -match '(?i)\\Windows\\Microsoft\.NET\\') { return $true }
    if ($Image -match '(?i)\\Program Files\\IIS\\') { return $true }
    if ($Image -match '(?i)\\Program Files \(x86\)\\IIS\\') { return $true }
    return $false
}

function Test-CheckMicrosoftSignedIisAddon {
    param(
        [string]$Name,
        [string]$Image,
        [string]$Signer = '',
        [string]$SignatureStatus = ''
    )
    $arr = ($Name -match '(?i)ApplicationRequestRouting|RequestRouter') -or ($Image -match '(?i)Application Request Routing|requestRouter\.dll')
    $iisPath = Test-CheckMicrosoftIisModulePath -Image $Image
    if (-not ($arr -or $iisPath)) { return $false }
    if ($SignatureStatus -and $SignatureStatus -ne 'Valid') { return $false }
    if ($Signer -and $Signer -notmatch '(?i)Microsoft') { return $false }
    if (-not $Signer -and $Image -and (Test-Path -LiteralPath $Image)) {
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $Image -ErrorAction Stop
            if ($sig.Status -ne 'Valid') { return $false }
            $subj = ''
            if ($sig.SignerCertificate) { $subj = [string]$sig.SignerCertificate.Subject }
            if ($subj -notmatch '(?i)Microsoft') { return $false }
            return $true
        }
        catch { return [bool]$iisPath }
    }
    return $true
}

function Get-ScheduledTaskRunFromXml {
    # Returns Exec command line(s), '(no program action)' when XML has no Exec, or '' on parse failure.
    param([string]$XmlText)
    if (-not $XmlText) { return '' }
    try {
        [xml]$tx = $XmlText
        $execs = @($tx.Task.Actions.Exec | Where-Object { $_ } | ForEach-Object {
            ("$($_.Command) $($_.Arguments)").Trim()
        })
        if ($execs.Count) { return ($execs -join ' ; ') }
        return '(no program action)'
    } catch {
        return ''
    }
}

function Get-ScheduledTaskRunFromName {
    # Resolve the current on-disk action for a task path like \Microsoft\Windows\TPM\Tpm-Maintenance.
    # Returns '' when the task file is missing or unreadable (caller must keep that reviewable).
    param([string]$TaskName)
    if (-not $TaskName) { return '' }
    $rel = ([string]$TaskName).TrimStart('\') -replace '/', '\'
    $path = Join-Path (Join-Path $env:windir 'System32\Tasks') $rel
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    try {
        return (Get-ScheduledTaskRunFromXml -XmlText (Get-Content -LiteralPath $path -Raw -ErrorAction Stop))
    } catch {
        return ''
    }
}

function Test-IsWindowsSystemTaskRun {
    # True when a scheduled-task action still points at Windows / Defender / Microsoft system paths.
    # Used to keep Windows Update re-registered \Microsoft\Windows\* tasks from becoming REVIEW.
    # Empty/unknown -Run stays false so registration-only events remain reviewable until resolved.
    param([string]$Run)
    if (-not $Run) { return $false }
    if ($Run -eq '(no program action)') { return $true }
    $expanded = [Environment]::ExpandEnvironmentVariables([string]$Run)
    if ($expanded -match '(?i)(%SystemRoot%|%windir%|[A-Za-z]:\\Windows)\\(System32|SysWOW64|SysNative|WinSxS)\\') {
        return $true
    }
    if ($expanded -match '(?i)\\Windows\\(System32|SysWOW64|SysNative|WinSxS)\\') {
        return $true
    }
    if ($expanded -match '(?i)\\Program Files( \(x86\))?\\Windows Defender\\') {
        return $true
    }
    if ($expanded -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\') {
        return $true
    }
    if ($expanded -match '(?i)\\Program Files( \(x86\))?\\Microsoft\\') {
        return $true
    }
    return $false
}

function Test-IsBenignScheduledTask {
    # Known-good Microsoft tasks when their executable matches the legitimate binary.
    # Spoofed EdgeUpdate / \Microsoft\Windows\* tasks that point elsewhere must remain findings.
    param(
        [string]$TaskName,
        [string]$Run = ''
    )
    if (-not $TaskName) { return $false }
    $name = [string]$TaskName
    $run = [string]$Run

    if ($name -match '(?i)(^|\\)CreateExplorerShellUnelevatedTask$') {
        if ($run -match '(?i)(^|[\\/])Explorer\.EXE(\s|/|$)') { return $true }
        return $false
    }

    if ($name -match '(?i)(^|\\)MicrosoftEdgeUpdateTaskMachine(Core|UA)') {
        if ($run -match '(?i)\\Program Files( \(x86\))?\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate\.exe(\s|$)') {
            return $true
        }
        return $false
    }

    # Exact Defender scheduled-scan task (also suppress Security 4698 noise by path alone).
    if ($name -match '(?i)\\Microsoft\\Windows\\Windows Defender\\Windows Defender Scheduled Scan$') {
        return $true
    }
    if ($name -match '(?i)^\\?Microsoft\\Windows\\Windows Defender\\Windows Defender Scheduled Scan$') {
        return $true
    }

    # Built-in tasks under \Microsoft\Windows\* are often deleted+recreated by Windows Update
    # servicing (file CreationTime becomes "new" while XML RegistrationDate stays 2010-2015).
    # Treat them as benign only when the action is known and still targets a Windows/Microsoft
    # system path. Empty/unresolved -Run stays reviewable (registration event may be the only
    # remaining evidence of a spoofed task that was deleted before the file scan).
    if ($name -match '(?i)^\\?Microsoft\\Windows\\') {
        return (Test-IsWindowsSystemTaskRun -Run $run)
    }

    return $false
}

function Get-ProcessCreationAuditingState {
    # Locale-independent Process Creation subcategory GUID (Detailed Tracking).
    # Returns On / Off / Unknown. Works on Windows Server 2016-2025 when auditpol is present.
    param()
    $guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    try {
        $lines = @(& auditpol.exe /get /subcategory:$guid /r 2>&1)
        if ($LASTEXITCODE -ne 0) {
            $lines = @(& auditpol.exe /get /subcategory:$guid 2>&1)
        }
        $text = ($lines | ForEach-Object { [string]$_ }) -join "`n"
        if (-not $text) { return 'Unknown' }
        if ($text -match '(?i)No Auditing') { return 'Off' }
        if ($text -match '(?i)Success') { return 'On' }
        return 'Unknown'
    } catch {
        return 'Unknown'
    }
}

function Test-IsBenignHiddenProgramDataPath {
    # Standard Windows Group Policy History folder is hidden and recreates often.
    param([string]$Path)
    if (-not $Path) { return $false }
    return ($Path -match '(?i)\\Microsoft\\Group Policy\\History(\\+|$)')
}

function Get-UrlDecoded {
    param([string]$Text)
    if (-not $Text -or $Text -eq '-') { return $Text }
    try { return [System.Uri]::UnescapeDataString(($Text -replace '\+', ' ')) } catch { return $Text }
}

function Get-IisInfo {
    $info = [pscustomobject]@{ Found = $false; Roots = @(); LogDirs = @(); CfgPath = $null; GlobalModules = @() }
    $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $cfgPath)) { return $info }
    [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw
    $info.Found = $true
    $info.CfgPath = $cfgPath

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
    $mods = @(foreach ($m in @($cfg.SelectNodes('//globalModules/add'))) {
        if (-not $m) { continue }
        [pscustomobject]@{ Name = $m.GetAttribute('name'); Image = [Environment]::ExpandEnvironmentVariables($m.GetAttribute('image')) }
    })
    $info.Roots         = @($roots | Where-Object { $_ } | Select-Object -Unique)
    $info.LogDirs       = @($logDirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique)
    $info.GlobalModules = $mods
    $info
}

$Iis = Get-IisInfo

# Initialize logging
$logFolder = Join-Path $env:ProgramData 'NemesIIS-Repair\Logs'
$logPath = Initialize-CheckLog -LogFolder $logFolder
if ($logPath) {
    Write-CheckHost "Full log: $logPath"
    Write-CheckLog "NemesIIS check starting on $env:COMPUTERNAME, since $Since"
}

Write-CheckHost ''
Write-CheckHost "NemesIIS check on $env:COMPUTERNAME, looking at activity since $Since" -ForegroundColor White
Write-CheckHost ''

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
            if (Test-IsMachineAccountName -Name $u.Name) {
                $c.Info.Add("Machine account '$($u.Name)' password set on $($u.PasswordLastSet) (routine AD computer password rotation; ignored).")
                continue
            }
            # Routine admin resets / provisioning password changes on existing accounts are Info.
            # Newly created accounts are still REVIEW via Security 4720 below (and svc_iis* above).
            $c.Info.Add("Account '$($u.Name)' password was set on $($u.PasswordLastSet) (existing-account password change; not flagged as REVIEW).")
        }
    }

    Test-LogCoverage 'Security' $c

    $r = Get-Events -LogName 'Security' -Id 4720 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("Security log (account creation, 4720): $($r.Error)") }
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        if (Test-IsMachineAccountName -Name $d.TargetUserName) {
            $c.Info.Add("$($e.TimeCreated): machine account '$($d.TargetUserName)' created/registered (ignored).")
            continue
        }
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
                $vs = [string]$v
                if ($vs -match '(?i)netsvc|comsvcs\.dll') {
                    $c.Findings.Add("Defender $p mentions netsvc/comsvcs.dll (NemesIIS-linked): $vs")
                } elseif ($AllowedDefenderExclusions -notcontains $vs) {
                    $c.Findings.Add("Defender $p : $vs (not in -AllowedDefenderExclusions).")
                }
            }
        }
        if ($mp.DisableRealtimeMonitoring) { $c.Findings.Add('Defender real-time protection is turned off.') }
    }

    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
    if (Test-Path $pol) {
        foreach ($key in Get-ChildItem $pol) {
            foreach ($v in (Get-Item $key.PSPath).Property) {
                if ($v -match '(?i)netsvc|comsvcs\.dll') {
                    $c.Findings.Add("Defender policy exclusion ($($key.PSChildName)) mentions netsvc/comsvcs.dll: $v")
                } elseif ($AllowedDefenderExclusions -notcontains $v) {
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
        if (Test-IsBenignScheduledTask -TaskName $name -Run $run) {
            $c.Info.Add("Known-good Microsoft task (ignored): $msg")
            $reported[$name] = 1
            continue
        }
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
        if ($reported.ContainsKey($d.TaskName)) { continue }
        # Resolve action from event TaskContent and/or on-disk task before treating as benign.
        $run = ''
        if ($d.ContainsKey('TaskContent') -and $d.TaskContent) {
            $run = Get-ScheduledTaskRunFromXml -XmlText $d.TaskContent
        }
        if (-not $run) {
            $run = Get-ScheduledTaskRunFromName -TaskName $d.TaskName
        }
        if (Test-IsBenignScheduledTask -TaskName $d.TaskName -Run $run) {
            $c.Info.Add("$($e.TimeCreated): known-good task $($d.TaskName) registered (ignored).")
            $reported[$d.TaskName] = 1
            continue
        }
        $c.Findings.Add("$($e.TimeCreated): task $($d.TaskName) was created by $($d.SubjectDomainName)\$($d.SubjectUserName) (task may since have been deleted).")
        $reported[$d.TaskName] = 1
    }
    $r = Get-Events -LogName 'Microsoft-Windows-TaskScheduler/Operational' -Id 106 -Start $Since
    foreach ($e in $r.Events) {
        $d = Get-EvData $e
        if ($reported.ContainsKey($d.TaskName)) { continue }
        $run = Get-ScheduledTaskRunFromName -TaskName $d.TaskName
        if (Test-IsBenignScheduledTask -TaskName $d.TaskName -Run $run) {
            $c.Info.Add("$($e.TimeCreated): known-good task $($d.TaskName) registered (ignored).")
            $reported[$d.TaskName] = 1
            continue
        }
        $c.Findings.Add("$($e.TimeCreated): task $($d.TaskName) was registered by $($d.UserContext) (task may since have been deleted).")
        $reported[$d.TaskName] = 1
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
    $relaunchWrapper = $env:NEMESIIS_CHECK_RELAUNCH_WRAPPER
    $ownTempNameRe = '(?i)^Check-NemesIIS(-run)?-[0-9a-f]{32}\.ps1$'
    foreach ($i in Get-TreeItems (Join-Path $env:windir 'Temp')) {
        if ($i -isnot [System.IO.FileInfo]) { continue }
        # Ignore this run's 32->64-bit relaunch wrapper if it landed under Windows\Temp.
        if ($relaunchWrapper -and ($i.FullName -ieq $relaunchWrapper)) { continue }
        if ($i.Name -match $ownTempNameRe) { continue }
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
                    if (Test-IsBenignHiddenProgramDataPath -Path $i.FullName) {
                        $c.Info.Add("Hidden Group Policy folder (ignored): $($i.FullName)  on $($i.CreationTime)")
                    } else {
                        $c.Findings.Add("Hidden folder created: $($i.FullName)  on $($i.CreationTime)")
                    }
                }
                $stack.Push([pscustomobject]@{ Path = $i.FullName; Hidden = ($cur.Hidden -or $isHidden) })
            } elseif (($cur.Hidden -or $isHidden) -and $ExecExt -contains $i.Extension -and (Test-IsNew $i)) {
                if (Test-IsBenignHiddenProgramDataPath -Path $i.FullName) { continue }
                $c.Findings.Add("New executable or script in a hidden ProgramData location: $($i.FullName)  created $($i.CreationTime)")
            }
        }
    }
}

# --------------------------------------------------------------------------------------
# 7. Suspicious children of w3wp.exe (compilers, shells, recon) and machine-key cmdline refs
# --------------------------------------------------------------------------------------
Invoke-Check 'Suspicious processes under w3wp.exe (compilers, shells, recon) or machine-key command lines' {
    param($c)
    $sources = 0
    $pending = New-Object System.Collections.Generic.List[string]
    $childNames = @(
        'csc.exe','vbc.exe','cmd.exe','powershell.exe','pwsh.exe','whoami.exe',
        'certutil.exe','curl.exe','schtasks.exe','wmic.exe','net.exe','net1.exe'
    )
    $childRe = '(?i)\\(?:' + (($childNames | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')$'
    $keyRe = '(?i)machineKey|validationKey|AutoGenKeys'
    $compilerRe = '(?i)\\(?:csc|vbc)\.exe$'

    $addHit = {
        param([datetime]$When, [string]$Image, [string]$Cmd, [string]$Src, [string]$Why)
        $msg = "$When  $Image  ($Why; source: $Src)  $(Get-Short $Cmd 250)"
        $isCompiler = $Image -match $compilerRe
        if ($isCompiler -and (Test-InDeploymentWindow $When)) { $c.Info.Add("Inside a deployment window: $msg") }
        else { $c.Findings.Add("w3wp/suspicious process: $msg") }
    }

    # Windows process-creation auditing: prefer auditpol current policy over "any 4688 since cutoff".
    $auditState = Get-ProcessCreationAuditingState
    $probe = Get-Events -LogName 'Security' -Id 4688 -Start $Since -Max 1
    $have4688 = ($probe.Ok -and $probe.Events.Count)
    if ($auditState -eq 'On' -or $have4688) {
        $sources++
        if ($auditState -eq 'On') {
            $c.Info.Add('Process Creation auditing is currently enabled (auditpol).')
        } elseif ($auditState -eq 'Off') {
            $c.Info.Add('Process Creation auditing reports Off (auditpol), but Security 4688 events exist since the cutoff; reviewing those events.')
        } else {
            $c.Info.Add('Could not read Process Creation auditing via auditpol; using Security 4688 events since the cutoff.')
        }
        if ($have4688) {
            Test-LogCoverage 'Security' $c
            $r = Get-Events -LogName 'Security' -Id 4688 -Start $Since
            foreach ($e in $r.Events) {
                $d = Get-EvData $e
                $image = if ($d.NewProcessName) { $d.NewProcessName } else { '' }
                $cmd = if ($d.ContainsKey('CommandLine')) { [string]$d.CommandLine } else { '' }
                $isChild = $image -match $childRe
                $hasKey = $cmd -match $keyRe
                if (-not $isChild -and -not $hasKey) { continue }
                if (-not $d.ContainsKey('ParentProcessName')) {
                    if ($isChild -or $hasKey) {
                        $c.Info.Add("$($e.TimeCreated): $image ran, but this Windows version does not record the parent process.")
                        $c.Gaps.Add('This Windows version does not record parent processes in event 4688.')
                    }
                    continue
                }
                $parentOk = $d.ParentProcessName -match '\\w3wp\.exe$'
                if ($parentOk -and $isChild) {
                    & $addHit $e.TimeCreated $image $cmd 'Security 4688' 'child of w3wp.exe'
                } elseif ($hasKey) {
                    # Flag key-material references even when the parent is not w3wp (theft tooling).
                    & $addHit $e.TimeCreated $image $cmd 'Security 4688' 'command line references machineKey/validationKey/AutoGenKeys'
                }
            }
        } elseif ($auditState -eq 'On') {
            $c.Info.Add('Process Creation auditing is enabled, but no Security 4688 events were found since the cutoff.')
        }
    } elseif ($auditState -eq 'Off') {
        $pending.Add('Process Creation auditing is currently disabled (auditpol Detailed Tracking / Process Creation). Enable it to capture Security 4688.')
    } else {
        $pending.Add('No process-creation events (Security 4688) since the cutoff, and auditpol Process Creation state could not be confirmed.')
    }

    # Sysmon (event 1), if installed
    $r = Get-Events -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1 -Start $Since
    if ($r.Ok) {
        $sources++
        Test-LogCoverage 'Microsoft-Windows-Sysmon/Operational' $c
        foreach ($e in $r.Events) {
            $d = Get-EvData $e
            $image = [string]$d.Image
            $cmd = [string]$d.CommandLine
            $parent = [string]$d.ParentImage
            $isChild = $image -match $childRe
            $hasKey = $cmd -match $keyRe
            if (-not $isChild -and -not $hasKey) { continue }
            if ($parent -match '\\w3wp\.exe$' -and $isChild) {
                & $addHit $e.TimeCreated $image $cmd 'Sysmon 1' 'child of w3wp.exe'
            } elseif ($hasKey) {
                & $addHit $e.TimeCreated $image $cmd 'Sysmon 1' 'command line references machineKey/validationKey/AutoGenKeys'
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
                $hit = "$date $time UTC  client $ip  status $st  path length $($stem.Length) (with query $($full.Length))  $($f.Name)  $(Get-Short $full 160)"
                if (Test-CheckPrivateClientIp -Ip $ip) {
                    $c.Info.Add("Internal/RFC1918 long-path request (scanner noise, not STRONG_IOC): $hit")
                }
                else {
                    $c.Findings.Add($hit)
                }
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
# 8b. IIS + HTTPERR logs: NemesIIS / iis2bleed URI patterns
# --------------------------------------------------------------------------------------
# Bare HTTP 200 or 404 alone is never treated as proof of compromise or of safety.
Invoke-Check 'IIS/HTTPERR log patterns (WinSxS webadmin, cookieless ..?, U+2028/2029, o_*.txt, iis2bleed)' {
    param($c)
    $logDirs = @()
    if ($Iis.Found) { $logDirs += @($Iis.LogDirs) }
    else { $c.Gaps.Add('IIS configuration (applicationHost.config) not found; site log folders unknown.') }
    $httperr = Join-Path $env:windir 'System32\LogFiles\HTTPERR'
    $logDirs += $httperr
    $logDirs = @($logDirs | Where-Object { $_ } | Select-Object -Unique)

    $files = @()
    foreach ($dir in $logDirs) {
        if (Test-Path -LiteralPath $dir) {
            $files += @(Get-TreeItems $dir | Where-Object { $_ -is [System.IO.FileInfo] -and $_.Extension -eq '.log' -and $_.LastWriteTime -ge $Since })
        } else {
            if ($dir -eq $httperr) { $c.Info.Add("HTTPERR log folder not present: $dir") }
            else { $c.Gaps.Add("Log folder not reachable: $dir") }
        }
    }
    if (-not $files.Count) {
        $c.Gaps.Add("No IIS/HTTPERR log files written since the cutoff were found in: $($logDirs -join ', ')")
        return
    }

    $sinceUtc = $Since.ToUniversalTime()
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    # Track WEB~1.CON 404 then 206/win32=998 (iis2bleed) per client.
    $webCon404 = @{}   # key = client IP -> list of UTC datetimes
    $lines = 0

    $testHay = {
        param([string]$Encoded, [string]$Decoded)
        $hits = New-Object System.Collections.Generic.List[string]
        $both = @($Encoded, $Decoded) | Where-Object { $_ }
        foreach ($h in $both) {
                if (($h -match '(?i)(/+\.\./+)+.*winsxs.*aspnet_webadmin.*default\.aspx') -or
                (($h -match '(?i)winsxs.*aspnet_webadmin.*default\.aspx') -and ($h -match '\.\.'))) {
                [void]$hits.Add('WinSxS aspnet_webadmin default.aspx traversal')
            }
            if (($h -match '(?i)/\([Xx]\([Aa]\)\)/') -and ($h -match '\.\.\?')) {
                [void]$hits.Add('cookieless /(X(A))/ with ..?')
            }
            if ($h -match '"\s*,\s*1\)' -or $h -match '%22\s*,\s*1\)' -or $h -match ',%201\)' -or $h -match '"\s*,1\)') {
                [void]$hits.Add('quote+,1) breakout')
            }
            if ($h -match '(?i)%E2%80%A[89]' -or $h.IndexOf([char]0x2028) -ge 0 -or $h.IndexOf([char]0x2029) -ge 0) {
                [void]$hits.Add('U+2028/U+2029 (LS/PS) separator')
            }
            if ($h -match '(?i)(?:^|[\\/?=&])o_[A-Za-z0-9]+\.txt') {
                [void]$hits.Add('o_*.txt read-back')
            }
            if ($h -match '(?i)WEB~1\.CON') {
                [void]$hits.Add('WEB~1.CON')
            }
        }
        @($hits | Select-Object -Unique)
    }

    foreach ($f in $files) {
        $fs = $null; $sr = $null
        $isHttpErr = ($f.FullName -like '*\HTTPERR\*')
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
                    }
                    continue
                }
                $lines++
                if (-not $idx) { continue }

                $p = $line.Split(' ')
                $get = {
                    param($name)
                    if ($idx.ContainsKey($name) -and $p.Count -gt $idx[$name]) { [string]$p[$idx[$name]] } else { '' }
                }

                $stem  = & $get 'cs-uri-stem'
                $query = & $get 'cs-uri-query'
                # HTTPERR uses different field names (Url often combined)
                if (-not $stem -and $idx.ContainsKey('Url')) {
                    $url = & $get 'Url'
                    if ($url -match '^([^?]*)(\?.*)?$') { $stem = $Matches[1]; $query = if ($Matches[2]) { $Matches[2].TrimStart('?') } else { '' } }
                }
                if (-not $stem -and $idx.ContainsKey('cs-uri')) { $stem = & $get 'cs-uri' }

                $date = & $get 'date'
                $time = & $get 'time'
                $when = $null
                if ($date -and $time) {
                    try { $when = [datetime]::ParseExact("$date $time", 'yyyy-MM-dd HH:mm:ss', $inv) } catch { }
                }
                if ($when -and $when -lt $sinceUtc) { continue }

                $ip = & $get 'c-ip'
                if (-not $ip) { $ip = & $get 's-ip' }
                if (-not $ip) { $ip = '?' }
                $st = & $get 'sc-status'
                if (-not $st) { $st = & $get 's-status' }
                $w32 = & $get 'sc-win32-status'
                if (-not $w32) { $w32 = & $get 'sc-win32status' }

                $encParts = @($stem, $query) | Where-Object { $_ -and $_ -ne '-' }
                $enc = ($encParts -join '?')
                if (-not $enc) { continue }
                $decStem = Get-UrlDecoded $stem
                $decQuery = Get-UrlDecoded $query
                $dec = (@($decStem, $decQuery) | Where-Object { $_ -and $_ -ne '-' }) -join '?'

                $reasons = @(& $testHay $enc $dec)
                foreach ($reason in $reasons) {
                    if ($reason -eq 'WEB~1.CON') {
                        if ($st -eq '404') {
                            if (-not $webCon404.ContainsKey($ip)) { $webCon404[$ip] = New-Object System.Collections.Generic.List[datetime] }
                            if ($when) { [void]$webCon404[$ip].Add($when) }
                            $c.Findings.Add("$date $time UTC  client $ip  status $st  WEB~1.CON 404 (iis2bleed probe candidate)  $($f.Name)  $(Get-Short $enc 160)")
                        } else {
                            $c.Findings.Add("$date $time UTC  client $ip  status $st  WEB~1.CON reference  $($f.Name)  $(Get-Short $enc 160)")
                        }
                    } else {
                        $c.Findings.Add("$date $time UTC  client $ip  status $st  pattern: $reason  $($f.Name)  $(Get-Short $enc 160)")
                    }
                }

                # iis2bleed second half: HTTP 206 with Win32 998 (often after WEB~1.CON 404)
                if ($st -eq '206' -and ($w32 -eq '998' -or $w32 -eq '0x3e6' -or $w32 -eq '3E6')) {
                    $linked = $false
                    if ($webCon404.ContainsKey($ip) -and $when) {
                        foreach ($t0 in @($webCon404[$ip])) {
                            if ($when -ge $t0 -and ($when - $t0).TotalMinutes -le 30) { $linked = $true; break }
                        }
                    }
                    $tag = if ($linked) { 'iis2bleed sequence (206/998 after WEB~1.CON 404)' } else { 'HTTP 206 with Win32 998 (iis2bleed-like; no prior WEB~1.CON 404 correlated)' }
                    $c.Findings.Add("$date $time UTC  client $ip  status $st win32 $w32  $tag  $($f.Name)  $(Get-Short $enc 160)")
                }
            }
        } catch {
            $c.Gaps.Add("Could not read $($f.FullName): $($_.Exception.Message)")
        } finally {
            if ($sr) { $sr.Dispose() } elseif ($fs) { $fs.Dispose() }
        }
    }
    $c.Info.Add("Scanned $lines request line(s) in $($files.Count) IIS/HTTPERR log file(s) for NemesIIS URI patterns. Bare 200/404 alone is not treated as proof.")
}

# --------------------------------------------------------------------------------------
# 8c. File IOCs (no recent-mtime filter; attackers timestomp)
# --------------------------------------------------------------------------------------
Invoke-Check 'NemesIIS file IOCs under site roots (o_??????.txt, nmx_/nem_*, zz_probe, settings_prod_*, _vti_*)' {
    param($c)
    if (-not $Iis.Found) { $c.Gaps.Add('IIS configuration (applicationHost.config) not found, so website folders are unknown.'); return }

    $subDirs = 'aspnet_client', 'system_web', 'Config', 'App_Start'
    $nameRe = '(?i)^(o_[A-Za-z0-9]{6}\.txt|nmx_.*|nem_.*|zz_probe\.txt|settings_prod_.*\.aspx|_vti_[0-9A-Fa-f]{6}\.aspx)$'
    $seen = @{}
    $roots = @($Iis.Roots)
    # Related paths often used alongside site content
    foreach ($extra in @(
            (Join-Path $env:SystemDrive 'inetpub\wwwroot'),
            (Join-Path $env:windir 'Temp'),
            $env:ProgramData
        )) {
        if ($extra -and (Test-Path -LiteralPath $extra)) { $roots += $extra }
    }
    $roots = @($roots | Select-Object -Unique)

    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { $c.Gaps.Add("Path not reachable: $root"); continue }

        $scanDirs = New-Object System.Collections.Generic.List[string]
        [void]$scanDirs.Add($root)
        foreach ($sub in $subDirs) {
            foreach ($hit in @(Get-ChildItem -LiteralPath $root -Directory -Filter $sub -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 20)) {
                [void]$scanDirs.Add($hit.FullName)
            }
            $direct = Join-Path $root $sub
            if (Test-Path -LiteralPath $direct) { [void]$scanDirs.Add($direct) }
        }

        foreach ($dir in @($scanDirs | Select-Object -Unique)) {
            try {
                $entries = ([System.IO.DirectoryInfo]$dir).GetFiles('*', [System.IO.SearchOption]::TopDirectoryOnly)
            } catch {
                $c.Gaps.Add("Could not list $dir : $($_.Exception.Message)")
                continue
            }
            foreach ($i in $entries) {
                if ($seen.ContainsKey($i.FullName)) { continue }
                if ($i.Name -notmatch $nameRe) { continue }
                $seen[$i.FullName] = 1
                $c.Findings.Add("IOC file (mtime ignored): $($i.FullName)  created $($i.CreationTime), modified $($i.LastWriteTime), $($i.Length) bytes")
            }
        }

        # Also walk site root shallow+deep for exact IOC names without relying on "recent RD Web" heuristics
        if ($Iis.Roots -contains $root) {
            foreach ($i in Get-TreeItems $root) {
                if ($i -isnot [System.IO.FileInfo]) { continue }
                if ($seen.ContainsKey($i.FullName)) { continue }
                if ($i.Name -notmatch $nameRe) { continue }
                $seen[$i.FullName] = 1
                $c.Findings.Add("IOC file (mtime ignored): $($i.FullName)  created $($i.CreationTime), modified $($i.LastWriteTime), $($i.Length) bytes")
            }
        }
    }
    $c.Info.Add("Searched site roots and related paths for timestomp-resistant IOC names (not generic recent RD Web Access files). Roots: $($Iis.Roots -join ', ')")
}

# --------------------------------------------------------------------------------------
# 8d. Persistence: tasks, Run keys, startup, staging folders
# --------------------------------------------------------------------------------------
Invoke-Check 'NemesIIS persistence (WinHost/WindowsTask/EdgeUpdate tasks, Run keys, folders)' {
    param($c)
    $taskNameRe = '(?i)^(WinHostUpdate|WinHostBoot|WindowsTask|MicrosoftEdgeUpdateTask[0-9A-Fa-f]{4})$'

    # Scheduled tasks by name (age ignored)
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        foreach ($t in $tasks) {
            if ($t.TaskName -match $taskNameRe) {
                $info = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
                $actions = @(($t.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) -join ' ; ')
                $c.Findings.Add("Scheduled task '$($t.TaskPath)$($t.TaskName)' (state $($t.State), last run $($info.LastRunTime)) runs: $(Get-Short $actions 250)")
            }
        }
    } catch {
        # Fall back to Tasks folder XML names
        $taskDir = Join-Path $env:windir 'System32\Tasks'
        if (Test-Path -LiteralPath $taskDir) {
            foreach ($i in Get-TreeItems $taskDir) {
                if ($i -isnot [System.IO.FileInfo]) { continue }
                $leaf = Split-Path $i.FullName -Leaf
                if ($leaf -match $taskNameRe) {
                    $c.Findings.Add("Task file matching persistence name: $($i.FullName)  modified $($i.LastWriteTime)")
                }
            }
        } else {
            $c.Gaps.Add("Could not enumerate scheduled tasks: $($_.Exception.Message)")
        }
    }

    foreach ($runRoot in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        )) {
        if (-not (Test-Path -LiteralPath $runRoot)) { continue }
        try {
            $props = Get-ItemProperty -LiteralPath $runRoot -ErrorAction Stop
            foreach ($p in @($props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
                if ($p.Name -eq 'WinHost' -or [string]$p.Value -match '(?i)WinHost|netsvc|EdgeComponentStaging') {
                    $c.Findings.Add("Run key $runRoot\$($p.Name) = $(Get-Short ([string]$p.Value) 250)")
                }
            }
        } catch {
            $c.Gaps.Add("Could not read $runRoot : $($_.Exception.Message)")
        }
    }

    # Also scan other users' HKU Run keys for WinHost
    try {
        $hku = Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue
        foreach ($sid in $hku) {
            if ($sid.PSChildName -notmatch '^S-1-5-21-') { continue }
            $rk = "Registry::HKEY_USERS\$($sid.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
            if (-not (Test-Path -LiteralPath $rk)) { continue }
            try {
                $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop
                if ($props.PSObject.Properties.Name -contains 'WinHost') {
                    $c.Findings.Add("HKU Run WinHost ($($sid.PSChildName)) = $(Get-Short ([string]$props.WinHost) 250)")
                }
            } catch { }
        }
    } catch { }

    $startupCandidates = @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp\MicrosoftEdgeUpdate.cmd'),
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd')
    )
    foreach ($u in @(Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue)) {
        $startupCandidates += (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd')
    }
    foreach ($sf in @($startupCandidates | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $sf) {
            $fi = Get-Item -LiteralPath $sf -Force
            $c.Findings.Add("Startup file: $($fi.FullName)  modified $($fi.LastWriteTime), $($fi.Length) bytes")
        }
    }

    foreach ($folder in @(
            (Join-Path $env:ProgramData 'WinHost'),
            (Join-Path $env:ProgramData 'netsvc'),
            (Join-Path $env:TEMP 'EdgeComponentStaging')
        )) {
        if (Test-Path -LiteralPath $folder) {
            $c.Findings.Add("Persistence/staging folder present: $folder")
        }
    }
}

# --------------------------------------------------------------------------------------
# 8e. Unexpected IIS native modules
# --------------------------------------------------------------------------------------
Invoke-Check 'Unexpected IIS native modules (non-Microsoft / unusual globalModules)' {
    param($c)
    if (-not $Iis.Found) { $c.Gaps.Add('IIS configuration (applicationHost.config) not found.'); return }
    if (-not $Iis.GlobalModules.Count) {
        $c.Gaps.Add('No globalModules entries were read from applicationHost.config.')
        return
    }
    # Stock Windows IIS globalModules (Server 2016/2019/2022/2025) plus common Microsoft add-ons
    # (ARR, URL Rewrite, ANCM). UriCacheModule/FileCacheModule ship in a clean IIS install
    # (cachuri.dll / cachfile.dll) and must not raise STRONG_IOC.
    $allowedNameRe = '(?i)^(AnonymousAuthenticationModule|BasicAuthenticationModule|CertificateMappingAuthenticationModule|CgiModule|ConfigurationValidationModule|CustomErrorModule|CustomLoggingModule|DefaultDocumentModule|DigestAuthenticationModule|DirectoryListingModule|DynamicCompressionModule|DynamicIpRestrictionModule|FailedRequestsTracingModule|FastCgiModule|FileAuthorizationModule|FileCacheModule|HttpCacheModule|HttpLoggingModule|HttpRedirectionModule|IISCertificateMappingAuthenticationModule|IpRestrictionModule|IsapiFilterModule|IsapiModule|ProtocolSupportModule|RequestFilteringModule|RequestMonitorModule|RoleManagerModule|ServerSideIncludeModule|SessionAuthorizationModule|StaticCompressionModule|StaticFileModule|TokenCacheModule|TracingModule|UriCacheModule|UrlAuthorizationModule|UrlRedirectionModule|WebDAVModule|WindowsAuthenticationModule|ApplicationRequestRouting|RewriteModule|ApplicationInitializationModule|WebSocketModule|HttpPlatformHandler|AspNetCoreModuleV2|AspNetCoreModule|ManagedEngine|ManagedEngine64|ManagedEngineV4\.0_32bit|ManagedEngineV4\.0_64bit|OutputCache|CachingModule|DynamicValidationModule)$'
    foreach ($m in $Iis.GlobalModules) {
        $img = [string]$m.Image
        $name = [string]$m.Name
        $c.Info.Add("globalModule: $name -> $img")
        $msPath = Test-CheckMicrosoftIisModulePath -Image $img
        $known = $name -match $allowedNameRe
        $signedAddon = $false
        if ((-not $msPath) -or (-not $known)) {
            $signedAddon = Test-CheckMicrosoftSignedIisAddon -Name $name -Image $img
        }
        if ($signedAddon) {
            $c.Info.Add("Microsoft-signed IIS add-on module allowed: $name -> $img")
            continue
        }
        if (-not $msPath -or -not $known) {
            # Soft flag: unusual location or unfamiliar name
            if (-not $msPath) {
                $c.Findings.Add("IIS native module outside typical Microsoft paths: $name -> $img")
            } elseif (-not $known) {
                $c.Findings.Add("IIS native module with uncommon name (verify legitimacy): $name -> $img")
            }
        }
    }
}

# --------------------------------------------------------------------------------------
# 8f. ASP.NET health events 1309 / 1316
# --------------------------------------------------------------------------------------
Invoke-Check 'ASP.NET Application events 1309 and 1316 since cutoff' {
    param($c)
    Test-LogCoverage 'Application' $c
    $r = Get-Events -LogName 'Application' -Id 1309, 1316 -Start $Since
    if (-not $r.Ok) { $c.Gaps.Add("Application log: $($r.Error)"); return }
    foreach ($e in $r.Events) {
        $src = [string]$e.ProviderName
        if ($src -notmatch '(?i)ASP\.NET|ASPNET') {
            # Still surface 1309/1316 from ASP.NET providers; skip unrelated sources with same IDs
            if ($src -notmatch '(?i)ASP') { continue }
        }
        $c.Findings.Add("$($e.TimeCreated): ASP.NET event $($e.Id) from $src -- $(Get-Short (($e.Message -split "`r?`n")[0]) 220)")
    }
    $c.Info.Add("Checked Application log for ASP.NET Event IDs 1309 and 1316 since $Since.")
}

# --------------------------------------------------------------------------------------
# 8g. CVE-2026-145705 (iis2bleed) status
# --------------------------------------------------------------------------------------
Invoke-Check 'CVE-2026-145705 (iis2bleed) HTTP/2 knobs, patch posture, explicit machineKey' {
    param($c)
    $build = 0
    try { $build = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber } catch { }
    $ubr = 0
    try { $ubr = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR } catch { }
    $c.Info.Add("CVE-2026-145705 (iis2bleed): memory disclosure via HTTP/2; covered by the December 8/10 2026 cumulative updates. Server 2016 (build 14393) is not affected.")
    $c.Info.Add("Windows build $build.$ubr")

    if ($build -eq 14393) {
        $c.Info.Add('Server 2016 / build 14393: not affected by iis2bleed.')
    } else {
        # Report presence of Dec 2026 CUs as info; absence is a soft finding when IIS is present
        $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        try { foreach ($h in @(Get-HotFix -ErrorAction Stop)) { [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', '')) } } catch { }
        $decCuHints = @('5143578','5143579','5143580','5143581','5143582','5143583','5143584','5143587','5143588')
        $haveCu = $false
        foreach ($kb in $decCuHints) { if ($kbs.Contains($kb)) { $haveCu = $true; $c.Info.Add("Installed CU/OOB related to Dec 2026 IIS fixes: KB$kb") } }
        if (-not $haveCu -and $Iis.Found) {
            $c.Findings.Add('No December 2026 IIS cumulative/OOB KB from the known list was detected. Confirm the Dec 8/10 CU that covers CVE-2026-145705 is installed.')
        } elseif (-not $Iis.Found) {
            $c.Info.Add('IIS not detected; iis2bleed exposure is limited to HTTP.sys/IIS hosts.')
        }
    }

    $httpParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    foreach ($name in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3') {
        $val = $null
        try {
            if (Test-Path -LiteralPath $httpParams) {
                $val = (Get-ItemProperty -LiteralPath $httpParams -Name $name -ErrorAction Stop).$name
            }
        } catch { $val = $null }
        if ($null -eq $val) {
            $c.Info.Add("HTTP\\Parameters\\$name : (not set; OS default applies)")
        } else {
            $c.Info.Add("HTTP\\Parameters\\$name = $val")
            if ([int]$val -ne 0 -and $build -ne 14393) {
                $c.Info.Add("$name is enabled; ensure the Dec 2026 CU covering iis2bleed is installed before relying on HTTP/2.")
            }
        }
    }

    # Explicit machineKey in site web.config is an iis2bleed leak target
    if ($Iis.Found) {
        $mkHits = 0
        foreach ($root in $Iis.Roots) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($i in Get-TreeItems $root) {
                if ($i -isnot [System.IO.FileInfo] -or $i.Name -ne 'web.config') { continue }
                try {
                    $raw = Get-Content -LiteralPath $i.FullName -Raw -ErrorAction Stop
                } catch {
                    $c.Gaps.Add("Could not read $($i.FullName): $($_.Exception.Message)")
                    continue
                }
                if ($raw -match '(?is)<\s*machineKey\b[^>]*(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[^"]+"') {
                    $mkHits++
                    $c.Findings.Add("Explicit static machineKey in $($i.FullName) (iis2bleed leak target; rotate if compromise is suspected).")
                } elseif ($raw -match '(?is)<\s*machineKey\b') {
                    $c.Info.Add("machineKey element present (AutoGenerate or non-static) in $($i.FullName)")
                }
            }
        }
        if ($mkHits -eq 0) {
            $c.Info.Add('No explicit static machineKey values found under site web.config files.')
        }
    }
}

# --------------------------------------------------------------------------------------
# 8h. Compiled ASP.NET markers (Temporary ASP.NET Files)
# --------------------------------------------------------------------------------------
Invoke-Check 'Compiled ASP.NET markers (#ExternalSource breakout, U+2028/2029, Shared Sub New + Response)' {
    param($c)
    $tmpRoots = @(Get-ChildItem (Join-Path $env:windir 'Microsoft.NET') -Directory -Filter 'Framework*' -ErrorAction SilentlyContinue |
                  ForEach-Object { Get-ChildItem $_.FullName -Directory -Filter 'v*' -ErrorAction SilentlyContinue } |
                  ForEach-Object { Join-Path $_.FullName 'Temporary ASP.NET Files' } |
                  Where-Object { Test-Path -LiteralPath $_ })
    if (-not $tmpRoots.Count) {
        $c.Info.Add('No Temporary ASP.NET Files folders found.')
        return
    }

    $maxFiles = 400
    $scanned = 0
    foreach ($t in $tmpRoots) {
        foreach ($i in Get-TreeItems $t) {
            if ($i -isnot [System.IO.FileInfo]) { continue }
            $isCompiled = $i.Extension -eq '.compiled' -or $i.Name -like 'App_Web_*.dll'
            if (-not $isCompiled) { continue }
            if ($scanned -ge $maxFiles) {
                $c.Info.Add("Stopped after scanning $maxFiles compiled/App_Web files under Temporary ASP.NET Files (cap).")
                break
            }
            $scanned++
            $bytes = $null
            try {
                $fs = [System.IO.File]::Open($i.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                try {
                    $len = [Math]::Min($fs.Length, 512KB)
                    $bytes = New-Object byte[] $len
                    [void]$fs.Read($bytes, 0, $len)
                } finally { $fs.Dispose() }
            } catch {
                $c.Gaps.Add("Could not read $($i.FullName): $($_.Exception.Message)")
                continue
            }
            # ASCII/UTF-8-ish scan of binary/text
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
            $blob = $text + "`n" + $ascii
            $reasons = @()
            if ($blob -match '#ExternalSource' -and $blob -match '(?i)(break|HttpContext|Response\.Write)') {
                # Presence of #ExternalSource alone is normal in .compiled; look for suspicious pairing cues
                if ($blob -match '(?i)#ExternalSource\s*\([^\)]*\)[\s\S]{0,80}(HttpContext\.Current\.Response|Response\.Write)') {
                    $reasons += '#ExternalSource near Response write (possible breakout)'
                }
            }
            if ($blob.IndexOf([char]0x2028) -ge 0 -or $blob.IndexOf([char]0x2029) -ge 0 -or $blob -match '\xE2\x80[\xA8\xA9]') {
                $reasons += 'U+2028/U+2029 separator in compiled output'
            }
            if ($blob -match '(?i)Shared\s+Sub\s+New' -and $blob -match '(?i)HttpContext\.Current\.Response') {
                $reasons += 'Shared Sub New + HttpContext.Current.Response'
            }
            foreach ($reason in $reasons) {
                $c.Findings.Add("$reason in $($i.FullName)  modified $($i.LastWriteTime)")
            }
        }
    }
    $c.Info.Add("Scanned $scanned .compiled / App_Web_*.dll file(s) under Temporary ASP.NET Files.")
}

# --------------------------------------------------------------------------------------
# 9. CVE-2026-142748 .NET Framework patch
# --------------------------------------------------------------------------------------
# Same fix table as DotNetUpdate\Update-DotNetRuntimes.ps1; keep the two in step.
# Build 28000 is Windows 11 26H1 only. Later builds are not mapped to the 26H1 KBs.
# Fw: 481 = 4.8.1, 48 = 4.8, 472 = 4.7.2, older = 4.6.2-4.7.1, 35 = .NET Framework 3.5.
# A Cu row is met by a later non-preview cumulative update for that same 4.x family.
# A Preview title or a 3.5-only title does not satisfy a 4.x row.
# Also: later Windows cumulative updates that include the fix.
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
    $key = [int]$build
    $c.Info.Add("Windows build $build, .NET Framework 4.x release $release, .NET Framework 3.5 enabled: $net35")

    $rows = @($table | Where-Object { $_.Builds -contains $key -and (($fw -and $_.Fw -contains $fw) -or ($net35 -and $_.Fw -contains '35')) })
    if (-not $rows.Count) {
        $c.Gaps.Add("Windows build $build is not in the December 2026 fix table. Check for the CVE-2026-142748 update by hand.")
        return
    }

    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($h in @(Get-HotFix -ErrorAction Stop)) { [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', '')) } }
    catch { $c.Info.Add("Could not list installed hotfixes: $($_.Exception.Message)") }
    $latestByFw = @{}
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                $title = [string]$h.Title
                foreach ($m in [regex]::Matches($title, 'KB(\d{6,8})')) { [void]$kbs.Add($m.Groups[1].Value) }
                if ($title -notmatch '(?i)\.NET Framework') { continue }
                if ($title -match '(?i)\bPreview\b') { continue }
                if ($title -notmatch '^(\d{4}-\d{2})\s') { continue }
                $histMonth = $Matches[1]
                $histFams = @()
                if ($title -match '4\.8\.1') { $histFams += '481' }
                if ($title -match '4\.8(?!\.1)') { $histFams += '48' }
                if ($title -match '4\.7\.2') { $histFams += '472' }
                if ($title -match '4\.6(\.\d)?' -or $title -match '4\.7\.1' -or $title -match '4\.7(?!\.)') { $histFams += 'older' }
                foreach ($histFam in $histFams) {
                    $histPrev = [string]$latestByFw[$histFam]
                    if (-not $histPrev -or $histMonth -gt $histPrev) { $latestByFw[$histFam] = $histMonth }
                }
            }
        }
    } catch { $c.Info.Add("Could not read Windows Update history: $($_.Exception.Message)") }

    $seen = @{}
    foreach ($r in $rows) {
        if ($seen.ContainsKey($r.Kb)) { continue }
        $seen[$r.Kb] = 1
        $also = @($r.Also | Where-Object { $_ -and $kbs.Contains($_) })
        $monthForRow = ''
        foreach ($rowFam in @($r.Fw)) {
            if (-not $rowFam -or $rowFam -eq '35') { continue }
            $rowMonth = [string]$latestByFw[$rowFam]
            if ($rowMonth -and ($rowMonth -gt $monthForRow)) { $monthForRow = $rowMonth }
        }
        if ($kbs.Contains($r.Kb) -or $also.Count -or ($r.Cu -and $monthForRow -and $monthForRow -ge $fixMonth)) {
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
$colors = @{ NO_EVIDENCE_FOUND = 'Green'; REVIEW = 'Red'; INCOMPLETE = 'Yellow' }

Write-CheckHost ''
Write-CheckHost '==================================== DETAILS ====================================' -ForegroundColor White
foreach ($r in $Results) {
    Write-CheckLog ("[{0}] {1}" -f $r.Status, $r.Check)
    $head = ("[{0}] {1} findings={2} gaps={3}" -f $r.Status, $r.Check, @($r.Findings).Count, @($r.Gaps).Count)
    if ($head.Length -gt 100) { $head = $head.Substring(0, 97) + '...' }
    Write-CheckHost $head -ForegroundColor $colors[$r.Status]
    $shown = 0
    foreach ($f in $r.Findings) {
        Write-CheckLog ("FOUND: {0}" -f $f)
        if ($shown -ge $MaxShown) { continue }
        $foundLine = "    FOUND: $f"
        if ($foundLine.Length -gt 100) { $foundLine = $foundLine.Substring(0, 97) + '...' }
        Write-CheckHost $foundLine -ForegroundColor Red
        $shown++
    }
    if (@($r.Findings).Count -gt $MaxShown) {
        Write-CheckHost ("    ... and {0} more (see the CSV report)" -f (@($r.Findings).Count - $MaxShown)) -ForegroundColor Red
    }
    $gapShown = 0
    foreach ($g in $r.Gaps) {
        Write-CheckLog ("GAP: {0}" -f $g)
        if ($gapShown -ge $MaxShown) { continue }
        $gapLine = "    GAP:   $g"
        if ($gapLine.Length -gt 100) { $gapLine = $gapLine.Substring(0, 97) + '...' }
        Write-CheckHost $gapLine -ForegroundColor Yellow
        $gapShown++
    }
    $infoShown = 0
    foreach ($i in $r.Info) {
        Write-CheckLog ("info: {0}" -f $i)
        if ($infoShown -ge $MaxShown) { continue }
        $infoLine = "    info:  $i"
        if ($infoLine.Length -gt 100) { $infoLine = $infoLine.Substring(0, 97) + '...' }
        Write-CheckHost $infoLine -ForegroundColor DarkGray
        $infoShown++
    }
}

Write-CheckHost ''
Write-CheckHost '==================================== SUMMARY ====================================' -ForegroundColor White
foreach ($r in $Results) {
    $sumLine = ("  {0,-18} {1}" -f $r.Status, $r.Check)
    if ($sumLine.Length -gt 100) { $sumLine = $sumLine.Substring(0, 97) + '...' }
    Write-CheckHost $sumLine -ForegroundColor $colors[$r.Status]
}

$reviewCount = @($Results | Where-Object { $_.Status -eq 'REVIEW' }).Count
$gapCount    = @($Results | Where-Object { $_.Status -eq 'INCOMPLETE' }).Count
$allGaps     = @($Results | ForEach-Object { $_.Gaps } | Where-Object { $_ } | Select-Object -Unique)
Write-CheckHost ''
if ($reviewCount) {
    $overall = 'REVIEW'; $exitCode = 1
    $resultLine = "RESULT: REVIEW - $reviewCount check(s) found items to look at. These are leads, not proof of compromise."
    Write-CheckHost "  $resultLine" -ForegroundColor Red
} elseif ($gapCount) {
    $overall = 'INCOMPLETE'; $exitCode = 2
    $resultLine = "RESULT: INCOMPLETE - nothing found, but $gapCount check(s) were missing data (see GAP lines). Machine-key theft spawns no process to observe."
    Write-CheckHost "  $resultLine" -ForegroundColor Yellow
} else {
    $overall = 'NO_EVIDENCE_FOUND'; $exitCode = 0
    $resultLine = "RESULT: NO_EVIDENCE_FOUND - no NemesIIS indicators found since $Since. Note: machine-key theft spawns no process; absence of process evidence is not proof the server was never compromised."
    Write-CheckHost "  $resultLine" -ForegroundColor Green
}

# Telemetry gaps for NO_EVIDENCE_FOUND / INCOMPLETE (IIS logging, unreadable paths, Event Log, ...)
if ($overall -eq 'NO_EVIDENCE_FOUND' -or $overall -eq 'INCOMPLETE') {
    Write-CheckHost ''
    Write-CheckHost '  Telemetry gaps / coverage notes:' -ForegroundColor Yellow
    if ($allGaps.Count) {
        $gapShown = 0
        foreach ($g in $allGaps) {
            Write-CheckLog ("gap: {0}" -f $g)
            if ($gapShown -ge 8) { continue }
            $gapLine = "    - $g"
            if ($gapLine.Length -gt 100) { $gapLine = $gapLine.Substring(0, 97) + '...' }
            Write-CheckHost $gapLine -ForegroundColor Yellow
            $gapShown++
        }
        if ($allGaps.Count -gt 8) {
            Write-CheckHost ("    ... and {0} more gap(s) in the CSV report" -f ($allGaps.Count - 8)) -ForegroundColor Yellow
        }
    } else {
        Write-CheckHost '    - No data-source gaps reported by individual checks (IIS logs, Event Logs, and paths that were probed were readable).' -ForegroundColor DarkGray
    }
    # Highlight common categories even when phrased inside longer gap strings
    $gapBlob = ($allGaps -join ' | ')
    if ($gapBlob -match '(?i)log' -and $gapBlob -match '(?i)IIS') {
        Write-CheckHost '    - Category: IIS logging disabled, rolled over, or unreadable.' -ForegroundColor Yellow
    }
    if ($gapBlob -match '(?i)not reachable|Could not read|Could not list') {
        Write-CheckHost '    - Category: unreadable paths or files.' -ForegroundColor Yellow
    }
    if ($gapBlob -match '(?i)Event|Security log|Application log|System log') {
        Write-CheckHost '    - Category: Event Log unavailable or incomplete.' -ForegroundColor Yellow
    }
}

# Surface iis2bleed info on the SUMMARY for operators scanning the footer only
$iis2 = @($Results | Where-Object { $_.Check -like '*145705*' -or $_.Check -like '*iis2bleed*' } | Select-Object -First 1)
if ($iis2) {
    $iis2info = @($iis2.Info | Select-Object -First 2)
    foreach ($line in $iis2info) {
        $iisLine = "  iis2bleed: $line"
        if ($iisLine.Length -gt 100) { $iisLine = $iisLine.Substring(0, 97) + '...' }
        Write-CheckHost $iisLine -ForegroundColor DarkGray
    }
}

$csv = $null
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
    $csvLine = "  Report saved to $csv"
    if ($csvLine.Length -gt 100) { $csvLine = $csvLine.Substring(0, 97) + '...' }
    Write-CheckHost $csvLine -ForegroundColor White
    Write-CheckLog "Report saved to $csv"
} catch {
    Write-CheckHost "  Could not save the report: $($_.Exception.Message)" -ForegroundColor Yellow
}
Write-CheckHost ''

# Keep the window open when run by a person (e.g. right-click > Run with PowerShell).
# Skipped for RMM/scheduled runs, which are non-interactive, or when -NoPause, -Exit or -NoExit is given.
# Never prompt under ConnectWise Automate (SYSTEM / non-interactive / no console).
if (-not $NoPause -and -not $Exit -and -not $NoExit -and [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost') {
    Write-Host '  Press Enter to close this window...' -ForegroundColor White
    [void](Read-Host)
}

# Automate truncates %shellresult%; emit RESULT as the final stdout line (after optional pause).
Write-CheckAutomateFooter -ResultLine $resultLine -LogPath $logPath -Summary ([ordered]@{
        Timestamp    = (Get-Date).ToString('o')
        Computer     = $env:COMPUTERNAME
        Script       = 'Check-NemesIIS'
        SuiteVersion = $script:CheckSuiteVersion
        Result       = $overall
        ExitCode     = $exitCode
        ReviewCount  = $reviewCount
        GapCount     = $gapCount
        ReportCsv    = $csv
        LogPath      = $logPath
    })
Complete-NemesIISRun $exitCode
