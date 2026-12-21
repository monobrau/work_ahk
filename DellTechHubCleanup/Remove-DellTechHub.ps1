#Requires -Version 5.1
<#
.SYNOPSIS
    Scan or remove Dell TechHub, DTP, and SupportAssist.

.DESCRIPTION
    SentinelOne often flags techhub.dll. TechHub/DTP are SupportAssist's
    diagnostics stack, so Apply removes those plus SupportAssist itself.
    Dell Command | Update and the OS Recovery plugin stay installed.

.PARAMETER CheckOnly
    Report only.

.PARAMETER Remediate
    Stop TechHub/DTP/SupportAssist, uninstall ARP entries, delete leftover folders.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands).
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Remediate,
    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'DellTechHubCleanup'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'PRESENT'; 2 = 'REMNANTS_PRESENT' }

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
$ErrorActionPreference = 'SilentlyContinue'
$script:ExitCode = 0

function Test-IsAdmin {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-RemovalRoots {
    @(
        (Join-Path $env:ProgramFiles 'Dell\TechHub')
        (Join-Path ${env:ProgramFiles(x86)} 'Dell\TechHub')
        (Join-Path $env:ProgramFiles 'Dell\DTP')
        (Join-Path ${env:ProgramFiles(x86)} 'Dell\DTP')
        (Join-Path $env:ProgramData 'Dell\TechHub')
        (Join-Path $env:ProgramFiles 'Dell\SupportAssist')
        (Join-Path ${env:ProgramFiles(x86)} 'Dell\SupportAssist')
        (Join-Path $env:ProgramFiles 'Dell\SupportAssistAgent')
        (Join-Path ${env:ProgramFiles(x86)} 'Dell\SupportAssistAgent')
        (Join-Path $env:ProgramData 'Dell\SupportAssist')
    )
}

function Test-UnderRemovalRoot {
    param([string]$Path)
    if (-not $Path) { return $false }
    $clean = ($Path -replace '^"', '' -replace '"$', '')
    foreach ($root in Get-RemovalRoots) {
        if ($clean.Length -ge $root.Length -and $clean.Substring(0, $root.Length) -ieq $root) {
            return $true
        }
    }
    return $false
}

function Get-UninstallEntries {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName }
}

function Get-TechHubArp {
    Get-UninstallEntries | Where-Object {
        $_.DisplayName -match '(?i)TechHub|Dell Core Services'
    }
}

function Get-SupportAssistArp {
    Get-UninstallEntries | Where-Object {
        $_.DisplayName -match '(?i)SupportAssist' -and
        $_.DisplayName -notmatch '(?i)OS Recovery|SARemediation|Remediation'
    }
}

function Get-KeptDellArp {
    Get-UninstallEntries | Where-Object {
        $_.DisplayName -match '(?i)Dell Command \| Update|(?<!SupportAssist )Dell Update|OS Recovery'
    }
}

function Get-RemovalFolders {
    Get-RemovalRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
}

function Get-RemovalProcesses {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '(?i)TechHub|Dell\.CoreServices|SupportAssist' -or (Test-UnderRemovalRoot $_.ExecutablePath)
    }
}

function Get-RemovalServices {
    @(Get-Service -Name '*TechHub*','*SupportAssist*' -ErrorAction SilentlyContinue) + @(
        Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
            Test-UnderRemovalRoot $_.PathName
        } | ForEach-Object { Get-Service -Name $_.Name -ErrorAction SilentlyContinue }
    ) | Where-Object { $_ } | Sort-Object Name -Unique
}

function Invoke-ArpUninstall {
    param($Entry)
    $name = [string]$Entry.DisplayName
    $raw = [string]$Entry.QuietUninstallString
    if (-not $raw) { $raw = [string]$Entry.UninstallString }
    if (-not $raw) {
        Write-ScHost ("No uninstall string: " + $name)
        return
    }
    Write-ScHost ("Uninstalling " + $name)
    if ($raw -match '(?i)msiexec' -and $raw -match '\{[0-9A-Fa-f-]{36}\}') {
        $guid = $Matches[0]
        $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/x $guid /qn /norestart" -Wait -PassThru
        Write-ScHost ("msiexec /x $guid exit " + [string]$p.ExitCode)
        return
    }
    $exe = $null
    $arg = ''
    if ($raw -match '^"([^"]+)"\s*(.*)$') {
        $exe = $Matches[1]
        $arg = [string]$Matches[2]
    } else {
        $parts = $raw.Trim() -split '\s+', 2
        $exe = $parts[0]
        if ($parts.Count -gt 1) { $arg = $parts[1] }
    }
    if (-not $Entry.QuietUninstallString -and $arg -notmatch '(?i)(/S\b|/quiet|/qn|/silent)') {
        $arg = ($arg + ' /S /quiet /norestart').Trim()
    }
    if (-not (Test-Path -LiteralPath $exe)) {
        Write-ScHost ("Uninstall exe missing: " + $exe)
        return
    }
    $p = Start-Process -FilePath $exe -ArgumentList $arg -Wait -PassThru -ErrorAction SilentlyContinue
    if ($p) { Write-ScHost ("Uninstall exit " + [string]$p.ExitCode + " " + $name) }
}

function Stop-RemovalHolders {
    foreach ($s in @(Get-RemovalServices)) {
        Write-ScHost ("Stop-Service " + $s.Name)
        Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
    }
    foreach ($p in @(Get-RemovalProcesses)) {
        Write-ScHost ("taskkill PID " + [string]$p.ProcessId + " " + $p.Name)
        & "$env:SystemRoot\System32\taskkill.exe" /F /T /PID $p.ProcessId 2>$null | Out-Null
    }
    foreach ($im in @(
            'Dell.TechHub.exe',
            'Dell.CoreServices.Client.exe',
            'Dell.TechHub.Instrumentation.SubAgent.exe',
            'Dell.TechHub.Instrumentation.UserProcess.exe',
            'Dell.TechHub.Analytics.SubAgent.exe',
            'Dell.TechHub.DataManager.SubAgent.exe',
            'Dell.TechHub.Diagnostics.SubAgent.exe',
            'SupportAssistAgent.exe',
            'SupportAssist.exe'
        )) {
        & "$env:SystemRoot\System32\taskkill.exe" /F /T /IM $im 2>$null | Out-Null
    }
}

Write-ScHost '=== Dell TechHub / SupportAssist ==='
if (-not (Test-IsAdmin)) {
    Write-ScHost 'WARNING: Not elevated. Scan may be incomplete; Apply needs elevated PowerShell/SYSTEM.'
}

$svcList = @(Get-RemovalServices)
$folders = @(Get-RemovalFolders)
$arpTh = @(Get-TechHubArp)
$arpSa = @(Get-SupportAssistArp)
$kept = @(Get-KeptDellArp)
$procs = @(Get-RemovalProcesses)

if ($svcList.Count -eq 0) {
    Write-ScHost 'Target services: none'
} else {
    Write-ScHost ("Target services: " + [string]$svcList.Count)
    foreach ($s in $svcList) {
        Write-ScHost ("  " + $s.Name + " " + [string]$s.Status)
    }
}

Write-ScHost ("ARP TechHub/Core Services: " + [string]$arpTh.Count)
foreach ($e in $arpTh) {
    Write-ScHost ("  " + $e.DisplayName + " " + [string]$e.DisplayVersion)
}

Write-ScHost ("ARP SupportAssist (will uninstall): " + [string]$arpSa.Count)
foreach ($e in $arpSa) {
    Write-ScHost ("  " + $e.DisplayName + " " + [string]$e.DisplayVersion)
}

Write-ScHost ("Dell Update / OS Recovery (kept): " + [string]$kept.Count)
foreach ($e in $kept) {
    Write-ScHost ("  " + $e.DisplayName + " " + [string]$e.DisplayVersion)
}

Write-ScHost ("Target folders: " + [string]$folders.Count)
foreach ($d in $folders) { Write-ScHost ("  " + $d) }

if ($procs.Count -gt 0) {
    Write-ScHost ("Processes: " + [string]$procs.Count)
    $procs | ForEach-Object { Write-ScHost ("  " + $_.Name + " PID " + [string]$_.ProcessId) }
}

$present = [bool]($svcList.Count -gt 0 -or $folders.Count -gt 0 -or $arpTh.Count -gt 0 -or $arpSa.Count -gt 0)
if (-not $present) {
    Write-ScHost 'TechHub, DTP, and SupportAssist not found.'
    Write-ScResult -Code 0
    if ($Exit) { exit 0 }
    return
}

if ($CheckOnly -or -not $Remediate) {
    Write-ScHost 'Re-run with -Remediate to remove TechHub, DTP, and SupportAssist. Dell Update stays.'
    $script:ExitCode = 1
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

Write-ScHost '=== Removing TechHub / DTP / SupportAssist ==='
Stop-RemovalHolders
foreach ($e in @($arpTh + $arpSa)) { Invoke-ArpUninstall -Entry $e }
Stop-RemovalHolders

foreach ($s in @(Get-RemovalServices)) {
    Write-ScHost ("sc.exe delete " + $s.Name)
    & "$env:SystemRoot\System32\sc.exe" delete $s.Name | Out-Null
}

foreach ($d in @(Get-RemovalFolders)) {
    Write-ScHost ("Remove " + $d)
    Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $d) {
        $left = @(Get-RemovalProcesses | Where-Object { Test-UnderRemovalRoot $_.ExecutablePath })
        Write-ScHost ("LOCKED " + $d)
        if ($left.Count -gt 0) {
            $left | ForEach-Object { Write-ScHost ("  still running " + $_.Name + " PID " + [string]$_.ProcessId) }
            Write-ScHost 'Reboot, then Apply again.'
        }
    }
}

$svc3 = @(Get-RemovalServices)
$folders2 = @(Get-RemovalFolders)
$arpTh2 = @(Get-TechHubArp)
$arpSa2 = @(Get-SupportAssistArp)
Write-ScHost ("Services left: " + [string]$svc3.Count)
Write-ScHost ("Folders left: " + [string]$folders2.Count)
foreach ($d in $folders2) { Write-ScHost ("  " + $d) }
Write-ScHost ("ARP TechHub left: " + [string]$arpTh2.Count)
Write-ScHost ("ARP SupportAssist left: " + [string]$arpSa2.Count)

if ($svc3.Count -gt 0 -or $folders2.Count -gt 0 -or $arpTh2.Count -gt 0 -or $arpSa2.Count -gt 0) {
    $script:ExitCode = 2
} else {
    $script:ExitCode = 0
    Write-ScHost 'TechHub, DTP, and SupportAssist removed. Dell Update was left installed.'
}

Write-ScResult -Code $script:ExitCode
if ($Exit) { exit $script:ExitCode }
