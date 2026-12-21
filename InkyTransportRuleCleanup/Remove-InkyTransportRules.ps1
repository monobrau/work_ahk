#Requires -Version 5.1
<#
.SYNOPSIS
    List or remove Exchange Online transport rules matching Inky / IPW / IOC Strip.

.DESCRIPTION
    Intended for an already-connected Exchange Online PowerShell session
    (Connect-ExchangeOnline). Not an endpoint ScreenConnect tool -- paste into
    an elevated EXO session on an admin workstation.

    Default is dry-run (list only). Pass -Delete to remove without interactive prompt.

.PARAMETER CheckOnly
    List matching rules only (default behavior).

.PARAMETER Delete
    Remove matching rules (no Read-Host confirmation).

.PARAMETER NamePattern
    Regex matched against rule Name. Default: IPW|Inky|IOC Strip

.PARAMETER Exit
    Call exit with a status code when used from automation.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Delete,
    [string]$NamePattern = 'IPW|Inky|IOC Strip',
    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'InkyTransportRuleCleanup'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'PRESENT'; 2 = 'ERROR'; 3 = 'ERROR' }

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
$ErrorActionPreference = 'Stop'
$script:ExitCode = 0

if (-not (Get-Command Get-TransportRule -ErrorAction SilentlyContinue)) {
    Write-ScHost 'ERROR: Get-TransportRule not available. Connect-ExchangeOnline first, then re-run.'
    $script:ExitCode = 2
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

Write-ScHost ''
Write-ScHost '=== STEP 1: Searching for Inky/IPW transport rules ==='

$rules = @(Get-TransportRule | Where-Object { $_.Name -match $NamePattern } | Sort-Object Priority)

if ($rules.Count -eq 0) {
    Write-ScHost 'No Inky/IPW rules found. Nothing to do.'
    Write-ScResult -Code 0
    if ($Exit) { exit 0 }
    return
}

Write-ScHost ("Found {0} rule(s):" -f $rules.Count)
foreach ($rule in $rules) {
    Write-ScToolLog ("rule {0} state={1} priority={2}" -f $rule.Name, $rule.State, $rule.Priority)
    Write-ScHost ("rule {0} {1}" -f $rule.Name, $rule.State)
}

if ($CheckOnly -or -not $Delete) {
    Write-ScHost 'Dry-run only. Re-run with -Delete to remove these rules (no interactive confirm).'
    $script:ExitCode = 1
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

Write-ScHost '=== STEP 2: Removing rules ==='
foreach ($rule in $rules) {
    try {
        Remove-TransportRule -Identity $rule.Name -Confirm:$false
        Write-ScHost ("Removed: {0}" -f $rule.Name)
    } catch {
        Write-ScHost ("Failed to remove: {0} -- {1}" -f $rule.Name, $_.Exception.Message)
        $script:ExitCode = 3
    }
}

Write-ScHost '=== STEP 3: Verifying removal ==='
$anyRemaining = $false
foreach ($rule in $rules) {
    $check = Get-TransportRule -Identity $rule.Name -ErrorAction SilentlyContinue
    if ($check) {
        Write-ScHost ("STILL EXISTS: {0}" -f $rule.Name)
        $anyRemaining = $true
        $script:ExitCode = 3
    } else {
        Write-ScHost ("Confirmed gone: {0}" -f $rule.Name)
    }
}

if (-not $anyRemaining) {
    Write-ScHost 'All matching Inky/IPW rules successfully removed.'
    if ($script:ExitCode -eq 0) { $script:ExitCode = 0 }
} else {
    Write-ScHost 'Some rules were not removed. Review errors above.'
}

Write-ScResult -Code $script:ExitCode
if ($Exit) { exit $script:ExitCode }
