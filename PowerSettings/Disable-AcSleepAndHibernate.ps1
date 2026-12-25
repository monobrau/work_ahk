#Requires -Version 5.1
<#
.SYNOPSIS
    Set plugged-in sleep and hibernate idle to Never.

.DESCRIPTION
    On the active power plan only, sets standby-timeout-ac and
    hibernate-timeout-ac to 0. Battery, display timeout, lid, and power
    buttons are not read and not changed. Does not disable hibernate support
    and does not remove the hibernation file.

    A setting that is not in the plan is reported and left alone.
    A domain power policy can put the timeouts back.

    Same change as ScToolLauncher, Power, No sleep or hibernate while plugged in.
    ConnectWise Automate runs this file from Automate-PowerScripts.xml.

.PARAMETER CheckOnly
    Report the active plan. Do not change it.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'PowerSettings'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'OK'; 1 = 'ERROR' }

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



Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$Pairs = @(
    @{ Change = 'standby-timeout-ac'; Query = 'STANDBYIDLE'; Label = 'Sleep' },
    @{ Change = 'hibernate-timeout-ac'; Query = 'HIBERNATEIDLE'; Label = 'Hibernate' }
)

function Write-AcIdleState {
    $scheme = (powercfg /getactivescheme) -join ' '
    Write-ScHost $scheme
    foreach ($pair in $Pairs) {
        $raw = powercfg /q SCHEME_CURRENT SUB_SLEEP $pair.Query 2>&1 | Out-String
        $match = [regex]::Match($raw, 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)')
        if (-not $match.Success) {
            Write-ScHost ('{0} on AC: not in this plan' -f $pair.Label)
            continue
        }
        $minutes = [Convert]::ToInt32($match.Groups[1].Value, 16)
        if ($minutes -eq 0) {
            Write-ScHost ('{0} on AC: Never' -f $pair.Label)
        }
        else {
            Write-ScHost ('{0} on AC: {1} min' -f $pair.Label, $minutes)
            $script:StillTimed = $true
        }
    }
}

$script:StillTimed = $false

if (-not $CheckOnly) {
    foreach ($pair in $Pairs) {
        $err = powercfg /change $pair.Change 0 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            Write-ScHost ('{0} on AC was not changed: {1}' -f $pair.Label, $err.Trim())
        }
    }
}

Write-AcIdleState

if ($CheckOnly) {
    Write-ScHost 'No changes. Battery, display, lid, and power buttons were not read for a change.'
    exit 0
}

Write-ScHost 'Battery, display, lid, and power buttons were left alone.'
Write-ScHost 'A domain power policy can put the timeouts back.'
if ($script:StillTimed) { Write-ScResult -Code 1; exit 1 }
Write-ScResult -Code 0; exit 0
