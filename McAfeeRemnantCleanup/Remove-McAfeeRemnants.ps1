#Requires -Version 5.1
<#
.SYNOPSIS
    Detect and remove leftover McAfee AppX packages and Program Files folder.

.PARAMETER CheckOnly
    Report presence only.

.PARAMETER Remediate
    Kill McAfee processes, remove AppX for all users, disable leftover services, delete Program Files\McAfee.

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
$script:ScToolName = 'McAfeeRemnantCleanup'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'REMNANTS_PRESENT'; 2 = 'REMNANTS_PRESENT' }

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

$folder = 'C:\Program Files\McAfee'
$appx = @(Get-AppxPackage -AllUsers | Where-Object { $_.Name -match 'McAfee' })
$folderPresent = Test-Path -LiteralPath $folder

Write-ScHost ("McAfee AppX packages: {0}" -f $appx.Count)
Write-ScHost ("McAfee folder present: {0}" -f $folderPresent)

if (-not $appx -and -not $folderPresent) {
    Write-ScHost 'McAfee not found - skipping.'
    Write-ScResult -Code 0
    if ($Exit) { exit 0 }
    return
}

if ($CheckOnly -or -not $Remediate) {
    if ($appx.Count -gt 0) {
        foreach ($pkg in $appx) {
            Write-ScToolLog ("AppX {0} {1} {2}" -f $pkg.Name, $pkg.Version, $pkg.PackageFullName)
            Write-ScHost ("AppX {0} {1}" -f $pkg.Name, $pkg.Version)
        }
    }
    Write-ScHost 'Re-run with -Remediate to remove remnants.'
    $script:ExitCode = 1
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

$procs = @(
    'mc-fw-host', 'mc-launch', 'mc-sync-agent', 'mc-wps-secdashboardservice',
    'mc-dad', 'mc-neo-host', 'browserhost', 'servicehost', 'uihost', 'updater'
)
foreach ($p in $procs) {
    & taskkill.exe /f /im "$p.exe" 2>$null | Out-Null
}

Get-Process | Where-Object { $_.Path -match 'McAfee' } | Stop-Process -Force -ErrorAction SilentlyContinue

$appx | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue

@(
    'mc-fw-host',
    'mc-wps-secdashboardservice',
    'mc-wps-update',
    'McpManagementService'
) | ForEach-Object {
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$_" -Name 'Start' -Value 4 -ErrorAction SilentlyContinue
}

if (Test-Path -LiteralPath $folder) {
    & icacls.exe $folder /grant administrators:F /t | Out-Null
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
}

$appx2 = @(Get-AppxPackage -AllUsers | Where-Object { $_.Name -match 'McAfee' })
Write-ScHost ("McAfee folder: {0}" -f $(if (Test-Path -LiteralPath $folder) { 'Still present' } else { 'Gone' }))
Write-ScHost ("APPX: {0}" -f $(if ($appx2.Count -gt 0) { 'Still present' } else { 'Gone' }))

if ((Test-Path -LiteralPath $folder) -or $appx2.Count -gt 0) {
    $script:ExitCode = 2
} else {
    $script:ExitCode = 0
}

Write-ScResult -Code $script:ExitCode
if ($Exit) { exit $script:ExitCode }
