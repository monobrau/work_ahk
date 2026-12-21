#Requires -Version 5.1
<#
.SYNOPSIS
    Disable the Windows PowerShell 2.0 optional features.

.DESCRIPTION
    Turns off MicrosoftWindowsPowerShellV2 and MicrosoftWindowsPowerShellV2Root.
    That is the CIS / vuln-scanner control for PowerShell 2.0. A feature that is
    already Disabled, DisablePending, or missing (removed SKU) counts as done.

    Default is to disable. The script does not restart the PC. A scanner finding
    can stay open until the next restart.

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage).

.PARAMETER Exit
    Always call exit with the result code (Commands / automation).
#>
[CmdletBinding()]
param(
    [switch]$NoExit,
    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'PowerShellV2Disable'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'ERROR'; 2 = 'MITIGATION_PENDING' }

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
$ProgressPreference = 'SilentlyContinue'

$ScriptVersion = '1.0.0'
$FeatureNames = @(
    'MicrosoftWindowsPowerShellV2',
    'MicrosoftWindowsPowerShellV2Root'
)

function Write-Psv2Log {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-ScHost ("[{0}] {1}" -f $Level, $Message)
}

function Test-Psv2ShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Psv2Run {
    param([Parameter(Mandatory)][int]$Code)
    Write-ScResult -Code $Code
    $global:LASTEXITCODE = $Code
    if (Test-Psv2ShouldExitProcess) { Write-ScResult -Code $Code; exit $Code }
    Write-Psv2Log ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

function Test-Psv2Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Psv2DismExe {
    $sysNative = Join-Path $env:WINDIR 'SysNative\dism.exe'
    $system32 = Join-Path $env:WINDIR 'System32\dism.exe'
    if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem -and (Test-Path -LiteralPath $sysNative)) {
        return $sysNative
    }
    return $system32
}

function Test-Psv2UseCmdlet {
    if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
        return $false
    }
    return [bool](Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue)
}

function Convert-Psv2State([string]$Raw) {
    $text = ([string]$Raw).Trim()
    if ([string]::IsNullOrWhiteSpace($text)) { return 'Missing' }
    $compact = $text -replace '\s+', ''
    switch -Regex ($compact) {
        '^(Enabled|EnablePending)$' { return 'Enabled' }
        '^(Disabled|DisabledWithPayloadRemoved|DisablePending)$' { return 'Disabled' }
        default { return $text }
    }
}

function Get-Psv2FeatureState {
    param([string]$Name, [bool]$UseCmdlet)
    if ($UseCmdlet) {
        try {
            $feat = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop
            if ($null -eq $feat) { return 'Missing' }
            return Convert-Psv2State ([string]$feat.State)
        }
        catch {
            $msg = [string]$_.Exception.Message
            if ($msg -match '0x800f080c|cannot find|not found|does not exist') {
                return 'Missing'
            }
            throw
        }
    }

    $dism = Get-Psv2DismExe
    $output = & $dism /online /english /get-featureinfo /featurename:$Name 2>&1 | Out-String
    if ($output -match '0x800f080c' -or ($LASTEXITCODE -ne 0 -and $output -notmatch 'Feature Name')) {
        return 'Missing'
    }
    if ($output -match '(?im)^\s*State\s*:\s*(.+?)\s*$') {
        return Convert-Psv2State $Matches[1]
    }
    throw ("DISM did not report a state for {0}." -f $Name)
}

function Disable-Psv2Feature {
    param([string]$Name, [bool]$UseCmdlet)
    if ($UseCmdlet) {
        $result = Disable-WindowsOptionalFeature -Online -FeatureName $Name -NoRestart -ErrorAction Stop
        $need = $false
        if ($result -and $result.PSObject.Properties['RestartNeeded']) {
            $need = [string]$result.RestartNeeded -match 'Yes|True|^1$'
        }
        return $need
    }

    $dism = Get-Psv2DismExe
    $null = & $dism /online /english /disable-feature /featurename:$Name /norestart 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 0) { return $false }
    if ($code -eq 3010) { return $true }
    throw ("DISM disable {0} failed with exit {1}." -f $Name, $code)
}

if (-not (Test-Psv2Admin)) {
    Write-Psv2Log 'Run this from an elevated PowerShell window.' 'ERROR'
    Complete-Psv2Run -Code 1
    return
}

Write-Psv2Log ("PowerShellV2Disable {0} on {1}" -f $ScriptVersion, $env:COMPUTERNAME)
Write-Psv2Log 'Mode: APPLY'
Write-Psv2Log 'Disables the PowerShell 2.0 optional features. Does not restart the PC.'

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    Write-Psv2Log ("OS: {0} build {1}" -f $os.Caption, $os.BuildNumber)
}
catch {
    Write-Psv2Log 'OS caption could not be read.' 'WARN'
}

$useCmdlet = Test-Psv2UseCmdlet
Write-Psv2Log ("DISM path: {0}" -f $(if ($useCmdlet) { 'PowerShell cmdlet' } else { Get-Psv2DismExe }))

$disabledNow = 0
$alreadyOk = 0
$restartNeeded = $false

foreach ($name in $FeatureNames) {
    try {
        $state = Get-Psv2FeatureState -Name $name -UseCmdlet $useCmdlet
    }
    catch {
        Write-Psv2Log ("{0}: could not read state. {1}" -f $name, $_.Exception.Message) 'ERROR'
        Complete-Psv2Run -Code 1
        return
    }

    Write-Psv2Log ("{0}: {1}" -f $name, $state)

    if ($state -eq 'Missing' -or $state -eq 'Disabled') {
        $alreadyOk++
        continue
    }
    if ($state -ne 'Enabled') {
        Write-Psv2Log ("{0}: unexpected state {1}." -f $name, $state) 'ERROR'
        Complete-Psv2Run -Code 1
        return
    }

    try {
        $need = Disable-Psv2Feature -Name $name -UseCmdlet $useCmdlet
    }
    catch {
        Write-Psv2Log ("{0}: disable failed. {1}" -f $name, $_.Exception.Message) 'ERROR'
        Complete-Psv2Run -Code 1
        return
    }

    if ($need) { $restartNeeded = $true }

    try {
        $after = Get-Psv2FeatureState -Name $name -UseCmdlet $useCmdlet
    }
    catch {
        Write-Psv2Log ("{0}: disable ran but state could not be re-read. {1}" -f $name, $_.Exception.Message) 'ERROR'
        Complete-Psv2Run -Code 1
        return
    }

    if ($after -ne 'Disabled' -and $after -ne 'Missing') {
        Write-Psv2Log ("{0}: still {1} after disable." -f $name, $after) 'ERROR'
        Complete-Psv2Run -Code 1
        return
    }

    Write-Psv2Log ("DISABLED {0}: Enabled -> {1}" -f $name, $after)
    $disabledNow++
}

if ($disabledNow -eq 0) {
    Write-Psv2Log 'PASS: PowerShell 2.0 optional features are already disabled or not present.'
    Complete-Psv2Run -Code 0
    return
}

if ($restartNeeded) {
    Write-Psv2Log 'PASS: PowerShell 2.0 is disabled. Restart the PC before a scanner finding will clear. This script did not reboot.' 'WARN'
}
else {
    Write-Psv2Log 'PASS: PowerShell 2.0 is disabled. Restart later if a scanner still shows the finding. This script did not reboot.' 'WARN'
}
Complete-Psv2Run -Code 0
