#Requires -Version 5.1
<#
.SYNOPSIS
    Installs quiet Lenovo driver, BIOS, and firmware updates.

.DESCRIPTION
    ScreenConnect Backstage (SYSTEM) and Commands (#!ps). PCs that are not
    Lenovo exit without downloading or changing anything.

    Lenovo System Update (tvsu.exe) left maintenance on 31 Oct 2026. This
    uses Commercial Vantage Lite plus SU Helper, which is the current
    command-line updater. The Commercial Vantage store app is not installed.

    Apply runs:
      suhelper.exe -autoupdate -reboottype 0,3 -noreboot
    That installs updates that do not force a restart. BIOS and firmware
    packages that reboot on their own (reboot types 1, 4, and 5) are left
    until -Reboot. -Reboot still passes -noreboot so Lenovo does not restart
    the PC itself, then this script restarts after a package installs.

    The enterprise package is about 657 MB and is cached under
    %ProgramData%\LenovoSystemUpdate. A later run reuses SU Helper when it
    is already installed.

.PARAMETER CheckOnly
    Install the updater if needed, scan, and list applicable updates. No install.

.PARAMETER Reboot
    Include packages that force a restart, then restart when one was installed.

.PARAMETER Force
    Download the enterprise package again and run the installer again.

.PARAMETER PackageUrl
    Commercial Vantage enterprise zip. Default is the 20.2606.24 package.

.PARAMETER PackageBytes
    Expected zip size. A different size is treated as the wrong file. 0 skips the check.

.PARAMETER WorkingDirectory
    Cache folder. Default: %ProgramData%\LenovoSystemUpdate

.PARAMETER NoExit
    Do not call exit (keeps ScreenConnect Backstage PowerShell open).

.PARAMETER Exit
    Always call exit with the result code (ScreenConnect Commands).
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Reboot,
    [switch]$Force,
    [string]$PackageUrl = 'https://download.lenovo.com/pccbbs/thinkvantage_en/metroapps/Vantage/LenovoCommercialVantage_20.2606.24.0.20260917014203.zip',
    [long]$PackageBytes = 656868862,
    [string]$WorkingDirectory = (Join-Path $env:ProgramData 'LenovoSystemUpdate'),
    [switch]$NoExit,
    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'LenovoSystemUpdate'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'ERROR'; 2 = 'UPDATE_AVAILABLE'; 3010 = 'PENDING_REBOOT' }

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
$SuHelperPath = Join-Path $env:ProgramFiles 'Lenovo\SUHelper\suhelper.exe'

try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    )
}
catch {
    try { [Net.ServicePointManager]::SecurityProtocol = 3072 } catch { }
}

function Write-LsuLog {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-ScHost ("[{0}] {1}" -f $Level, $Message)
}

function Test-LsuElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Test-LsuShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Lsu {
    param([Parameter(Mandatory)][int]$Code)
    Write-ScResult -Code $Code
    $global:LASTEXITCODE = $Code
    try { $global:LenovoSystemUpdateResultCode = $Code } catch { }
    if (Test-LsuShouldExitProcess) { Write-ScResult -Code $Code; exit $Code }
    Write-LsuLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

function Get-LsuComputer {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $mfg = ''
    $model = ''
    if ($cs) {
        $mfg = [string]$cs.Manufacturer
        $model = [string]$cs.Model
    }
    return [pscustomobject]@{
        Manufacturer = $mfg
        Model        = $model
        IsLenovo     = ($mfg -match '(?i)lenovo')
    }
}

function Invoke-LsuProcess {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Arguments,
        [string]$WorkingDirectory
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $psi.WorkingDirectory = $WorkingDirectory
    }
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    if (-not $proc.Start()) { throw "Failed to start $FilePath" }
    $proc.WaitForExit()
    return [int]$proc.ExitCode
}

function Test-LsuUpdateBusy {
    foreach ($name in @('SUHelper', 'suhelper', 'Lenovo.Vantage.InstallerHelper')) {
        if (Get-Process -Name $name -ErrorAction SilentlyContinue) { return $true }
    }
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    foreach ($proc in $procs) {
        $cmd = [string]$proc.CommandLine
        if ($cmd -match '(?i)LenovoSystemUpdateAddin|\\SUHelper\\suhelper\.exe') { return $true }
    }
    return $false
}

function Get-LsuUpdateRows {
    try {
        return @(Get-CimInstance -Namespace 'root\Lenovo' -ClassName Lenovo_Updates -ErrorAction Stop)
    }
    catch { return @() }
}

function Get-LsuInstalledKeys {
    param($Rows)
    $keys = @{}
    foreach ($row in @($Rows)) {
        if ([string]$row.Status -ne 'Installed') { continue }
        $key = ('{0}|{1}' -f [string]$row.Title, [string]$row.Version)
        if ($key -ne '|') { $keys[$key] = $true }
    }
    return $keys
}

function Write-LsuUpdateRows {
    param($Rows, [string]$Status)
    $shown = 0
    foreach ($row in @($Rows)) {
        if ($Status -and [string]$row.Status -ne $Status) { continue }
        $title = [string]$row.Title
        if ([string]::IsNullOrWhiteSpace($title)) { continue }
        $shown++
        Write-LsuLog ("  {0} | {1} | {2} | {3}" -f [string]$row.Status, [string]$row.Severity, $title, [string]$row.Version)
    }
    return $shown
}

function Get-LsuActivityTime {
    $root = 'C:\ProgramData\Lenovo\Vantage\AddinData\LenovoSystemUpdateAddin'
    if (-not (Test-Path -LiteralPath $root)) { return $null }
    $latest = $null
    foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)) {
        if ($null -eq $latest -or $file.LastWriteTime -gt $latest) { $latest = $file.LastWriteTime }
    }
    return $latest
}

function Wait-LsuSession {
    param([datetime]$Started, [int]$TimeoutMinutes = 90)
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $lastMove = $null
    while ((Get-Date) -lt $deadline) {
        $activity = Get-LsuActivityTime
        $busy = Test-LsuUpdateBusy
        if ($activity -and $activity -gt $Started.AddSeconds(-2)) {
            if ($null -eq $lastMove -or $activity -gt $lastMove) { $lastMove = $activity }
        }
        $quiet = ($null -ne $lastMove) -and (((Get-Date) - $lastMove).TotalSeconds -ge 45) -and -not $busy
        if ($quiet) { return $true }
        Start-Sleep -Seconds 10
    }
    return $false
}

function Install-LsuPackage {
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$WorkDir,
        [long]$ExpectedBytes
    )
    $free = $null
    try {
        $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive) -ErrorAction Stop
        $free = [int64]$disk.FreeSpace
    }
    catch { }
    if ($null -ne $free -and $free -lt 2GB) {
        throw ("Need about 2 GB free to cache the Lenovo updater. {0:N1} GB is free." -f ($free / 1GB))
    }
    if (-not (Test-Path -LiteralPath $WorkDir)) {
        New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    }
    $name = [IO.Path]::GetFileName(($Url -split '\?')[0])
    if ([string]::IsNullOrWhiteSpace($name)) { $name = 'LenovoCommercialVantage.zip' }
    $zip = Join-Path $WorkDir $name
    $have = 0L
    if (Test-Path -LiteralPath $zip) { $have = [int64](Get-Item -LiteralPath $zip).Length }
    $reuse = ($have -gt 0 -and ($ExpectedBytes -le 0 -or $have -eq $ExpectedBytes))
    if (-not $reuse) {
        Write-LsuLog ("Downloading {0}" -f $Url)
        Write-LsuLog 'The enterprise package is about 657 MB. This is quiet until the download finishes.'
        $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
        if ($curl) {
            & curl.exe -L --fail --retry 3 -C - -o $zip $Url
            if ($LASTEXITCODE -ne 0) { throw "Download failed (curl exited $LASTEXITCODE)." }
        }
        else {
            $wc = New-Object System.Net.WebClient
            $wc.Headers.Add('User-Agent', "LenovoSystemUpdate/$ScriptVersion")
            $wc.DownloadFile($Url, $zip)
        }
    }
    $len = 0L
    if (Test-Path -LiteralPath $zip) { $len = [int64](Get-Item -LiteralPath $zip).Length }
    if ($ExpectedBytes -gt 0 -and $len -ne $ExpectedBytes) {
        throw ("Downloaded {0:N0} bytes, expected {1:N0}. The package was not installed." -f $len, $ExpectedBytes)
    }
    if ($len -lt 10MB) { throw "Download looks empty ($len bytes): $zip" }
    Write-LsuLog ("Package size: {0:N0} bytes" -f $len)

    $appRoot = Join-Path $WorkDir 'package'
    $installer = $null
    if (Test-Path -LiteralPath $appRoot) {
        $installer = Get-ChildItem -LiteralPath $appRoot -Recurse -Filter 'VantageInstaller.exe' -ErrorAction SilentlyContinue |
            Select-Object -First 1
    }
    if (-not $installer) {
        if (Test-Path -LiteralPath $appRoot) {
            Remove-Item -LiteralPath $appRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
        New-Item -ItemType Directory -Path $appRoot -Force | Out-Null
        Write-LsuLog ("Extracting to {0}" -f $appRoot)
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $appRoot)
        $installer = Get-ChildItem -LiteralPath $appRoot -Recurse -Filter 'VantageInstaller.exe' -ErrorAction SilentlyContinue |
            Select-Object -First 1
    }
    if (-not $installer) { throw "VantageInstaller.exe was not in the package." }

    $installArgs = 'Install -Lite -SuHelper'
    Write-LsuLog ("Running {0} {1}" -f $installer.FullName, $installArgs)
    $code = Invoke-LsuProcess -FilePath $installer.FullName -Arguments $installArgs -WorkingDirectory $installer.DirectoryName
    $helperDeadline = (Get-Date).AddMinutes(20)
    while ((Get-Process -Name 'Lenovo.Vantage.InstallerHelper' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $helperDeadline) {
        Start-Sleep -Seconds 5
    }
    if (-not (Test-Path -LiteralPath $SuHelperPath)) {
        throw ("SU Helper was not installed (VantageInstaller exit {0})." -f $code)
    }
    Write-LsuLog ("SU Helper ready: {0}" -f $SuHelperPath)
}

$computer = Get-LsuComputer
Write-LsuLog ("LenovoSystemUpdate {0}" -f $ScriptVersion)
Write-LsuLog ("Computer: {0} {1} | CheckOnly={2} Reboot={3} Force={4} Elevated={5}" -f $computer.Manufacturer, $computer.Model, $CheckOnly.IsPresent, $Reboot.IsPresent, $Force.IsPresent, (Test-LsuElevated))

if (-not $computer.IsLenovo) {
    Write-LsuLog 'Not a Lenovo PC. Nothing downloaded or changed.'
    Complete-Lsu -Code 0
    return
}

if (-not (Test-LsuElevated)) {
    Write-LsuLog 'The Lenovo updater requires elevation.' 'ERROR'
    Complete-Lsu -Code 1
    return
}

try {
    $needInstall = $Force -or -not (Test-Path -LiteralPath $SuHelperPath)
    if ($needInstall) {
        Install-LsuPackage -Url $PackageUrl -WorkDir $WorkingDirectory -ExpectedBytes $PackageBytes
    }
    else {
        Write-LsuLog ("Using installed SU Helper: {0}" -f $SuHelperPath)
    }

    $before = Get-LsuInstalledKeys -Rows (Get-LsuUpdateRows)
    $started = Get-Date
    $suArgs = '-autoupdate -reboottype 0,3 -noreboot'
    if ($CheckOnly) { $suArgs = '-autoupdate -scanonly' }
    elseif ($Reboot) { $suArgs = '-autoupdate -noreboot' }

    $suCode = $null
    foreach ($tryNum in 1, 2) {
        if (Test-LsuUpdateBusy) {
            Write-LsuLog 'A Lenovo update session is already running. Waiting for it to finish.'
            if (-not (Wait-LsuSession -Started $started -TimeoutMinutes 30)) {
                throw 'A Lenovo update session is still running.'
            }
        }
        Write-LsuLog ("Running {0} {1}" -f $SuHelperPath, $suArgs)
        $suCode = Invoke-LsuProcess -FilePath $SuHelperPath -Arguments $suArgs -WorkingDirectory (Split-Path -Parent $SuHelperPath)
        Write-LsuLog ("SU Helper exit {0}." -f $suCode)
        if ($suCode -ne 2 -or $tryNum -eq 2) { break }
        Write-LsuLog 'SU Helper reported the add-in is busy. Waiting, then trying once more.'
        Start-Sleep -Seconds 20
    }
    if ($suCode -eq 1) { throw 'SU Helper rejected the command.' }
    if ($suCode -eq 2) { throw 'The Lenovo update add-in stayed busy.' }
    if ($suCode -eq 3) { throw 'SU Helper returned an unexpected error. The System Update add-in may be missing.' }
    if ($suCode -ne 0) { throw ("SU Helper exited {0}." -f $suCode) }

    Write-LsuLog 'Waiting for the update session to finish.'
    if (-not (Wait-LsuSession -Started $started)) {
        Write-LsuLog 'The update session did not finish before the wait ended. It may still be running.' 'ERROR'
        Complete-Lsu -Code 1
        return
    }
}
catch {
    Write-LsuLog $_.Exception.Message 'ERROR'
    Complete-Lsu -Code 1
    return
}

$rows = @(Get-LsuUpdateRows)
if ($CheckOnly) {
    Write-LsuLog 'Applicable updates:'
    $listed = Write-LsuUpdateRows -Rows $rows -Status 'Applicable'
    if ($listed -gt 0) {
        Write-LsuLog ("Scan found {0} applicable update(s). Nothing was installed." -f $listed)
        Complete-Lsu -Code 2
        return
    }
    Write-LsuLog 'No applicable updates.'
    Complete-Lsu -Code 0
    return
}

$installed = 0
foreach ($row in $rows) {
    if ([string]$row.Status -ne 'Installed') { continue }
    $key = ('{0}|{1}' -f [string]$row.Title, [string]$row.Version)
    if (-not $before.ContainsKey($key)) { $installed++ }
}
Write-LsuLog 'Updates installed by this run:'
$printed = 0
foreach ($row in $rows) {
    if ([string]$row.Status -ne 'Installed') { continue }
    $key = ('{0}|{1}' -f [string]$row.Title, [string]$row.Version)
    if ($before.ContainsKey($key)) { continue }
    $printed += Write-LsuUpdateRows -Rows @($row) -Status 'Installed'
}
if ($printed -eq 0) { Write-LsuLog '  (none)' }

if ($installed -eq 0) {
    Write-LsuLog 'No new Lenovo updates were installed.'
    Complete-Lsu -Code 0
    return
}

if ($Reboot) {
    Write-LsuLog 'Reboot: restarting now (ScreenConnect session will drop).'
    Restart-Computer -Force
    return
}

Write-LsuLog 'Install finished. A restart may be required before every package is active. Not rebooting.' 'WARN'
Complete-Lsu -Code 3010
