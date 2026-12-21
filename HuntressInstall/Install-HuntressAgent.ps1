#Requires -Version 5.1
<#
.SYNOPSIS
    Silent-install Huntress Windows agent (download + /ACCT_KEY /ORG_KEY /S).

.DESCRIPTION
    Downloads HuntressInstaller.exe from update.huntress.io using the account key,
    then runs a silent install. Uses the official flag name /ACCT_KEY (not
    /ACCOUNT_KEY -- the latter is ignored and commonly yields a non-zero exit such
    as 53).

    Skips when HuntressAgent service exists unless -Force (rip and replace).
    Never hardcode real keys.

.PARAMETER AccountKey
    Huntress account key (32 chars). Used for download URL and /ACCT_KEY=.

.PARAMETER OrgKey
    Huntress organization key (client short name). Spaces become dashes.

.PARAMETER Tags
    Optional comma-separated agent tags (/TAGS=).

.PARAMETER InstallerPath
    Destination path for the downloaded EXE.

.PARAMETER DownloadTimeoutSec
    Max seconds to wait for download (default 120).

.PARAMETER InstallTimeoutSec
    Max seconds to wait for installer (default 180).

.PARAMETER Force
    Rip and replace: Uninstall.exe /S, kill leftovers, delete Huntress
    folders/services/registry, then install.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands). Omit in Backstage.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$AccountKey,

    [Parameter(Mandatory = $true)]
    [string]$OrgKey,

    [string]$Tags,

    [string]$InstallerPath = '',

    [int]$DownloadTimeoutSec = 120,

    [int]$InstallTimeoutSec = 180,

    [switch]$Force,

    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'HuntressInstall'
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



Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$script:ExitCode = 0

function Write-Section([string]$Message) {
    Write-ScHost "=== $Message ==="
}

function Get-HuntressInstallState {
    $svc = Get-Service -Name 'HuntressAgent' -ErrorAction SilentlyContinue
    $exePaths = @(
        (Join-Path ${env:ProgramFiles} 'Huntress\HuntressAgent.exe')
        (Join-Path ${env:ProgramFiles(x86)} 'Huntress\HuntressAgent.exe')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    [pscustomobject]@{
        Service     = $svc
        ExePaths    = @($exePaths)
        # Service is the install; leftover EXE after a timed-out SC command is not.
        IsPresent   = [bool]$svc
    }
}

function Remove-HuntressRemnants {
    Write-Section 'Rip and replace'
    foreach ($n in @('HuntressRio', 'HuntressUpdater', 'HuntressAgent', 'Huntmon')) {
        Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
    }
    $tk = if (Test-Path -LiteralPath "$env:SystemRoot\SysNative\taskkill.exe") {
        "$env:SystemRoot\SysNative\taskkill.exe"
    } else {
        "$env:SystemRoot\System32\taskkill.exe"
    }
    foreach ($im in @('HuntressInstaller.exe', 'HuntressAgent.exe', 'HuntressUpdater.exe', 'HuntressRio.exe', 'Huntmon.exe')) {
        Write-ScHost ("{0} /F /T /IM {1}" -f $tk, $im)
        & $tk /F /T /IM $im
    }
    $dirs = @(
        (Join-Path ${env:ProgramFiles} 'Huntress')
        (Join-Path ${env:ProgramFiles(x86)} 'Huntress')
    ) | Where-Object { $_ }
    foreach ($d in $dirs) {
        $u = Join-Path $d 'Uninstall.exe'
        if (Test-Path -LiteralPath $u) {
            Write-ScHost ("Running {0} /S" -f $u)
            $up = Start-Process -FilePath $u -ArgumentList '/S' -PassThru
            if ($up -and -not $up.WaitForExit(45000)) {
                Write-ScHost 'Uninstall.exe still running after 45s; continuing wipe.'
            }
        }
    }
    Start-Sleep -Seconds 2
    foreach ($im in @('HuntressInstaller.exe', 'HuntressAgent.exe', 'HuntressUpdater.exe', 'HuntressRio.exe')) {
        & $tk /F /T /IM $im | Out-Null
    }
    $left = @(Get-Process | Where-Object { $_.Name -like '*Huntress*' -and -not $_.HasExited })
    if ($left.Count -gt 0) {
        foreach ($p in $left) { Write-ScHost ("STILL ALIVE {0} PID {1}" -f $p.Name, $p.Id) }
        throw 'Huntress processes still running after taskkill. Do not install yet (Tamper Protection?).'
    }
    foreach ($d in $dirs) {
        if (Test-Path -LiteralPath $d) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
            Write-ScHost ("Removed {0}" -f $d)
        }
    }
    foreach ($k in @('HKLM:\SOFTWARE\Huntress Labs', 'HKLM:\SOFTWARE\WOW6432Node\Huntress Labs')) {
        if (Test-Path $k) {
            Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue
            Write-ScHost ("Removed {0}" -f $k)
        }
    }
    foreach ($n in @('HuntressRio', 'HuntressUpdater', 'HuntressAgent', 'Huntmon')) {
        & "$env:SystemRoot\System32\sc.exe" delete $n | Out-Null
    }
    Write-ScHost 'Wipe done; installing fresh'
}

$AccountKey = $AccountKey.Trim()
$OrgKey = $OrgKey.Trim()
$Tags = if ($null -eq $Tags) { '' } else { $Tags.Trim() }

if ([string]::IsNullOrWhiteSpace($AccountKey) -or [string]::IsNullOrWhiteSpace($OrgKey)) {
    Write-ScHost 'ERROR: -AccountKey and -OrgKey are required.'
    $script:ExitCode = 2
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

if ($AccountKey.Length -ne 32) {
    Write-ScHost ("WARNING: Account key length is {0} (Huntress expects 32). Continuing anyway." -f $AccountKey.Length)
}

if ([string]::IsNullOrWhiteSpace($InstallerPath)) {
    $InstallerPath = Join-Path $env:TEMP 'HuntressInstaller.exe'
}

Write-Section 'Checking for existing Huntress agent'
$existing = Get-HuntressInstallState
if ($existing.Service) {
    Write-ScHost ("Service HuntressAgent: {0} (StartType={1})" -f $existing.Service.Status, $existing.Service.StartType)
} else {
    Write-ScHost 'Service HuntressAgent: not found'
}
if ($existing.ExePaths.Count -gt 0) {
    foreach ($p in $existing.ExePaths) {
        Write-ScHost ("Found {0}" -f $p)
    }
} else {
    Write-ScHost 'HuntressAgent.exe: not found under Program Files'
}

if ($existing.ExePaths.Count -gt 0 -and -not $existing.Service) {
    Write-ScHost 'Leftover HuntressAgent.exe without HuntressAgent service. Continuing install.'
}

if ($Force) {
    Remove-HuntressRemnants
} elseif ($existing.IsPresent) {
    Write-ScHost 'Huntress agent already present. Skipping download and install. Use -Force to rip and replace.'
    $script:ExitCode = 0
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

$InstallerUrl = "https://update.huntress.io/download/$AccountKey/HuntressInstaller.exe"
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }

Write-Section 'Downloading Huntress installer'
Write-ScHost ("URL host: update.huntress.io (account key used in path; not printed)")
try {
    $job = Start-Job -ScriptBlock {
        param($url, $path)
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }
        Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing -ErrorAction Stop
    } -ArgumentList $InstallerUrl, $InstallerPath

    if (-not (Wait-Job $job -Timeout $DownloadTimeoutSec)) {
        Stop-Job $job -ErrorAction SilentlyContinue
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        Write-ScHost ("ERROR: Download timed out after {0} seconds." -f $DownloadTimeoutSec)
        $script:ExitCode = 4
        Write-ScResult -Code $script:ExitCode
        if ($Exit) { exit $script:ExitCode }
        return
    }

    if ($job.State -eq 'Failed') {
        $jobError = Receive-Job $job 2>&1 | Out-String
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        Write-ScHost ("ERROR: Download job failed: {0}" -f $jobError.Trim())
        $script:ExitCode = 4
        Write-ScResult -Code $script:ExitCode
        if ($Exit) { exit $script:ExitCode }
        return
    }

    Receive-Job $job -ErrorAction Stop | Out-Null
    Remove-Job $job -Force -ErrorAction SilentlyContinue
}
catch {
    Write-ScHost ("ERROR: Download failed: {0}" -f $_.Exception.Message)
    $script:ExitCode = 4
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

if (-not (Test-Path -LiteralPath $InstallerPath)) {
    Write-ScHost 'ERROR: Installer file not found after download.'
    $script:ExitCode = 3
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

$fileSize = (Get-Item -LiteralPath $InstallerPath).Length
if ($fileSize -eq 0) {
    Write-ScHost 'ERROR: Installer file is 0 bytes.'
    Remove-Item -LiteralPath $InstallerPath -Force -ErrorAction SilentlyContinue
    $script:ExitCode = 3
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}
Write-ScHost ("Downloaded installer ({0} bytes)." -f $fileSize)

# Official silent flags: /ACCT_KEY (not /ACCOUNT_KEY), /ORG_KEY, optional /TAGS, /S
$argList = @(
    ('/ACCT_KEY={0}' -f $AccountKey),
    ('/ORG_KEY={0}' -f $OrgKey)
)
if (-not [string]::IsNullOrWhiteSpace($Tags)) {
    $argList += ('/TAGS={0}' -f $Tags)
}
$argList += '/S'

Write-Section 'Installing Huntress agent'
Write-ScHost 'Flags: /ACCT_KEY=... /ORG_KEY=... /S  (official names; /ACCOUNT_KEY is invalid)'
Write-ScHost 'Installer log (if present): C:\Windows\Temp\HuntressInstaller.log'

try {
    $proc = Start-Process -FilePath $InstallerPath -ArgumentList $argList -PassThru -Wait:$false
    if (-not $proc.WaitForExit($InstallTimeoutSec * 1000)) {
        Write-ScHost ("ERROR: Install timed out after {0} seconds. Killing process." -f $InstallTimeoutSec)
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $script:ExitCode = 5
        Write-ScResult -Code $script:ExitCode
        if ($Exit) { exit $script:ExitCode }
        return
    }
    $script:ExitCode = [int]$proc.ExitCode
}
catch {
    Write-ScHost ("ERROR: Install failed to start: {0}" -f $_.Exception.Message)
    $script:ExitCode = 1
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

if ($script:ExitCode -eq 0) {
    Write-ScHost 'Huntress installation complete (exit 0).'
}
else {
    Write-ScHost ("WARNING: Installer exited with code {0}." -f $script:ExitCode)
    if ($script:ExitCode -eq 53) {
        Write-ScHost 'NOTE: Exit 53 was commonly seen when /ACCOUNT_KEY= was used instead of /ACCT_KEY=. This script uses /ACCT_KEY=. If it still fails, check C:\Windows\Temp\HuntressInstaller.log and account/org keys.'
    }
    Write-ScHost 'Also verify elevation, outbound access to Huntress, and EDR allowlisting.'
}

Remove-Item -LiteralPath $InstallerPath -Force -ErrorAction SilentlyContinue

Write-ScResult -Code $script:ExitCode
if ($Exit) { exit $script:ExitCode }
