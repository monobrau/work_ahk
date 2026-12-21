#Requires -Version 5.1
<#
.SYNOPSIS
    Silent-install SentinelOne Windows agent with a site/group token.

.DESCRIPTION
    Runs an EXE installer with -t (and optional -q), or an MSI with msiexec
    SITE_TOKEN= /qn /norestart. Optional -InstallerUrl downloads the package
    to -InstallerPath first.

    If the URL or file is an MSI but -InstallerPath ends in .exe (common with
    Barracuda/XDR download links that use fileType=.msi), the path is corrected
    and msiexec is used. OLE/MSI magic bytes are checked as a fallback.

    Never hardcode real tokens. Pass -SiteToken at run time (ScToolLauncher).

.PARAMETER SiteToken
    SentinelOne site or group token.

.PARAMETER InstallerPath
    Full path to the EXE or MSI on the endpoint.

.PARAMETER InstallerUrl
    Optional HTTPS URL to download into InstallerPath before install.

.PARAMETER Quiet
    For EXE installs, pass -q (needed on older agent lines). Ignored for MSI.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands). Omit in Backstage.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SiteToken,

    [string]$InstallerPath = 'C:\Windows\Temp\SentinelOneInstaller.exe',

    [string]$InstallerUrl,

    [switch]$Quiet,

    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'SentinelOneInstall'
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

function Test-UrlLooksLikeMsi([string]$Url) {
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    if ($Url -match '(?i)fileType=\.msi') { return $true }
    if ($Url -match '(?i)\.msi(\?|#|$)') { return $true }
    return $false
}

function Test-IsMsiPackage([string]$Path) {
    if ($Path -like '*.msi') { return $true }
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $buf = New-Object byte[] 8
            if ($fs.Read($buf, 0, 8) -lt 8) { return $false }
            # OLE compound document signature used by Windows Installer packages
            return ($buf[0] -eq 0xD0 -and $buf[1] -eq 0xCF -and $buf[2] -eq 0x11 -and $buf[3] -eq 0xE0)
        }
        finally { $fs.Close() }
    }
    catch {
        return $false
    }
}

function Set-PathExtension([string]$Path, [string]$Ext) {
    $dir = Split-Path -Parent $Path
    $base = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    if ([string]::IsNullOrWhiteSpace($base)) { $base = 'SentinelOneInstaller' }
    if ([string]::IsNullOrWhiteSpace($dir)) {
        return ($base + $Ext)
    }
    return (Join-Path $dir ($base + $Ext))
}

if ([string]::IsNullOrWhiteSpace($SiteToken)) {
    Write-ScHost 'ERROR: -SiteToken is required.'
    $script:ExitCode = 2
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

if ([string]::IsNullOrWhiteSpace($InstallerPath)) {
    Write-ScHost 'ERROR: -InstallerPath is required.'
    $script:ExitCode = 2
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# Barracuda/XDR links often use fileType=.msi while the launcher default path is .exe
if (Test-UrlLooksLikeMsi $InstallerUrl) {
    $corrected = Set-PathExtension $InstallerPath '.msi'
    if ($corrected -ne $InstallerPath) {
        Write-ScHost ("URL looks like MSI; using path {0}" -f $corrected)
        $InstallerPath = $corrected
    }
}

if (-not [string]::IsNullOrWhiteSpace($InstallerUrl)) {
    Write-Section 'Downloading installer'
    $parent = Split-Path -Parent $InstallerPath
    if ($parent) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    try {
        Invoke-WebRequest -Uri $InstallerUrl -OutFile $InstallerPath -UseBasicParsing
    }
    catch {
        Write-ScHost ("ERROR: download failed: {0}" -f $_.Exception.Message)
        $script:ExitCode = 4
        Write-ScResult -Code $script:ExitCode
        if ($Exit) { exit $script:ExitCode }
        return
    }
}

if (-not (Test-Path -LiteralPath $InstallerPath)) {
    Write-ScHost ("ERROR: installer not found: {0}" -f $InstallerPath)
    $script:ExitCode = 3
    Write-ScResult -Code $script:ExitCode
    if ($Exit) { exit $script:ExitCode }
    return
}

# If someone saved an MSI as .exe, detect and rename so msiexec gets a .msi path
if ((-not ($InstallerPath -like '*.msi')) -and (Test-IsMsiPackage $InstallerPath)) {
    $msiPath = Set-PathExtension $InstallerPath '.msi'
    Write-ScHost ("Downloaded/local package is MSI (OLE signature); moving to {0}" -f $msiPath)
    if (Test-Path -LiteralPath $msiPath) {
        Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
    }
    Move-Item -LiteralPath $InstallerPath -Destination $msiPath -Force
    $InstallerPath = $msiPath
}

$isMsi = Test-IsMsiPackage $InstallerPath
Write-Section ("Installing from {0} ({1})" -f $InstallerPath, $(if ($isMsi) { 'MSI / msiexec' } else { 'EXE' }))

try {
    if ($isMsi) {
        $instArgs = @(
            '/i', $InstallerPath,
            '/qn',
            '/norestart',
            ('SITE_TOKEN={0}' -f $SiteToken)
        )
        $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $instArgs -Wait -PassThru -NoNewWindow
        $script:ExitCode = $p.ExitCode
        if ($script:ExitCode -eq 3010) {
            Write-ScHost 'msiexec 3010 = success, reboot required.'
            $script:ExitCode = 0
        }
    }
    else {
        $instArgs = @('-t', $SiteToken)
        if ($Quiet) { $instArgs += '-q' }
        $p = Start-Process -FilePath $InstallerPath -ArgumentList $instArgs -Wait -PassThru -NoNewWindow
        $script:ExitCode = $p.ExitCode
    }
}
catch {
    Write-ScHost ("ERROR: install failed: {0}" -f $_.Exception.Message)
    $script:ExitCode = 1
}

Write-Section ("Done. ExitCode={0}" -f $script:ExitCode)
Write-ScResult -Code $script:ExitCode
if ($Exit) { exit $script:ExitCode }
