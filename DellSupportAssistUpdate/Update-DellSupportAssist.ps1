#Requires -Version 5.1
<#
.SYNOPSIS
    Updates an already-installed Dell SupportAssist for Home PCs.

.DESCRIPTION
    ScreenConnect Backstage (SYSTEM) and Commands (#!ps). Does not install
    SupportAssist when it is absent. Does not touch OS Recovery, Remediation,
    or TechHub.

    The installer is Dell's current bootstrapper:
    https://downloads.dell.com/serviceability/catalog/SupportAssistInstaller.exe
    Silent switch: /S. The file version of that download is the SupportAssist
    version Dell is shipping, so the target moves when Dell replaces the file.

    -CheckOnly downloads the bootstrapper and compares the installed version
    to that file version. Pass -LatestVersion to compare against a chosen
    version instead. Default action updates when the installed copy is older.
    -Force runs the installer even when the installed version is already current.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Force,
    [string]$InstallerUrl = 'https://downloads.dell.com/serviceability/catalog/SupportAssistInstaller.exe',
    [string]$LatestVersion,
    [string]$WorkingDirectory = (Join-Path $env:ProgramData 'DellSupportAssistUpdate'),
    [switch]$NoExit,
    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'DellSupportAssistUpdate'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'ERROR'; 2 = 'UPDATE_AVAILABLE' }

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

try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    )
}
catch {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
}

function Write-DsaLog {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-ScHost ("[{0}] {1}" -f $Level, $Message)
}

function Test-DsaElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function ConvertTo-DsaVersion {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = ($Text -replace '[^\d\.]', '').Trim('.')
    if ([string]::IsNullOrWhiteSpace($clean)) { return $null }
    $parts = @($clean.Split('.') | Where-Object { $_ -ne '' })
    while ($parts.Count -lt 2) { $parts += '0' }
    if ($parts.Count -gt 4) { $parts = $parts[0..3] }
    try { return [version]($parts -join '.') } catch { return $null }
}

function Get-InstalledDellSupportAssist {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($root in $roots) {
        foreach ($app in @(Get-ItemProperty -Path $root -ErrorAction SilentlyContinue)) {
            $name = [string]$app.DisplayName
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            if ($name -notmatch 'SupportAssist') { continue }
            if ($name -match 'OS Recovery|Remediation|TechHub|Plugin') { continue }
            [void]$rows.Add([pscustomobject]@{
                DisplayName    = $name
                DisplayVersion = [string]$app.DisplayVersion
                Version        = ConvertTo-DsaVersion ([string]$app.DisplayVersion)
                UninstallString = [string]$app.UninstallString
            })
        }
    }
    return @($rows.ToArray())
}

function Test-DsaShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Dsa {
    param([Parameter(Mandatory)][int]$Code)
    Write-ScResult -Code $Code
    $global:LASTEXITCODE = $Code
    try { $global:DellSupportAssistUpdateResultCode = $Code } catch { }
    if (Test-DsaShouldExitProcess) { Write-ScResult -Code $Code; exit $Code }
    Write-DsaLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

function Save-DellSupportAssistInstaller {
    param([string]$Url, [string]$WorkDir)
    if (-not (Test-Path -LiteralPath $WorkDir)) {
        New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    }
    $dest = Join-Path $WorkDir 'SupportAssistInstaller.exe'
    Write-DsaLog ("Downloading {0}" -f $Url)
    $wc = New-Object System.Net.WebClient
    $wc.Headers.Add('User-Agent', "DellSupportAssistUpdate/$ScriptVersion")
    $wc.DownloadFile($Url, $dest)
    $item = Get-Item -LiteralPath $dest -ErrorAction SilentlyContinue
    if (-not $item -or $item.Length -lt 100000) {
        throw "Installer download looks empty: $dest"
    }
    return $dest
}

function Get-DellSupportAssistPackageVersion {
    param([string]$Path)
    $info = (Get-Item -LiteralPath $Path).VersionInfo
    $text = [string]$info.ProductVersion
    if ([string]::IsNullOrWhiteSpace($text)) { $text = [string]$info.FileVersion }
    return $text.Trim()
}

function Install-DellSupportAssist {
    param([string]$Path)
    Write-DsaLog ("Running silent installer: {0} /S" -f $Path)
    $p = Start-Process -FilePath $Path -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
    $code = 0
    if ($p -and $null -ne $p.ExitCode) { $code = [int]$p.ExitCode }
    Write-DsaLog ("Installer exit code: {0}" -f $code)
    return $code
}

Write-DsaLog ("DellSupportAssistUpdate {0}" -f $ScriptVersion)
Write-DsaLog ("CheckOnly={0} Force={1} Elevated={2}" -f $CheckOnly.IsPresent, $Force.IsPresent, (Test-DsaElevated))

$installed = @(Get-InstalledDellSupportAssist)
if ($installed.Count -eq 0) {
    Write-DsaLog 'Dell SupportAssist is not installed. Nothing to update.'
    Complete-Dsa -Code 0
    return
}

foreach ($app in $installed) {
    Write-DsaLog ("Installed: {0} {1}" -f $app.DisplayName, $app.DisplayVersion)
}

$installerPath = $null
if ([string]::IsNullOrWhiteSpace($LatestVersion)) {
    try {
        $installerPath = Save-DellSupportAssistInstaller -Url $InstallerUrl -WorkDir $WorkingDirectory
        $LatestVersion = Get-DellSupportAssistPackageVersion -Path $installerPath
    }
    catch {
        Write-DsaLog ("Could not read the current SupportAssist installer. {0}" -f $_.Exception.Message) 'ERROR'
        Complete-Dsa -Code 1
        return
    }
}
$target = ConvertTo-DsaVersion $LatestVersion
if (-not $target) {
    Write-DsaLog ("SupportAssist target '{0}' is not a version." -f $LatestVersion) 'ERROR'
    Complete-Dsa -Code 1
    return
}
Write-DsaLog ("Target version: {0}" -f $LatestVersion)

$current = $installed | Sort-Object { $_.Version } -Descending | Select-Object -First 1
$behind = $true
if ($current.Version -and $target -and $current.Version -ge $target) { $behind = $false }

if ($CheckOnly) {
    if ($behind) {
        Write-DsaLog ("Update available: {0} -> {1}" -f $current.DisplayVersion, $LatestVersion)
        Complete-Dsa -Code 2
    }
    else {
        Write-DsaLog 'Installed SupportAssist is at or above the target.'
        Complete-Dsa -Code 0
    }
    return
}

if (-not $behind -and -not $Force) {
    Write-DsaLog 'Installed SupportAssist is at or above the target. Use -Force to run the installer anyway.'
    Complete-Dsa -Code 0
    return
}

if (-not (Test-DsaElevated)) {
    Write-DsaLog 'Update requires elevation.' 'ERROR'
    Complete-Dsa -Code 1
    return
}

if (-not $installerPath) {
    try {
        $installerPath = Save-DellSupportAssistInstaller -Url $InstallerUrl -WorkDir $WorkingDirectory
    }
    catch {
        Write-DsaLog ("Could not download the SupportAssist installer. {0}" -f $_.Exception.Message) 'ERROR'
        Complete-Dsa -Code 1
        return
    }
}
$installCode = Install-DellSupportAssist -Path $installerPath
$after = @(Get-InstalledDellSupportAssist)
foreach ($app in $after) {
    Write-DsaLog ("After install: {0} {1}" -f $app.DisplayName, $app.DisplayVersion)
}

$ok = @(0, 3010, 1641) -contains $installCode
if (-not $ok) {
    Write-DsaLog 'Installer failed.' 'ERROR'
    Complete-Dsa -Code 1
    return
}

if ($installCode -eq 3010 -or $installCode -eq 1641) {
    Write-DsaLog 'Reboot required to finish the SupportAssist update.' 'WARN'
    Complete-Dsa -Code $installCode
    return
}

Complete-Dsa -Code 0
