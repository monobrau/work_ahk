#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only inventory of runtimes and app dependencies for DepMap (v1.2).

.DESCRIPTION
    Collects installed .NET Framework / modern .NET / VC++ redistributables plus
    Java, legacy EOL runtimes, data-access drivers, app runtimes, Python/Node,
    WebView2, and bundled OpenSSL/log4j finds. Core inventory (registry/kinds/DNIM)
    always runs first; then scans common app folders for runtimeconfig, deps.json,
    exe.config, PE imports, and app-local VC++ DLLs. Posts one JSON payload to
    DepMap POST /api/v1/inventory. Never uninstalls or changes services. Works
    without DNIM; optional -DnimPath or -DownloadDnim. Contract: schema_version 1
    inventory body (see PAYLOAD.md).

.PARAMETER DepMapUrl
    DepMap base URL or full /api/v1/inventory URL.

.PARAMETER DepMapToken
    Write-only bearer token (fingerprint logged only).

.PARAMETER Client
    Client/org label stored with the snapshot.

.PARAMETER DnimPath
    Path to dnim-win-*.exe for read-only scan / update --what-if.

.PARAMETER DownloadDnim
    Opt-in download of DNIM. Requires -DnimSha256 (and uses -DnimDownloadUrl).

.PARAMETER DnimSha256
    Expected SHA256 hex of the DNIM binary when downloading.

.PARAMETER DnimDownloadUrl
    Direct URL for dnim-win-x64.exe (required with -DownloadDnim).

.PARAMETER MaxScanSeconds
    Wall-clock budget for file/PE scanning (starts after core inventory). Default 1500.

.PARAMETER MaxFiles
    Max files considered while walking trees. Default 100000.

.PARAMETER MaxPeFiles
    Max PE files to parse for imports. Default 20000.

.PARAMETER MaxFileBytes
    Skip files larger than this when reading configs/PE. Default 40MB.

.PARAMETER SkipAppScan
    Skip Program Files / user app dependency walking.

.PARAMETER SelfTest
    Run built-in parser/normalization checks on synthetic inputs, then exit.

.PARAMETER NoExit
    Keep the PowerShell host open.

.PARAMETER Exit
    Always exit with a result code (Commands / Automate).
#>
[CmdletBinding()]
param(
    [string]$DepMapUrl,
    [string]$DepMapToken,
    [string]$Client,
    [string]$ScSession,
    [string]$DnimPath,
    [switch]$DownloadDnim,
    [string]$DnimSha256,
    [string]$DnimDownloadUrl,
    [int]$MaxScanSeconds = 1500,
    [int]$MaxFiles = 100000,
    [int]$MaxPeFiles = 20000,
    [int]$MaxFileBytes = 41943040,
    [switch]$SkipAppScan,
    [switch]$SelfTest,
    [switch]$NoExit,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ScriptVersion = '1.2.0'
$script:ExitCode = 0
$script:ConsoleBudget = 3200
$script:ConsoleUsed = 0
$script:ProgramDataRoot = $env:ProgramData
if ([string]::IsNullOrWhiteSpace($script:ProgramDataRoot)) {
    $script:ProgramDataRoot = $env:TEMP
}
if ([string]::IsNullOrWhiteSpace($script:ProgramDataRoot)) {
    try { $script:ProgramDataRoot = [IO.Path]::GetTempPath() } catch { $script:ProgramDataRoot = '.' }
}
$script:DataRoot = Join-Path $script:ProgramDataRoot 'DepMap'
$script:LogDir = Join-Path $script:DataRoot 'logs'
$script:LogPath = Join-Path $script:LogDir ("runtime-inventory-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
$script:FilesScanned = 0
$script:FilesSkipped = 0
$script:PeParsed = 0
$script:Truncated = $false
$script:Partial = $false
$script:CoreComplete = $false
$script:PeTruncated = $false
$script:TimeTruncated = $false
$script:TruncateReason = ''
$script:Errors = New-Object System.Collections.Generic.List[string]
$script:BundledLibraries = New-Object System.Collections.Generic.List[object]
# PE/app scan deadline is armed after core inventory (registry + DNIM) finishes.
$script:ScanDeadline = [datetime]::MaxValue

try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor
        [Net.SecurityProtocolType]::Tls12
    )
}
catch {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
}

function Write-RiLog {
    param([string]$Message, [string]$Level = 'INFO')
    try {
        if (-not (Test-Path -LiteralPath $script:LogDir)) {
            New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
        }
        if (-not $script:RiLogRetentionDone) {
            $script:RiLogRetentionDone = $true
            $old = @(Get-ChildItem -LiteralPath $script:LogDir -ErrorAction SilentlyContinue |
                Where-Object { -not $_.PSIsContainer -and $_.Name -like 'runtime-inventory-*.log' } |
                Sort-Object LastWriteTime -Descending)
            if ($old.Count -gt 30) {
                $old | Select-Object -Skip 30 | ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                }
            }
        }
        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Add-Content -LiteralPath $script:LogPath -Value ("[{0}][{1}] {2}" -f $ts, $Level, $Message) -Encoding UTF8
    }
    catch { }
}

function Write-RiHost {
    param([string]$Message)
    $line = if ($null -eq $Message) { '' } else { [string]$Message }
    $line = $line -replace '[\r\n]+', ' '
    if ($line.Length -gt 100) { $line = $line.Substring(0, 97) + '...' }
    $need = $line.Length + 1
    if (($script:ConsoleUsed + $need) -gt $script:ConsoleBudget) {
        if ($script:ConsoleUsed -lt ($script:ConsoleBudget - 80)) {
            $remain = $script:ConsoleBudget - $script:ConsoleUsed - 40
            if ($remain -gt 20) {
                Write-Host ($line.Substring(0, [Math]::Min($line.Length, $remain)) + '...')
                $script:ConsoleUsed = $script:ConsoleBudget
            }
        }
        return
    }
    Write-Host $line
    $script:ConsoleUsed += $need
}

function Add-RiError {
    param([string]$Message)
    if ([string]::IsNullOrWhiteSpace($Message)) { return }
    [void]$script:Errors.Add($Message)
    Write-RiLog $Message 'ERROR'
}

function Set-TruncateReason {
    param(
        [string]$Reason,
        [switch]$Core
    )
    if ($Core) {
        # Core inventory cut short: whole scan is low-confidence.
        $script:Truncated = $true
        $script:CoreComplete = $false
    }
    else {
        # PE/app evidence only: keep truncated=false when core finished.
        $script:Partial = $true
    }
    if ($Reason -eq 'pe') { $script:PeTruncated = $true }
    if ($Reason -eq 'time') { $script:TimeTruncated = $true }
    if ([string]::IsNullOrWhiteSpace($script:TruncateReason)) {
        $script:TruncateReason = $Reason
    }
    elseif ($script:TruncateReason -notmatch [regex]::Escape($Reason)) {
        $script:TruncateReason = $script:TruncateReason + ',' + $Reason
    }
}

function Start-RiPeScanBudget {
    $script:ScanDeadline = [datetime]::UtcNow.AddSeconds([Math]::Max(30, $MaxScanSeconds))
    Write-RiLog ("PE/app scan budget armed seconds={0} deadline_utc={1:o}" -f $MaxScanSeconds, $script:ScanDeadline)
}

function Get-TokenFingerprint {
    param([string]$Token)
    if ([string]::IsNullOrWhiteSpace($Token)) { return '(none)' }
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($Token)
            $hash = $sha.ComputeHash($bytes)
            $hex = ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
            return $hex.Substring(0, [Math]::Min(12, $hex.Length))
        }
        finally { $sha.Dispose() }
    }
    catch { return '(fingerprint-error)' }
}

function Resolve-DepMapConfig {
    param([string]$Url, [string]$Token, [string]$ClientName)
    $cfgUrl = $Url
    $cfgToken = $Token
    $cfgClient = $ClientName
    if ([string]::IsNullOrWhiteSpace($cfgUrl)) { $cfgUrl = [Environment]::GetEnvironmentVariable('DEPMAP_URL') }
    if ([string]::IsNullOrWhiteSpace($cfgToken)) { $cfgToken = [Environment]::GetEnvironmentVariable('DEPMAP_TOKEN') }
    if ([string]::IsNullOrWhiteSpace($cfgClient)) { $cfgClient = [Environment]::GetEnvironmentVariable('DEPMAP_CLIENT') }
    $jsonPath = Join-Path $env:ProgramData 'DepMap\config.json'
    if (([string]::IsNullOrWhiteSpace($cfgUrl) -or [string]::IsNullOrWhiteSpace($cfgToken) -or [string]::IsNullOrWhiteSpace($cfgClient)) -and
        (Test-Path -LiteralPath $jsonPath)) {
        try {
            $obj = [IO.File]::ReadAllText($jsonPath) | ConvertFrom-Json
            if ([string]::IsNullOrWhiteSpace($cfgUrl) -and $obj.DepMapUrl) { $cfgUrl = [string]$obj.DepMapUrl }
            if ([string]::IsNullOrWhiteSpace($cfgToken) -and $obj.DepMapToken) { $cfgToken = [string]$obj.DepMapToken }
            if ([string]::IsNullOrWhiteSpace($cfgClient) -and $obj.Client) { $cfgClient = [string]$obj.Client }
        }
        catch {
            Add-RiError ("config.json parse failed: {0}" -f $_.Exception.Message)
        }
    }
    return [pscustomobject]@{
        DepMapUrl   = if ($null -eq $cfgUrl) { '' } else { $cfgUrl.Trim() }
        DepMapToken = if ($null -eq $cfgToken) { '' } else { $cfgToken.Trim() }
        Client      = if ($null -eq $cfgClient) { '' } else { $cfgClient.Trim() }
    }
}

function Get-MachineGuid {
    param([string]$Fallback = '')
    try {
        $g = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -ErrorAction Stop).MachineGuid
        if (-not [string]::IsNullOrWhiteSpace($g)) { return $g.Trim() }
    }
    catch { }
    if (-not [string]::IsNullOrWhiteSpace($Fallback)) { return $Fallback.Trim() }
    return 'unknown-device'
}

function Get-OsFacts {
    $facts = [ordered]@{
        caption   = ''
        version   = ''
        build     = ''
        edition   = ''
        arch      = 'x64'
        is_server = $false
    }
    $regArch = ''
    try { $regArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    $wow = [string]$env:PROCESSOR_ARCHITEW6432
    $proc = [string]$env:PROCESSOR_ARCHITECTURE
    if ($wow -eq 'AMD64' -or $regArch -eq 'AMD64' -or $proc -eq 'AMD64') { $facts.arch = 'x64' }
    elseif ($wow -eq 'ARM64' -or $regArch -eq 'ARM64' -or $proc -eq 'ARM64') { $facts.arch = 'arm64' }
    else { $facts.arch = 'x86' }

    try {
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        if ($cv.ProductName) { $facts.caption = [string]$cv.ProductName }
        if ($cv.DisplayVersion) { $facts.version = [string]$cv.DisplayVersion }
        elseif ($cv.ReleaseId) { $facts.version = [string]$cv.ReleaseId }
        if ($cv.CurrentBuild) { $facts.build = [string]$cv.CurrentBuild }
        elseif ($cv.CurrentBuildNumber) { $facts.build = [string]$cv.CurrentBuildNumber }
        if ($cv.EditionID) { $facts.edition = [string]$cv.EditionID }
        if ($facts.caption -match '(?i)server' -or $facts.edition -match '(?i)Server') { $facts.is_server = $true }
    }
    catch {
        Add-RiError ("OS registry read failed: {0}" -f $_.Exception.Message)
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os.Caption) { $facts.caption = [string]$os.Caption }
        if ($os.BuildNumber) { $facts.build = [string]$os.BuildNumber }
        if ($os.Version) { if (-not $facts.version) { $facts.version = [string]$os.Version } }
        if ([int]$os.ProductType -ne 1) { $facts.is_server = $true }
    }
    catch {
        try {
            $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
            if ($os.Caption) { $facts.caption = [string]$os.Caption }
            if ($os.BuildNumber) { $facts.build = [string]$os.BuildNumber }
            if ($os.Version) { if (-not $facts.version) { $facts.version = [string]$os.Version } }
            if ([int]$os.ProductType -ne 1) { $facts.is_server = $true }
        }
        catch { }
    }
    return [pscustomobject]$facts
}

function Test-ScanBudget {
    if ([datetime]::UtcNow -ge $script:ScanDeadline) {
        Set-TruncateReason 'time'
        return $false
    }
    if ($script:FilesScanned -ge $MaxFiles) {
        Set-TruncateReason 'files'
        return $false
    }
    return $true
}

function Get-NativeArch {
    $reg = ''
    try { $reg = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    $wow = [string]$env:PROCESSOR_ARCHITEW6432
    $proc = [string]$env:PROCESSOR_ARCHITECTURE
    if ($wow -eq 'AMD64' -or $reg -eq 'AMD64' -or $proc -eq 'AMD64') { return 'x64' }
    if ($wow -eq 'ARM64' -or $reg -eq 'ARM64' -or $proc -eq 'ARM64') { return 'arm64' }
    return 'x86'
}

# Single built-in lifecycle / EOL table (Microsoft + common third-party hints).
# Modern .NET majors: phases as of 2026-12 (dotnet.microsoft.com support policy).
# .NET Framework: 3.5 and 4.6.2+ / 4.7.2 / 4.8.x are supported OS components;
# 4.5.2-4.6.1 are EOL. Java vendors: Temurin LTS tracked coarsely by major.
function Get-DotNetSupportPhaseLocal {
    param([int]$Major)
    switch ($Major) {
        { $_ -le 9 } { return 'eol' }
        10 { return 'active' }
        11 { return 'active' }
        default { return 'unknown' }
    }
}

function Test-FrameworkIsEol {
    param([string]$VersionLabel)
    $v = ($VersionLabel -replace '[^\d\.]', '')
    if ($v -eq '3.5' -or $v -eq '3.5.0') { return $false }
    if ($v -match '^4\.8') { return $false }
    if ($v -match '^4\.7') { return $false }
    if ($v -eq '4.6.2') { return $false }
    if ($v -match '^4\.6(\.0|\.1)?$') { return $true }
    if ($v -match '^4\.5') { return $true }
    if ($v -match '^4\.0' -or $v -eq '4' -or $v -eq '4.x') { return $true }
    if ($v -match '^2\.|^3\.0|^1\.') { return $true }
    return $false
}

function ConvertTo-RiVersion {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = ($Text -replace '[^\d\.].*$', '')
    if ([string]::IsNullOrWhiteSpace($clean)) { return $null }
    try { return [version]$clean } catch {
        $parts = @($clean -split '\.')
        while ($parts.Count -lt 2) { $parts += '0' }
        try { return [version](($parts[0..([Math]::Min(3, $parts.Count - 1))] -join '.')) } catch { return $null }
    }
}

function Normalize-RiVersionString {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) {
        return [pscustomobject]@{ Normalized = ''; Raw = '' }
    }
    $raw = [string]$Text.Trim()
    $s = $raw
    $s = $s -replace '^(?i)(v|version\s*|ver\.?\s*)', ''
    $s = $s -replace '(?i)\s*\((x86|x64|amd64|arm64|wow64|release|rtm|gdr|qfe)\).*$', ''
    $s = $s -replace '(?i)[\s_\-]+(x86|x64|amd64|arm64)$', ''
    $s = $s.Trim()
    $m = [regex]::Match($s, '(\d+(?:\.\d+){0,3})')
    $norm = if ($m.Success) { $m.Groups[1].Value } else { '' }
    if ($norm -match '^\d+$') { $norm = $norm + '.0' }
    return [pscustomobject]@{ Normalized = $norm; Raw = $raw }
}

function Get-FileVersionInfoSafe {
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
        return [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    }
    catch { return $null }
}

function Get-VersionFromFileResource {
    param([string]$Path)
    $fvi = Get-FileVersionInfoSafe -Path $Path
    if (-not $fvi) { return [pscustomobject]@{ Normalized = ''; Raw = ''; Product = ''; Company = '' } }
    $raw = ''
    if ($fvi.FileVersion) { $raw = [string]$fvi.FileVersion }
    elseif ($fvi.ProductVersion) { $raw = [string]$fvi.ProductVersion }
    $n = Normalize-RiVersionString -Text $raw
    return [pscustomobject]@{
        Normalized = $n.Normalized
        Raw        = $n.Raw
        Product    = if ($fvi.ProductName) { [string]$fvi.ProductName } else { '' }
        Company    = if ($fvi.CompanyName) { [string]$fvi.CompanyName } else { '' }
    }
}

function Format-InstallDate {
    param($Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    if ($s -match '^\d{8}$') {
        return ('{0}-{1}-{2}' -f $s.Substring(0, 4), $s.Substring(4, 2), $s.Substring(6, 2))
    }
    return $s.Trim()
}

function Get-UninstallApps {
    $list = New-Object System.Collections.Generic.List[object]
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($p in $paths) {
        $isWow = ($p -match 'WOW6432Node')
        foreach ($e in @(Get-ItemProperty -Path $p -ErrorAction SilentlyContinue)) {
            if ([string]::IsNullOrWhiteSpace($e.DisplayName)) { continue }
            $loc = ''
            if ($e.InstallLocation) { $loc = [string]$e.InstallLocation }
            elseif ($e.DisplayIcon) {
                $icon = [string]$e.DisplayIcon
                if ($icon.StartsWith('"')) {
                    $m = [regex]::Match($icon, '^"([^"]+)"')
                    if ($m.Success) { $icon = $m.Groups[1].Value }
                }
                else { $icon = ($icon -split ',')[0] }
                try { $loc = [IO.Path]::GetDirectoryName($icon) } catch { $loc = '' }
            }
            $arch = if ($isWow) { 'x86' } else { Get-NativeArch }
            [void]$list.Add([pscustomobject]@{
                    DisplayName     = [string]$e.DisplayName
                    Publisher       = if ($e.Publisher) { [string]$e.Publisher } else { '' }
                    Version         = if ($e.DisplayVersion) { [string]$e.DisplayVersion } else { '' }
                    Location        = if ($loc) { $loc.TrimEnd('\') } else { '' }
                    InstallDate     = Format-InstallDate $e.InstallDate
                    UninstallArch   = $arch
                    RegistryPath    = [string]$e.PSPath
                })
        }
    }
    return $list.ToArray()
}

function Test-IsGenericFolderName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $true }
    $n = $Name.Trim()
    $generic = @(
        'bin', 'x64', 'x86', 'x86_64', 'amd64', 'i386', 'i686', 'arm64', 'arm',
        'lib', 'libs', 'dll', 'exe', 'binaries', 'native', 'win32', 'win64',
        'win-x64', 'win-x86', 'win-arm64', 'runtimes', 'runtime', 'language',
        'languages', 'locale', 'locales', 'resources', 'content', 'data',
        'release', 'debug', 'releases', 'debugs', 'netcoreapp', 'program files',
        'program files (x86)', 'programdata', 'common files', 'windows', 'system32',
        'syswow64', 'app', 'apps', 'tools', 'tool', 'plugins', 'plugin', 'drivers'
    )
    if ($generic -contains $n.ToLowerInvariant()) { return $true }
    if ($n -match '^(?i)net\d+(\.\d+)*$') { return $true }
    if ($n -match '^\d+(\.\d+){1,3}$') { return $true }
    if ($n -match '^(?i)v?\d+(\.\d+){1,3}(-\w+)?$') { return $true }
    return $false
}

function Test-IsRuntimeOwnedPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path -replace '/', '\'
    if ($p -match '(?i)\\dotnet\\(shared|sdk|host|packs|templates)(\\|$)') { return $true }
    if ($p -match '(?i)\\Microsoft\.NET(\\|$)') { return $true }
    if ($p -match '(?i)\\Microsoft Visual Studio\\[\d\.]+\\VC\\Redist(\\|$)') { return $true }
    if ($p -match '(?i)\\Microsoft Visual C\+\+(\\|$)') { return $true }
    if ($p -match '(?i)\\(Java|jre|jdk|jre-\d+|jdk-\d+)(\\|$)') { return $true }
    if ($p -match '(?i)\\(Eclipse Adoptium|AdoptOpenJDK|Amazon Corretto|Zulu|Microsoft\\jdk|IBM\\Semeru|Semeru)(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\(Microsoft\.NET|assembly)(\\|$)') { return $true }
    if ($p -match '(?i)\\WinSxS(\\|$)') { return $true }
    return $false
}

function Test-IsNonAppScanPath {
    # Skip OS / cache / driver stores that burn PE budget without app evidence.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path -replace '/', '\'
    if ($p -match '(?i)\\\$Recycle\.Bin(\\|$)') { return $true }
    if ($p -match '(?i)\\Recycler(\\|$)') { return $true }
    if ($p -match '(?i)\\System Volume Information(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\Installer(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\WinSxS(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\servicing(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\SoftwareDistribution(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\assembly(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\(System32|SysWOW64)\\DriverStore(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\System32\\Drivers(\\|$)') { return $true }
    if ($p -match '(?i)\\Windows\\Prefetch(\\|$)') { return $true }
    if ($p -match '(?i)\\Package Cache(\\|$)') { return $true }
    if ($p -match '(?i)\\WindowsApps(\\|$)') { return $true }
    if ($p -match '(?i)\\AppData\\Local\\Temp(\\|$)') { return $true }
    if ($p -match '(?i)\\AppData\\Local\\Microsoft\\Windows\\INetCache(\\|$)') { return $true }
    if ($p -match '(?i)\\AppData\\Local\\Microsoft\\Windows\\WebCache(\\|$)') { return $true }
    if ($p -match '(?i)\\AppData\\Local\\NuGet(\\|$)') { return $true }
    if ($p -match '(?i)\\AppData\\Local\\pip(\\|$)') { return $true }
    if ($p -match '(?i)\\AppData\\Local\\npm-cache(\\|$)') { return $true }
    if ($p -match '(?i)\\ProgramData\\Microsoft\\Windows\\WER(\\|$)') { return $true }
    if ($p -match '(?i)\\DeliveryOptimization(\\|$)') { return $true }
    return $false
}

function Get-AppRootHint {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $full = $Path
    try { $full = [IO.Path]::GetFullPath($Path) } catch { }
    $dir = $full
    try {
        if (Test-Path -LiteralPath $full -PathType Leaf) {
            $dir = [IO.Path]::GetDirectoryName($full)
        }
    }
    catch { }
    if ([string]::IsNullOrWhiteSpace($dir)) { return '' }

    $parts = @($dir -split '[\\/]' | Where-Object { $_ -ne '' })
    if ($parts.Count -eq 0) { return '' }

    $anchor = -1
    $productDepth = 1
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $pl = $parts[$i].ToLowerInvariant()
        if ($pl -eq 'program files' -or $pl -eq 'program files (x86)' -or $pl -eq 'programdata') {
            $anchor = $i
            $productDepth = 1
            if (($i + 1) -lt $parts.Count -and $parts[$i + 1].ToLowerInvariant() -eq 'common files') {
                $productDepth = 2
            }
            break
        }
        if ($pl -eq 'users' -and ($i + 3) -lt $parts.Count) {
            $rest = ($parts[($i + 2)..([Math]::Min($i + 4, $parts.Count - 1))] -join '\').ToLowerInvariant()
            if ($rest -match '^appdata\\local\\programs') {
                $anchor = $i + 4
                $productDepth = 1
                break
            }
        }
    }

    if ($anchor -ge 0) {
        $start = $anchor + 1
        if ($productDepth -eq 2 -and ($start + 1) -lt $parts.Count) {
            # Common Files\Vendor -> prefer Vendor\Product when present
            $vendorIdx = $start + 1
            $productIdx = $vendorIdx + 1
            if ($productIdx -lt $parts.Count -and -not (Test-IsGenericFolderName -Name $parts[$productIdx])) {
                return ($parts[$vendorIdx] + '\' + $parts[$productIdx])
            }
            if ($vendorIdx -lt $parts.Count) { return $parts[$vendorIdx] }
        }
        elseif ($start -lt $parts.Count) {
            $vendor = $parts[$start]
            $product = if (($start + 1) -lt $parts.Count) { $parts[$start + 1] } else { '' }
            if ($product -and -not (Test-IsGenericFolderName -Name $product) -and -not (Test-IsGenericFolderName -Name $vendor)) {
                return ($vendor + '\' + $product)
            }
            if (-not (Test-IsGenericFolderName -Name $vendor)) { return $vendor }
            if ($product -and -not (Test-IsGenericFolderName -Name $product)) { return $product }
        }
    }

    # Walk up past generic / version leaf folders
    $cur = $dir
    for ($g = 0; $g -lt 8; $g++) {
        $leaf = ''
        try { $leaf = [IO.Path]::GetFileName($cur) } catch { break }
        if (-not (Test-IsGenericFolderName -Name $leaf)) { return $leaf }
        $parent = ''
        try { $parent = [IO.Path]::GetDirectoryName($cur) } catch { break }
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $cur) { break }
        $cur = $parent
    }
    try { return [IO.Path]::GetFileName($dir) } catch { return '' }
}

function Resolve-OwningApp {
    param([string]$Path, [object[]]$Apps)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Name = ''; Publisher = ''; Version = '' }
    }
    if (Test-IsRuntimeOwnedPath -Path $Path) {
        return [pscustomobject]@{ Name = ''; Publisher = ''; Version = '' }
    }
    $full = $Path
    try { $full = [IO.Path]::GetFullPath($Path) } catch { }
    $dir = $full
    try {
        if (Test-Path -LiteralPath $full -PathType Leaf) {
            $dir = [IO.Path]::GetDirectoryName($full)
        }
    }
    catch { }
    $best = $null
    $bestLen = -1
    foreach ($a in @($Apps)) {
        if (-not $a.Location) { continue }
        $loc = $a.Location.TrimEnd('\')
        if ($dir.StartsWith($loc, [StringComparison]::OrdinalIgnoreCase) -and $loc.Length -gt $bestLen) {
            $best = $a
            $bestLen = $loc.Length
        }
    }

    $name = ''
    $publisher = ''
    $version = ''
    if ($best) {
        $name = [string]$best.DisplayName
        $publisher = [string]$best.Publisher
        $version = [string]$best.Version
    }

    $hint = Get-AppRootHint -Path $full
    if ($hint) {
        # Prefer folder-derived product when uninstall name is missing or looks like a leaf/component
        if ([string]::IsNullOrWhiteSpace($name) -or (Test-IsGenericFolderName -Name $name) -or ($name -match '^\d+(\.\d+)+$')) {
            $name = $hint
        }
        elseif ($hint -match '(?i)^FANUC' -and $name -notmatch '(?i)FANUC') {
            $name = $hint
        }
        elseif ($name -match '(?i)ROBOGUIDE' -and $hint -match '(?i)FANUC\\ROBOGUIDE') {
            $name = 'FANUC\ROBOGUIDE'
        }
    }

    # Prefer CompanyName/ProductName from nearby exe when still weak
    if ([string]::IsNullOrWhiteSpace($publisher) -or (Test-IsGenericFolderName -Name $name)) {
        $exeProbe = $null
        if ($full -match '(?i)\.exe$') { $exeProbe = $full }
        else {
            try {
                $cands = @(Get-ChildItem -LiteralPath $dir -Filter '*.exe' -File -ErrorAction SilentlyContinue | Select-Object -First 3)
                if ($cands.Count -gt 0) { $exeProbe = $cands[0].FullName }
            }
            catch { }
        }
        if ($exeProbe) {
            $meta = Get-VersionFromFileResource -Path $exeProbe
            if ($meta.Company -and [string]::IsNullOrWhiteSpace($publisher)) { $publisher = $meta.Company }
            if ($meta.Product -and ((Test-IsGenericFolderName -Name $name) -or [string]::IsNullOrWhiteSpace($name))) {
                $name = $meta.Product
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($name) -and $hint) { $name = $hint }
    return [pscustomobject]@{ Name = $name; Publisher = $publisher; Version = $version }
}

function New-RuntimeRow {
    param(
        [string]$Kind,
        [string]$Version,
        [string]$Arch,
        [string]$DisplayName,
        [string]$InstallSource,
        [string]$SupportPhase = '',
        [string]$VcYear = '',
        [string]$Family = '',
        [string]$Product = '',
        [string]$Vendor = '',
        [string]$InstallPath = '',
        [string]$InstallDate = '',
        [object]$IsEol = $null,
        [string]$VersionRaw = ''
    )
    $norm = Normalize-RiVersionString -Text $Version
    $verOut = if ($norm.Normalized) { $norm.Normalized } else { $Version }
    $rawOut = if ($VersionRaw) { $VersionRaw } elseif ($norm.Raw) { $norm.Raw } else { $Version }
    $row = [ordered]@{
        kind           = $Kind
        version        = $verOut
        version_raw    = $rawOut
        arch           = $Arch
        display_name   = $DisplayName
        install_source = $InstallSource
    }
    if ($Family) { $row.family = $Family }
    if ($Product) { $row.product = $Product }
    if ($Vendor) { $row.vendor = $Vendor }
    if ($InstallPath) { $row.install_path = $InstallPath }
    if ($InstallDate) { $row.install_date = $InstallDate }
    if ($null -ne $IsEol) { $row.is_eol = [bool]$IsEol }
    if ($SupportPhase) { $row.support_phase = $SupportPhase }
    if ($Kind -eq 'vcredist' -and $VcYear) { $row.vc_year = $VcYear }
    return $row
}

function Get-FrameworkReleaseLabel {
    param([int]$Release)
    if ($Release -ge 533320) { return '4.8.1' }
    if ($Release -ge 528040) { return '4.8' }
    if ($Release -ge 461808) { return '4.7.2' }
    if ($Release -ge 461308) { return '4.7.1' }
    if ($Release -ge 460798) { return '4.7' }
    if ($Release -ge 394802) { return '4.6.2' }
    if ($Release -ge 394254) { return '4.6.1' }
    if ($Release -ge 393295) { return '4.6' }
    if ($Release -ge 379893) { return '4.5.2' }
    if ($Release -ge 378675) { return '4.5.1' }
    if ($Release -ge 378389) { return '4.5' }
    return '4.0'
}

function Get-FrameworkRuntimes {
    $list = New-Object System.Collections.Generic.List[object]
    $arch = Get-NativeArch
    $release = 0
    try {
        $release = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
    }
    catch { }
    if ($release -gt 0) {
        $label = Get-FrameworkReleaseLabel -Release $release
        $eol = Test-FrameworkIsEol -VersionLabel $label
        $phase = if ($eol) { 'eol' } else { 'active' }
        [void]$list.Add((New-RuntimeRow -Kind 'dotnet-framework' -Version $label -Arch $arch `
                -DisplayName ('.NET Framework {0} (Release={1})' -f $label, $release) `
                -InstallSource 'msi' -SupportPhase $phase -Family 'dotnet-framework' `
                -Product ('.NET Framework {0}' -f $label) -Vendor 'Microsoft' -IsEol $eol `
                -VersionRaw ([string]$release)))
    }
    try {
        $net35 = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop
        if ([int]$net35.Install -eq 1) {
            [void]$list.Add((New-RuntimeRow -Kind 'dotnet-framework' -Version '3.5' -Arch $arch `
                    -DisplayName '.NET Framework 3.5' -InstallSource 'msi' -SupportPhase 'active' `
                    -Family 'dotnet-framework' -Product '.NET Framework 3.5' -Vendor 'Microsoft' -IsEol $false))
        }
    }
    catch { }
    return $list.ToArray()
}

function Get-DotNetInstallRoots {
    $list = New-Object System.Collections.Generic.List[object]
    $candidates = @(
        @{ Root = (Join-Path $env:ProgramFiles 'dotnet'); Arch = 'x64' }
        @{ Root = (Join-Path ${env:ProgramFiles(x86)} 'dotnet'); Arch = 'x86' }
    )
    if ((Get-NativeArch) -eq 'arm64') {
        $candidates = @(
            @{ Root = (Join-Path $env:ProgramFiles 'dotnet'); Arch = 'arm64' }
            @{ Root = (Join-Path ${env:ProgramFiles(x86)} 'dotnet'); Arch = 'x86' }
        ) + $candidates
    }
    $seen = @{}
    foreach ($c in $candidates) {
        if (-not $c.Root -or -not (Test-Path -LiteralPath $c.Root)) { continue }
        $key = $c.Root.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        [void]$list.Add([pscustomobject]$c)
    }
    return $list.ToArray()
}

function Get-ModernDotNetRuntimes {
    $list = New-Object System.Collections.Generic.List[object]
    $map = @(
        @{ Kind = 'dotnet-runtime'; Rel = 'shared\Microsoft.NETCore.App'; Source = 'bin' }
        @{ Kind = 'desktop'; Rel = 'shared\Microsoft.WindowsDesktop.App'; Source = 'bin' }
        @{ Kind = 'aspnetcore'; Rel = 'shared\Microsoft.AspNetCore.App'; Source = 'bin' }
        @{ Kind = 'sdk'; Rel = 'sdk'; Source = 'bin' }
    )
    foreach ($loc in @(Get-DotNetInstallRoots)) {
        foreach ($m in $map) {
            $dir = Join-Path $loc.Root $m.Rel
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $ver = ConvertTo-RiVersion $_.Name
                if (-not $ver) { return }
                $phase = Get-DotNetSupportPhaseLocal -Major ([int]$ver.Major)
                $eol = ($phase -eq 'eol')
                [void]$list.Add((New-RuntimeRow -Kind $m.Kind -Version $_.Name -Arch $loc.Arch `
                        -DisplayName ('{0} {1} ({2})' -f $m.Kind, $_.Name, $loc.Arch) `
                        -InstallSource $m.Source -SupportPhase $phase -Family 'dotnet' `
                        -Product $m.Kind -Vendor 'Microsoft' -InstallPath $_.FullName -IsEol $eol `
                        -VersionRaw $_.Name))
            }
        }
    }
    foreach ($entry in @(Get-UninstallApps)) {
        if ($entry.DisplayName -match '^Microsoft \.NET (?:Core )?(\d+\.\d+\.\d+)\S* - Windows Server Hosting$') {
            $verText = $Matches[1]
            $ver = ConvertTo-RiVersion $verText
            $phase = if ($ver) { Get-DotNetSupportPhaseLocal -Major ([int]$ver.Major) } else { 'unknown' }
            $eol = ($phase -eq 'eol')
            [void]$list.Add((New-RuntimeRow -Kind 'hosting' -Version $verText -Arch (Get-NativeArch) `
                    -DisplayName $entry.DisplayName -InstallSource 'bundle' -SupportPhase $phase `
                    -Family 'dotnet' -Product 'hosting' -Vendor 'Microsoft' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $eol))
        }
    }
    return $list.ToArray()
}

function Get-VcYearFromDisplayName {
    param([string]$DisplayName)
    if ($DisplayName -match '2005') { return '2005' }
    if ($DisplayName -match '2008') { return '2008' }
    if ($DisplayName -match '2010') { return '2010' }
    if ($DisplayName -match '2012') { return '2012' }
    if ($DisplayName -match '2013') { return '2013' }
    if ($DisplayName -match '2015|2017|2019|2022') { return '2015-2022' }
    return ''
}

function Get-VcYearFromVersion {
    param([string]$Version)
    $v = ConvertTo-RiVersion $Version
    if (-not $v) { return '' }
    switch ([int]$v.Major) {
        8 { return '2005' }
        9 { return '2008' }
        10 { return '2010' }
        11 { return '2012' }
        12 { return '2013' }
        14 { return '2015-2022' }
        default { return '' }
    }
}

function Get-VcArchFromDisplayName {
    param([string]$DisplayName)
    if ($DisplayName -match '(?i)arm64') { return 'arm64' }
    if ($DisplayName -match '(?i)x64|64-bit|64 bit') { return 'x64' }
    if ($DisplayName -match '(?i)x86|32-bit|32 bit') { return 'x86' }
    return 'x86'
}

function Get-VcRedistributables {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @(Get-UninstallApps)) {
        $dn = $entry.DisplayName
        if ($dn -notmatch '(?i)Visual C\+\+.*(Redistributable|Runtime)') { continue }
        $year = Get-VcYearFromDisplayName -DisplayName $dn
        if (-not $year) { $year = Get-VcYearFromVersion -Version $entry.Version }
        if (-not $year) { continue }
        $arch = Get-VcArchFromDisplayName -DisplayName $dn
        if ($arch -eq 'x86' -and $entry.UninstallArch) { }
        $phase = if ($year -eq '2015-2022') { 'active' } else { 'eol' }
        [void]$list.Add((New-RuntimeRow -Kind 'vcredist' -Version $entry.Version -Arch $arch `
                -DisplayName $dn -InstallSource 'msi' -SupportPhase $phase -VcYear $year `
                -Family 'vcredist' -Product $dn -Vendor 'Microsoft' `
                -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol ($phase -eq 'eol')))
    }
    return $list.ToArray()
}

function Get-VcYearFromDllStem {
    param([string]$Stem)
    $s = $Stem.ToLowerInvariant()
    if ($s -match '^(msvcr|msvcp|mfc)80') { return '2005' }
    if ($s -match '^(msvcr|msvcp|mfc)90') { return '2008' }
    if ($s -match '^(msvcr|msvcp|mfc)100') { return '2010' }
    if ($s -match '^(msvcr|msvcp|mfc)110') { return '2012' }
    if ($s -match '^(msvcr|msvcp|mfc)120') { return '2013' }
    if ($s -match '^(msvcp|vcruntime|mfc|concrt)14') { return '2015-2022' }
    return ''
}

function Map-FrameworkNameToKind {
    param([string]$Name)
    $n = $Name.ToLowerInvariant()
    if ($n -match 'windowsdesktop|desktop') { return 'desktop' }
    if ($n -match 'aspnetcore|asp\.net') { return 'aspnetcore' }
    if ($n -match 'sdk') { return 'sdk' }
    if ($n -match 'netcore|runtime|netstandard|\.netcoreapp|^net\d') { return 'dotnet-runtime' }
    return 'dotnet-runtime'
}

function Get-TfmVersionAndKind {
    param([string]$TfmOrName)
    $raw = if ($null -eq $TfmOrName) { '' } else { [string]$TfmOrName }
    $kind = Map-FrameworkNameToKind -Name $raw
    $ver = ''
    if ($raw -match 'Version=v?([0-9\.]+)') {
        $ver = $Matches[1]
    }
    elseif ($raw -match '(?i)netcoreapp(\d+\.\d+)') {
        $ver = $Matches[1]
        $kind = 'dotnet-runtime'
    }
    elseif ($raw -match '(?i)netstandard(\d+\.\d+)') {
        $ver = $Matches[1]
        $kind = 'dotnet-runtime'
    }
    elseif ($raw -match '(?i)^net(\d+\.\d+)$') {
        $ver = $Matches[1]
        $kind = 'dotnet-runtime'
    }
    elseif ($raw -match '(?i)^net(\d+)$') {
        $ver = $Matches[1] + '.0'
        $kind = 'dotnet-runtime'
    }
    elseif ($raw -match '(?i)netframework[^\d]*(\d+\.\d+)') {
        $ver = $Matches[1]
        $kind = 'dotnet-framework'
    }
    $norm = Normalize-RiVersionString -Text $ver
    return [pscustomobject]@{
        Kind    = $kind
        Version = $norm.Normalized
        Raw     = $raw
    }
}

function Get-PeMachineArchFromUInt16 {
    param([uint16]$Machine)
    switch ($Machine) {
        0x014c { return 'x86' }
        0x8664 { return 'x64' }
        0xAA64 { return 'arm64' }
        0x01c4 { return 'arm' }
        default { return '' }
    }
}

function Get-PeArchOnly {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return '' }
    $fs = $null
    $br = $null
    try {
        $len = ([IO.FileInfo]$FilePath).Length
        if ($len -lt 64) { return '' }
        $fs = [IO.File]::Open($FilePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $br = New-Object IO.BinaryReader($fs)
        if ($br.ReadUInt16() -ne 0x5A4D) { return '' }
        $fs.Seek(0x3C, [IO.SeekOrigin]::Begin) | Out-Null
        $peOffset = $br.ReadInt32()
        if ($peOffset -le 0 -or ($peOffset + 6) -gt $len) { return '' }
        $fs.Seek($peOffset, [IO.SeekOrigin]::Begin) | Out-Null
        if ($br.ReadUInt32() -ne 0x4550) { return '' }
        $machine = $br.ReadUInt16()
        return (Get-PeMachineArchFromUInt16 -Machine $machine)
    }
    catch { return '' }
    finally {
        if ($br) { $br.Close() }
        if ($fs) { $fs.Close() }
    }
}

function Get-PeFacts {
    param([string]$FilePath)
    $result = [ordered]@{ Arch = ''; Imports = @() }
    $names = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        $result.Imports = $names.ToArray()
        return [pscustomobject]$result
    }
    $len = 0
    try { $len = ([IO.FileInfo]$FilePath).Length } catch {
        $result.Imports = $names.ToArray()
        return [pscustomobject]$result
    }
    if ($len -lt 64 -or $len -gt $MaxFileBytes) {
        $script:FilesSkipped++
        $result.Imports = $names.ToArray()
        return [pscustomobject]$result
    }
    $fs = $null
    $br = $null
    try {
        $fs = [IO.File]::Open($FilePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $br = New-Object IO.BinaryReader($fs)
        if ($br.ReadUInt16() -ne 0x5A4D) {
            $result.Imports = $names.ToArray()
            return [pscustomobject]$result
        }
        $fs.Seek(0x3C, [IO.SeekOrigin]::Begin) | Out-Null
        $peOffset = $br.ReadInt32()
        if ($peOffset -le 0 -or ($peOffset + 0x100) -gt $len) {
            $result.Imports = $names.ToArray()
            return [pscustomobject]$result
        }
        $fs.Seek($peOffset, [IO.SeekOrigin]::Begin) | Out-Null
        if ($br.ReadUInt32() -ne 0x4550) {
            $result.Imports = $names.ToArray()
            return [pscustomobject]$result
        }
        $machine = $br.ReadUInt16()
        $result.Arch = Get-PeMachineArchFromUInt16 -Machine $machine
        $numberOfSections = $br.ReadUInt16()
        $fs.Seek(12, [IO.SeekOrigin]::Current) | Out-Null
        $optHeaderSize = $br.ReadUInt16()
        $fs.Seek(2, [IO.SeekOrigin]::Current) | Out-Null
        $optStart = $fs.Position
        $magic = $br.ReadUInt16()
        $isPe32Plus = ($magic -eq 0x20B)
        if (-not $isPe32Plus -and $magic -ne 0x10B) {
            $result.Imports = $names.ToArray()
            return [pscustomobject]$result
        }
        # Data directories: index 0=Export, 1=Import. Each entry is 8 bytes.
        # PE32 directories start at +96; PE32+ at +112. Import = base + 8.
        if ($isPe32Plus) { $fs.Seek($optStart + 120, [IO.SeekOrigin]::Begin) | Out-Null }
        else { $fs.Seek($optStart + 104, [IO.SeekOrigin]::Begin) | Out-Null }
        $importRva = $br.ReadUInt32()
        $null = $br.ReadUInt32()
        if ($importRva -eq 0) {
            $result.Imports = $names.ToArray()
            return [pscustomobject]$result
        }
        $sectionStart = $optStart + $optHeaderSize
        $fs.Seek($sectionStart, [IO.SeekOrigin]::Begin) | Out-Null
        $sections = @()
        for ($i = 0; $i -lt $numberOfSections; $i++) {
            $null = $br.ReadBytes(8)
            $virtSize = $br.ReadUInt32()
            $virtAddr = $br.ReadUInt32()
            $rawSize = $br.ReadUInt32()
            $rawPtr = $br.ReadUInt32()
            $fs.Seek(16, [IO.SeekOrigin]::Current) | Out-Null
            $sections += [pscustomobject]@{ VA = $virtAddr; VS = $virtSize; RS = $rawSize; RP = $rawPtr }
        }
        $importOff = [int64]-1
        foreach ($s in $sections) {
            $size = [Math]::Max($s.VS, $s.RS)
            if ($importRva -ge $s.VA -and $importRva -lt ($s.VA + $size)) {
                $importOff = [int64]($s.RP + ($importRva - $s.VA))
                break
            }
        }
        if ($importOff -lt 0) {
            $result.Imports = $names.ToArray()
            return [pscustomobject]$result
        }
        for ($n = 0; $n -lt 256; $n++) {
            $fs.Seek($importOff + (20 * $n), [IO.SeekOrigin]::Begin) | Out-Null
            $ilt = $br.ReadUInt32()
            $null = $br.ReadUInt32()
            $null = $br.ReadUInt32()
            $nameRva = $br.ReadUInt32()
            $iat = $br.ReadUInt32()
            if ($ilt -eq 0 -and $nameRva -eq 0 -and $iat -eq 0) { break }
            if ($nameRva -eq 0) { continue }
            $nameOff = [int64]-1
            foreach ($s in $sections) {
                $size = [Math]::Max($s.VS, $s.RS)
                if ($nameRva -ge $s.VA -and $nameRva -lt ($s.VA + $size)) {
                    $nameOff = [int64]($s.RP + ($nameRva - $s.VA))
                    break
                }
            }
            if ($nameOff -lt 0) { continue }
            $fs.Seek($nameOff, [IO.SeekOrigin]::Begin) | Out-Null
            $chars = New-Object System.Collections.Generic.List[byte]
            for ($k = 0; $k -lt 260; $k++) {
                $b = $br.ReadByte()
                if ($b -eq 0) { break }
                [void]$chars.Add($b)
            }
            $dll = [Text.Encoding]::ASCII.GetString($chars.ToArray())
            if ($dll) { [void]$names.Add($dll) }
        }
        $script:PeParsed++
        if ($script:PeParsed -ge $MaxPeFiles) {
            Set-TruncateReason 'pe'
        }
    }
    catch {
        $script:FilesSkipped++
        Write-RiLog ("PE parse skip {0}: {1}" -f $FilePath, $_.Exception.Message) 'WARN'
    }
    finally {
        if ($br) { $br.Close() }
        if ($fs) { $fs.Close() }
    }
    $result.Imports = $names.ToArray()
    return [pscustomobject]$result
}

function Add-Dependency {
    param(
        [System.Collections.Generic.List[object]]$List,
        [string]$AppPath,
        [object]$Owner,
        [string]$Evidence,
        [string]$ReqKind,
        [string]$ReqVersion = '',
        [string]$ReqArch = '',
        [string]$RollForward = '',
        [string]$VcYear = ''
    )
    if (Test-IsRuntimeOwnedPath -Path $AppPath) { return }
    if ($List.Count -ge 8000) {
        Set-TruncateReason 'deps'
        return
    }
    $verNorm = Normalize-RiVersionString -Text $ReqVersion
    $reqVer = if ($verNorm.Normalized) { $verNorm.Normalized } else { $ReqVersion }
    if (-not $VcYear -and $ReqKind -eq 'vcredist') {
        $VcYear = Get-VcYearFromDllStem -Stem $ReqVersion
        if (-not $VcYear) { $VcYear = Get-VcYearFromVersion -Version $ReqVersion }
        if (-not $VcYear -and $ReqVersion -match '2015|2017|2019|2022') { $VcYear = '2015-2022' }
        if (-not $VcYear -and $reqVer -match '^14\.') { $VcYear = '2015-2022' }
    }
    $requires = [ordered]@{
        kind    = $ReqKind
        version = $reqVer
        arch    = $ReqArch
    }
    if ($verNorm.Raw -and $verNorm.Raw -ne $reqVer) { $requires.version_raw = $verNorm.Raw }
    if ($RollForward) { $requires.roll_forward = $RollForward }
    if ($VcYear) { $requires.vc_year = $VcYear }
    $key = ("{0}|{1}|{2}|{3}|{4}|{5}" -f $AppPath, $Evidence, $ReqKind, $reqVer, $VcYear, $ReqArch).ToLowerInvariant()
    foreach ($existing in $List) {
        $ek = ("{0}|{1}|{2}|{3}|{4}|{5}" -f $existing.path, $existing.evidence, $existing.requires.kind, $existing.requires.version, $(if ($existing.requires.vc_year) { $existing.requires.vc_year } else { '' }), $(if ($existing.requires.arch) { $existing.requires.arch } else { '' })).ToLowerInvariant()
        if ($ek -eq $key) { return }
    }
    $appName = if ($Owner) { [string]$Owner.Name } else { '' }
    if ([string]::IsNullOrWhiteSpace($appName)) {
        $appName = Get-AppRootHint -Path $AppPath
    }
    [void]$List.Add([ordered]@{
            app_name    = $appName
            publisher   = if ($Owner) { [string]$Owner.Publisher } else { '' }
            app_version = if ($Owner) { [string]$Owner.Version } else { '' }
            path        = $AppPath
            evidence    = $Evidence
            requires    = $requires
        })
}

function Add-BundledLibrary {
    param(
        [string]$Library,
        [string]$Version,
        [string]$Path,
        [string]$AppHint = '',
        [bool]$Vulnerable = $false,
        [string]$VersionRaw = ''
    )
    if ($script:BundledLibraries.Count -ge 2000) { return }
    $norm = Normalize-RiVersionString -Text $Version
    $ver = if ($norm.Normalized) { $norm.Normalized } else { $Version }
    $raw = if ($VersionRaw) { $VersionRaw } elseif ($norm.Raw) { $norm.Raw } else { $Version }
    $hint = $AppHint
    if ([string]::IsNullOrWhiteSpace($hint)) { $hint = Get-AppRootHint -Path $Path }
    $key = ("{0}|{1}|{2}" -f $Library, $ver, $Path).ToLowerInvariant()
    foreach ($existing in $script:BundledLibraries) {
        $ek = ("{0}|{1}|{2}" -f $existing.library, $existing.version, $existing.path).ToLowerInvariant()
        if ($ek -eq $key) { return }
    }
    $row = [ordered]@{
        library  = $Library
        version  = $ver
        path     = $Path
        app_hint = $hint
    }
    if ($raw -and $raw -ne $ver) { $row.version_raw = $raw }
    if ($Vulnerable) { $row.vulnerable = $true }
    [void]$script:BundledLibraries.Add($row)
}

function Read-TextFileLimited {
    param([string]$Path)
    try {
        $info = [IO.FileInfo]$Path
        if ($info.Length -gt $MaxFileBytes) {
            $script:FilesSkipped++
            return $null
        }
        return [IO.File]::ReadAllText($Path)
    }
    catch {
        $script:FilesSkipped++
        return $null
    }
}

function Test-Log4jVersionVulnerable {
    param([string]$Version)
    $v = ConvertTo-RiVersion $Version
    if (-not $v) { return $false }
    if ([int]$v.Major -ne 2) { return $false }
    if ([int]$v.Minor -le 16) { return $true }
    return $false
}

function Get-Log4jVersionFromName {
    param([string]$FileName)
    if ($FileName -match '(?i)log4j-core-(\d+\.\d+\.\d+(?:\.\d+)?)') {
        return $Matches[1]
    }
    if ($FileName -match '(?i)log4j-core-(\d+\.\d+)') {
        return $Matches[1]
    }
    return ''
}

function Get-JavaVendorFromText {
    param([string]$Text)
    $t = [string]$Text
    if ($t -match '(?i)Adoptium|Temurin|Eclipse Foundation') { return 'Adoptium/Temurin' }
    if ($t -match '(?i)Amazon Corretto|Corretto') { return 'Amazon Corretto' }
    if ($t -match '(?i)Azul|Zulu') { return 'Azul Zulu' }
    if ($t -match '(?i)Microsoft Build of OpenJDK|Microsoft OpenJDK') { return 'Microsoft OpenJDK' }
    if ($t -match '(?i)Semeru|IBM') { return 'IBM/Semeru' }
    if ($t -match '(?i)Oracle') { return 'Oracle' }
    if ($t -match '(?i)OpenJDK') { return 'OpenJDK' }
    return 'Java'
}

function Add-RuntimeUnique {
    param(
        [System.Collections.Generic.List[object]]$List,
        $Row
    )
    $key = ("{0}|{1}|{2}|{3}|{4}" -f $Row.kind, $Row.version, $Row.arch, $(if ($Row.install_path) { $Row.install_path } else { '' }), $(if ($Row.display_name) { $Row.display_name } else { '' })).ToLowerInvariant()
    foreach ($existing in $List) {
        $ek = ("{0}|{1}|{2}|{3}|{4}" -f $existing.kind, $existing.version, $existing.arch, $(if ($existing.install_path) { $existing.install_path } else { '' }), $(if ($existing.display_name) { $existing.display_name } else { '' })).ToLowerInvariant()
        if ($ek -eq $key) { return }
    }
    [void]$List.Add($Row)
}

function Get-JavaRuntimes {
    param([object[]]$Apps)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @($Apps)) {
        $dn = $entry.DisplayName
        if ($dn -notmatch '(?i)(Java|JDK|JRE|OpenJDK|Temurin|Corretto|Zulu|Semeru)') { continue }
        if ($dn -match '(?i)JavaScript|CoffeeJava') { continue }
        $vendor = Get-JavaVendorFromText -Text ($dn + ' ' + $entry.Publisher)
        $product = if ($dn -match '(?i)JDK') { 'JDK' } elseif ($dn -match '(?i)JRE') { 'JRE' } else { 'Java' }
        $ver = Normalize-RiVersionString -Text $entry.Version
        $isEol = $false
        $vObj = ConvertTo-RiVersion $ver.Normalized
        if ($vObj -and [int]$vObj.Major -gt 0 -and [int]$vObj.Major -lt 8) { $isEol = $true }
        if ($vObj -and [int]$vObj.Major -eq 8 -and $ver.Normalized -match '^1\.7') { $isEol = $true }
        Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'java' -Version $ver.Normalized -Arch $entry.UninstallArch `
                -DisplayName $dn -InstallSource 'msi' -Family 'java' -Product $product -Vendor $vendor `
                -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $isEol -VersionRaw $ver.Raw)
    }
    # Known install roots
    $javaRoots = @(
        (Join-Path $env:ProgramFiles 'Java'),
        (Join-Path ${env:ProgramFiles(x86)} 'Java'),
        (Join-Path $env:ProgramFiles 'Eclipse Adoptium'),
        (Join-Path ${env:ProgramFiles(x86)} 'Eclipse Adoptium'),
        (Join-Path $env:ProgramFiles 'Microsoft'),
        (Join-Path $env:ProgramFiles 'Amazon Corretto'),
        (Join-Path $env:ProgramFiles 'Zulu')
    )
    foreach ($root in $javaRoots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        try {
            foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)) {
                $javaExe = Join-Path $dir.FullName 'bin\java.exe'
                if (-not (Test-Path -LiteralPath $javaExe)) {
                    foreach ($sub in @(Get-ChildItem -LiteralPath $dir.FullName -Directory -ErrorAction SilentlyContinue)) {
                        $nested = Join-Path $sub.FullName 'bin\java.exe'
                        if (Test-Path -LiteralPath $nested) {
                            $javaExe = $nested
                            break
                        }
                    }
                }
                if (-not (Test-Path -LiteralPath $javaExe)) { continue }
                $meta = Get-VersionFromFileResource -Path $javaExe
                $vendor = Get-JavaVendorFromText -Text ($meta.Company + ' ' + $meta.Product + ' ' + $dir.Name)
                $arch = Get-PeArchOnly -FilePath $javaExe
                if (-not $arch) { $arch = 'x64' }
                $disp = if ($meta.Product) { $meta.Product } else { $dir.Name }
                Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'java' -Version $meta.Normalized -Arch $arch `
                        -DisplayName $disp -InstallSource 'bin' -Family 'java' -Product 'Java' -Vendor $vendor `
                        -InstallPath $dir.FullName -IsEol $false -VersionRaw $meta.Raw)
            }
        }
        catch { }
    }
    return $list.ToArray()
}

function Get-LegacyEolRuntimes {
    $list = New-Object System.Collections.Generic.List[object]
    $sysRoots = @(
        (Join-Path $env:windir 'System32'),
        (Join-Path $env:windir 'SysWOW64')
    )
    foreach ($root in $sysRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $arch = if ($root -match '(?i)SysWOW64') { 'x86' } else { Get-NativeArch }
        $msxml = Join-Path $root 'msxml4.dll'
        if (Test-Path -LiteralPath $msxml) {
            $meta = Get-VersionFromFileResource -Path $msxml
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'msxml4' -Version $meta.Normalized -Arch $arch `
                    -DisplayName 'MSXML 4.0' -InstallSource 'bin' -Family 'eol-legacy' -Product 'MSXML 4' `
                    -Vendor 'Microsoft' -InstallPath $msxml -IsEol $true -VersionRaw $meta.Raw)
        }
        # Flash / Macromed
        $flashDirs = @(
            (Join-Path $root 'Macromed\Flash'),
            (Join-Path $root 'Adobe\Flash Player')
        )
        foreach ($fd in $flashDirs) {
            if (-not (Test-Path -LiteralPath $fd)) { continue }
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'adobe-flash' -Version '' -Arch $arch `
                    -DisplayName 'Adobe Flash Player remnants' -InstallSource 'bin' -Family 'eol-legacy' `
                    -Product 'Adobe Flash' -Vendor 'Adobe' -InstallPath $fd -IsEol $true)
        }
        try {
            Get-ChildItem -LiteralPath $root -Filter 'd3dx9_*.dll' -File -ErrorAction SilentlyContinue | Select-Object -First 5 | ForEach-Object {
                $meta = Get-VersionFromFileResource -Path $_.FullName
                Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'directx9-legacy' -Version $meta.Normalized -Arch $arch `
                        -DisplayName $_.Name -InstallSource 'bin' -Family 'app-runtime' -Product 'DirectX 9 legacy' `
                        -Vendor 'Microsoft' -InstallPath $_.FullName -IsEol $true -VersionRaw $meta.Raw)
            }
        }
        catch { }
        $vb6 = Join-Path $root 'msvbvm60.dll'
        if (Test-Path -LiteralPath $vb6) {
            $meta = Get-VersionFromFileResource -Path $vb6
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'vb6-runtime' -Version $meta.Normalized -Arch $arch `
                    -DisplayName 'Visual Basic 6 Runtime' -InstallSource 'bin' -Family 'app-runtime' `
                    -Product 'VB6 runtime' -Vendor 'Microsoft' -InstallPath $vb6 -IsEol $true -VersionRaw $meta.Raw)
        }
    }

    foreach ($entry in @(Get-UninstallApps)) {
        $dn = $entry.DisplayName
        if ($dn -match '(?i)Silverlight') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'silverlight' -Version $entry.Version -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'eol-legacy' -Product 'Silverlight' -Vendor 'Microsoft' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $true)
        }
        elseif ($dn -match '(?i)Adobe Flash') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'adobe-flash' -Version $entry.Version -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'eol-legacy' -Product 'Adobe Flash' -Vendor 'Adobe' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $true)
        }
        elseif ($dn -match '(?i)Adobe AIR') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'adobe-air' -Version $entry.Version -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'eol-legacy' -Product 'Adobe AIR' -Vendor 'Adobe' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $true)
        }
        elseif ($dn -match '(?i)MSXML\s*4') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'msxml4' -Version $entry.Version -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'eol-legacy' -Product 'MSXML 4' -Vendor 'Microsoft' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $true)
        }
    }

    # PowerShell 2.0 engine - registry / WMI optional feature (DISM-free). On servers, Get-WindowsFeature if present.
    $psv2State = 'unknown'
    $psv2Present = $false
    try {
        $feat = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='MicrosoftWindowsPowerShellV2'" -ErrorAction Stop
        if ($feat) {
            $psv2Present = $true
            # 1=Enabled, 2=Disabled, 3=Absent
            switch ([int]$feat.InstallState) {
                1 { $psv2State = 'enabled' }
                2 { $psv2State = 'disabled' }
                3 { $psv2State = 'absent' }
                default { $psv2State = ([string]$feat.InstallState) }
            }
        }
    }
    catch {
        try {
            $feat = Get-WmiObject -Class Win32_OptionalFeature -Filter "Name='MicrosoftWindowsPowerShellV2'" -ErrorAction Stop
            if ($feat) {
                $psv2Present = $true
                switch ([int]$feat.InstallState) {
                    1 { $psv2State = 'enabled' }
                    2 { $psv2State = 'disabled' }
                    3 { $psv2State = 'absent' }
                    default { $psv2State = ([string]$feat.InstallState) }
                }
            }
        }
        catch { }
    }
    if ($psv2State -eq 'unknown') {
        try {
            $osFacts = Get-OsFacts
            if ($osFacts.is_server -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
                $wf = Get-WindowsFeature -Name PowerShell-V2 -ErrorAction SilentlyContinue
                if ($wf) {
                    $psv2Present = $true
                    if ($wf.InstallState -eq 'Installed') { $psv2State = 'enabled' }
                    elseif ($wf.InstallState -eq 'Available') { $psv2State = 'disabled' }
                    else { $psv2State = ([string]$wf.InstallState).ToLowerInvariant() }
                }
            }
        }
        catch { }
    }
    if (-not $psv2Present) {
        # Engine assembly hint (does not prove feature enabled)
        $eng = Join-Path $env:windir 'Microsoft.NET\Framework\v2.0.50727\System.Management.Automation.dll'
        if (Test-Path -LiteralPath $eng) {
            $psv2Present = $true
            if ($psv2State -eq 'unknown') { $psv2State = 'assembly-present' }
        }
    }
    if ($psv2Present -or $psv2State -ne 'unknown') {
        $row = New-RuntimeRow -Kind 'powershell2' -Version '2.0' -Arch (Get-NativeArch) `
            -DisplayName ('Windows PowerShell 2.0 ({0})' -f $psv2State) -InstallSource 'feature' `
            -Family 'eol-legacy' -Product 'PowerShell 2.0' -Vendor 'Microsoft' -IsEol $true
        $row.feature_state = $psv2State
        Add-RuntimeUnique -List $list -Row $row
    }
    return $list.ToArray()
}

function Get-DataAccessRuntimes {
    param([object[]]$Apps)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @($Apps)) {
        $dn = $entry.DisplayName
        $ver = Normalize-RiVersionString -Text $entry.Version
        if ($dn -match '(?i)SQL Server Native Client\s*(10|11)?') {
            $prod = 'SQLNCLI'
            if ($Matches[1]) { $prod = 'SQLNCLI ' + $Matches[1] }
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'sqlncli' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'data-access' -Product $prod -Vendor 'Microsoft' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $true -VersionRaw $ver.Raw)
        }
        elseif ($dn -match '(?i)ODBC Driver\s*(\d+)?\s*for SQL Server') {
            $maj = if ($Matches[1]) { $Matches[1] } else { '' }
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'msodbcsql' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'data-access' -Product ('ODBC Driver {0}' -f $maj) `
                    -Vendor 'Microsoft' -InstallPath $entry.Location -InstallDate $entry.InstallDate `
                    -IsEol $false -VersionRaw $ver.Raw)
        }
        elseif ($dn -match '(?i)OLE DB Driver for SQL Server|MSOLEDBSQL') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'msoledbsql' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'data-access' -Product 'MSOLEDBSQL' -Vendor 'Microsoft' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
        elseif ($dn -match '(?i)Access (database engine|Database Engine|Runtime)|ACE Redistributable') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'ace' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'data-access' -Product 'Access Database Engine' `
                    -Vendor 'Microsoft' -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
        elseif ($dn -match '(?i)SQL Server\s+\d{4}.*Express|LocalDB|SQL Server Express') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'sql-express' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'data-access' -Product 'SQL Server Express/LocalDB' `
                    -Vendor 'Microsoft' -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
    }
    # Instance registry (names/versions) under Microsoft SQL Server
    try {
        $instKey = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
        if (Test-Path -LiteralPath $instKey) {
            $props = Get-ItemProperty -LiteralPath $instKey -ErrorAction SilentlyContinue
            foreach ($p in @($props.PSObject.Properties)) {
                if ($p.Name -match '^PS') { continue }
                $instId = [string]$p.Value
                if ([string]::IsNullOrWhiteSpace($instId)) { continue }
                $setup = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instId\Setup"
                $ver = ''
                $edition = ''
                $path = ''
                try {
                    $s = Get-ItemProperty -LiteralPath $setup -ErrorAction Stop
                    if ($s.Version) { $ver = [string]$s.Version }
                    if ($s.Edition) { $edition = [string]$s.Edition }
                    if ($s.SQLPath) { $path = [string]$s.SQLPath }
                }
                catch { }
                $isExpress = ($edition -match '(?i)Express') -or ($p.Name -match '(?i)SQLEXPRESS') -or ($instId -match '(?i)SQLEXPRESS|LOCALDB')
                if (-not $isExpress -and $edition -notmatch '(?i)Express|LocalDB') {
                    # Still record LocalDB-looking instance ids
                    if ($instId -notmatch '(?i)LOCALDB|SQLEXPRESS') { continue }
                }
                $vn = Normalize-RiVersionString -Text $ver
                Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'sql-express' -Version $vn.Normalized -Arch (Get-NativeArch) `
                        -DisplayName ('SQL instance {0} ({1})' -f $p.Name, $edition) -InstallSource 'registry' `
                        -Family 'data-access' -Product 'SQL Server Express/LocalDB' -Vendor 'Microsoft' `
                        -InstallPath $path -IsEol $false -VersionRaw $vn.Raw)
            }
        }
    }
    catch { }
    return $list.ToArray()
}

function Get-AppRuntimePackages {
    param([object[]]$Apps)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @($Apps)) {
        $dn = $entry.DisplayName
        $ver = Normalize-RiVersionString -Text $entry.Version
        if ($dn -match '(?i)Crystal Reports.*(runtime|redistributable)|SAP Crystal Reports') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'crystal-reports' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'app-runtime' -Product 'SAP Crystal Reports runtime' `
                    -Vendor 'SAP' -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
        elseif ($dn -match '(?i)Visual Studio .* Tools for Office|VSTO Runtime|VSTO 2') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'vsto' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'app-runtime' -Product 'VSTO Runtime' `
                    -Vendor 'Microsoft' -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
        elseif ($dn -match '(?i)WebView2 Runtime') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'webview2' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'app-runtime' -Product 'WebView2 Runtime' `
                    -Vendor 'Microsoft' -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
    }
    # WebView2 evergreen path fallback
    $wvPaths = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\EdgeWebView\Application'),
        (Join-Path $env:ProgramFiles 'Microsoft\EdgeWebView\Application')
    )
    foreach ($w in $wvPaths) {
        if (-not (Test-Path -LiteralPath $w)) { continue }
        try {
            $dirs = @(Get-ChildItem -LiteralPath $w -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+\.' })
            foreach ($d in $dirs) {
                $vn = Normalize-RiVersionString -Text $d.Name
                Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'webview2' -Version $vn.Normalized -Arch (Get-NativeArch) `
                        -DisplayName ('Microsoft Edge WebView2 Runtime {0}' -f $d.Name) -InstallSource 'bin' `
                        -Family 'app-runtime' -Product 'WebView2 Runtime' -Vendor 'Microsoft' `
                        -InstallPath $d.FullName -IsEol $false -VersionRaw $vn.Raw)
            }
        }
        catch { }
    }
    return $list.ToArray()
}

function Get-PythonNodeRuntimes {
    param([object[]]$Apps)
    $list = New-Object System.Collections.Generic.List[object]
    # PythonCore registry (system)
    $pyKeys = @(
        'HKLM:\SOFTWARE\Python\PythonCore',
        'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore'
    )
    foreach ($pk in $pyKeys) {
        if (-not (Test-Path -LiteralPath $pk)) { continue }
        $arch = if ($pk -match 'WOW6432Node') { 'x86' } else { Get-NativeArch }
        try {
            Get-ChildItem -LiteralPath $pk -ErrorAction SilentlyContinue | ForEach-Object {
                $verName = $_.PSChildName
                $installPath = ''
                try {
                    $ip = Get-ItemProperty -LiteralPath (Join-Path $_.PSPath 'InstallPath') -ErrorAction Stop
                    if ($ip.'(default)') { $installPath = [string]$ip.'(default)' }
                    elseif ($ip.ExecutablePath) { $installPath = [IO.Path]::GetDirectoryName([string]$ip.ExecutablePath) }
                }
                catch { }
                $vn = Normalize-RiVersionString -Text $verName
                Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'python' -Version $vn.Normalized -Arch $arch `
                        -DisplayName ('Python {0}' -f $verName) -InstallSource 'registry' -Family 'python' `
                        -Product 'Python' -Vendor 'Python' -InstallPath $installPath -IsEol $false -VersionRaw $vn.Raw)
            }
        }
        catch { }
    }
    foreach ($entry in @($Apps)) {
        $dn = $entry.DisplayName
        $ver = Normalize-RiVersionString -Text $entry.Version
        if ($dn -match '(?i)^Python\s+\d') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'python' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'python' -Product 'Python' -Vendor 'Python' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
        elseif ($dn -match '(?i)^Node\.js') {
            Add-RuntimeUnique -List $list -Row (New-RuntimeRow -Kind 'nodejs' -Version $ver.Normalized -Arch $entry.UninstallArch `
                    -DisplayName $dn -InstallSource 'msi' -Family 'nodejs' -Product 'Node.js' -Vendor 'OpenJS' `
                    -InstallPath $entry.Location -InstallDate $entry.InstallDate -IsEol $false -VersionRaw $ver.Raw)
        }
    }
    return $list.ToArray()
}

function Invoke-AppDependencyScan {
    param([object[]]$Apps, [System.Collections.Generic.List[object]]$RuntimeList)
    $deps = New-Object System.Collections.Generic.List[object]
    if ($SkipAppScan) {
        [void]$script:Errors.Add('SkipAppScan')
        return $deps.ToArray()
    }

    # Ordered roots: Program Files, Program Files (x86), ProgramData, then user Local\Programs
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($r in @(${env:ProgramFiles}, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
        if ($r -and (Test-Path -LiteralPath $r)) { [void]$roots.Add($r) }
    }
    $userRoot = Join-Path $env:SystemDrive 'Users'
    if (Test-Path -LiteralPath $userRoot) {
        $userCount = 0
        Get-ChildItem -LiteralPath $userRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            if ($userCount -ge 25) { return }
            if ($_.Name -in @('Public', 'Default', 'Default User', 'All Users')) { return }
            $localPrograms = Join-Path $_.FullName 'AppData\Local\Programs'
            if (Test-Path -LiteralPath $localPrograms) {
                [void]$roots.Add($localPrograms)
                $userCount++
            }
        }
    }

    $skipDirNames = @(
        'Windows', 'WinSxS', 'System32', 'SysWOW64', 'WindowsApps',
        'Package Cache', 'Installer', 'Temp', 'tmp', '.git', 'node_modules',
        'Microsoft.NET', 'WinSxS', '$Recycle.Bin', 'Recycler',
        'System Volume Information', 'DriverStore', 'DriverState', 'Drivers',
        'SoftwareDistribution', 'servicing', 'assembly', 'Prefetch',
        'INetCache', 'WebCache', 'Temporary Internet Files', 'NuGet',
        'npm-cache', '__pycache__', '.nuget', 'DeliveryOptimization',
        'CatRoot', 'CatRoot2', 'PerfLogs', 'Recovery', 'Packages'
    )
    # Skip walking deep into runtime ownership trees (still allow sibling app folders)
    $skipDirExact = @(
        'dotnet', 'Microsoft Visual Studio'
    )
    $vcDllPattern = '^(msvcr|msvcp|mfc|vcruntime|concrt)\d'
    $patterns = @(
        '*.runtimeconfig.json', '*.deps.json', '*.exe.config',
        '*.exe', '*.dll', '*.jar'
    )

    foreach ($root in $roots.ToArray()) {
        if (-not (Test-ScanBudget)) { break }
        Write-RiLog ("Scanning root {0}" -f $root)
        $stack = New-Object System.Collections.Generic.Stack[string]
        $stack.Push($root)
        while ($stack.Count -gt 0) {
            if (-not (Test-ScanBudget)) { break }
            $dir = $stack.Pop()
            if (Test-IsRuntimeOwnedPath -Path $dir) { continue }
            if (Test-IsNonAppScanPath -Path $dir) { continue }
            try {
                foreach ($child in [IO.Directory]::EnumerateDirectories($dir)) {
                    $name = [IO.Path]::GetFileName($child)
                    if ($skipDirNames -contains $name) { continue }
                    if ($skipDirExact -contains $name -and $dir -eq $root) { continue }
                    if ($name -like '.*') { continue }
                    if (Test-IsRuntimeOwnedPath -Path $child) { continue }
                    if (Test-IsNonAppScanPath -Path $child) { continue }
                    $stack.Push($child)
                }
            }
            catch { $script:FilesSkipped++ }
            foreach ($pat in $patterns) {
                if (-not (Test-ScanBudget)) { break }
                try {
                    foreach ($file in [IO.Directory]::EnumerateFiles($dir, $pat)) {
                        if (-not (Test-ScanBudget)) { break }
                        $script:FilesScanned++
                        $leaf = [IO.Path]::GetFileName($file)
                        if (Test-IsRuntimeOwnedPath -Path $file) { continue }
                        if (Test-IsNonAppScanPath -Path $file) { continue }
                        $owner = Resolve-OwningApp -Path $file -Apps $Apps

                        if ($leaf -like '*.runtimeconfig.json') {
                            $text = Read-TextFileLimited -Path $file
                            if (-not $text) { continue }
                            try {
                                $obj = $text | ConvertFrom-Json
                                $ro = $obj.runtimeOptions
                                $added = $false
                                if ($ro -and $ro.framework -and $ro.framework.name) {
                                    $parsed = Get-TfmVersionAndKind -TfmOrName ([string]$ro.framework.name)
                                    $ver = [string]$ro.framework.version
                                    if (-not $ver) { $ver = $parsed.Version }
                                    $vn = Normalize-RiVersionString -Text $ver
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'runtimeconfig' `
                                        -ReqKind (Map-FrameworkNameToKind -Name ([string]$ro.framework.name)) `
                                        -ReqVersion $vn.Normalized -RollForward ([string]$ro.rollForward)
                                    $added = $true
                                }
                                foreach ($one in @($ro.frameworks)) {
                                    if (-not $one -or -not $one.name) { continue }
                                    $ver = [string]$one.version
                                    if (-not $ver) {
                                        $parsed = Get-TfmVersionAndKind -TfmOrName ([string]$one.name)
                                        $ver = $parsed.Version
                                    }
                                    $vn = Normalize-RiVersionString -Text $ver
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'runtimeconfig' `
                                        -ReqKind (Map-FrameworkNameToKind -Name ([string]$one.name)) `
                                        -ReqVersion $vn.Normalized -RollForward ([string]$ro.rollForward)
                                    $added = $true
                                }
                                if (-not $added -and $ro -and $ro.tfm) {
                                    $parsed = Get-TfmVersionAndKind -TfmOrName ([string]$ro.tfm)
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'runtimeconfig' `
                                        -ReqKind $parsed.Kind -ReqVersion $parsed.Version -RollForward ([string]$ro.rollForward)
                                }
                            }
                            catch { $script:FilesSkipped++ }
                            continue
                        }

                        if ($leaf -like '*.deps.json') {
                            $text = Read-TextFileLimited -Path $file
                            if (-not $text) { continue }
                            try {
                                $obj = $text | ConvertFrom-Json
                                $fxName = ''
                                $ver = ''
                                $arch = ''
                                $rt = $obj.runtimeTarget
                                if ($rt -and $rt.name) {
                                    $raw = [string]$rt.name
                                    $tfm = $raw
                                    $rid = ''
                                    if ($raw -match '^([^/]+)/([^/]+)$') {
                                        $tfm = $Matches[1]
                                        $rid = $Matches[2]
                                    }
                                    $parsed = Get-TfmVersionAndKind -TfmOrName $tfm
                                    $fxName = $tfm
                                    $ver = $parsed.Version
                                    if ($rid -match '-(x64|x86|arm64)$') { $arch = $Matches[1] }
                                    elseif ($rid -eq 'win-arm') { $arch = 'arm' }
                                }
                                if (-not $ver -and $obj.targets) {
                                    try {
                                        $tnames = @($obj.targets.PSObject.Properties | Select-Object -ExpandProperty Name)
                                        if ($tnames.Count -gt 0) {
                                            $parsed = Get-TfmVersionAndKind -TfmOrName ([string]$tnames[0])
                                            if (-not $fxName) { $fxName = [string]$tnames[0] }
                                            $ver = $parsed.Version
                                        }
                                    }
                                    catch { }
                                }
                                if ($fxName -or $ver) {
                                    $kind = if ($fxName) { (Get-TfmVersionAndKind -TfmOrName $fxName).Kind } else { 'dotnet-runtime' }
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'deps-json' `
                                        -ReqKind $kind -ReqVersion $ver -ReqArch $arch
                                }
                            }
                            catch { $script:FilesSkipped++ }
                            continue
                        }

                        if ($leaf -like '*.exe.config') {
                            $text = Read-TextFileLimited -Path $file
                            if (-not $text) { continue }
                            try {
                                [xml]$xml = $text
                                foreach ($n in @($xml.SelectNodes('//*[local-name()="supportedRuntime"]'))) {
                                    $ver = ''
                                    if ($n.version) { $ver = [string]$n.version }
                                    elseif ($n.sku) { $ver = [string]$n.sku }
                                    $vn = Normalize-RiVersionString -Text ($ver -replace '^v', '')
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'exe-config' `
                                        -ReqKind 'dotnet-framework' -ReqVersion $vn.Normalized
                                }
                                if ($text -match 'TargetFrameworkVersion\s*=\s*"v?([0-9\.]+)"') {
                                    $vn = Normalize-RiVersionString -Text $Matches[1]
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'exe-config' `
                                        -ReqKind 'dotnet-framework' -ReqVersion $vn.Normalized
                                }
                            }
                            catch { $script:FilesSkipped++ }
                            continue
                        }

                        if ($leaf -match '(?i)^log4j-core-.*\.jar$') {
                            $ver = Get-Log4jVersionFromName -FileName $leaf
                            if (-not $ver) {
                                # Manifest fallback: read first 8KB as text for Implementation-Version
                                try {
                                    $fsj = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                                    try {
                                        $buf = New-Object byte[] 8192
                                        $nread = $fsj.Read($buf, 0, $buf.Length)
                                        $txt = [Text.Encoding]::ASCII.GetString($buf, 0, $nread)
                                        if ($txt -match 'Implementation-Version:\s*([0-9\.]+)') { $ver = $Matches[1] }
                                        elseif ($txt -match 'Bundle-Version:\s*([0-9\.]+)') { $ver = $Matches[1] }
                                    }
                                    finally { $fsj.Close() }
                                }
                                catch { }
                            }
                            $vuln = Test-Log4jVersionVulnerable -Version $ver
                            Add-BundledLibrary -Library 'log4j-core' -Version $ver -Path $file -AppHint $owner.Name -Vulnerable $vuln
                            continue
                        }

                        if ($leaf -match '\.(exe|dll)$') {
                            $stem = [IO.Path]::GetFileNameWithoutExtension($leaf)
                            $leafLower = $leaf.ToLowerInvariant()

                            # Bundled OpenSSL
                            if ($leafLower -match '^(libssl|libcrypto|ssleay32|libeay32)') {
                                $meta = Get-VersionFromFileResource -Path $file
                                Add-BundledLibrary -Library 'openssl' -Version $meta.Normalized -Path $file `
                                    -AppHint $owner.Name -VersionRaw $meta.Raw
                            }

                            # Bundled Java / Python / Node markers in app folders
                            if ($leafLower -eq 'java.exe') {
                                $meta = Get-VersionFromFileResource -Path $file
                                $arch = Get-PeArchOnly -FilePath $file
                                $vendor = Get-JavaVendorFromText -Text ($meta.Company + ' ' + $meta.Product)
                                Add-RuntimeUnique -List $RuntimeList -Row (New-RuntimeRow -Kind 'java' -Version $meta.Normalized -Arch $arch `
                                        -DisplayName ('Bundled Java ({0})' -f $owner.Name) -InstallSource 'bundled' `
                                        -Family 'java' -Product 'JRE' -Vendor $vendor -InstallPath $file `
                                        -IsEol $false -VersionRaw $meta.Raw)
                            }
                            elseif ($leafLower -match '^python\d*\.dll$' -or $leafLower -match '^python\d*\.exe$') {
                                $meta = Get-VersionFromFileResource -Path $file
                                $arch = Get-PeArchOnly -FilePath $file
                                Add-RuntimeUnique -List $RuntimeList -Row (New-RuntimeRow -Kind 'python' -Version $meta.Normalized -Arch $arch `
                                        -DisplayName ('Bundled Python ({0})' -f $owner.Name) -InstallSource 'bundled' `
                                        -Family 'python' -Product 'Python' -Vendor 'Python' -InstallPath $file `
                                        -IsEol $false -VersionRaw $meta.Raw)
                            }
                            elseif ($leafLower -eq 'node.exe') {
                                $meta = Get-VersionFromFileResource -Path $file
                                $arch = Get-PeArchOnly -FilePath $file
                                Add-RuntimeUnique -List $RuntimeList -Row (New-RuntimeRow -Kind 'nodejs' -Version $meta.Normalized -Arch $arch `
                                        -DisplayName ('Bundled Node.js ({0})' -f $owner.Name) -InstallSource 'bundled' `
                                        -Family 'nodejs' -Product 'Node.js' -Vendor 'OpenJS' -InstallPath $file `
                                        -IsEol $false -VersionRaw $meta.Raw)
                            }

                            if ($stem -match $vcDllPattern) {
                                $year = Get-VcYearFromDllStem -Stem $stem
                                if ($year) {
                                    $archLocal = Get-PeArchOnly -FilePath $file
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'app-local-dll' `
                                        -ReqKind 'vcredist' -ReqVersion $year -ReqArch $archLocal -VcYear $year
                                }
                            }
                            if ($script:PeParsed -ge $MaxPeFiles) { continue }
                            if ($leaf -like '*.dll' -and $stem -match $vcDllPattern) { continue }
                            if ($leaf -like '*.dll' -and $leafLower -match '^(libssl|libcrypto|ssleay32|libeay32)') { continue }
                            $peFacts = Get-PeFacts -FilePath $file
                            foreach ($dll in @($peFacts.Imports)) {
                                $dllStem = [IO.Path]::GetFileNameWithoutExtension($dll)
                                if ($dllStem -notmatch $vcDllPattern) { continue }
                                $year = Get-VcYearFromDllStem -Stem $dllStem
                                if (-not $year) { continue }
                                Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'pe-import' `
                                    -ReqKind 'vcredist' -ReqVersion $year -ReqArch $peFacts.Arch -VcYear $year
                            }
                        }
                    }
                }
                catch { $script:FilesSkipped++ }
            }
        }
    }
    return $deps.ToArray()
}

function Get-FileSha256Hex {
    param([string]$Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $fs = [IO.File]::OpenRead($Path)
        try {
            $hash = $sha.ComputeHash($fs)
            return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
        }
        finally { $fs.Close() }
    }
    finally { $sha.Dispose() }
}

function Resolve-DnimExe {
    if (-not [string]::IsNullOrWhiteSpace($DnimPath) -and (Test-Path -LiteralPath $DnimPath -PathType Leaf)) {
        return $DnimPath
    }
    $staged = Join-Path $script:DataRoot 'dnim-win-x64.exe'
    if ((-not $DownloadDnim) -and (Test-Path -LiteralPath $staged -PathType Leaf)) {
        return $staged
    }
    if (-not $DownloadDnim) { return '' }
    if ([string]::IsNullOrWhiteSpace($DnimDownloadUrl)) {
        Add-RiError 'DownloadDnim requires -DnimDownloadUrl'
        return ''
    }
    if ([string]::IsNullOrWhiteSpace($DnimSha256)) {
        Add-RiError 'DownloadDnim requires -DnimSha256'
        return ''
    }
    try {
        if (-not (Test-Path -LiteralPath $script:DataRoot)) {
            New-Item -ItemType Directory -Path $script:DataRoot -Force | Out-Null
        }
        Write-RiLog ("Downloading DNIM from {0}" -f $DnimDownloadUrl)
        $wc = New-Object Net.WebClient
        $wc.Headers.Add('User-Agent', "RuntimeInventory/$ScriptVersion")
        $wc.DownloadFile($DnimDownloadUrl, $staged)
        $actual = Get-FileSha256Hex -Path $staged
        $expected = ($DnimSha256 -replace '[^0-9a-fA-F]', '').ToLowerInvariant()
        if ($actual -ne $expected) {
            Write-RiLog ("DNIM hash mismatch expected={0} actual={1}" -f $expected.Substring(0, [Math]::Min(12, $expected.Length)), $actual.Substring(0, 12)) 'ERROR'
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
            Add-RiError 'DNIM hash mismatch'
            return ''
        }
        Write-RiLog ('DNIM hash ok; fingerprint={0}' -f $actual.Substring(0, 12))
        return $staged
    }
    catch {
        Add-RiError ("DNIM download failed: {0}" -f $_.Exception.Message)
        return ''
    }
}

function Invoke-DnimJson {
    param([string]$Exe, [string[]]$Arguments)
    $outFile = Join-Path $script:DataRoot ('dnim-out-{0}.json' -f [guid]::NewGuid().ToString('N'))
    $argList = New-Object System.Collections.Generic.List[string]
    foreach ($a in $Arguments) { [void]$argList.Add($a) }
    [void]$argList.Add('-a')
    [void]$argList.Add('-v')
    [void]$argList.Add('quiet')
    [void]$argList.Add('--output-format')
    [void]$argList.Add('json')
    [void]$argList.Add('-o')
    [void]$argList.Add($outFile)
    try {
        $p = Start-Process -FilePath $Exe -ArgumentList $argList.ToArray() -PassThru -Wait -WindowStyle Hidden
        Write-RiLog ("DNIM exit={0} args={1}" -f $p.ExitCode, ($Arguments -join ' '))
        if (Test-Path -LiteralPath $outFile) {
            $text = [IO.File]::ReadAllText($outFile)
            try { return ($text | ConvertFrom-Json) } catch { return $null }
        }
        return $null
    }
    catch {
        Add-RiError ("DNIM run failed: {0}" -f $_.Exception.Message)
        return $null
    }
    finally {
        Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
    }
}

function Save-InventoryPayloadLocal {
    param($Payload)
    try {
        if (-not (Test-Path -LiteralPath $script:DataRoot)) {
            New-Item -ItemType Directory -Path $script:DataRoot -Force | Out-Null
        }
        $save = Join-Path $script:DataRoot ("inventory-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
        $json = ($Payload | ConvertTo-Json -Compress -Depth 12)
        [IO.File]::WriteAllText($save, $json, [Text.UTF8Encoding]::new($false))
        Write-RiLog ("Saved payload locally: {0}" -f $save)
        return $save
    }
    catch {
        Add-RiError ("Local payload save failed: {0}" -f $_.Exception.Message)
        return ''
    }
}

function Send-InventoryPayload {
    param([string]$Url, [string]$Token, $Payload)
    if ([string]::IsNullOrWhiteSpace($Url) -or [string]::IsNullOrWhiteSpace($Token)) {
        return $false
    }
    $endpoint = $Url.TrimEnd('/')
    if ($endpoint -notmatch '/api/v1/inventory$') {
        $endpoint = $endpoint + '/api/v1/inventory'
    }
    $fp = Get-TokenFingerprint -Token $Token
    Write-RiLog ("Posting inventory; tokenFingerprint={0}" -f $fp)
    $json = ($Payload | ConvertTo-Json -Compress -Depth 12)
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    try {
        $req = [Net.HttpWebRequest]::Create($endpoint)
        $req.Method = 'POST'
        $req.ContentType = 'application/json; charset=utf-8'
        $req.Headers.Add('Authorization', ('Bearer {0}' -f $Token))
        $req.Timeout = 60000
        $req.ReadWriteTimeout = 60000
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream()
        try { $stream.Write($bytes, 0, $bytes.Length) }
        finally { $stream.Close() }
        $resp = $null
        try {
            $resp = $req.GetResponse()
            Write-RiLog ('Inventory post ok; http={0}' -f ([int]$resp.StatusCode))
            return $true
        }
        finally {
            if ($resp) { $resp.Close() }
        }
    }
    catch {
        Add-RiError ("Inventory post failed: {0}" -f $_.Exception.Message)
        return $false
    }
}

function Test-ShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Ri {
    param([int]$Code, [string]$ResultLine)
    Write-RiLog $ResultLine
    # RESULT must stay intact for sc-batch / ScreenConnect parsers.
    Write-Host $ResultLine
    $global:LASTEXITCODE = $Code
    if (Test-ShouldExitProcess) { exit $Code }
}

function Invoke-RiSelfTest {
    $failed = New-Object System.Collections.Generic.List[string]
    function Assert-Ri {
        param([bool]$Cond, [string]$Msg)
        if (-not $Cond) { [void]$failed.Add($Msg) }
    }

    $n1 = Normalize-RiVersionString -Text 'v14.42.34438.0 (x64)'
    Assert-Ri ($n1.Normalized -eq '14.42.34438.0') 'normalize vc version'
    Assert-Ri ((Get-VcYearFromVersion -Version '14.42.34438') -eq '2015-2022') 'vc year from 14.x'
    Assert-Ri ((Get-VcYearFromDllStem -Stem 'vcruntime140') -eq '2015-2022') 'vc year dll stem 14'
    Assert-Ri ((Get-VcYearFromDllStem -Stem 'msvcp140') -eq '2015-2022') 'vc year msvcp140'

    Assert-Ri (-not (Test-FrameworkIsEol -VersionLabel '3.5')) 'fw 3.5 not eol'
    Assert-Ri (-not (Test-FrameworkIsEol -VersionLabel '4.6.2')) 'fw 4.6.2 not eol'
    Assert-Ri (-not (Test-FrameworkIsEol -VersionLabel '4.7.2')) 'fw 4.7.2 not eol'
    Assert-Ri (-not (Test-FrameworkIsEol -VersionLabel '4.8.1')) 'fw 4.8.1 not eol'
    Assert-Ri (Test-FrameworkIsEol -VersionLabel '4.5.2') 'fw 4.5.2 eol'
    Assert-Ri (Test-FrameworkIsEol -VersionLabel '4.6.1') 'fw 4.6.1 eol'
    Assert-Ri ((Get-FrameworkReleaseLabel -Release 394254) -eq '4.6.1') 'release map 4.6.1'
    Assert-Ri ((Get-FrameworkReleaseLabel -Release 394802) -eq '4.6.2') 'release map 4.6.2'

    $tfm = Get-TfmVersionAndKind -TfmOrName '.NETCoreApp,Version=v8.0'
    Assert-Ri ($tfm.Version -eq '8.0') 'tfm Version=v8.0'
    $tfm2 = Get-TfmVersionAndKind -TfmOrName 'net8.0'
    Assert-Ri ($tfm2.Version -eq '8.0') 'tfm net8.0'
    $tfm3 = Get-TfmVersionAndKind -TfmOrName 'net6.0'
    Assert-Ri ($tfm3.Kind -eq 'dotnet-runtime') 'tfm kind net6'

    Assert-Ri (Test-IsGenericFolderName -Name 'bin') 'generic bin'
    Assert-Ri (Test-IsGenericFolderName -Name 'x64') 'generic x64'
    Assert-Ri (Test-IsGenericFolderName -Name '10.0.1') 'generic version folder'
    Assert-Ri (-not (Test-IsGenericFolderName -Name 'ROBOGUIDE')) 'not generic ROBOGUIDE'

    $hint = Get-AppRootHint -Path 'C:\Program Files\FANUC\ROBOGUIDE\bin\x64\app.exe'
    Assert-Ri ($hint -match '(?i)FANUC\\ROBOGUIDE') ("app root hint FANUC got=$hint")

    Assert-Ri (Test-IsRuntimeOwnedPath -Path 'C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.1\x.dll') 'runtime owned dotnet'
    Assert-Ri (-not (Test-IsRuntimeOwnedPath -Path 'C:\Program Files\FANUC\ROBOGUIDE\bin\app.exe')) 'app not runtime owned'
    Assert-Ri (Test-IsNonAppScanPath -Path 'C:\Windows\WinSxS\manifests') 'non-app WinSxS'
    Assert-Ri (Test-IsNonAppScanPath -Path 'C:\Windows\Installer\foo.msi') 'non-app Installer'
    Assert-Ri (Test-IsNonAppScanPath -Path 'C:\$Recycle.Bin\S-1-5') 'non-app Recycle.Bin'
    Assert-Ri (Test-IsNonAppScanPath -Path 'C:\Windows\System32\DriverStore\FileRepository\x') 'non-app DriverStore'
    Assert-Ri (-not (Test-IsNonAppScanPath -Path 'C:\Program Files\FANUC\ROBOGUIDE\bin\app.exe')) 'app not non-app path'

    Assert-Ri (Test-Log4jVersionVulnerable -Version '2.14.1') 'log4j 2.14 vuln'
    Assert-Ri (Test-Log4jVersionVulnerable -Version '2.16.0') 'log4j 2.16 vuln'
    Assert-Ri (-not (Test-Log4jVersionVulnerable -Version '2.17.0')) 'log4j 2.17 ok'
    Assert-Ri ((Get-Log4jVersionFromName -FileName 'log4j-core-2.14.1.jar') -eq '2.14.1') 'log4j name parse'

    Assert-Ri ((Get-JavaVendorFromText -Text 'Eclipse Temurin JDK') -eq 'Adoptium/Temurin') 'java vendor temurin'
    Assert-Ri ((Get-PeMachineArchFromUInt16 -Machine 0x8664) -eq 'x64') 'pe machine amd64'
    Assert-Ri ((Get-PeMachineArchFromUInt16 -Machine 0x014c) -eq 'x86') 'pe machine x86'

    Assert-Ri ($ScriptVersion -eq '1.2.0') 'script version'
    Assert-Ri ($MaxScanSeconds -eq 1500) 'default MaxScanSeconds'
    Assert-Ri ($MaxPeFiles -eq 20000) 'default MaxPeFiles'
    Assert-Ri ($MaxFiles -eq 100000) 'default MaxFiles'

    # Synthetic runtimeconfig / deps.json parsing via ConvertFrom-Json
    $rc = '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.1"},"rollForward":"LatestMinor"}}' | ConvertFrom-Json
    Assert-Ri ($rc.runtimeOptions.framework.version -eq '8.0.1') 'runtimeconfig framework version'
    $dj = '{"runtimeTarget":{"name":".NETCoreApp,Version=v6.0/win-x64"},"targets":{".NETCoreApp,Version=v6.0":{}}}' | ConvertFrom-Json
    $parsedDj = Get-TfmVersionAndKind -TfmOrName (($dj.runtimeTarget.name -split '/')[0])
    Assert-Ri ($parsedDj.Version -eq '6.0') 'deps.json tfm version'

    if ($failed.Count -gt 0) {
        Write-RiHost ('SelfTest FAILED: {0}' -f ($failed -join '; '))
        return 1
    }
    Write-RiHost 'SelfTest PASSED'
    return 0
}

# --- main ---
if ($SelfTest) {
    $code = Invoke-RiSelfTest
    $script:ExitCode = $code
    Complete-Ri -Code $code -ResultLine ("RESULT: exit={0} status=selftest" -f $code)
    return
}

$started = [datetime]::UtcNow
Write-RiHost ("RuntimeInventory {0} (read-only DepMap scanner)" -f $ScriptVersion)
Write-RiLog ("Start version={0}" -f $ScriptVersion)

$hostname = $env:COMPUTERNAME
try {
    $osCim = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($osCim.CSName) { $hostname = [string]$osCim.CSName }
}
catch { }

$apps = @(Get-UninstallApps)
$runtimes = New-Object System.Collections.Generic.List[object]
foreach ($r in @(Get-FrameworkRuntimes)) { [void]$runtimes.Add($r) }
foreach ($r in @(Get-ModernDotNetRuntimes)) { [void]$runtimes.Add($r) }
foreach ($r in @(Get-VcRedistributables)) { [void]$runtimes.Add($r) }
foreach ($r in @(Get-JavaRuntimes -Apps $apps)) { Add-RuntimeUnique -List $runtimes -Row $r }
foreach ($r in @(Get-LegacyEolRuntimes)) { Add-RuntimeUnique -List $runtimes -Row $r }
foreach ($r in @(Get-DataAccessRuntimes -Apps $apps)) { Add-RuntimeUnique -List $runtimes -Row $r }
foreach ($r in @(Get-AppRuntimePackages -Apps $apps)) { Add-RuntimeUnique -List $runtimes -Row $r }
foreach ($r in @(Get-PythonNodeRuntimes -Apps $apps)) { Add-RuntimeUnique -List $runtimes -Row $r }
Write-RiHost ("Installed runtimes (pre-scan): {0}" -f $runtimes.Count)

# Core inventory (registry/kinds + optional DNIM) completes before PE/app walk.
$dnimPayload = $null
$dnimExe = Resolve-DnimExe
if ($dnimExe) {
    Write-RiHost 'DNIM available; running scan + update --what-if (read-only)'
    $scanObj = Invoke-DnimJson -Exe $dnimExe -Arguments @('scan')
    $whatIfObj = Invoke-DnimJson -Exe $dnimExe -Arguments @('update', '--what-if')
    $dnimPayload = [ordered]@{
        path           = $dnimExe
        scan           = $scanObj
        update_what_if = $whatIfObj
    }
}
else {
    Write-RiHost 'DNIM not used (optional)'
}

if (-not $script:Truncated) {
    $script:CoreComplete = $true
}
Write-RiLog ("Core inventory complete={0}" -f $script:CoreComplete)

Start-RiPeScanBudget
$dependencies = @(Invoke-AppDependencyScan -Apps $apps -RuntimeList $runtimes)
Write-RiHost ("App dependency hits: {0}" -f $dependencies.Count)
Write-RiHost ("Bundled libraries: {0}" -f $script:BundledLibraries.Count)

if ($script:Truncated) {
    $reason = if ($script:TruncateReason) { $script:TruncateReason } else { 'budget' }
    [void]$script:Errors.Add(('scan truncated by {0}' -f $reason))
}
elseif ($script:Partial) {
    $reason = if ($script:TruncateReason) { $script:TruncateReason } else { 'budget' }
    [void]$script:Errors.Add(('scan partial (pe/app evidence): {0}' -f $reason))
}

$cfg = Resolve-DepMapConfig -Url $DepMapUrl -Token $DepMapToken -ClientName $Client
$osFacts = Get-OsFacts
$deviceId = Get-MachineGuid -Fallback $hostname
if ([string]::IsNullOrWhiteSpace($cfg.Client)) {
    Write-RiHost 'WARNING: Client is not set (-Client / DEPMAP_CLIENT / DepMap config.json). Posting anyway; DepMap will store client as unknown.'
}

$latestVc = ''
try {
    $vcRows = @($runtimes | Where-Object { $_.kind -eq 'vcredist' -and $_.vc_year -eq '2015-2022' })
    $best = $null
    foreach ($v in $vcRows) {
        $vv = ConvertTo-RiVersion $v.version
        if (-not $vv) { continue }
        if (-not $best -or $vv -gt $best) { $best = $vv; $latestVc = [string]$v.version }
    }
}
catch { }

$payload = [ordered]@{
    schema_version  = 1
    scanner_version = $ScriptVersion
    collected_utc   = (Get-Date).ToUniversalTime().ToString('o')
    client          = [string]$cfg.Client
    hostname        = [string]$hostname
    device_id       = [string]$deviceId
    os              = [ordered]@{
        caption   = [string]$osFacts.caption
        version   = [string]$osFacts.version
        build     = [string]$osFacts.build
        edition   = [string]$osFacts.edition
        arch      = [string]$osFacts.arch
        is_server = [bool]$osFacts.is_server
    }
    scan            = [ordered]@{
        truncated           = [bool]$script:Truncated
        partial             = [bool]$script:Partial
        truncate_reason     = [string]$script:TruncateReason
        core_complete       = [bool]$script:CoreComplete
        pe_truncated        = [bool]$script:PeTruncated
        time_truncated      = [bool]$script:TimeTruncated
        files_scanned       = [int]$script:FilesScanned
        files_skipped       = [int]$script:FilesSkipped
        pe_parsed           = [int]$script:PeParsed
        pe_files_scanned    = [int]$script:PeParsed
        pe_files_cap        = [int]$MaxPeFiles
        max_scan_seconds    = [int]$MaxScanSeconds
        max_files           = [int]$MaxFiles
        max_pe_files        = [int]$MaxPeFiles
        latest_vc2015_2022  = [string]$latestVc
    }
    runtimes        = @($runtimes.ToArray())
    dependencies    = @($dependencies)
    bundled_libraries = @($script:BundledLibraries.ToArray())
    dnim            = $dnimPayload
    errors          = @($script:Errors.ToArray())
}

$posted = $false
if ($cfg.DepMapUrl -and $cfg.DepMapToken) {
    $posted = Send-InventoryPayload -Url $cfg.DepMapUrl -Token $cfg.DepMapToken -Payload $payload
    if (-not $posted) {
        Save-InventoryPayloadLocal -Payload $payload | Out-Null
        $script:ExitCode = 1
    }
}
else {
    Write-RiHost 'No DepMapUrl/DepMapToken; saving payload locally'
    Save-InventoryPayloadLocal -Payload $payload | Out-Null
}

$vcCount = @($runtimes | Where-Object { $_.kind -eq 'vcredist' }).Count
$dnCount = @($runtimes | Where-Object { $_.kind -in @('dotnet-runtime', 'aspnetcore', 'desktop', 'sdk', 'hosting') }).Count
$fwCount = @($runtimes | Where-Object { $_.kind -eq 'dotnet-framework' }).Count
$javaCount = @($runtimes | Where-Object { $_.kind -eq 'java' }).Count
$eolCount = @($runtimes | Where-Object { $_.family -eq 'eol-legacy' -or $_.kind -in @('msxml4', 'silverlight', 'adobe-flash', 'adobe-air', 'powershell2') }).Count
$dataCount = @($runtimes | Where-Object { $_.family -eq 'data-access' }).Count
$pyNodeCount = @($runtimes | Where-Object { $_.kind -in @('python', 'nodejs') }).Count
$appRtCount = @($runtimes | Where-Object { $_.kind -in @('crystal-reports', 'vsto', 'vb6-runtime', 'directx9-legacy', 'webview2') }).Count
$bundledCount = $script:BundledLibraries.Count
$status = if ($script:Truncated) { 'truncated' } elseif ($script:Partial) { 'partial' } elseif ($posted) { 'ok' } elseif ($cfg.DepMapUrl) { 'post-failed' } else { 'local-only' }
$truncBit = if ($script:TruncateReason) { $script:TruncateReason } else { 'none' }
$result = ("RESULT: exit={0} status={1} fw={2} dotnet={3} vcredist={4} java={5} eol={6} data={7} pynode={8} apprt={9} deps={10} bundled={11} trunc={12} posted={13} dnim={14} errors={15} log={16}" -f `
        $script:ExitCode, $status, $fwCount, $dnCount, $vcCount, $javaCount, $eolCount, $dataCount, $pyNodeCount, $appRtCount, `
        $dependencies.Count, $bundledCount, $truncBit, $posted, ($null -ne $dnimPayload), $script:Errors.Count, $script:LogPath)
Complete-Ri -Code $script:ExitCode -ResultLine $result
