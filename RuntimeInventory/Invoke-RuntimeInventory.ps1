#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only inventory of .NET and Visual C++ runtimes plus app dependencies for DepMap.

.DESCRIPTION
    Collects installed .NET Framework / modern .NET / VC++ redistributables and
    scans common app folders for runtimeconfig, deps.json, exe.config, PE imports,
    and app-local VC++ DLLs. Posts one JSON payload to DepMap POST /api/v1/inventory.
    Never uninstalls or changes services. Works without DNIM; optional -DnimPath
    or -DownloadDnim. Contract: schema_version 1 inventory body (see README).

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
    Wall-clock budget for file/PE scanning. Default 180.

.PARAMETER MaxFiles
    Max files considered while walking trees. Default 25000.

.PARAMETER MaxPeFiles
    Max PE files to parse for imports. Default 400.

.PARAMETER MaxFileBytes
    Skip files larger than this when reading configs/PE. Default 40MB.

.PARAMETER SkipAppScan
    Skip Program Files / user app dependency walking.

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
    [int]$MaxScanSeconds = 180,
    [int]$MaxFiles = 25000,
    [int]$MaxPeFiles = 400,
    [int]$MaxFileBytes = 41943040,
    [switch]$SkipAppScan,
    [switch]$NoExit,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ScriptVersion = '1.0.0'
$script:ExitCode = 0
$script:ConsoleBudget = 5000
$script:ConsoleUsed = 0
$script:DataRoot = Join-Path $env:ProgramData 'DepMap'
$script:LogDir = Join-Path $script:DataRoot 'logs'
$script:LogPath = Join-Path $script:LogDir ("runtime-inventory-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
$script:FilesScanned = 0
$script:FilesSkipped = 0
$script:PeParsed = 0
$script:Truncated = $false
$script:Errors = New-Object System.Collections.Generic.List[string]
$script:ScanDeadline = [datetime]::UtcNow.AddSeconds([Math]::Max(30, $MaxScanSeconds))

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
        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Add-Content -LiteralPath $script:LogPath -Value ("[{0}][{1}] {2}" -f $ts, $Level, $Message) -Encoding UTF8
    }
    catch { }
}

function Write-RiHost {
    param([string]$Message)
    $line = if ($null -eq $Message) { '' } else { [string]$Message }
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
        $script:Truncated = $true
        return $false
    }
    if ($script:FilesScanned -ge $MaxFiles) {
        $script:Truncated = $true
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

function Get-DotNetSupportPhaseLocal {
    # Phases as of 2026-12 (dotnet.microsoft.com/platform/support/policy/dotnet-core):
    # 8/9 EOS 2026-11-10; 10 LTS and 11 STS active through 2028-11-14.
    param([int]$Major)
    switch ($Major) {
        { $_ -le 9 } { return 'eol' }
        10 { return 'active' }
        11 { return 'active' }
        default { return 'unknown' }
    }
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

function Get-UninstallApps {
    $list = New-Object System.Collections.Generic.List[object]
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($p in $paths) {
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
            [void]$list.Add([pscustomobject]@{
                    DisplayName = [string]$e.DisplayName
                    Publisher   = if ($e.Publisher) { [string]$e.Publisher } else { '' }
                    Version     = if ($e.DisplayVersion) { [string]$e.DisplayVersion } else { '' }
                    Location    = if ($loc) { $loc.TrimEnd('\') } else { '' }
                })
        }
    }
    return $list.ToArray()
}

function Resolve-OwningApp {
    param([string]$Path, [object[]]$Apps)
    if ([string]::IsNullOrWhiteSpace($Path)) {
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
    if ($best) {
        return [pscustomobject]@{ Name = $best.DisplayName; Publisher = $best.Publisher; Version = $best.Version }
    }
    $leaf = ''
    try { $leaf = [IO.Path]::GetFileName($dir) } catch { $leaf = '' }
    return [pscustomobject]@{ Name = $leaf; Publisher = ''; Version = '' }
}

function New-RuntimeRow {
    param(
        [string]$Kind,
        [string]$Version,
        [string]$Arch,
        [string]$DisplayName,
        [string]$InstallSource,
        [string]$SupportPhase = '',
        [string]$VcYear = ''
    )
    $row = [ordered]@{
        kind           = $Kind
        version        = $Version
        arch           = $Arch
        display_name   = $DisplayName
        install_source = $InstallSource
    }
    if ($SupportPhase) { $row.support_phase = $SupportPhase }
    if ($Kind -eq 'vcredist' -and $VcYear) { $row.vc_year = $VcYear }
    return $row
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
        $label = if ($release -ge 533320) { '4.8.1' } elseif ($release -ge 528040) { '4.8' } elseif ($release -ge 461808) { '4.7.2' } elseif ($release -ge 394802) { '4.6.2' } else { '4.x' }
        [void]$list.Add((New-RuntimeRow -Kind 'dotnet-framework' -Version $label -Arch $arch `
                -DisplayName ('.NET Framework {0} (Release={1})' -f $label, $release) `
                -InstallSource 'msi' -SupportPhase 'active'))
    }
    try {
        $net35 = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop
        if ([int]$net35.Install -eq 1) {
            [void]$list.Add((New-RuntimeRow -Kind 'dotnet-framework' -Version '3.5' -Arch $arch `
                    -DisplayName '.NET Framework 3.5' -InstallSource 'msi' -SupportPhase 'active'))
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
                [void]$list.Add((New-RuntimeRow -Kind $m.Kind -Version $_.Name -Arch $loc.Arch `
                        -DisplayName ('{0} {1} ({2})' -f $m.Kind, $_.Name, $loc.Arch) `
                        -InstallSource $m.Source -SupportPhase $phase))
            }
        }
    }
    foreach ($entry in @(Get-UninstallApps)) {
        if ($entry.DisplayName -match '^Microsoft \.NET (?:Core )?(\d+\.\d+\.\d+)\S* - Windows Server Hosting$') {
            $verText = $Matches[1]
            $ver = ConvertTo-RiVersion $verText
            $phase = if ($ver) { Get-DotNetSupportPhaseLocal -Major ([int]$ver.Major) } else { 'unknown' }
            [void]$list.Add((New-RuntimeRow -Kind 'hosting' -Version $verText -Arch (Get-NativeArch) `
                    -DisplayName $entry.DisplayName -InstallSource 'bundle' -SupportPhase $phase))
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
        if (-not $year) { continue }
        $arch = Get-VcArchFromDisplayName -DisplayName $dn
        $phase = if ($year -eq '2015-2022') { 'active' } else { 'eol' }
        [void]$list.Add((New-RuntimeRow -Kind 'vcredist' -Version $entry.Version -Arch $arch `
                -DisplayName $dn -InstallSource 'msi' -SupportPhase $phase -VcYear $year))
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
    if ($n -match 'netcore|runtime') { return 'dotnet-runtime' }
    return 'dotnet-runtime'
}

function Read-PeImportDllNames {
    param([string]$FilePath)
    $names = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return $names.ToArray() }
    $len = 0
    try { $len = ([IO.FileInfo]$FilePath).Length } catch { return $names.ToArray() }
    if ($len -lt 64 -or $len -gt $MaxFileBytes) {
        $script:FilesSkipped++
        return $names.ToArray()
    }
    $fs = $null
    $br = $null
    try {
        $fs = [IO.File]::Open($FilePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $br = New-Object IO.BinaryReader($fs)
        if ($br.ReadUInt16() -ne 0x5A4D) { return $names.ToArray() }
        $fs.Seek(0x3C, [IO.SeekOrigin]::Begin) | Out-Null
        $peOffset = $br.ReadInt32()
        if ($peOffset -le 0 -or ($peOffset + 0x100) -gt $len) { return $names.ToArray() }
        $fs.Seek($peOffset, [IO.SeekOrigin]::Begin) | Out-Null
        if ($br.ReadUInt32() -ne 0x4550) { return $names.ToArray() }
        $fs.Seek(2, [IO.SeekOrigin]::Current) | Out-Null
        $numberOfSections = $br.ReadUInt16()
        $fs.Seek(12, [IO.SeekOrigin]::Current) | Out-Null
        $optHeaderSize = $br.ReadUInt16()
        $fs.Seek(2, [IO.SeekOrigin]::Current) | Out-Null
        $optStart = $fs.Position
        $magic = $br.ReadUInt16()
        $isPe32Plus = ($magic -eq 0x20B)
        if (-not $isPe32Plus -and $magic -ne 0x10B) { return $names.ToArray() }
        # Data directories: index 0=Export, 1=Import. Each entry is 8 bytes.
        # PE32 directories start at +96; PE32+ at +112. Import = base + 8.
        if ($isPe32Plus) { $fs.Seek($optStart + 120, [IO.SeekOrigin]::Begin) | Out-Null }
        else { $fs.Seek($optStart + 104, [IO.SeekOrigin]::Begin) | Out-Null }
        $importRva = $br.ReadUInt32()
        $null = $br.ReadUInt32()
        if ($importRva -eq 0) { return $names.ToArray() }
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
        if ($importOff -lt 0) { return $names.ToArray() }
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
    }
    catch {
        $script:FilesSkipped++
        Write-RiLog ("PE parse skip {0}: {1}" -f $FilePath, $_.Exception.Message) 'WARN'
    }
    finally {
        if ($br) { $br.Close() }
        if ($fs) { $fs.Close() }
    }
    return $names.ToArray()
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
    if ($List.Count -ge 4000) {
        $script:Truncated = $true
        return
    }
    $requires = [ordered]@{
        kind    = $ReqKind
        version = $ReqVersion
        arch    = $ReqArch
    }
    if ($RollForward) { $requires.roll_forward = $RollForward }
    if ($VcYear) { $requires.vc_year = $VcYear }
    $key = ("{0}|{1}|{2}|{3}|{4}" -f $AppPath, $Evidence, $ReqKind, $ReqVersion, $VcYear).ToLowerInvariant()
    foreach ($existing in $List) {
        $ek = ("{0}|{1}|{2}|{3}|{4}" -f $existing.path, $existing.evidence, $existing.requires.kind, $existing.requires.version, $(if ($existing.requires.vc_year) { $existing.requires.vc_year } else { '' })).ToLowerInvariant()
        if ($ek -eq $key) { return }
    }
    [void]$List.Add([ordered]@{
            app_name    = if ($Owner) { [string]$Owner.Name } else { '' }
            publisher   = if ($Owner) { [string]$Owner.Publisher } else { '' }
            app_version = if ($Owner) { [string]$Owner.Version } else { '' }
            path        = $AppPath
            evidence    = $Evidence
            requires    = $requires
        })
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

function Invoke-AppDependencyScan {
    param([object[]]$Apps)
    $deps = New-Object System.Collections.Generic.List[object]
    if ($SkipAppScan) {
        [void]$script:Errors.Add('SkipAppScan')
        return $deps.ToArray()
    }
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
            $local = Join-Path $_.FullName 'AppData\Local'
            $localPrograms = Join-Path $local 'Programs'
            if (Test-Path -LiteralPath $localPrograms) { [void]$roots.Add($localPrograms); $userCount++ }
            elseif (Test-Path -LiteralPath $local) { [void]$roots.Add($local); $userCount++ }
        }
    }

    $skipDirNames = @(
        'Windows', 'WinSxS', 'System32', 'SysWOW64', 'Microsoft', 'WindowsApps',
        'Package Cache', 'Installer', 'Temp', 'tmp', '.git', 'node_modules'
    )
    $vcDllPattern = '^(msvcr|msvcp|mfc|vcruntime|concrt)\d'
    $patterns = @('*.runtimeconfig.json', '*.deps.json', '*.exe.config', '*.exe', '*.dll')

    foreach ($root in $roots.ToArray()) {
        if (-not (Test-ScanBudget)) { break }
        Write-RiLog ("Scanning root {0}" -f $root)
        $stack = New-Object System.Collections.Generic.Stack[string]
        $stack.Push($root)
        while ($stack.Count -gt 0) {
            if (-not (Test-ScanBudget)) { break }
            $dir = $stack.Pop()
            try {
                foreach ($child in [IO.Directory]::EnumerateDirectories($dir)) {
                    $name = [IO.Path]::GetFileName($child)
                    if ($skipDirNames -contains $name) { continue }
                    if ($name -like '.*') { continue }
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
                        $owner = Resolve-OwningApp -Path $file -Apps $Apps

                        if ($leaf -like '*.runtimeconfig.json') {
                            $text = Read-TextFileLimited -Path $file
                            if (-not $text) { continue }
                            try {
                                $obj = $text | ConvertFrom-Json
                                $fx = $obj.runtimeOptions.framework
                                if ($fx -and $fx.name) {
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'runtimeconfig' `
                                        -ReqKind (Map-FrameworkNameToKind -Name ([string]$fx.name)) `
                                        -ReqVersion ([string]$fx.version) -RollForward ([string]$obj.runtimeOptions.rollForward)
                                }
                                foreach ($one in @($obj.runtimeOptions.frameworks)) {
                                    if (-not $one -or -not $one.name) { continue }
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'runtimeconfig' `
                                        -ReqKind (Map-FrameworkNameToKind -Name ([string]$one.name)) `
                                        -ReqVersion ([string]$one.version) -RollForward ([string]$obj.runtimeOptions.rollForward)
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
                                $rt = $obj.runtimeTarget
                                $fxName = ''
                                $ver = ''
                                $arch = ''
                                if ($rt -and $rt.name) {
                                    $raw = [string]$rt.name
                                    $tfm = $raw
                                    $rid = ''
                                    if ($raw -match '^([^/]+)/([^/]+)$') {
                                        $tfm = $Matches[1]
                                        $rid = $Matches[2]
                                    }
                                    if ($tfm -match '^([^,]+),\s*Version=v?([0-9\.]+)') {
                                        $fxName = $Matches[1]
                                        $ver = $Matches[2]
                                    }
                                    else {
                                        $fxName = $tfm
                                    }
                                    if ($rid -match '-(x64|x86|arm64)$') { $arch = $Matches[1] }
                                    elseif ($rid -eq 'win-arm') { $arch = 'arm' }
                                }
                                if ($fxName) {
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'deps-json' `
                                        -ReqKind (Map-FrameworkNameToKind -Name $fxName) `
                                        -ReqVersion $ver -ReqArch $arch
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
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'exe-config' `
                                        -ReqKind 'dotnet-framework' -ReqVersion $ver
                                }
                                if ($text -match 'TargetFrameworkVersion\s*=\s*"v?([0-9\.]+)"') {
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'exe-config' `
                                        -ReqKind 'dotnet-framework' -ReqVersion $Matches[1]
                                }
                            }
                            catch { $script:FilesSkipped++ }
                            continue
                        }

                        if ($leaf -match '\.(exe|dll)$') {
                            $stem = [IO.Path]::GetFileNameWithoutExtension($leaf)
                            if ($stem -match $vcDllPattern) {
                                $year = Get-VcYearFromDllStem -Stem $stem
                                if ($year) {
                                    Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'app-local-dll' `
                                        -ReqKind 'vcredist' -ReqVersion $year -VcYear $year
                                }
                            }
                            if ($script:PeParsed -ge $MaxPeFiles) { continue }
                            if ($leaf -like '*.dll' -and $stem -match $vcDllPattern) { continue }
                            foreach ($dll in @(Read-PeImportDllNames -FilePath $file)) {
                                $dllStem = [IO.Path]::GetFileNameWithoutExtension($dll)
                                if ($dllStem -notmatch $vcDllPattern) { continue }
                                $year = Get-VcYearFromDllStem -Stem $dllStem
                                if (-not $year) { continue }
                                Add-Dependency -List $deps -AppPath $file -Owner $owner -Evidence 'pe-import' `
                                    -ReqKind 'vcredist' -ReqVersion $year -VcYear $year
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
        $json = ($Payload | ConvertTo-Json -Compress -Depth 10)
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
    $json = ($Payload | ConvertTo-Json -Compress -Depth 10)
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
    Write-RiHost $ResultLine
    $global:LASTEXITCODE = $Code
    if (Test-ShouldExitProcess) { exit $Code }
}

# --- main ---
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
Write-RiHost ("Installed runtimes: {0}" -f $runtimes.Count)

$dependencies = @(Invoke-AppDependencyScan -Apps $apps)
Write-RiHost ("App dependency hits: {0}" -f $dependencies.Count)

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

if ($script:Truncated) { [void]$script:Errors.Add('scan truncated by time/size budget') }

$cfg = Resolve-DepMapConfig -Url $DepMapUrl -Token $DepMapToken -ClientName $Client
$osFacts = Get-OsFacts
$deviceId = Get-MachineGuid -Fallback $hostname
if ([string]::IsNullOrWhiteSpace($cfg.Client)) {
    Write-RiHost 'WARNING: Client is not set (-Client / DEPMAP_CLIENT / DepMap config.json). Posting anyway; DepMap will store client as unknown.'
}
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
    runtimes        = @($runtimes.ToArray())
    dependencies    = @($dependencies)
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
$status = if ($script:Truncated) { 'truncated' } elseif ($posted) { 'ok' } elseif ($cfg.DepMapUrl) { 'post-failed' } else { 'local-only' }
$result = ("RESULT: exit={0} status={1} fw={2} dotnet={3} vcredist={4} deps={5} posted={6} dnim={7} errors={8} log={9}" -f `
        $script:ExitCode, $status, $fwCount, $dnCount, $vcCount, $dependencies.Count, $posted, ($null -ne $dnimPayload), $script:Errors.Count, $script:LogPath)
Complete-Ri -Code $script:ExitCode -ResultLine $result
