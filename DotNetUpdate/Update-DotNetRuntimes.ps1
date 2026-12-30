#Requires -Version 5.1
<#
.SYNOPSIS
    Patch .NET Framework / ASP.NET and installed .NET 6+ runtimes/SDKs to the latest security release.

.DESCRIPTION
    .NET 6+: detects installed Microsoft.NETCore.App, WindowsDesktop, AspNetCore, SDK, and the
    ASP.NET Core IIS hosting bundle (majors 6+). For each installed major, compares to Microsoft
    release-metadata and silently installs the latest patch for that same major only (never
    jumps 6->7, 8->9, etc.). Does not install new majors that are not already present.

    .NET Framework 3.5 / 4.x (includes ASP.NET): installs the .NET Framework updates Windows
    Update offers (previews skipped), then checks the December 2026 security update for
    CVE-2026-142748 for this Windows build and .NET Framework version. When that update is still
    missing, the package is downloaded from the Microsoft Update Catalog and installed with wusa.
    Also verifies System.Web.dll file versions (Framework / Framework64 / GAC) against the
    CVE-2026-142748 security floors; KB/WU alone is not trusted when the DLL is still below floor.

.PARAMETER CheckOnly
    Report status only; do not download or install.

.PARAMETER Force
    Reinstall latest patchers even when versions already match.

.PARAMETER Architecture
    win-arm64, win-x64, and/or win-x86. Default: architectures that appear installed
    (native Program Files on ARM64 is win-arm64; Program Files\dotnet\x64 is win-x64).

.PARAMETER FrameworkOnly
    Patch .NET Framework 3.5 / 4.x only. Skips .NET 6+ and the IIS hosting bundle, whose
    installer restarts IIS.

.PARAMETER SkipHosting
    Do not install ASP.NET Core IIS Hosting Bundle updates. The hosting bundle
    installer restarts IIS (WAS/W3SVC). Runtimes and SDKs are still patched.
    A needed hosting update is logged as skipped and is not a clean all-clear.

.PARAMETER RemoveStale
    Uninstall stale side-by-side .NET 6+ patches and older SDK feature bands.
    Uses the registered uninstaller, or dotnet-core-uninstall when that tool is
    already on the machine. Never deletes directories. -CheckOnly only reports.
    Default is report-only. When -Major is also set, stale cleanup is limited to
    the selected .NET 6+ majors.

.PARAMETER Major
    Optional scope. Accepts Framework and .NET 6+ majors such as 6, 8, 8.0, or
    8,10 (case-insensitive; comma-separated values are allowed). When omitted,
    .NET Framework and every installed .NET 6+ major are assessed and patched.
    When set, only the listed targets are patched or assessed. Unselected majors
    are not reported as EOL or stale. -FrameworkOnly with a .NET 6+ -Major value
    is rejected.

.PARAMETER RemoveMajor
    Uninstall every installed component of the listed .NET 6+ majors (runtime,
    desktop, ASP.NET Core, SDK, and hosting bundle). Accepts 6, 9.0, or 6,7.
    Framework and majors below 6 are rejected. -CheckOnly only reports and exits
    2 when any matching component is present. A major listed here is not patched
    in the same run. -SkipHosting leaves that major's hosting bundle in place
    and reports HOSTING_SKIPPED so IIS is not restarted. Never deletes directories.

.PARAMETER WorkingDirectory
    Download folder. Default: %ProgramData%\DotNetUpdate

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage / nested orchestrator).

.PARAMETER Exit
    Always exit with a result code (Commands tab).

.PARAMETER InstalledWindowsKbs
    Optional KB IDs already staged or installed by the caller (e.g. Repair Step 2 OOB LCU
    KB5143581). Accepted with or without a KB prefix. Merged into the installed-update
    record so Also= rows (KB5134786 -> 5143581) are not re-installed with wusa.

.PARAMETER PendingWindowsReboot
    Caller reports a reboot is already required (for example after staging KB5143581).
    When set with InstalledWindowsKbs, a satisfied Framework fix returns result code 3
    (reboot needed) instead of re-running wusa or returning ERROR (1).
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Force,
    [string[]]$Architecture,
    [switch]$FrameworkOnly,
    [switch]$SkipHosting,
    [switch]$RemoveStale,
    [string[]]$Major,
    [string[]]$RemoveMajor,
    [string]$WorkingDirectory = (Join-Path $env:ProgramData 'DotNetUpdate'),
    [switch]$NoExit,
    [switch]$Exit,
    [string[]]$InstalledWindowsKbs = @(),
    [switch]$PendingWindowsReboot
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ScriptVersion = '1.4.1'
$MinMajor = 6
$ReleaseMetaBase = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata'
$CatalogBase = 'https://www.catalog.update.microsoft.com'

# Security update floor for .NET Framework (MSRC CVE-2026-142748, released 2026-12-08).
# Builds: exact Windows build number. Build 28000 is Windows 11 26H1 only.
# Later builds (for example 29000 / 27H2) are not mapped to the 26H1 KBs.
# Fw: installed .NET Framework
# (481 = 4.8.1, 48 = 4.8, 472 = 4.7.2, older = 4.6.2-4.7.1, 35 = .NET Framework 3.5 enabled).
# Cu rows are .NET Framework cumulative updates; a later month's .NET Framework update also satisfies them.
# Also: later Windows cumulative updates that include the fix (KB5143581 is the 2026-12-10 out-of-band update).
$FrameworkFixCve = 'CVE-2026-142748'
$FrameworkFixMonth = '2026-12'
$FrameworkFixTable = @(
    [pscustomobject]@{ Builds = @(26300); Fw = @('481'); Kb = '5137299'; Cu = $true; Product = '.NET Framework 3.5 and 4.8.1 (Windows 11 26H2)' }
    [pscustomobject]@{ Builds = @(28000); Fw = @('481'); Kb = '5137297'; Cu = $true; Product = '.NET Framework 4.8.1 (Windows 11 26H1)' }
    [pscustomobject]@{ Builds = @(28000); Fw = @('35'); Kb = '5138063'; Cu = $false; Product = '.NET Framework 3.5 (Windows 11 26H1)' }
    [pscustomobject]@{ Builds = @(26100, 26200); Fw = @('481'); Kb = '5137282'; Cu = $true; Product = '.NET Framework 3.5 and 4.8.1 (Windows 11 24H2/25H2, Server 2025)' }
    # KB5137286 may be absent from the Update Catalog; file-version floors still apply (see Test-SystemWebSecurityFloor).
    [pscustomobject]@{ Builds = @(22631); Fw = @('481'); Kb = '5137286'; Cu = $true; Product = '.NET Framework 3.5 and 4.8.1 (Windows 11 23H2)' }
    [pscustomobject]@{ Builds = @(20348); Fw = @('48'); Kb = '5137287'; Cu = $true; Product = '.NET Framework 3.5 and 4.8 (Server 2022)' }
    [pscustomobject]@{ Builds = @(20348); Fw = @('481'); Kb = '5137284'; Cu = $true; Product = '.NET Framework 3.5 and 4.8.1 (Server 2022)' }
    [pscustomobject]@{ Builds = @(19044, 19045); Fw = @('48'); Kb = '5137288'; Cu = $true; Product = '.NET Framework 3.5 and 4.8 (Windows 10 21H2/22H2)' }
    [pscustomobject]@{ Builds = @(19044, 19045); Fw = @('481'); Kb = '5137285'; Cu = $true; Product = '.NET Framework 3.5 and 4.8.1 (Windows 10 21H2/22H2)' }
    [pscustomobject]@{ Builds = @(17763); Fw = @('472'); Kb = '5137290'; Cu = $true; Product = '.NET Framework 3.5 and 4.7.2 (Windows 10 1809, Server 2019)' }
    [pscustomobject]@{ Builds = @(17763); Fw = @('48'); Kb = '5137289'; Cu = $true; Product = '.NET Framework 3.5 and 4.8 (Windows 10 1809, Server 2019)' }
    [pscustomobject]@{ Builds = @(14393); Fw = @('48'); Kb = '5137295'; Cu = $true; Product = '.NET Framework 4.8 (Windows 10 1607, Server 2016)' }
    [pscustomobject]@{ Builds = @(14393); Fw = @('472', 'older', '35'); Kb = '5134786'; Cu = $false; Also = @('5143581'); Product = 'Windows cumulative update with .NET Framework 3.5 and 4.6.2-4.7.2 (Windows 10 1607, Server 2016)' }
)

try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor
        [Net.SecurityProtocolType]::Tls12
    )
}
catch {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
}

function Write-DnLog {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts][$Level] $Message"
    if ($script:DnLogWriter) {
        try {
            $script:DnLogWriter.WriteLine($line)
            $script:DnLogWriter.Flush()
        }
        catch { }
    }
    Write-Host $line
}

function Initialize-DnLog {
    param([string]$LogFolder)
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) {
            New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
        }
        $name = "DotNetUpdate-{0}-{1:yyyyMMdd-HHmmss}.log" -f $env:COMPUTERNAME, (Get-Date)
        $script:DnLogFile = Join-Path $LogFolder $name
        $script:DnLogWriter = New-Object System.IO.StreamWriter($script:DnLogFile, $true, [System.Text.Encoding]::ASCII)
        $script:DnLogWriter.AutoFlush = $true
        return $script:DnLogFile
    }
    catch {
        $script:DnLogFile = $null
        $script:DnLogWriter = $null
        return $null
    }
}

function Close-DnLog {
    if ($script:DnLogWriter) {
        try {
            $script:DnLogWriter.Flush()
            $script:DnLogWriter.Dispose()
        }
        catch { }
        $script:DnLogWriter = $null
    }
}

function Add-DnSummaryLine {
    param([string]$Line)
    if (-not $script:DnSummaryLines -or [string]::IsNullOrWhiteSpace($Line)) { return }
    [void]$script:DnSummaryLines.Add($Line.Trim())
}

function Write-DnVerdict {
    param([string]$Status, [string]$Detail)
    Write-Host ''
    Write-Host ("======== DOTNET UPDATE STATUS: {0} ========" -f $Status)
    if ($Detail) { Write-Host $Detail }
    Write-Host '================================================'
    Write-Host ''
    if ($Status -match 'FRAMEWORK|NEEDS_REVIEW') {
        $first = ''
        if ($Detail) { $first = ([string]$Detail -split "`n")[0] }
        Add-DnSummaryLine (("{0} {1}" -f $Status, $first).Trim())
    }
}

function Set-DnFrameworkToken {
    param([string]$Token)
    $script:DnFrameworkToken = $Token
}

function Test-DnShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Dn {
    param([Parameter(Mandatory)][int]$Code)
    $global:LASTEXITCODE = $Code
    try { $global:DotNetUpdateResultCode = $Code } catch { }
    if (Test-DnShouldExitProcess) { exit $Code }
    Write-DnLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

function ConvertTo-DnVersion {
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

function Resolve-NativeProcessorArchitecture {
    param(
        [string]$Wow64Arch,
        [string]$ProcessArch,
        [string]$RegistryArch
    )
    foreach ($candidate in @($Wow64Arch, $RegistryArch, $ProcessArch)) {
        if ($candidate -match '^(?i)ARM64$') { return 'arm64' }
    }
    foreach ($candidate in @($Wow64Arch, $RegistryArch, $ProcessArch)) {
        if ($candidate -match '^(?i)AMD64$') { return 'x64' }
    }
    foreach ($candidate in @($Wow64Arch, $RegistryArch, $ProcessArch)) {
        if ($candidate -match '^(?i)X86$') { return 'x86' }
    }
    return 'x64'
}

function Get-NativeProcessorArchitecture {
    $regArch = ''
    try {
        $regArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE
    }
    catch { }
    return Resolve-NativeProcessorArchitecture -Wow64Arch $env:PROCESSOR_ARCHITEW6432 -ProcessArch $env:PROCESSOR_ARCHITECTURE -RegistryArch $regArch
}

function Resolve-DotNetInstallLocations {
    param(
        [string]$NativeArch,
        [string]$NativeProgramFiles,
        [string]$ProgramFilesX86,
        [string[]]$ExistingPaths
    )
    if (-not $NativeArch) { $NativeArch = Get-NativeProcessorArchitecture }
    $NativeArch = $NativeArch.ToLowerInvariant()
    if (-not $NativeProgramFiles) {
        if ($env:ProgramW6432) { $NativeProgramFiles = $env:ProgramW6432 }
        else { $NativeProgramFiles = $env:ProgramFiles }
    }
    if (-not $ProgramFilesX86) { $ProgramFilesX86 = ${env:ProgramFiles(x86)} }

    $nativeRoot = Join-Path $NativeProgramFiles 'dotnet'
    $rid = switch ($NativeArch) {
        'arm64' { 'win-arm64' }
        'x86' { 'win-x86' }
        default { 'win-x64' }
    }
    $candidates = New-Object System.Collections.Generic.List[object]
    [void]$candidates.Add([pscustomobject]@{ Root = $nativeRoot; Architecture = $rid })
    if ($NativeArch -eq 'arm64') {
        [void]$candidates.Add([pscustomobject]@{ Root = (Join-Path $nativeRoot 'x64'); Architecture = 'win-x64' })
    }
    if ($ProgramFilesX86) {
        $x86Root = Join-Path $ProgramFilesX86 'dotnet'
        $left = $x86Root.TrimEnd('\', '/').ToLowerInvariant()
        $right = $nativeRoot.TrimEnd('\', '/').ToLowerInvariant()
        if ($left -ne $right) {
            [void]$candidates.Add([pscustomobject]@{ Root = $x86Root; Architecture = 'win-x86' })
        }
    }

    $have = @{}
    $useList = ($null -ne $ExistingPaths)
    if ($useList) {
        foreach ($p in @($ExistingPaths)) {
            if ($p) { $have[$p.TrimEnd('\', '/').ToLowerInvariant()] = $true }
        }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in $candidates) {
        $key = $c.Root.TrimEnd('\', '/').ToLowerInvariant()
        $ok = $false
        if ($useList) { $ok = [bool]$have[$key] }
        else { $ok = [bool](Test-Path -LiteralPath $c.Root) }
        if ($ok) { [void]$out.Add($c) }
    }
    return $out.ToArray()
}

function Get-DotNetInstallRoots {
    @(Resolve-DotNetInstallLocations | ForEach-Object { $_.Root })
}

function Get-SdkFeatureBand {
    param($VersionObj)
    if (-not $VersionObj) { return $null }
    $build = 0
    try { $build = [int]$VersionObj.Build } catch { return $null }
    if ($build -lt 0) { return $null }
    if ($build -lt 100) { return $build }
    return [int]([Math]::Floor($build / 100) * 100)
}

function Select-CurrentDotNetComponents {
    param($Items)
    @($Items) | Group-Object Kind, Major, Architecture | ForEach-Object {
        $_.Group | Sort-Object VersionObj -Descending | Select-Object -First 1
    }
}

function Get-StaleDotNetComponents {
    param($Items)
    $stale = New-Object System.Collections.Generic.List[object]
    foreach ($g in @($Items | Group-Object Kind, Major, Architecture)) {
        $ordered = @($g.Group | Sort-Object VersionObj -Descending)
        if ($ordered.Count -lt 2) { continue }
        $newest = $ordered[0]
        foreach ($old in @($ordered | Select-Object -Skip 1)) {
            $reason = 'older side-by-side runtime patch'
            if ($old.Kind -eq 'SDK') {
                $oldBand = Get-SdkFeatureBand -VersionObj $old.VersionObj
                $newBand = Get-SdkFeatureBand -VersionObj $newest.VersionObj
                if ($null -ne $oldBand -and $null -ne $newBand -and $oldBand -ne $newBand) {
                    $reason = "older SDK feature band $oldBand (kept band $newBand)"
                }
                else {
                    $reason = "older SDK patch in feature band $oldBand"
                }
            }
            [void]$stale.Add([pscustomobject]@{
                    Kind         = $old.Kind
                    AkaSlug      = $old.AkaSlug
                    Version      = $old.Version
                    VersionObj   = $old.VersionObj
                    Major        = $old.Major
                    Architecture = $old.Architecture
                    Path         = $old.Path
                    KeptVersion  = $newest.Version
                    Reason       = $reason
                })
        }
    }
    return $stale.ToArray()
}

function Get-InstalledDotNetComponentsFromLocations {
    param($Locations)
    $items = New-Object System.Collections.Generic.List[object]
    # Aka slugs must match aka.ms/dotnet/{major}.0/{slug}-{arch}.exe
    # Wrong: runtime-win-x64.exe (tiny non-EXE). Correct: dotnet-runtime-win-x64.exe
    $map = @(
        [pscustomobject]@{ Kind = 'Runtime'; Rel = 'shared\Microsoft.NETCore.App'; Aka = 'dotnet-runtime' }
        [pscustomobject]@{ Kind = 'Desktop'; Rel = 'shared\Microsoft.WindowsDesktop.App'; Aka = 'windowsdesktop-runtime' }
        [pscustomobject]@{ Kind = 'AspNetCore'; Rel = 'shared\Microsoft.AspNetCore.App'; Aka = 'aspnetcore-runtime' }
        [pscustomobject]@{ Kind = 'SDK'; Rel = 'sdk'; Aka = 'dotnet-sdk' }
    )

    foreach ($loc in @($Locations)) {
        if (-not $loc -or -not $loc.Root) { continue }
        $arch = [string]$loc.Architecture
        foreach ($m in $map) {
            $dir = Join-Path $loc.Root $m.Rel
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $ver = ConvertTo-DnVersion $_.Name
                if (-not $ver) { return }
                if ($ver.Major -lt $MinMajor) { return }
                [void]$items.Add([pscustomobject]@{
                        Kind         = $m.Kind
                        AkaSlug      = $m.Aka
                        Version      = $_.Name
                        VersionObj   = $ver
                        Major        = [int]$ver.Major
                        Architecture = $arch
                        Path         = $_.FullName
                    })
            }
        }
    }
    return $items.ToArray()
}

function ConvertTo-DotNetHostingComponent {
    param(
        [string]$DisplayName,
        [string]$Architecture
    )
    if ($DisplayName -notmatch '^Microsoft \.NET (?:Core )?(\d+\.\d+\.\d+)\S* - Windows Server Hosting$') { return $null }
    $ver = ConvertTo-DnVersion $Matches[1]
    if (-not $ver -or $ver.Major -lt $MinMajor) { return $null }
    if (-not $Architecture) { $Architecture = 'win-x64' }
    [pscustomobject]@{
        Kind         = 'Hosting'
        AkaSlug      = 'dotnet-hosting'
        Version      = $Matches[1]
        VersionObj   = $ver
        Major        = [int]$ver.Major
        Architecture = $Architecture
        Path         = $DisplayName
    }
}

function Get-InstalledHostingBundles {
    param([string]$Architecture = 'win-x64')
    $items = New-Object System.Collections.Generic.List[object]
    $uninstallKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($key in $uninstallKeys) {
        foreach ($entry in @(Get-ItemProperty -Path $key -ErrorAction SilentlyContinue)) {
            $component = ConvertTo-DotNetHostingComponent -DisplayName ([string]$entry.DisplayName) -Architecture $Architecture
            if ($component) { [void]$items.Add($component) }
        }
    }
    return $items.ToArray()
}

function Get-InstalledDotNetComponents {
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($component in @(Get-InstalledDotNetComponentsFromLocations -Locations (Resolve-DotNetInstallLocations))) {
        [void]$items.Add($component)
    }
    $native = Get-NativeProcessorArchitecture
    $hostRid = switch ($native) {
        'arm64' { 'win-arm64' }
        'x86' { 'win-x86' }
        default { 'win-x64' }
    }
    foreach ($component in @(Get-InstalledHostingBundles -Architecture $hostRid)) {
        [void]$items.Add($component)
    }
    # Every installed version is returned. Callers that patch use the newest
    # per Kind/Major/Arch and report the rest as stale side-by-side copies.
    return $items.ToArray()
}

function Get-DotNetReleaseMetadata {
    param([Parameter(Mandatory)][int]$Major)
    $uri = "{0}/{1}.0/releases.json" -f $ReleaseMetaBase, $Major
    Write-DnLog ("Fetching release metadata: {0}" -f $uri)
    return Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 60
}

function Get-AkaMsDownloadUrl {
    param(
        [Parameter(Mandatory)][int]$Major,
        [Parameter(Mandatory)][string]$AkaSlug,
        [Parameter(Mandatory)][string]$Architecture
    )
    # Runtime/SDK: https://aka.ms/dotnet/8.0/dotnet-runtime-win-arm64.exe
    # Hosting x64 keeps the historical dotnet-hosting-win.exe link.
    # Hosting arm64/x86 use dotnet-hosting-win-arm64.exe and dotnet-hosting-win-x86.exe.
    if ($AkaSlug -eq 'dotnet-hosting') {
        $suffix = switch ($Architecture) {
            'win-arm64' { 'win-arm64' }
            'win-x86' { 'win-x86' }
            default { 'win' }
        }
        return ("https://aka.ms/dotnet/{0}.0/{1}-{2}.exe" -f $Major, $AkaSlug, $suffix)
    }
    return ("https://aka.ms/dotnet/{0}.0/{1}-{2}.exe" -f $Major, $AkaSlug, $Architecture)
}

function Test-DotNetInstallerFileMatch {
    param($File, [string]$Kind, [string]$Architecture)
    if (-not $File -or -not $File.url) { return $false }
    $name = [string]$File.name
    if ($name -notlike '*.exe') { return $false }
    if ($Kind -eq 'Hosting') {
        if ($name -notlike 'dotnet-hosting*') { return $false }
        $rid = [string]$File.rid
        if ($rid -and ($rid -eq $Architecture)) { return $true }
        switch ($Architecture) {
            'win-arm64' { return ($name -match '(?i)arm64') }
            'win-x86' { return ($name -match '(?i)win-x86|(?i)-x86') }
            'win-x64' {
                if ($name -match '(?i)arm64|win-x86|-x86') { return $false }
                return ($name -match '(?i)dotnet-hosting-.+-win\.exe$')
            }
            default { return $false }
        }
    }
    return ([string]$File.rid -eq $Architecture)
}

function Resolve-DotNetInstallerUrl {
    param(
        [Parameter(Mandatory)]$Meta,
        [Parameter(Mandatory)][string]$Kind,
        [Parameter(Mandatory)][string]$TargetVersion,
        [Parameter(Mandatory)][string]$Architecture,
        [Parameter(Mandatory)][int]$Major,
        [Parameter(Mandatory)][string]$AkaSlug
    )
    # Prefer version-pinned builds.dotnet.microsoft.com URLs from release-metadata.
    try {
        $files = @()
        if ($Kind -eq 'SDK') {
            $rel = @($Meta.releases) | Where-Object { $_.sdk -and $_.sdk.version -eq $TargetVersion } | Select-Object -First 1
            if ($rel) { $files = @($rel.sdk.files) }
        }
        else {
            $rel = @($Meta.releases) | Where-Object { $_.'release-version' -eq $TargetVersion } | Select-Object -First 1
            if ($rel) {
                switch ($Kind) {
                    'Runtime' { $files = @($rel.runtime.files) }
                    'Desktop' { $files = @($rel.windowsdesktop.files) }
                    'AspNetCore' { $files = @($rel.'aspnetcore-runtime'.files) }
                    'Hosting' { $files = @($rel.'aspnetcore-runtime'.files) }
                }
            }
        }
        $exe = @($files) | Where-Object { Test-DotNetInstallerFileMatch -File $_ -Kind $Kind -Architecture $Architecture } | Select-Object -First 1
        if ($exe -and $exe.url) { return [string]$exe.url }
    }
    catch { }
    return (Get-AkaMsDownloadUrl -Major $Major -AkaSlug $AkaSlug -Architecture $Architecture)
}

function Install-DotNetPackage {
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$DestPath
    )
    Write-DnLog ("Downloading {0}" -f $Url)
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', "DotNetUpdate/$ScriptVersion")
    $wc.DownloadFile($Url, $DestPath)
    $len = (Get-Item -LiteralPath $DestPath).Length
    $hdr = [System.IO.File]::ReadAllBytes($DestPath)
    $isMz = ($hdr.Length -ge 2 -and $hdr[0] -eq 0x4D -and $hdr[1] -eq 0x5A)
    if ($len -lt 1MB -or -not $isMz) {
        throw ("Download invalid (bytes={0} MZ={1}) - URL may be wrong: {2}" -f $len, $isMz, $Url)
    }
    Write-DnLog ("Downloaded {0:N0} bytes -> {1}" -f $len, $DestPath)
    Write-DnLog 'Installing silently (/install /quiet /norestart)...'
    $p = Start-Process -FilePath $DestPath -ArgumentList '/install', '/quiet', '/norestart' -PassThru -Wait -WindowStyle Hidden
    Write-DnLog ("Installer exit code: {0}" -f $p.ExitCode)
    # 0 = success, 3010 = success reboot required
    return [int]$p.ExitCode
}

function Find-CurrentDotNetComponent {
    param($Plan)
    @(Get-InstalledDotNetComponents | Where-Object {
            $_.Kind -eq $Plan.Kind -and $_.Major -eq $Plan.Major -and $_.Architecture -eq $Plan.Architecture
        } | Sort-Object VersionObj -Descending) | Select-Object -First 1
}

function Get-DotNetSupportPhase {
    param($Meta)
    if (-not $Meta) { return '' }
    $phase = ''
    try { $phase = [string]$Meta.'support-phase' } catch { }
    if ([string]::IsNullOrWhiteSpace($phase)) { return '' }
    return $phase.Trim().ToLowerInvariant()
}

function Format-DotNetAssessmentLine {
    param($PlanItem)
    $local = [string]$PlanItem.Installed
    $latest = [string]$PlanItem.Target
    $state = [string]$PlanItem.State
    return ("{0,-12} {1}.x {2,-8} local={3,-12} latest={4,-12} {5}" -f $PlanItem.Kind, $PlanItem.Major, $PlanItem.Architecture, $local, $latest, $state)
}

function Get-DotNetCoreUpdatePlan {
    param(
        $Installed,
        $MetadataByMajor,
        [switch]$SkipHosting,
        [switch]$Force
    )
    $plan = New-Object System.Collections.Generic.List[object]
    $toUpdate = New-Object System.Collections.Generic.List[object]
    $hostingSkipped = New-Object System.Collections.Generic.List[object]
    $eol = New-Object System.Collections.Generic.List[int]
    $unknown = 0
    $current = @(Select-CurrentDotNetComponents -Items $Installed)

    foreach ($c in $current) {
        $meta = $null
        if ($MetadataByMajor -and $MetadataByMajor.ContainsKey($c.Major)) { $meta = $MetadataByMajor[$c.Major] }
        if (-not $meta) { $unknown++; continue }
        $phase = Get-DotNetSupportPhase -Meta $meta
        $targetText = if ($c.Kind -eq 'SDK') { [string]$meta.'latest-sdk' } else { [string]$meta.'latest-runtime' }
        $target = ConvertTo-DnVersion $targetText
        $local = $c.VersionObj
        $needs = $false
        if ($Force) { $needs = $true }
        elseif ($local -and $target -and ($local -lt $target)) { $needs = $true }
        elseif (-not $target) { $unknown++; continue }

        $skipped = $false
        if ($SkipHosting -and $c.Kind -eq 'Hosting' -and $needs) {
            $skipped = $true
            $needs = $false
        }
        $state = 'UP_TO_DATE'
        if ($skipped) { $state = 'SKIPPED_HOSTING' }
        elseif ($needs -and $phase -eq 'eol') { $state = 'UPDATE_AVAILABLE EOL' }
        elseif ($needs) { $state = 'UPDATE_AVAILABLE' }
        elseif ($phase -eq 'eol') { $state = 'EOL' }

        $url = ''
        try {
            $url = Resolve-DotNetInstallerUrl -Meta $meta -Kind $c.Kind -TargetVersion $targetText `
                -Architecture $c.Architecture -Major $c.Major -AkaSlug $c.AkaSlug
        }
        catch { $url = '' }

        $item = [pscustomobject]@{
            Kind         = $c.Kind
            Major        = $c.Major
            Architecture = $c.Architecture
            Installed    = $c.Version
            Target       = $targetText
            NeedsUpdate  = $needs
            SupportPhase = $phase
            State        = $state
            AkaSlug      = $c.AkaSlug
            Url          = $url
        }
        [void]$plan.Add($item)
        if ($needs) { [void]$toUpdate.Add($item) }
        if ($skipped) { [void]$hostingSkipped.Add($item) }
        if ($phase -eq 'eol' -and -not $eol.Contains([int]$c.Major)) { [void]$eol.Add([int]$c.Major) }
    }

    [pscustomobject]@{
        Plan            = $plan.ToArray()
        ToUpdate        = $toUpdate.ToArray()
        HostingSkipped  = $hostingSkipped.ToArray()
        EolMajors       = $eol.ToArray()
        Unknown         = $unknown
    }
}

function Get-DotNetCoreVerdict {
    param(
        [int]$ToUpdateCount = 0,
        [int]$Unknown = 0,
        [int[]]$EolMajors = @(),
        [int]$StaleCount = 0,
        [int]$HostingSkipped = 0,
        [switch]$CheckOnly,
        [switch]$AfterInstall,
        [int]$Failures = 0,
        [int]$StillBehind = 0,
        [int]$Updated = 0
    )
    $eol = @($EolMajors | Where-Object { $null -ne $_ -and "$_" -ne '' })
    $attention = ($eol.Count -gt 0) -or ($StaleCount -gt 0) -or ($HostingSkipped -gt 0)
    $eolText = if ($eol.Count) { ($eol -join ', ') } else { 'none' }
    $extra = @()
    if ($eol.Count) { $extra += ("EOL major(s) still installed: {0}." -f $eolText) }
    if ($StaleCount -gt 0) { $extra += ("{0} stale side-by-side version(s) remain on disk." -f $StaleCount) }
    if ($HostingSkipped -gt 0) { $extra += ("{0} Hosting Bundle update(s) skipped (-SkipHosting). IIS (WAS/W3SVC) was not restarted." -f $HostingSkipped) }
    $extraText = ($extra -join ' ')

    if ($AfterInstall -and $StillBehind -gt 0 -and $Failures -gt 0) {
        return [pscustomobject]@{
            Code = 1; Attention = $attention; Token = 'ERROR'
            Status = 'ERROR - ONE OR MORE INSTALLS FAILED'
            Detail = ("updated={0} failures={1} stillBehind={2}. {3}" -f $Updated, $Failures, $StillBehind, $extraText).Trim()
        }
    }
    if ($AfterInstall -and $StillBehind -gt 0) {
        return [pscustomobject]@{
            Code = 2; Attention = $true; Token = 'STILL_BEHIND'
            Status = 'UPDATE AVAILABLE - STILL BEHIND AFTER ATTEMPT'
            Detail = ("updated={0} stillBehind={1}. Reboot or re-run -CheckOnly. {2}" -f $Updated, $StillBehind, $extraText).Trim()
        }
    }
    if (-not $AfterInstall -and $ToUpdateCount -gt 0) {
        $suffix = if ($CheckOnly) { 'CheckOnly did not install.' } else { '' }
        return [pscustomobject]@{
            Code = 2; Attention = $true; Token = 'UPDATE_AVAILABLE'
            Status = 'UPDATE AVAILABLE - UPDATES NEEDED'
            Detail = ("{0} component(s) behind latest same-major security release. {1} {2}" -f $ToUpdateCount, $suffix, $extraText).Trim()
        }
    }
    if (-not $AfterInstall -and $Unknown -gt 0 -and $ToUpdateCount -eq 0) {
        return [pscustomobject]@{
            Code = 1; Attention = $true; Token = 'UNKNOWN'
            Status = 'UNKNOWN - COULD NOT VERIFY'
            Detail = 'One or more majors failed release-metadata lookup.'
        }
    }
    if ($eol.Count -gt 0) {
        $status = 'EOL INSTALLED - SUPPORTED VERSIONS UP TO DATE'
        $detail = "Supported .NET majors are on the latest patch, but this is not an all-clear. $extraText"
        $token = 'UP_TO_DATE'
        $code = 0
        if ($AfterInstall) {
            $status = 'PATCHED - EOL MAJORS STILL INSTALLED'
            $detail = ("Patched {0} component(s). Supported majors are current, but this is not an all-clear. {1}" -f $Updated, $extraText).Trim()
        }
        return [pscustomobject]@{ Code = $code; Attention = $true; Token = $token; Status = $status; Detail = $detail.Trim() }
    }
    if ($StaleCount -gt 0) {
        return [pscustomobject]@{
            Code = 0; Attention = $true; Token = 'UP_TO_DATE'
            Status = 'STALE SIDE-BY-SIDE VERSIONS PRESENT'
            Detail = "The newest patch of each installed major is current, but this is not an all-clear. $extraText".Trim()
        }
    }
    if ($HostingSkipped -gt 0) {
        return [pscustomobject]@{
            Code = 0; Attention = $true; Token = 'UP_TO_DATE'
            Status = 'HOSTING UPDATE SKIPPED'
            Detail = "Runtimes and SDKs were not left behind by an installable update. $extraText".Trim()
        }
    }
    if ($AfterInstall) {
        return [pscustomobject]@{
            Code = 0; Attention = $false; Token = 'UPDATED'
            Status = 'UPDATED - ON LATEST SAME-MAJOR PATCHES'
            Detail = ("Successfully patched {0} component(s)." -f $Updated)
        }
    }
    return [pscustomobject]@{
        Code = 0; Attention = $false; Token = 'UP_TO_DATE'
        Status = 'UP TO DATE - NO UPDATES NEEDED'
        Detail = 'All installed .NET 6+ components are on/above the latest patch for their major.'
    }
}

function Get-DnRunHeadline {
    param(
        [int]$ExitCode,
        [string]$CoreToken = 'UNKNOWN',
        [string]$FrameworkToken = 'UNKNOWN',
        [switch]$EolInstalled,
        [switch]$StaleInstalled,
        [switch]$HostingSkipped
    )
    if ($ExitCode -eq 1 -or $CoreToken -eq 'ERROR' -or $FrameworkToken -eq 'ERROR') { return 'ERROR' }
    if ($CoreToken -in @('UPDATE_AVAILABLE', 'STILL_BEHIND') -or $FrameworkToken -in @('UPDATE_AVAILABLE', 'NO_PATCH', 'NEEDS_REVIEW')) {
        return 'UPDATE_AVAILABLE'
    }
    if ($ExitCode -eq 3 -or $CoreToken -eq 'PENDING_REBOOT' -or $FrameworkToken -eq 'PENDING_REBOOT') { return 'PENDING_REBOOT' }
    if ($EolInstalled) { return 'UP_TO_DATE_WITH_EOL' }
    if ($StaleInstalled) { return 'STALE_SIDE_BY_SIDE' }
    if ($HostingSkipped) { return 'HOSTING_SKIPPED' }
    if ($ExitCode -eq 0) { return 'UP_TO_DATE' }
    return 'UPDATE_AVAILABLE'
}

function Format-DnResultLine {
    param(
        [Parameter(Mandatory)][int]$ExitCode,
        [string]$CoreToken = 'UNKNOWN',
        [string]$FrameworkToken = 'UNKNOWN',
        [int[]]$EolMajors = @(),
        [int]$StaleCount = 0,
        [string]$HostingStatus = 'none',
        [string]$Scope = 'all',
        [string]$RemovedMajors = 'none'
    )
    $eol = @($EolMajors | Where-Object { $null -ne $_ -and "$_" -ne '' })
    $eolText = if ($eol.Count) { ($eol -join ',') } else { 'none' }
    if ([string]::IsNullOrWhiteSpace($Scope)) { $Scope = 'all' }
    if ([string]::IsNullOrWhiteSpace($RemovedMajors)) { $RemovedMajors = 'none' }
    $headline = Get-DnRunHeadline -ExitCode $ExitCode -CoreToken $CoreToken -FrameworkToken $FrameworkToken `
        -EolInstalled:($eol.Count -gt 0) -StaleInstalled:($StaleCount -gt 0) -HostingSkipped:($HostingStatus -eq 'skipped')
    return ("RESULT: {0} exit={1} core={2} framework={3} eol={4} stale={5} hosting={6} scope={7} removed_majors={8}" -f `
            $headline, $ExitCode, $CoreToken, $FrameworkToken, $eolText, $StaleCount, $HostingStatus, $Scope, $RemovedMajors)
}

function Format-DnRunSummary {
    param(
        [string[]]$Lines,
        [Parameter(Mandatory)][string]$ResultLine,
        [int]$MaxChars = 5000
    )
    $result = $ResultLine.Trim()
    if ($result -notmatch '^RESULT:') { $result = "RESULT: $result" }
    $header = '======== DOTNET UPDATE SUMMARY ========'
    $footer = '========================================'
    $kept = New-Object System.Collections.Generic.List[string]
    foreach ($line in @($Lines)) {
        if (-not [string]::IsNullOrWhiteSpace($line)) { [void]$kept.Add($line.Trim()) }
    }
    $original = $kept.Count
    function Join-DnSummaryText {
        param($Items, [int]$OriginalCount, [string]$ResultText)
        $prefix = ''
        if ($Items.Count -lt $OriginalCount) { $prefix = "(summary truncated)`n" }
        $body = ''
        if ($Items.Count -gt 0) { $body = ($Items -join "`n") + "`n" }
        return ($header + "`n" + $prefix + $body + $ResultText + "`n" + $footer)
    }
    $text = Join-DnSummaryText -Items @($kept) -OriginalCount $original -ResultText $result
    while ($kept.Count -gt 0 -and $text.Length -ge $MaxChars) {
        $kept.RemoveAt(0)
        $text = Join-DnSummaryText -Items @($kept) -OriginalCount $original -ResultText $result
    }
    if ($text.Length -ge $MaxChars) {
        $text = $header + "`n" + $result + "`n" + $footer
    }
    if ($text.Length -ge $MaxChars) {
        $text = $result.Substring(0, [Math]::Min($result.Length, ($MaxChars - 1)))
    }
    return $text
}

function Test-DotNetUninstallNameMatches {
    param($Component, [string]$DisplayName)
    if ([string]::IsNullOrWhiteSpace($DisplayName) -or -not $Component) { return $false }
    $ver = [regex]::Escape([string]$Component.Version)
    if ($DisplayName -notmatch "(?<![\d.])$ver(?![\d.])") { return $false }
    $archOk = $false
    switch ($Component.Architecture) {
        'win-arm64' { $archOk = $DisplayName -match '(?i)\barm64\b' }
        'win-x86' { $archOk = $DisplayName -match '(?i)\bx86\b' }
        'win-x64' { $archOk = ($DisplayName -match '(?i)\bx64\b') -and ($DisplayName -notmatch '(?i)\barm64\b') }
        default { $archOk = $true }
    }
    # Hosting bundle DisplayName values often omit the architecture token.
    if (-not $archOk -and $Component.Kind -eq 'Hosting' -and ($DisplayName -notmatch '(?i)\b(arm64|x86|x64)\b')) {
        $archOk = $true
    }
    if (-not $archOk) { return $false }
    switch ($Component.Kind) {
        'Runtime' { return (($DisplayName -match '(?i)\.NET (?:Core )?Runtime') -and ($DisplayName -notmatch '(?i)Desktop|ASP\.NET|SDK|Hosting')) }
        'Desktop' { return ($DisplayName -match '(?i)Desktop Runtime') }
        'AspNetCore' { return (($DisplayName -match '(?i)ASP\.NET Core') -and ($DisplayName -match '(?i)Shared Framework')) }
        'SDK' { return ($DisplayName -match '(?i)\.NET (?:Core )?SDK') }
        'Hosting' { return ($DisplayName -match '(?i)Windows Server Hosting') }
        default { return $false }
    }
}

function Split-DnUninstallCommand {
    param([string]$Command)
    $cmd = [string]$Command
    if ([string]::IsNullOrWhiteSpace($cmd)) {
        return [pscustomobject]@{ FilePath = ''; ArgumentList = @() }
    }
    $cmd = $cmd.Trim()
    $file = ''
    $rest = ''
    if ($cmd.StartsWith('"')) {
        $end = $cmd.IndexOf('"', 1)
        if ($end -gt 1) {
            $file = $cmd.Substring(1, $end - 1)
            $rest = $cmd.Substring($end + 1).Trim()
        }
        else { $file = $cmd.Trim('"') }
    }
    else {
        $space = $cmd.IndexOf(' ')
        if ($space -lt 0) { $file = $cmd }
        else {
            $file = $cmd.Substring(0, $space)
            $rest = $cmd.Substring($space + 1).Trim()
        }
    }
    $argList = New-Object System.Collections.Generic.List[string]
    if ($rest) {
        foreach ($part in @($rest.Split(' '))) {
            if (-not [string]::IsNullOrWhiteSpace($part)) { [void]$argList.Add($part) }
        }
    }
    $joined = ($argList -join ' ')
    if ($joined -notmatch '(?i)(^|\s)/quiet(\s|$)') { [void]$argList.Add('/quiet') }
    if ($joined -notmatch '(?i)norestart') { [void]$argList.Add('/norestart') }
    if ($file -match '^(?i)msiexec(\.exe)?$') {
        if ($env:SystemRoot) {
            $sys = Join-Path $env:SystemRoot 'System32\msiexec.exe'
            if ($sys -and (Test-Path -LiteralPath $sys)) { $file = $sys }
        }
    }
    [pscustomobject]@{ FilePath = $file; ArgumentList = @($argList) }
}

function Find-DotNetCoreUninstallPath {
    $cmd = Get-Command -Name 'dotnet-core-uninstall.exe' -ErrorAction SilentlyContinue
    if (-not $cmd) { $cmd = Get-Command -Name 'dotnet-core-uninstall' -ErrorAction SilentlyContinue }
    if ($cmd -and $cmd.Source) { return [string]$cmd.Source }
    $roots = New-Object System.Collections.Generic.List[string]
    if ($env:ProgramFiles) {
        [void]$roots.Add((Join-Path $env:ProgramFiles 'dotnet-core-uninstall\dotnet-core-uninstall.exe'))
    }
    if (${env:ProgramFiles(x86)}) {
        [void]$roots.Add((Join-Path ${env:ProgramFiles(x86)} 'dotnet-core-uninstall\dotnet-core-uninstall.exe'))
    }
    if ($env:LOCALAPPDATA) {
        [void]$roots.Add((Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet-core-uninstall\dotnet-core-uninstall.exe'))
    }
    foreach ($path in $roots) {
        if ($path -and (Test-Path -LiteralPath $path)) { return $path }
    }
    return ''
}

function Get-StaleDotNetUninstallPlan {
    param(
        $Component,
        $UninstallEntries,
        [string]$DotNetCoreUninstallPath
    )
    foreach ($entry in @($UninstallEntries)) {
        if (-not $entry) { continue }
        $name = [string]$entry.DisplayName
        if (-not (Test-DotNetUninstallNameMatches -Component $Component -DisplayName $name)) { continue }
        $command = [string]$entry.QuietUninstallString
        if ([string]::IsNullOrWhiteSpace($command)) { $command = [string]$entry.UninstallString }
        if ([string]::IsNullOrWhiteSpace($command)) { continue }
        $split = Split-DnUninstallCommand -Command $command
        return [pscustomobject]@{
            Method          = 'Registry'
            FilePath        = $split.FilePath
            ArgumentList    = @($split.ArgumentList)
            DeletesDirectory = $false
            Reason          = ("Registered uninstaller for {0}." -f $name)
        }
    }
    $toolKinds = @('Runtime', 'AspNetCore', 'SDK', 'Hosting')
    if ($DotNetCoreUninstallPath -and ($toolKinds -contains [string]$Component.Kind)) {
        $flag = switch ($Component.Kind) {
            'Runtime' { '--runtime' }
            'AspNetCore' { '--aspnet-runtime' }
            'SDK' { '--sdk' }
            'Hosting' { '--hosting-bundle' }
            default { '' }
        }
        if ($flag) {
            return [pscustomobject]@{
                Method          = 'DotNetCoreUninstall'
                FilePath        = $DotNetCoreUninstallPath
                ArgumentList    = @('remove', $flag, [string]$Component.Version, '--yes')
                DeletesDirectory = $false
                Reason          = 'dotnet-core-uninstall is installed; directories are not deleted.'
            }
        }
    }
    [pscustomobject]@{
        Method          = 'Unavailable'
        FilePath        = ''
        ArgumentList    = @()
        DeletesDirectory = $false
        Reason          = 'No registered uninstaller or dotnet-core-uninstall. Will not delete the directory.'
    }
}

function Start-DnUninstall {
    param([string]$FilePath, [string[]]$ArgumentList)
    $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -Wait -WindowStyle Hidden
    if ($null -eq $p -or $null -eq $p.ExitCode) { return 1 }
    return [int]$p.ExitCode
}

function Invoke-StaleDotNetCleanup {
    param(
        $StaleItems,
        [switch]$RemoveStale,
        [switch]$CheckOnly,
        $UninstallEntries,
        [string]$DotNetCoreUninstallPath
    )
    if (-not $DotNetCoreUninstallPath) { $DotNetCoreUninstallPath = Find-DotNetCoreUninstallPath }
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($item in @($StaleItems)) {
        if (-not $item) { continue }
        $plan = Get-StaleDotNetUninstallPlan -Component $item -UninstallEntries $UninstallEntries -DotNetCoreUninstallPath $DotNetCoreUninstallPath
        $row = [pscustomobject]@{
            Action  = 'ReportOnly'
            Kind    = $item.Kind
            Version = $item.Version
            Method  = $plan.Method
            Reason  = $plan.Reason
        }
        if (-not $RemoveStale -or $CheckOnly) {
            [void]$results.Add($row)
            continue
        }
        if ($plan.Method -eq 'Unavailable' -or $plan.DeletesDirectory -or [string]::IsNullOrWhiteSpace($plan.FilePath)) {
            $row.Action = 'SkippedUnsafe'
            if (-not $row.Reason) { $row.Reason = 'No safe uninstaller. Will not delete the directory.' }
            [void]$results.Add($row)
            continue
        }
        try {
            $code = Start-DnUninstall -FilePath $plan.FilePath -ArgumentList @($plan.ArgumentList)
            if ($code -eq 0 -or $code -eq 3010 -or $code -eq 1605) { $row.Action = 'Uninstalled' }
            else {
                $row.Action = 'Failed'
                $row.Reason = "uninstaller exit $code"
            }
        }
        catch {
            $row.Action = 'Failed'
            $row.Reason = $_.Exception.Message
        }
        [void]$results.Add($row)
    }
    return $results.ToArray()
}

function Get-DotNetUninstallEntries {
    $items = New-Object System.Collections.Generic.List[object]
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($key in $keys) {
        foreach ($entry in @(Get-ItemProperty -Path $key -ErrorAction SilentlyContinue)) {
            if (-not $entry.DisplayName) { continue }
            [void]$items.Add([pscustomobject]@{
                    DisplayName          = [string]$entry.DisplayName
                    UninstallString      = [string]$entry.UninstallString
                    QuietUninstallString = [string]$entry.QuietUninstallString
                })
        }
    }
    return $items.ToArray()
}

function Expand-DnCsvTokens {
    param([string[]]$Values)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($value in @($Values)) {
        if ($null -eq $value) { continue }
        foreach ($part in @(([string]$value) -split '[,;]+')) {
            $token = $part.Trim()
            if (-not [string]::IsNullOrWhiteSpace($token)) { [void]$out.Add($token) }
        }
    }
    return @($out.ToArray())
}

function ConvertTo-DnMajorToken {
    param(
        [string]$Token,
        [switch]$AllowFramework
    )
    $text = ([string]$Token).Trim()
    if ([string]::IsNullOrWhiteSpace($text)) {
        return [pscustomobject]@{ Kind = 'Invalid'; Major = 0; Text = $text }
    }
    if ($text -match '^(?i)framework$') {
        if ($AllowFramework) {
            return [pscustomobject]@{ Kind = 'Framework'; Major = 0; Text = 'Framework' }
        }
        return [pscustomobject]@{ Kind = 'FrameworkRejected'; Major = 0; Text = 'Framework' }
    }
    $major = $null
    if ($text -match '^(\d+)(?:\.\d+)*$') {
        $major = [int]$Matches[1]
    }
    else {
        $ver = ConvertTo-DnVersion $text
        if ($ver) { $major = [int]$ver.Major }
    }
    if ($null -eq $major) {
        return [pscustomobject]@{ Kind = 'Invalid'; Major = 0; Text = $text }
    }
    return [pscustomobject]@{ Kind = 'Core'; Major = [int]$major; Text = [string]$major }
}

function ConvertFrom-DnMajorSelection {
    param([string[]]$Values)
    $tokens = @(Expand-DnCsvTokens -Values $Values)
    if ($tokens.Count -eq 0) {
        return [pscustomobject]@{
            Error            = ''
            ScopeAll         = $true
            IncludeFramework = $true
            IncludeCore      = $true
            CoreMajors       = @()
            ScopeText        = 'all'
        }
    }
    $includeFramework = $false
    $majors = New-Object System.Collections.Generic.List[int]
    foreach ($token in $tokens) {
        $parsed = ConvertTo-DnMajorToken -Token $token -AllowFramework
        if ($parsed.Kind -eq 'Framework') {
            $includeFramework = $true
            continue
        }
        if ($parsed.Kind -ne 'Core') {
            return [pscustomobject]@{
                Error            = ("-Major value '{0}' is not Framework or a .NET major." -f $token)
                ScopeAll         = $false
                IncludeFramework = $false
                IncludeCore      = $false
                CoreMajors       = @()
                ScopeText        = ''
            }
        }
        if ([int]$parsed.Major -lt $MinMajor) {
            return [pscustomobject]@{
                Error            = ("-Major value '{0}' is below .NET {1}. Use Framework for .NET Framework, or a major of {1} or higher." -f $token, $MinMajor)
                ScopeAll         = $false
                IncludeFramework = $false
                IncludeCore      = $false
                CoreMajors       = @()
                ScopeText        = ''
            }
        }
        if (-not $majors.Contains([int]$parsed.Major)) { [void]$majors.Add([int]$parsed.Major) }
    }
    $core = @($majors | Sort-Object)
    $parts = New-Object System.Collections.Generic.List[string]
    if ($includeFramework) { [void]$parts.Add('Framework') }
    foreach ($m in $core) { [void]$parts.Add([string]$m) }
    [pscustomobject]@{
        Error            = ''
        ScopeAll         = $false
        IncludeFramework = $includeFramework
        IncludeCore      = ($core.Count -gt 0)
        CoreMajors       = $core
        ScopeText        = ($parts -join ',')
    }
}

function ConvertFrom-DnRemoveMajorSelection {
    param([string[]]$Values)
    $tokens = @(Expand-DnCsvTokens -Values $Values)
    $majors = New-Object System.Collections.Generic.List[int]
    foreach ($token in $tokens) {
        $parsed = ConvertTo-DnMajorToken -Token $token
        if ($parsed.Kind -eq 'FrameworkRejected' -or $parsed.Kind -eq 'Framework') {
            return [pscustomobject]@{
                Error      = '-RemoveMajor cannot target Framework. .NET Framework is never uninstalled by this switch.'
                Majors     = @()
                RemoveText = 'none'
            }
        }
        if ($parsed.Kind -ne 'Core') {
            return [pscustomobject]@{
                Error      = ("-RemoveMajor value '{0}' is not a .NET 6+ major." -f $token)
                Majors     = @()
                RemoveText = 'none'
            }
        }
        if ([int]$parsed.Major -lt $MinMajor) {
            return [pscustomobject]@{
                Error      = ("-RemoveMajor value '{0}' is below .NET {1}. Only majors {1} and higher can be removed." -f $token, $MinMajor)
                Majors     = @()
                RemoveText = 'none'
            }
        }
        if (-not $majors.Contains([int]$parsed.Major)) { [void]$majors.Add([int]$parsed.Major) }
    }
    $core = @($majors | Sort-Object)
    $text = if ($core.Count) { ($core -join ',') } else { 'none' }
    [pscustomobject]@{
        Error      = ''
        Majors     = $core
        RemoveText = $text
    }
}

function Resolve-DnRunScope {
    param(
        [string[]]$Major,
        [string[]]$RemoveMajor,
        [switch]$FrameworkOnly
    )
    $majorSel = ConvertFrom-DnMajorSelection -Values $Major
    if ($majorSel.Error) {
        return [pscustomobject]@{
            Error            = [string]$majorSel.Error
            ScopeAll         = $false
            IncludeFramework = $false
            IncludeCore      = $false
            CoreMajors       = @()
            ScopeText        = ''
            RemoveMajors     = @()
            RemoveText       = 'none'
        }
    }
    $removeSel = ConvertFrom-DnRemoveMajorSelection -Values $RemoveMajor
    if ($removeSel.Error) {
        return [pscustomobject]@{
            Error            = [string]$removeSel.Error
            ScopeAll         = $false
            IncludeFramework = $false
            IncludeCore      = $false
            CoreMajors       = @()
            ScopeText        = ''
            RemoveMajors     = @()
            RemoveText       = 'none'
        }
    }
    if ($FrameworkOnly -and @($removeSel.Majors).Count -gt 0) {
        return [pscustomobject]@{
            Error            = '-FrameworkOnly cannot be combined with -RemoveMajor. -RemoveMajor uninstalls .NET 6+ majors only.'
            ScopeAll         = $false
            IncludeFramework = $true
            IncludeCore      = $false
            CoreMajors       = @()
            ScopeText        = 'Framework'
            RemoveMajors     = @()
            RemoveText       = 'none'
        }
    }
    if ($FrameworkOnly -and -not $majorSel.ScopeAll -and $majorSel.IncludeCore) {
        return [pscustomobject]@{
            Error            = '-FrameworkOnly cannot be combined with a .NET 6+ -Major value. Use -FrameworkOnly, or -Major Framework, or list Framework with the majors you want.'
            ScopeAll         = $false
            IncludeFramework = $true
            IncludeCore      = $false
            CoreMajors       = @()
            ScopeText        = 'Framework'
            RemoveMajors     = @()
            RemoveText       = 'none'
        }
    }
    $includeFramework = [bool]$majorSel.IncludeFramework
    $includeCore = [bool]$majorSel.IncludeCore
    $scopeAll = [bool]$majorSel.ScopeAll
    $scopeText = [string]$majorSel.ScopeText
    $coreMajors = @($majorSel.CoreMajors)
    if ($FrameworkOnly) {
        $includeFramework = $true
        $includeCore = $false
        $scopeAll = $false
        $scopeText = 'Framework'
        $coreMajors = @()
    }
    [pscustomobject]@{
        Error            = ''
        ScopeAll         = $scopeAll
        IncludeFramework = $includeFramework
        IncludeCore      = $includeCore
        CoreMajors       = $coreMajors
        ScopeText        = $scopeText
        RemoveMajors     = @($removeSel.Majors)
        RemoveText       = [string]$removeSel.RemoveText
    }
}

function Select-DnScopedDotNetComponents {
    param(
        $Items,
        $Scope
    )
    if (-not $Scope -or -not $Scope.IncludeCore) { return @() }
    $remove = @()
    if ($Scope.RemoveMajors) { $remove = @($Scope.RemoveMajors | ForEach-Object { [int]$_ }) }
    $want = @()
    if (-not $Scope.ScopeAll) { $want = @($Scope.CoreMajors | ForEach-Object { [int]$_ }) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($item in @($Items)) {
        if (-not $item) { continue }
        $major = [int]$item.Major
        if ($remove -contains $major) { continue }
        if (-not $Scope.ScopeAll -and -not ($want -contains $major)) { continue }
        [void]$out.Add($item)
    }
    return $out.ToArray()
}

function Get-DnRemoveMajorPlan {
    param(
        $Installed,
        [int[]]$RemoveMajors,
        [switch]$SkipHosting
    )
    $want = @($RemoveMajors | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { [int]$_ })
    $toRemove = New-Object System.Collections.Generic.List[object]
    $hostingSkipped = New-Object System.Collections.Generic.List[object]
    foreach ($item in @($Installed)) {
        if (-not $item) { continue }
        if (-not ($want -contains [int]$item.Major)) { continue }
        if ($SkipHosting -and $item.Kind -eq 'Hosting') {
            [void]$hostingSkipped.Add($item)
            continue
        }
        [void]$toRemove.Add($item)
    }
    $ordered = @($toRemove | Sort-Object @{ Expression = { if ($_.Kind -eq 'Hosting') { 0 } else { 1 } } }, Kind, VersionObj -Descending)
    [pscustomobject]@{
        ToRemove       = $ordered
        HostingSkipped = $hostingSkipped.ToArray()
        Present        = (($ordered.Count + $hostingSkipped.Count) -gt 0)
    }
}

function Invoke-DnRemoveMajorCleanup {
    param(
        $Items,
        [switch]$CheckOnly,
        $UninstallEntries,
        [string]$DotNetCoreUninstallPath
    )
    if (-not $DotNetCoreUninstallPath) { $DotNetCoreUninstallPath = Find-DotNetCoreUninstallPath }
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($item in @($Items)) {
        if (-not $item) { continue }
        $plan = Get-StaleDotNetUninstallPlan -Component $item -UninstallEntries $UninstallEntries -DotNetCoreUninstallPath $DotNetCoreUninstallPath
        $row = [pscustomobject]@{
            Action           = 'ReportOnly'
            Kind             = $item.Kind
            Version          = $item.Version
            Major            = $item.Major
            Method           = $plan.Method
            Reason           = $plan.Reason
            DeletesDirectory = $false
        }
        if ($CheckOnly) {
            [void]$results.Add($row)
            continue
        }
        if ($plan.Method -eq 'Unavailable' -or $plan.DeletesDirectory -or [string]::IsNullOrWhiteSpace($plan.FilePath)) {
            $row.Action = 'SkippedUnsafe'
            if (-not $row.Reason) { $row.Reason = 'No safe uninstaller. Will not delete the directory.' }
            [void]$results.Add($row)
            continue
        }
        try {
            $code = Start-DnUninstall -FilePath $plan.FilePath -ArgumentList @($plan.ArgumentList)
            if ($code -eq 0 -or $code -eq 3010 -or $code -eq 1605) { $row.Action = 'Uninstalled' }
            else {
                $row.Action = 'Failed'
                $row.Reason = "uninstaller exit $code"
            }
        }
        catch {
            $row.Action = 'Failed'
            $row.Reason = $_.Exception.Message
        }
        [void]$results.Add($row)
    }
    return $results.ToArray()
}

function Invoke-DotNetCoreUpdate {
    Write-DnLog 'Policy: same-major security patches only for .NET 6+ (Runtime / Desktop / ASP.NET Core / IIS hosting bundle / SDK). Never jumps majors.'
    if ($SkipHosting) {
        Write-DnLog 'SkipHosting: ASP.NET Core Hosting Bundle updates will not be installed, so IIS (WAS/W3SVC) will not be restarted by this run.' 'WARN'
        Add-DnSummaryLine 'SkipHosting: Hosting Bundle updates skipped. IIS will not be restarted.'
    }

    $scope = $script:DnRunScope
    if (-not $scope) {
        $scope = Resolve-DnRunScope -Major $Major -RemoveMajor $RemoveMajor -FrameworkOnly:$FrameworkOnly
        $script:DnRunScope = $scope
    }
    if ($scope.ScopeText) { $script:DnScopeText = [string]$scope.ScopeText }
    if ($scope.RemoveText) { $script:DnRemovedMajorsText = [string]$scope.RemoveText }

    $installedAll = @(Get-InstalledDotNetComponents)
    if ($Architecture -and $Architecture.Count -gt 0) {
        $wantArch = @($Architecture | ForEach-Object { $_.ToLowerInvariant() })
        $installedAll = @($installedAll | Where-Object { $wantArch -contains $_.Architecture })
    }

    $removeCode = 0
    $removeFailed = 0
    $removePresent = $false
    $removeHostingSkipped = 0
    $removeMajors = @()
    if ($scope.RemoveMajors) { $removeMajors = @($scope.RemoveMajors) }
    if ($removeMajors.Count -gt 0) {
        $removePlan = Get-DnRemoveMajorPlan -Installed $installedAll -RemoveMajors $removeMajors -SkipHosting:$SkipHosting
        $removePresent = [bool]$removePlan.Present
        $removeHostingSkipped = @($removePlan.HostingSkipped).Count
        Write-DnLog ("RemoveMajor {0}: {1} component(s) to uninstall, {2} hosting bundle(s) skipped." -f `
                ($removeMajors -join ','), @($removePlan.ToRemove).Count, $removeHostingSkipped)
        foreach ($item in @($removePlan.ToRemove)) {
            Write-DnLog ("REMOVE {0} {1}.x {2} version={3}" -f $item.Kind, $item.Major, $item.Architecture, $item.Version) 'WARN'
            Add-DnSummaryLine ("REMOVE {0} {1}.x {2} {3}" -f $item.Kind, $item.Major, $item.Architecture, $item.Version)
        }
        foreach ($item in @($removePlan.HostingSkipped)) {
            Write-DnLog ("HOSTING_SKIPPED remove .NET {0} hosting {1} {2} (-SkipHosting). IIS was not restarted." -f $item.Major, $item.Architecture, $item.Version) 'WARN'
            Add-DnSummaryLine ("HOSTING_SKIPPED .NET {0} hosting {1} left in place (-SkipHosting)." -f $item.Major, $item.Version)
        }
        if ($removePresent -and $CheckOnly) {
            Write-DnLog 'RemoveMajor with -CheckOnly: matching components are reported and not uninstalled.'
            $removeCode = 2
            $script:DnCoreAttention = $true
        }
        elseif (@($removePlan.ToRemove).Count -gt 0) {
            $removeEntries = @(Get-DotNetUninstallEntries)
            $removed = @(Invoke-DnRemoveMajorCleanup -Items @($removePlan.ToRemove) -UninstallEntries $removeEntries)
            foreach ($row in $removed) {
                if ($row.Action -eq 'Uninstalled') {
                    Write-DnLog ("Uninstalled {0} {1} via {2}. Directories were not deleted." -f $row.Kind, $row.Version, $row.Method)
                    Add-DnSummaryLine ("Removed {0} {1}." -f $row.Kind, $row.Version)
                }
                elseif ($row.Action -eq 'SkippedUnsafe') {
                    Write-DnLog ("{0} {1} was not removed: {2}" -f $row.Kind, $row.Version, $row.Reason) 'WARN'
                    $removeFailed++
                }
                elseif ($row.Action -eq 'Failed') {
                    Write-DnLog ("{0} {1} uninstall failed: {2}" -f $row.Kind, $row.Version, $row.Reason) 'ERROR'
                    $removeFailed++
                }
            }
            if ($removeFailed -gt 0) { $removeCode = 1 }
        }
        if ($removeHostingSkipped -gt 0) {
            $script:DnHostingStatus = 'skipped'
            $script:DnCoreAttention = $true
            if ($removeCode -eq 0) { $removeCode = 2 }
        }
        if (-not $CheckOnly -and $removeFailed -eq 0 -and @($removePlan.ToRemove).Count -gt 0) {
            $installedAll = @(Get-InstalledDotNetComponents)
            if ($Architecture -and $Architecture.Count -gt 0) {
                $wantArch = @($Architecture | ForEach-Object { $_.ToLowerInvariant() })
                $installedAll = @($installedAll | Where-Object { $wantArch -contains $_.Architecture })
            }
        }
    }

    $installed = @(Select-DnScopedDotNetComponents -Items $installedAll -Scope $scope)
    if ($installed.Count -eq 0) {
        $script:DnEolMajors = @()
        $script:DnStaleCount = 0
        if ($script:DnHostingStatus -ne 'skipped') { $script:DnHostingStatus = 'none' }
        if ($removeFailed -gt 0) {
            $script:DnCoreToken = 'ERROR'
            $script:DnCoreAttention = $true
            Write-DnVerdict -Status 'ERROR - MAJOR UNINSTALL FAILED' -Detail ("{0} component uninstall(s) failed for -RemoveMajor {1}." -f $removeFailed, ($removeMajors -join ','))
            return 1
        }
        if ($removePresent -and $CheckOnly) {
            $script:DnCoreToken = 'UPDATE_AVAILABLE'
            $script:DnCoreAttention = $true
            Write-DnVerdict -Status 'REMOVE MAJOR - COMPONENTS PRESENT' -Detail ("-RemoveMajor {0} found installed components. CheckOnly did not uninstall." -f ($removeMajors -join ','))
            Add-DnSummaryLine 'REMOVE MAJOR components present.'
            return 2
        }
        if ($removeHostingSkipped -gt 0) {
            $script:DnCoreToken = 'UP_TO_DATE'
            $script:DnCoreAttention = $true
            Write-DnVerdict -Status 'HOSTING UPDATE SKIPPED' -Detail ("-SkipHosting left {0} Hosting Bundle(s) in place for -RemoveMajor. IIS (WAS/W3SVC) was not restarted." -f $removeHostingSkipped)
            Add-DnSummaryLine 'HOSTING_SKIPPED'
            return 2
        }
        if ($removeMajors.Count -gt 0 -and -not $removePresent) {
            $script:DnCoreToken = 'NO_RUNTIME'
            $script:DnCoreAttention = $false
            Write-DnVerdict -Status 'REMOVE MAJOR - NONE INSTALLED' -Detail ("No installed components found for -RemoveMajor {0}." -f ($removeMajors -join ','))
            Add-DnSummaryLine (".NET {0}: none installed to remove." -f ($removeMajors -join ','))
            return 0
        }
        $script:DnCoreToken = 'NO_RUNTIME'
        $script:DnCoreAttention = $false
        if ($scope.ScopeAll) {
            Write-DnVerdict -Status 'SKIPPED - NO .NET 6+ DETECTED' -Detail 'No Microsoft.NETCore / Desktop / AspNetCore / SDK majors >= 6 found under Program Files\dotnet.'
            Add-DnSummaryLine '.NET 6+: none installed.'
        }
        else {
            Write-DnVerdict -Status 'SKIPPED - NO SELECTED .NET MAJOR DETECTED' -Detail ("No installed .NET 6+ components matched -Major {0}." -f $scope.ScopeText)
            Add-DnSummaryLine (".NET 6+: none installed for scope {0}." -f $scope.ScopeText)
        }
        return 0
    }

    $stale = @(Get-StaleDotNetComponents -Items $installed)
    $script:DnStaleCount = $stale.Count
    Write-DnLog ("Detected {0} component version(s), {1} stale side-by-side:" -f $installed.Count, $stale.Count)
    foreach ($c in ($installed | Sort-Object Major, Kind, Architecture, Version)) {
        Write-DnLog ("  {0,-12} major={1} arch={2} installed={3}" -f $c.Kind, $c.Major, $c.Architecture, $c.Version)
    }
    foreach ($s in $stale) {
        Write-DnLog ("STALE {0} {1}.x {2} version={3} kept={4} ({5})" -f $s.Kind, $s.Major, $s.Architecture, $s.Version, $s.KeptVersion, $s.Reason) 'WARN'
        Add-DnSummaryLine ("STALE {0} {1}.x {2} {3} (kept {4})" -f $s.Kind, $s.Major, $s.Architecture, $s.Version, $s.KeptVersion)
    }

    $metaCache = @{}
    foreach ($major in @($installed | Select-Object -ExpandProperty Major -Unique)) {
        try { $metaCache[[int]$major] = Get-DotNetReleaseMetadata -Major ([int]$major) }
        catch {
            Write-DnLog ("Failed metadata for {0}.0: {1}" -f $major, $_.Exception.Message) 'ERROR'
            $metaCache[[int]$major] = $null
        }
    }

    $planResult = Get-DotNetCoreUpdatePlan -Installed $installed -MetadataByMajor $metaCache -SkipHosting:$SkipHosting -Force:$Force
    $script:DnEolMajors = @($planResult.EolMajors)
    $hostingStatus = 'none'
    $hostingPlans = @($planResult.Plan | Where-Object { $_.Kind -eq 'Hosting' })
    if ($hostingPlans.Count -gt 0) {
        if (@($planResult.HostingSkipped).Count -gt 0) { $hostingStatus = 'skipped' }
        elseif (@($planResult.ToUpdate | Where-Object { $_.Kind -eq 'Hosting' }).Count -gt 0) { $hostingStatus = 'behind' }
        else { $hostingStatus = 'current' }
    }
    if ($removeHostingSkipped -gt 0) { $hostingStatus = 'skipped' }
    $script:DnHostingStatus = $hostingStatus
    $hostingSkippedCount = @($planResult.HostingSkipped).Count + $removeHostingSkipped

    Write-Host ''
    Write-DnLog '===== ASSESSMENT (.NET 6+) ====='
    foreach ($p in @($planResult.Plan)) {
        $level = if ($p.State -eq 'UP_TO_DATE') { 'INFO' } else { 'WARN' }
        $line = Format-DotNetAssessmentLine -PlanItem $p
        Write-DnLog $line $level
        Add-DnSummaryLine $line
    }
    foreach ($major in @($planResult.EolMajors)) {
        Write-DnLog ("WARNING: .NET {0} support-phase is eol. The newest patch does not make this major supported. Upgrade or remove it." -f $major) 'WARN'
        Add-DnSummaryLine ("EOL .NET {0} is still installed." -f $major)
    }

    $entries = @()
    if ($RemoveStale -and -not $CheckOnly) { $entries = @(Get-DotNetUninstallEntries) }
    $cleanup = @(Invoke-StaleDotNetCleanup -StaleItems $stale -RemoveStale:$RemoveStale -CheckOnly:$CheckOnly -UninstallEntries $entries)
    $failedCleanup = 0
    foreach ($c in $cleanup) {
        if ($c.Action -eq 'ReportOnly') {
            Write-DnLog ("Stale {0} {1} left in place (report only; pass -RemoveStale to uninstall via the registered uninstaller)." -f $c.Kind, $c.Version)
        }
        elseif ($c.Action -eq 'Uninstalled') {
            Write-DnLog ("Uninstalled stale {0} {1} via {2}. Directories were not deleted." -f $c.Kind, $c.Version, $c.Method)
            Add-DnSummaryLine ("Removed stale {0} {1}." -f $c.Kind, $c.Version)
        }
        elseif ($c.Action -eq 'SkippedUnsafe') {
            Write-DnLog ("Stale {0} {1} was not removed: {2}" -f $c.Kind, $c.Version, $c.Reason) 'WARN'
        }
        elseif ($c.Action -eq 'Failed') {
            Write-DnLog ("Stale {0} {1} uninstall failed: {2}" -f $c.Kind, $c.Version, $c.Reason) 'ERROR'
            $failedCleanup++
        }
    }

    $toUpdate = @($planResult.ToUpdate | Sort-Object @{ Expression = { $_.Kind -ne 'Hosting' } })
    $pre = Get-DotNetCoreVerdict -ToUpdateCount $toUpdate.Count -Unknown $planResult.Unknown `
        -EolMajors @($planResult.EolMajors) -StaleCount $stale.Count -HostingSkipped $hostingSkippedCount -CheckOnly:$CheckOnly
    $script:DnCoreAttention = [bool]$pre.Attention -or $removePresent -or ($removeHostingSkipped -gt 0)

    if ($toUpdate.Count -eq 0 -and $planResult.Unknown -eq 0) {
        if ($failedCleanup -gt 0 -or $removeFailed -gt 0) {
            $script:DnCoreToken = 'ERROR'
            Write-DnVerdict -Status 'ERROR - UNINSTALL FAILED' -Detail ("staleFailed={0} removeFailed={1}. {2}" -f $failedCleanup, $removeFailed, $pre.Detail)
            return 1
        }
        $code = [int]$pre.Code
        $token = [string]$pre.Token
        if ($removePresent -and $CheckOnly) {
            $code = 2
            $token = 'UPDATE_AVAILABLE'
            $script:DnCoreAttention = $true
        }
        elseif ($removeCode -eq 2 -and $code -eq 0) {
            $code = 2
        }
        $script:DnCoreToken = $token
        Write-DnVerdict -Status $pre.Status -Detail $pre.Detail
        Add-DnSummaryLine $pre.Status
        return $code
    }

    if ($CheckOnly) {
        $code = [int]$pre.Code
        $token = [string]$pre.Token
        if ($removePresent) {
            $code = 2
            $token = 'UPDATE_AVAILABLE'
            $script:DnCoreAttention = $true
        }
        elseif ($removeCode -gt $code) {
            $code = $removeCode
        }
        $script:DnCoreToken = $token
        Write-DnVerdict -Status $pre.Status -Detail $pre.Detail
        Add-DnSummaryLine $pre.Status
        return $code
    }

    if (-not (Test-Path -LiteralPath $WorkingDirectory)) {
        New-Item -ItemType Directory -Path $WorkingDirectory -Force | Out-Null
    }

    $failures = 0
    $updated = 0
    foreach ($p in $toUpdate) {
        $target = ConvertTo-DnVersion $p.Target
        if (-not $Force) {
            $now = Find-CurrentDotNetComponent -Plan $p
            if ($now -and $target -and ($now.VersionObj -ge $target)) {
                Write-DnLog ("{0} {1}.x ({2}) is already {3} from an earlier package. Skipping." -f $p.Kind, $p.Major, $p.Architecture, $now.Version)
                continue
            }
        }
        Write-DnLog ("--- Updating {0} {1}.x ({2}) {3} -> {4} ---" -f $p.Kind, $p.Major, $p.Architecture, $p.Installed, $p.Target)
        if ($p.Kind -eq 'Hosting') {
            Write-DnLog 'The hosting bundle installer restarts IIS.' 'WARN'
        }
        $file = Join-Path $WorkingDirectory ("{0}-{1}.0-{2}.exe" -f $p.AkaSlug, $p.Major, $p.Architecture)
        try {
            $code = Install-DotNetPackage -Url $p.Url -DestPath $file
            if ($code -eq 0 -or $code -eq 3010) {
                $updated++
                if ($code -eq 3010) {
                    Write-DnLog 'Installer requested reboot (3010) - patch applied; reboot when convenient.' 'WARN'
                }
            }
            else {
                Write-DnLog ("Installer failed with exit {0}" -f $code) 'ERROR'
                $failures++
            }
        }
        catch {
            Write-DnLog $_.Exception.Message 'ERROR'
            $failures++
        }
    }

    $stillBehind = 0
    foreach ($p in $toUpdate) {
        $now = Find-CurrentDotNetComponent -Plan $p
        $target = ConvertTo-DnVersion $p.Target
        if ($now -and $target -and ($now.VersionObj -ge $target)) {
            Write-DnLog ("OK {0} {1}.x {2}: now {3}" -f $p.Kind, $p.Major, $p.Architecture, $now.Version)
        }
        else {
            $cur = if ($now) { $now.Version } else { '(missing)' }
            Write-DnLog ("STILL BEHIND {0} {1}.x {2}: {3} (target {4})" -f $p.Kind, $p.Major, $p.Architecture, $cur, $p.Target) 'WARN'
            $stillBehind++
        }
    }
    if ($failedCleanup -gt 0) { $failures += $failedCleanup }
    if ($removeFailed -gt 0) { $failures += $removeFailed }

    $post = Get-DotNetCoreVerdict -ToUpdateCount 0 -Unknown $planResult.Unknown -EolMajors @($planResult.EolMajors) `
        -StaleCount $stale.Count -HostingSkipped $hostingSkippedCount -AfterInstall `
        -Failures $failures -StillBehind $stillBehind -Updated $updated
    $script:DnCoreToken = $post.Token
    $script:DnCoreAttention = [bool]$post.Attention -or ($failedCleanup -gt 0) -or ($removeFailed -gt 0) -or ($removeHostingSkipped -gt 0)
    if ($failures -gt 0 -and $stillBehind -eq 0 -and $post.Code -eq 0) {
        Write-DnLog ("Note: {0} install attempt(s) failed, but all targets are current after re-scan." -f $failures) 'WARN'
    }
    Write-DnVerdict -Status $post.Status -Detail $post.Detail
    Add-DnSummaryLine $post.Status
    if (($failedCleanup -gt 0 -or $removeFailed -gt 0) -and $post.Code -eq 0) { return 1 }
    if ($removeCode -eq 2 -and $post.Code -eq 0) { return 2 }
    return $post.Code
}


function Get-DotNetFrameworkState {
    $release = 0
    try { $release = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
    $net35 = $false
    try { $net35 = ([int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop).Install -eq 1) } catch { }
    $fw = if ($release -ge 533320) { '481' } elseif ($release -ge 528040) { '48' } elseif ($release -ge 461808) { '472' } elseif ($release -gt 0) { 'older' } else { $null }
    $label = switch ($fw) { '481' { '4.8.1' } '48' { '4.8' } '472' { '4.7.2' } 'older' { '4.6.2-4.7.1' } default { 'none' } }
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $regArch = ''
    try { $regArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    $arch = Resolve-NativeProcessorArchitecture -Wow64Arch $env:PROCESSOR_ARCHITEW6432 -ProcessArch $env:PROCESSOR_ARCHITECTURE -RegistryArch $regArch
    [pscustomobject]@{
        Release        = $release
        Fw             = $fw
        FwLabel        = $label
        Net35          = $net35
        Build          = [int]$cv.CurrentBuildNumber
        Ubr            = $cv.UBR
        DisplayVersion = [string]$cv.DisplayVersion
        Arch           = $arch
    }
}

function Get-FrameworkFixBuildKey {
    param([int]$Build)
    # Exact Windows build. 28000 is Windows 11 26H1 only, not 26H1 and newer.
    return [int]$Build
}

function Get-FrameworkRequiredFixes {
    param([Parameter(Mandatory)]$State)
    $key = Get-FrameworkFixBuildKey -Build ([int]$State.Build)
    $rows = @($FrameworkFixTable | Where-Object {
            $_.Builds -contains $key -and (
                ($State.Fw -and $_.Fw -contains $State.Fw) -or
                ($State.Net35 -and $_.Fw -contains '35'))
        })
    $seen = @{}
    foreach ($r in $rows) {
        if ($seen.ContainsKey($r.Kb)) { continue }
        $seen[$r.Kb] = $true
        $r
    }
}

function Get-FrameworkFamiliesInTitle {
    param([string]$Title)
    $fams = New-Object System.Collections.Generic.List[string]
    if ($Title -match '4\.8\.1') { [void]$fams.Add('481') }
    if ($Title -match '4\.8(?!\.1)') { [void]$fams.Add('48') }
    if ($Title -match '4\.7\.2') { [void]$fams.Add('472') }
    if ($Title -match '4\.6(\.\d)?' -or $Title -match '4\.7\.1' -or $Title -match '4\.7(?!\.)') { [void]$fams.Add('older') }
    if ($Title -match '(?<![\d.])3\.5(?![\d.])') { [void]$fams.Add('35') }
    return @($fams | Select-Object -Unique)
}

function Test-FrameworkHistoryTitleCoversV4Cu {
    param([string]$Title)
    if ([string]::IsNullOrWhiteSpace($Title)) { return $false }
    if ($Title -notmatch '(?i)\.NET Framework') { return $false }
    if ($Title -match '(?i)\bPreview\b') { return $false }
    if ($Title -notmatch '^(\d{4}-\d{2})\s') { return $false }
    $fams = @(Get-FrameworkFamiliesInTitle -Title $Title | Where-Object { $_ -and $_ -ne '35' })
    return ($fams.Count -gt 0)
}

function Add-FrameworkHistoryTitle {
    param($Kbs, $LatestByFw, [string]$Title)
    if ([string]::IsNullOrWhiteSpace($Title)) { return }
    foreach ($m in [regex]::Matches($Title, 'KB(\d{6,8})')) { [void]$Kbs.Add($m.Groups[1].Value) }
    if (-not (Test-FrameworkHistoryTitleCoversV4Cu -Title $Title)) { return }
    $monthMatch = [regex]::Match($Title, '^(\d{4}-\d{2})\s')
    if (-not $monthMatch.Success) { return }
    $month = $monthMatch.Groups[1].Value
    foreach ($fw in @(Get-FrameworkFamiliesInTitle -Title $Title)) {
        if (-not $fw -or $fw -eq '35') { continue }
        $prev = [string]$LatestByFw[$fw]
        if (-not $prev -or $month -gt $prev) { $LatestByFw[$fw] = $month }
    }
}

function Get-FrameworkMonthFromMap {
    param($LatestByFw)
    $latest = ''
    if (-not $LatestByFw) { return $latest }
    foreach ($key in @($LatestByFw.Keys)) {
        $one = [string]$LatestByFw[$key]
        if ($one -and ($one -gt $latest)) { $latest = $one }
    }
    return $latest
}

function Get-FrameworkUpdateRecordFromTitles {
    param([string[]]$Titles)
    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $latestByFw = @{}
    foreach ($title in @($Titles)) {
        Add-FrameworkHistoryTitle -Kbs $kbs -LatestByFw $latestByFw -Title $title
    }
    [pscustomobject]@{
        Kbs                   = $kbs
        LatestFrameworkMonth = (Get-FrameworkMonthFromMap -LatestByFw $latestByFw)
        LatestByFw            = $latestByFw
    }
}

function Get-InstalledUpdateRecord {
    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($h in @(Get-HotFix -ErrorAction Stop)) {
            [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', ''))
        }
    }
    catch { }
    $latestByFw = @{}
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                Add-FrameworkHistoryTitle -Kbs $kbs -LatestByFw $latestByFw -Title ([string]$h.Title)
            }
        }
    }
    catch { }
    $latestMonth = Get-FrameworkMonthFromMap -LatestByFw $latestByFw
    # Caller-staged KBs (e.g. Repair Step 2 KB5143581 pending reboot) satisfy Also= rows.
    foreach ($extra in @($InstalledWindowsKbs)) {
        $n = ([string]$extra -replace '(?i)^KB', '').Trim()
        if ($n) { [void]$kbs.Add($n) }
    }
    [pscustomobject]@{ Kbs = $kbs; LatestFrameworkMonth = $latestMonth; LatestByFw = $latestByFw }
}

function Test-FrameworkFixInstalled {
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Record)
    if ($Record.Kbs.Contains([string]$Row.Kb)) { return $true }
    foreach ($kb in @($Row.Also)) { if ($kb -and $Record.Kbs.Contains([string]$kb)) { return $true } }
    if ($Row.Cu) {
        $month = ''
        $byFw = $null
        if ($Record.PSObject.Properties['LatestByFw']) { $byFw = $Record.LatestByFw }
        if ($null -ne $byFw) {
            foreach ($fw in @($Row.Fw)) {
                if (-not $fw -or $fw -eq '35') { continue }
                $one = [string]$byFw[$fw]
                if ($one -and ($one -gt $month)) { $month = $one }
            }
        }
        elseif ($Record.LatestFrameworkMonth) {
            $month = [string]$Record.LatestFrameworkMonth
        }
        if ($month -and ($month -ge $FrameworkFixMonth)) { return $true }
    }
    return $false
}

function Find-SystemWebDllPaths {
    # Framework (32-bit), Framework64, and GAC copies under Microsoft.NET\assembly and legacy \assembly.
    $found = New-Object System.Collections.Generic.List[string]
    $windir = $env:windir
    if ([string]::IsNullOrWhiteSpace($windir)) { $windir = $env:SystemRoot }

    foreach ($leaf in @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64')) {
        $root = Join-Path $windir $leaf
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'v*' } |
            ForEach-Object {
                $dll = Join-Path $_.FullName 'System.Web.dll'
                if (Test-Path -LiteralPath $dll) { [void]$found.Add($dll) }
            }
    }

    foreach ($leaf in @('Microsoft.NET\assembly', 'assembly')) {
        $gacRoot = Join-Path $windir $leaf
        if (-not (Test-Path -LiteralPath $gacRoot)) { continue }
        Get-ChildItem -LiteralPath $gacRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'GAC*' } |
            ForEach-Object {
                $swDir = Join-Path $_.FullName 'System.Web'
                if (-not (Test-Path -LiteralPath $swDir)) { return }
                Get-ChildItem -LiteralPath $swDir -Recurse -Filter 'System.Web.dll' -File -ErrorAction SilentlyContinue |
                    ForEach-Object { [void]$found.Add($_.FullName) }
            }
    }

    return @($found | Select-Object -Unique)
}

function Get-SystemWebDllInfo {
    param([Parameter(Mandatory)][string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        $verText = [string]$fvi.FileVersion
        $ver = ConvertTo-DnVersion $verText
        if (-not $ver) {
            try {
                $ver = [version]('{0}.{1}.{2}.{3}' -f $fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                $verText = $ver.ToString()
            }
            catch { }
        }
        $line = 'v4'
        if ($Path -match '(?i)[\\/]v2\.0\.50727[\\/]' -or $Path -match '(?i)[\\/]v2\.0_') { $line = 'v2' }
        elseif ($ver -and $ver.Major -eq 2) { $line = 'v2' }
        elseif ($Path -match '(?i)[\\/]v4\.0') { $line = 'v4' }
        [pscustomobject]@{
            Path          = $Path
            FileVersion   = $verText
            VersionObj    = $ver
            LastWriteTime = $item.LastWriteTime
            Line          = $line
        }
    }
    catch {
        Write-DnLog ("Could not inspect System.Web.dll at {0}: {1}" -f $Path, $_.Exception.Message) 'WARN'
        return $null
    }
}

function Get-SystemWebMinimumVersion {
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][ValidateSet('v2', 'v4')][string]$Line
    )
    if ($Line -eq 'v2') {
        # .NET 3.5 / 2.0 floors by Windows build (MSRC CVE-2026-142748).
        if ($State.Build -eq 14393) { return [version]'2.0.50727.8990' }
        if ($State.Build -eq 17763) { return [version]'2.0.50727.9077' }
        # Server 2022/2025 (20348/26100+) and client SKUs use .9192.
        return [version]'2.0.50727.9192'
    }

    switch ($State.Fw) {
        '481' {
            # Windows 11 26H2 (build 26300) ships a higher 4.8.1 floor.
            if ([int]$State.Build -eq 26300) { return [version]'4.8.10011.0' }
            return [version]'4.8.9366.0'
        }
        '48' { return [version]'4.8.4813.0' }
        '472' { return [version]'4.7.4152.0' }
        # .NET 4.6 / 4.6.1 / 4.6.2 / 4.7 / 4.7.1 (release < 461808). Server 2016 ships
        # 4.6.2 with System.Web.dll 4.6.x; it can never reach the 4.7.4152.0 floor.
        # Leave unpinned and trust KB/UBR (and Also= OS LCUs) instead of NEEDS_REVIEW.
        'older' { return $null }
        default { return $null }
    }
}

function Get-SystemWebDllInventory {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($path in @(Find-SystemWebDllPaths)) {
        $info = Get-SystemWebDllInfo -Path $path
        if ($info) { [void]$list.Add($info) }
    }
    return $list.ToArray()
}

function Test-SystemWebSecurityFloor {
    param([Parameter(Mandatory)]$State)
    $inventory = @(Get-SystemWebDllInventory)
    $below = New-Object System.Collections.Generic.List[object]
    $checked = New-Object System.Collections.Generic.List[object]
    $needV4 = [bool]$State.Fw
    $needV2 = [bool]$State.Net35
    $minV4 = if ($needV4) { Get-SystemWebMinimumVersion -State $State -Line 'v4' } else { $null }
    $minV2 = if ($needV2) { Get-SystemWebMinimumVersion -State $State -Line 'v2' } else { $null }
    $v4FloorUnpinned = ($needV4 -and -not $minV4 -and $State.Fw -eq 'older')
    if ($v4FloorUnpinned) {
        # Server 2016 ships Release 394802 (.NET 4.6.2). After KB5143581 / Dec 2026 LCU,
        # System.Web.dll may report 4.7.4152.0 while the Release registry value stays 394802.
        Write-DnLog ("System.Web.dll is on .NET Framework Release {0} ({1}); release < 461808 leaves the 4.7.4152.0 floor unpinned. After KB5143581/Dec 2026 LCU, System.Web.dll may report 4.7.4152.0 while Release stays {0}. KB/UBR verification is authoritative for CVE-2026-142748." -f $State.Release, $State.FwLabel)
    }

    Write-DnLog ("System.Web.dll inventory: {0} copy(ies); floors v4>={1} v2>={2}" -f `
            $inventory.Count,
            $(if ($minV4) { $minV4 } else { 'n/a (unpinned)' }),
            $(if ($minV2) { $minV2 } else { 'n/a' }))

    foreach ($dll in $inventory) {
        $min = $null
        if ($dll.Line -eq 'v2') {
            if (-not $needV2) { continue }
            $min = $minV2
        }
        else {
            if (-not $needV4) { continue }
            $min = $minV4
        }
        if (-not $min) { continue }
        $verText = if ($dll.FileVersion) { $dll.FileVersion } else { '(unknown)' }
        $ok = ($dll.VersionObj -and ($dll.VersionObj -ge $min))
        [void]$checked.Add([pscustomobject]@{
                Path        = $dll.Path
                FileVersion = $verText
                Minimum     = $min.ToString()
                Line        = $dll.Line
                Patched     = [bool]$ok
                LastWriteTime = $dll.LastWriteTime
            })
        $level = if ($ok) { 'INFO' } else { 'WARN' }
        Write-DnLog ("  System.Web.dll {0}: file={1} min={2} {3}" -f $dll.Path, $verText, $min, $(if ($ok) { 'OK' } else { 'BELOW_FLOOR' })) $level
        if (-not $ok) {
            [void]$below.Add([pscustomobject]@{
                    Path          = $dll.Path
                    FileVersion   = $verText
                    Minimum       = $min.ToString()
                    Line          = $dll.Line
                    LastWriteTime = $dll.LastWriteTime
                })
        }
    }

    $hasRelevant = $checked.Count -gt 0
    if ($needV4 -and -not $v4FloorUnpinned -and -not (@($checked | Where-Object { $_.Line -eq 'v4' }).Count)) {
        Write-DnLog 'No Framework/Framework64/GAC v4 System.Web.dll found to verify.' 'WARN'
    }
    if ($needV2 -and -not (@($checked | Where-Object { $_.Line -eq 'v2' }).Count)) {
        Write-DnLog 'No Framework/Framework64/GAC v2 System.Web.dll found to verify (.NET 3.5 enabled).' 'WARN'
    }

    # Unpinned 4.6.x floor: file versions MUST NEVER satisfy the patch check or override a
    # missing KB/UBR. KB/UBR (and Also= OS LCUs) are authoritative for CVE-2026-142748 here.
    $allPatched = if ($v4FloorUnpinned) { $false } else { ($hasRelevant -and $below.Count -eq 0) }

    [pscustomobject]@{
        Inventory         = $inventory
        Checked           = $checked.ToArray()
        BelowFloor        = $below.ToArray()
        HasRelevantDlls   = $(if ($v4FloorUnpinned) { $false } else { $hasRelevant })
        AllRelevantPatched = [bool]$allPatched
        MinimumV4         = $minV4
        MinimumV2         = $minV2
        V4FloorUnpinned   = [bool]$v4FloorUnpinned
    }
}

function Write-W3wpSystemWebRestartWarning {
    param([Parameter(Mandatory)]$FileCheck)
    $targets = @($FileCheck.Checked)
    if ($targets.Count -eq 0 -and $FileCheck.Inventory) { $targets = @($FileCheck.Inventory) }
    if ($targets.Count -eq 0) { return }

    $newestWrite = $null
    foreach ($t in $targets) {
        if (-not $t.LastWriteTime) { continue }
        if ($null -eq $newestWrite -or $t.LastWriteTime -gt $newestWrite) { $newestWrite = $t.LastWriteTime }
    }
    if (-not $newestWrite) { return }

    $boot = $null
    try { $boot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch {
        try { $boot = [Management.ManagementDateTimeConverter]::ToDateTime((Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime) } catch { }
    }
    $dllAfterBoot = ($boot -and ($newestWrite -gt $boot))

    $procs = @()
    try { $procs = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue) } catch { }
    if ($procs.Count -eq 0) {
        if ($dllAfterBoot) {
            Write-DnLog ("System.Web.dll was replaced after boot ({0:u} > boot {1:u}); no w3wp.exe running, but recycle app pools after IIS starts." -f $newestWrite, $boot) 'WARN'
        }
        return
    }

    foreach ($p in $procs) {
        $start = $null
        try { $start = $p.StartTime } catch { }
        $staleByStart = ($start -and ($start -lt $newestWrite))
        if ($staleByStart -or $dllAfterBoot) {
            $startText = if ($start) { $start.ToString('u') } else { 'unknown' }
            Write-DnLog ("w3wp.exe PID={0} StartTime={1} is older than System.Web.dll LastWriteTime={2:u} (or DLL replaced after boot). Recycle the app pool / restart IIS so workers load the patched DLL." -f `
                    $p.Id, $startText, $newestWrite) 'WARN'
        }
    }
}

function Test-DnWuOfferIsFeatureOrUpgrade {
    # True for OS feature updates / version upgrades / enablement packages (never install via WU path).
    param(
        [string]$Title,
        [string[]]$CategoryNames = @()
    )
    foreach ($c in @($CategoryNames)) {
        if ([string]$c -match '(?i)^(Upgrades|Feature Packs)$') { return $true }
    }
    if ($Title -match '(?i)feature update') { return $true }
    if ($Title -match '(?i)^(Windows 1[01]|Feature update to Windows).*version \d{2}H\d') { return $true }
    if ($Title -match '(?i)enablement package') { return $true }
    return $false
}

function Test-DnWuOfferSuperseded {
    # True when this offer is an older LCU/CU already covered by a staged/installed Also= KB
    # (Server 2016: KB5134786 is superseded by KB5143581).
    param([string]$Title, [string[]]$KbArticleIds, $Record)
    if (-not $Record -or -not $Record.Kbs) { return $false }
    $ids = @($KbArticleIds | ForEach-Object { [string]$_ })
    foreach ($row in @($FrameworkFixTable)) {
        foreach ($also in @($row.Also)) {
            if (-not $also) { continue }
            if (-not $Record.Kbs.Contains([string]$also)) { continue }
            if ($ids -contains [string]$row.Kb) { return $true }
            if ($Title -match ("(?i)\bKB{0}\b" -f [regex]::Escape([string]$row.Kb))) { return $true }
        }
    }
    return $false
}

function Find-FrameworkWuUpdates {
    param([string[]]$MissingKbs)
    $disableAccess = $null
    try { $disableAccess = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop).DisableWindowsUpdateAccess } catch { }
    if ($disableAccess -eq 1) {
        Write-DnLog 'Windows Update: DisableWindowsUpdateAccess=1. Skipping the Windows Update search.' 'WARN'
        return $null
    }
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'DotNetUpdate'
        $searcher = $session.CreateUpdateSearcher()
        Write-DnLog 'Windows Update: searching for .NET Framework updates...'
        $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $picked = New-Object System.Collections.Generic.List[object]
        $record = Get-InstalledUpdateRecord
        for ($i = 0; $i -lt $result.Updates.Count; $i++) {
            $u = $result.Updates.Item($i)
            $title = [string]$u.Title
            $ids = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
            $catNames = @()
            try { $catNames = @($u.Categories | ForEach-Object { [string]$_.Name }) } catch { }
            if (Test-DnWuOfferIsFeatureOrUpgrade -Title $title -CategoryNames $catNames) {
                Write-DnLog ("Skipping feature update offered by Windows Update: {0}" -f $title) 'WARN'
                continue
            }
            if (Test-DnWuOfferSuperseded -Title $title -KbArticleIds $ids -Record $record) {
                Write-DnLog ("Skipping superseded LCU '{0}' because a newer staged/installed LCU already covers it." -f $title) 'WARN'
                continue
            }
            $isMissingFix = @($ids | Where-Object { $MissingKbs -contains $_ }).Count -gt 0
            $isFramework = ($title -match '\.NET Framework') -and ($title -notmatch '(?i)\bPreview\b')
            # Require .NET Framework in the title even when a KB ArticleID matched (avoids OS upgrades).
            if ($isFramework -or ($isMissingFix -and ($title -match '\.NET Framework'))) { $picked.Add($u) | Out-Null }
        }
        return [pscustomobject]@{ Session = $session; Updates = $picked.ToArray() }
    }
    catch {
        Write-DnLog ("Windows Update search failed: {0}" -f $_.Exception.Message) 'WARN'
        return $null
    }
}

function Install-FrameworkWuUpdates {
    param([Parameter(Mandatory)]$Session, [Parameter(Mandatory)][object[]]$Updates)
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $Updates) {
        try { if (-not $u.EulaAccepted) { $u.AcceptEula() } } catch { }
        [void]$coll.Add($u)
    }
    Write-DnLog ("Windows Update: downloading {0} update(s)..." -f $coll.Count)
    $downloader = $Session.CreateUpdateDownloader()
    $downloader.Updates = $coll
    $dl = $downloader.Download()
    Write-DnLog ("Windows Update: download ResultCode={0} (2=Succeeded 3=SucceededWithErrors 4=Failed)" -f $dl.ResultCode)
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $coll) {
        if ($u.IsDownloaded) { [void]$ready.Add($u) } else { Write-DnLog ("Not downloaded: {0}" -f $u.Title) 'WARN' }
    }
    if ($ready.Count -eq 0) {
        return [pscustomobject]@{ Failed = $true; RebootRequired = $false }
    }
    Write-DnLog 'Windows Update: installing...'
    $installer = $Session.CreateUpdateInstaller()
    $installer.Updates = $ready
    $inst = $installer.Install()
    $failed = $false
    for ($i = 0; $i -lt $ready.Count; $i++) {
        $one = $inst.GetUpdateResult($i)
        $ok = $one.ResultCode -in 2, 3
        if (-not $ok) { $failed = $true }
        Write-DnLog ("{0}: ResultCode={1} HResult=0x{2:X8}" -f $ready.Item($i).Title, $one.ResultCode, ([int64]$one.HResult -band 0xFFFFFFFFL)) $(if ($ok) { 'INFO' } else { 'ERROR' })
    }
    return [pscustomobject]@{ Failed = $failed; RebootRequired = [bool]$inst.RebootRequired }
}

function Get-CatalogCandidateValue {
    param($Candidate, [string]$Name)
    if (-not $Candidate) { return $null }
    $prop = $Candidate.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}

function Get-FrameworkOsMatchTokens {
    param([int]$Build, [string]$DisplayVersion)
    switch ($Build) {
        28000 { return [pscustomobject]@{ Any = @('26H1'); All = @() } }
        26300 { return [pscustomobject]@{ Any = @('26H2'); All = @() } }
        26200 { return [pscustomobject]@{ Any = @('25H2'); All = @() } }
        26100 { return [pscustomobject]@{ Any = @('24H2', 'Windows Server 2025', 'Server 2025'); All = @() } }
        22631 { return [pscustomobject]@{ Any = @('23H2'); All = @() } }
        20348 { return [pscustomobject]@{ Any = @('Windows Server 2022', 'Server 2022'); All = @() } }
        19045 { return [pscustomobject]@{ Any = @(); All = @('Windows 10', '22H2') } }
        19044 { return [pscustomobject]@{ Any = @(); All = @('Windows 10', '21H2') } }
        17763 { return [pscustomobject]@{ Any = @('1809', 'Windows Server 2019', 'Server 2019'); All = @() } }
        14393 { return [pscustomobject]@{ Any = @('1607', 'Windows Server 2016', 'Server 2016'); All = @() } }
        default {
            $any = New-Object System.Collections.Generic.List[string]
            if ($DisplayVersion -match '^(?i)\d{2}H[12]$') { [void]$any.Add($DisplayVersion.ToUpperInvariant()) }
            if ($Build -gt 0) { [void]$any.Add([string]$Build) }
            return [pscustomobject]@{ Any = @($any); All = @() }
        }
    }
}

function Test-FrameworkCatalogTitleMatchesOs {
    param([string]$Title, [int]$Build, [string]$DisplayVersion)
    $rule = Get-FrameworkOsMatchTokens -Build $Build -DisplayVersion $DisplayVersion
    if (-not $rule) { return $false }
    foreach ($need in @($rule.All)) {
        if ($need -and ($Title -notmatch [regex]::Escape([string]$need))) { return $false }
    }
    $any = @($rule.Any | Where-Object { $_ })
    if ($any.Count -eq 0) { return $true }
    foreach ($token in $any) {
        if ($Title -match [regex]::Escape([string]$token)) { return $true }
    }
    return $false
}

function Get-CatalogTitleArchitectures {
    param([string]$Title)
    $archs = New-Object System.Collections.Generic.List[string]
    if ($Title -match '(?i)\barm64\b') { [void]$archs.Add('arm64') }
    if ($Title -match '(?i)\bx86\b') { [void]$archs.Add('x86') }
    if ($Title -match '(?i)\bx64\b') { [void]$archs.Add('x64') }
    return @($archs)
}

function ConvertFrom-CatalogSearchHtml {
    param([string]$Html)
    $list = New-Object System.Collections.Generic.List[object]
    if ([string]::IsNullOrWhiteSpace($Html)) { return @() }
    $decoded = $Html.Replace('&quot;', '"').Replace('&#34;', '"').Replace('&amp;', '&')
    $rx = [regex]'goToDetails\("([0-9a-fA-F\-]{36})"\)[^>]*>([^<]+)<'
    foreach ($m in $rx.Matches($decoded)) {
        $title = $m.Groups[2].Value.Trim()
        $kb = ''
        $kbMatch = [regex]::Match($title, 'KB(\d{6,8})')
        if ($kbMatch.Success) { $kb = $kbMatch.Groups[1].Value }
        $month = ''
        $monthMatch = [regex]::Match($title, '^(\d{4}-\d{2})\b')
        if ($monthMatch.Success) { $month = $monthMatch.Groups[1].Value }
        [void]$list.Add([pscustomobject]@{
                UpdateId = $m.Groups[1].Value
                Title    = $title
                Kb       = $kb
                Month    = $month
                Preview  = [bool]($title -match '(?i)\bPreview\b')
            })
    }
    return $list.ToArray()
}

function Test-FrameworkCatalogCandidateFw {
    param($Candidate, [string]$Fw, [string]$Title)
    $explicit = @(Get-CatalogCandidateValue -Candidate $Candidate -Name 'Fw')
    $explicit = @($explicit | Where-Object { $_ })
    if ($explicit.Count -gt 0) { return ($explicit -contains $Fw) }
    switch ($Fw) {
        '481' { return ($Title -match '4\.8\.1') }
        '48' { return ($Title -match '4\.8(?!\.1)') }
        '472' { return ($Title -match '4\.7\.2') }
        '35' { return ($Title -match '(?<![\d.])3\.5(?![\d.])') }
        'older' { return ($Title -match '4\.6' -or $Title -match '4\.7\.1' -or $Title -match '4\.7(?!\.)') }
        default { return $false }
    }
}

function Select-CurrentFrameworkCatalogUpdate {
    param(
        $Candidates,
        [int]$Build,
        [string]$Arch,
        [string]$Fw,
        [string]$DisplayVersion = '',
        [string]$MinimumMonth = ''
    )
    $best = $null
    foreach ($candidate in @($Candidates)) {
        if (-not $candidate) { continue }
        $title = [string](Get-CatalogCandidateValue -Candidate $candidate -Name 'Title')
        $previewValue = Get-CatalogCandidateValue -Candidate $candidate -Name 'Preview'
        $isPreview = $false
        if ($null -ne $previewValue -and "$previewValue" -ne '') { $isPreview = [bool]$previewValue }
        elseif ($title -match '(?i)\bPreview\b') { $isPreview = $true }
        if ($isPreview) { continue }

        $archValue = Get-CatalogCandidateValue -Candidate $candidate -Name 'Arch'
        $archOk = $false
        if ($archValue -is [System.Array] -or ($archValue -is [System.Collections.IEnumerable] -and $archValue -isnot [string])) {
            foreach ($one in @($archValue)) { if ("$one" -eq $Arch) { $archOk = $true } }
        }
        elseif ($archValue) { $archOk = ("$archValue".ToLowerInvariant() -eq $Arch.ToLowerInvariant()) }
        else {
            $archOk = (@(Get-CatalogTitleArchitectures -Title $title) -contains $Arch.ToLowerInvariant())
        }
        if (-not $archOk) { continue }
        if (-not (Test-FrameworkCatalogCandidateFw -Candidate $candidate -Fw $Fw -Title $title)) { continue }

        $builds = @(Get-CatalogCandidateValue -Candidate $candidate -Name 'Builds')
        $builds = @($builds | Where-Object { $_ })
        if ($builds.Count -gt 0) {
            $buildOk = $false
            foreach ($b in $builds) { if ([int]$b -eq $Build) { $buildOk = $true } }
            if (-not $buildOk) { continue }
        }
        elseif (-not (Test-FrameworkCatalogTitleMatchesOs -Title $title -Build $Build -DisplayVersion $DisplayVersion)) { continue }

        $kb = [string](Get-CatalogCandidateValue -Candidate $candidate -Name 'Kb')
        if (-not $kb) {
            $kbMatch = [regex]::Match($title, 'KB(\d{6,8})')
            if ($kbMatch.Success) { $kb = $kbMatch.Groups[1].Value }
        }
        $month = [string](Get-CatalogCandidateValue -Candidate $candidate -Name 'Month')
        if (-not $month) {
            $monthMatch = [regex]::Match($title, '^(\d{4}-\d{2})\b')
            if ($monthMatch.Success) { $month = $monthMatch.Groups[1].Value }
        }
        if ($MinimumMonth -and $month -and ($month -lt $MinimumMonth)) { continue }
        $better = $false
        if (-not $best) { $better = $true }
        elseif ($month -gt [string]$best.Month) { $better = $true }
        elseif ($month -eq [string]$best.Month -and $kb -and [int64]$kb -gt [int64]$best.Kb) { $better = $true }
        if ($better) {
            $best = [pscustomobject]@{
                Kb       = $kb
                Month    = $month
                Title    = $title
                UpdateId = [string](Get-CatalogCandidateValue -Candidate $candidate -Name 'UpdateId')
                Arch     = $Arch
                Fw       = $Fw
                Preview  = $false
            }
        }
    }
    return $best
}

function Resolve-FrameworkCatalogInstallChoice {
    param(
        [string]$FloorKb,
        $CurrentUpdate
    )
    $currentKb = ''
    $currentMonth = ''
    if ($CurrentUpdate) {
        $currentKb = [string]$CurrentUpdate.Kb
        $currentMonth = [string]$CurrentUpdate.Month
    }
    if ($currentKb -and ($currentKb -ne $FloorKb) -and $currentMonth -and ($currentMonth -ge $FrameworkFixMonth)) {
        return [pscustomobject]@{ Kb = $currentKb; Source = 'CurrentMonthly'; FallbackKb = $FloorKb }
    }
    if ($FloorKb) {
        return [pscustomobject]@{ Kb = $FloorKb; Source = 'FloorKb'; FallbackKb = $null }
    }
    if ($currentKb) {
        return [pscustomobject]@{ Kb = $currentKb; Source = 'CurrentMonthly'; FallbackKb = $null }
    }
    return [pscustomobject]@{ Kb = $null; Source = 'None'; FallbackKb = $null }
}

function New-FrameworkCatalogFallbackRow {
    param($Selected, $State)
    if (-not $Selected -or -not $Selected.Kb) { return $null }
    $fw = @()
    if ($Selected.PSObject.Properties['Fw'] -and $Selected.Fw) { $fw = @($Selected.Fw) }
    $fw = @($fw | Where-Object { $_ })
    if ($fw.Count -eq 0) {
        if ($State.Fw) { $fw = @([string]$State.Fw) }
        elseif ($State.Net35) { $fw = @('35') }
    }
    $title = ''
    if ($Selected.PSObject.Properties['Title']) { $title = [string]$Selected.Title }
    if (-not $title) { $title = ("Catalog .NET Framework cumulative update KB{0}" -f $Selected.Kb) }
    [pscustomobject]@{
        Builds          = @([int]$State.Build)
        Fw              = @($fw)
        Kb              = [string]$Selected.Kb
        Cu              = $true
        Product         = $title
        CatalogResolved = $true
    }
}

function Get-FrameworkRowPrimaryFw {
    param($Row)
    foreach ($fw in @($Row.Fw)) {
        if ($fw -and $fw -ne '35') { return [string]$fw }
    }
    if (@($Row.Fw) -contains '35') { return '35' }
    return ''
}

function Get-CatalogSearchHtml {
    param([Parameter(Mandatory)][string]$Query)
    $q = [uri]::EscapeDataString($Query)
    $resp = Invoke-WebRequest -Uri ("{0}/Search.aspx?q={1}" -f $CatalogBase, $q) -UseBasicParsing -TimeoutSec 60
    return [string]$resp.Content
}

function Resolve-CurrentFrameworkCatalogUpdate {
    param($State, [string]$Fw)
    $rule = Get-FrameworkOsMatchTokens -Build ([int]$State.Build) -DisplayVersion ([string]$State.DisplayVersion)
    $hint = ''
    $any = @($rule.Any | Where-Object { $_ })
    if ($any.Count -gt 0) { $hint = [string]$any[0] }
    else {
        $all = @($rule.All | Where-Object { $_ })
        if ($all.Count -gt 0) { $hint = ($all -join ' ') }
    }
    $query = ('.NET Framework {0} {1}' -f $hint, $State.Arch).Trim()
    Write-DnLog ("Catalog: searching current .NET Framework CU for build {0} ({1}) {2}" -f $State.Build, $hint, $State.Arch)
    $html = Get-CatalogSearchHtml -Query $query
    $candidates = @(ConvertFrom-CatalogSearchHtml -Html $html)
    return Select-CurrentFrameworkCatalogUpdate -Candidates $candidates -Build ([int]$State.Build) -Arch ([string]$State.Arch) -Fw $Fw -DisplayVersion ([string]$State.DisplayVersion) -MinimumMonth $FrameworkFixMonth
}

function Get-CatalogPackageUrls {
    param([Parameter(Mandatory)][string]$Kb, [Parameter(Mandatory)][string]$Arch)
    $search = Invoke-WebRequest -Uri ("{0}/Search.aspx?q=KB{1}" -f $CatalogBase, $Kb) -UseBasicParsing -TimeoutSec 60
    $ids = @([regex]::Matches($search.Content, 'goToDetails\("([0-9a-fA-F-]{36})"\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    $urls = New-Object System.Collections.Generic.List[string]
    $pattern = '(?i)-kb{0}-{1}[-_]' -f $Kb, [regex]::Escape($Arch)
    foreach ($id in $ids) {
        $body = @{ updateIDs = ('[{{"size":0,"languages":"","uidInfo":"{0}","updateID":"{0}"}}]' -f $id) }
        $dialog = Invoke-WebRequest -Uri ("{0}/DownloadDialog.aspx" -f $CatalogBase) -Method Post -Body $body -UseBasicParsing -TimeoutSec 60
        foreach ($m in [regex]::Matches($dialog.Content, 'https?://[^''"\s]+\.msu')) {
            $url = $m.Value
            $name = ($url -split '/')[-1]
            if ($name -match $pattern -and -not $urls.Contains($url)) { $urls.Add($url) }
        }
    }
    return $urls.ToArray()
}

function Test-DnWusaWuServiceFailure {
    param([int64]$Code)
    $c = [int64]$Code -band 0xFFFFFFFFL
    return ($c -eq 0x80080005L -or $c -eq 0x8024001EL -or $c -eq 0x80070422L)
}

function Install-DnMsuViaDismCab {
    param([Parameter(Mandatory)][string]$MsuPath, [Parameter(Mandatory)][string]$Kb)
    $fail = [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true }
    $extractDir = Join-Path (Split-Path -Parent $MsuPath) ('cab-' + $Kb)
    try {
        if (Test-Path -LiteralPath $extractDir) { Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue }
        New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
        $expand = Join-Path $env:SystemRoot 'System32\expand.exe'
        Write-DnLog ("DISM fallback: extracting {0} with expand.exe..." -f (Split-Path -Leaf $MsuPath))
        $exp = Start-Process -FilePath $expand -ArgumentList '-F:*', ('"{0}"' -f $MsuPath), ('"{0}"' -f $extractDir) -PassThru -WindowStyle Hidden
        $null = $exp.Handle
        if (-not $exp.WaitForExit(600000) -or $null -eq $exp.ExitCode -or $exp.ExitCode -ne 0) {
            Write-DnLog ("DISM fallback: expand.exe failed for KB{0}." -f $Kb) 'ERROR'
            try { if (-not $exp.HasExited) { $exp.Kill() } } catch { }
            return $fail
        }
        $cabs = @(Get-ChildItem -LiteralPath $extractDir -Filter '*.cab' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notmatch '(?i)^WSUSSCAN\.cab$' } |
            Sort-Object Length -Descending)
        if ($cabs.Count -eq 0) {
            Write-DnLog ("DISM fallback: no install .cab found inside the KB{0} .msu." -f $Kb) 'ERROR'
            return $fail
        }
        Write-DnLog ("Installing KB{0} with DISM /Online /Add-Package /Quiet /NoRestart..." -f $Kb)
        $dism = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\dism.exe') `
            -ArgumentList '/Online', '/Add-Package', ('/PackagePath:"{0}"' -f $cabs[0].FullName), '/Quiet', '/NoRestart' `
            -PassThru -WindowStyle Hidden
        $null = $dism.Handle
        if (-not $dism.WaitForExit(60 * 60 * 1000) -or $null -eq $dism.ExitCode) {
            Write-DnLog ("DISM fallback timed out for KB{0}." -f $Kb) 'ERROR'
            try { if (-not $dism.HasExited) { $dism.Kill() } } catch { }
            return $fail
        }
        $code = [int64]$dism.ExitCode -band 0xFFFFFFFFL
        Write-DnLog ("DISM fallback exit code: 0x{0:X8}" -f $code)
        if ($code -eq 0) { return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false } }
        if ($code -eq 3010 -or $code -eq 0x80070BC2L -or $code -eq 0x00000BC2L) {
            return [pscustomobject]@{ Installed = $true; RebootRequired = $true; Failed = $false }
        }
        if ($code -eq 0x00240006) { return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false } }
        Write-DnLog ("DISM fallback failed for KB{0}." -f $Kb) 'ERROR'
        return $fail
    }
    catch {
        Write-DnLog ("DISM fallback failed for KB{0}: {1}" -f $Kb, $_.Exception.Message) 'ERROR'
        return $fail
    }
    finally {
        Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Install-FrameworkCatalogFix {
    param([Parameter(Mandatory)][string]$Kb, [Parameter(Mandatory)][string]$Arch)
    $urls = @()
    try {
        $urls = @(Get-CatalogPackageUrls -Kb $Kb -Arch $Arch)
    }
    catch {
        if ($Kb -eq '5137286') {
            Write-DnLog ("Windows 11 23H2 KB5137286: Update Catalog lookup failed ({0}). No crash; rely on Windows Update / System.Web.dll file versions." -f $_.Exception.Message) 'WARN'
            return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $false; CatalogMissing = $true }
        }
        throw
    }
    if ($urls.Count -eq 0) {
        if ($Kb -eq '5137286') {
            Write-DnLog 'Windows 11 23H2 (build 22631) KB5137286: no .msu in the Microsoft Update Catalog yet. Skipping catalog install; verify System.Web.dll file versions and use Windows Update when the package appears.' 'WARN'
            return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $false; CatalogMissing = $true }
        }
        Write-DnLog ("Catalog: no {0} .msu for KB{1}. Install it from Windows Update." -f $Arch, $Kb) 'WARN'
        return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true }
    }
    $wu = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
    $wuDisabled = ($wu -and $wu.StartType -eq 'Disabled')
    if ($wuDisabled) {
        Write-DnLog 'wuauserv is disabled. Catalog install will use DISM .cab fallback instead of wusa.' 'WARN'
    }
    foreach ($url in $urls) {
        $file = Join-Path $WorkingDirectory (($url -split '/')[-1])
        try {
            Write-DnLog ("Catalog: downloading {0}" -f $url)
            $wc = New-Object Net.WebClient
            $wc.Headers.Add('User-Agent', "DotNetUpdate/$ScriptVersion")
            $wc.DownloadFile($url, $file)
            if ($wuDisabled) {
                $dismRes = Install-DnMsuViaDismCab -MsuPath $file -Kb $Kb
                if ($dismRes.Installed) { return $dismRes }
                continue
            }
            Write-DnLog ("Installing KB{0} with wusa /quiet /norestart..." -f $Kb)
            $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wusa.exe') -ArgumentList ('"{0}"' -f $file), '/quiet', '/norestart' -PassThru -WindowStyle Hidden
            # PS 5.1: touch Handle so ExitCode is populated after WaitForExit (null must not coerce to 0).
            $null = $p.Handle
            $waitMs = 60 * 60 * 1000
            $completed = $p.WaitForExit($waitMs)
            if (-not $completed) {
                Write-DnLog ("wusa timed out after 60 minutes for KB{0}." -f $Kb) 'ERROR'
                try { $p.Kill(); $null = $p.WaitForExit(5000) } catch { }
                return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true }
            }
            if ($null -eq $p.ExitCode) {
                Write-DnLog ("wusa ExitCode was null for KB{0}; treating as failure." -f $Kb) 'ERROR'
                return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true }
            }
            $code = [int64]$p.ExitCode -band 0xFFFFFFFFL
            $codeNote = ''
            if ($code -eq 3010 -or $code -eq 0x00000BC2L) { $codeNote = ' (3010, reboot required)' }
            elseif ($code -eq 0x80070BC2L) { $codeNote = ' (0x80070BC2, reboot required)' }
            Write-DnLog ("wusa exit code: 0x{0:X8}{1}" -f $code, $codeNote)
            if (Test-DnWusaWuServiceFailure -Code $code) {
                Write-DnLog ("KB{0}: wusa failed with Windows Update service error 0x{1:X8}; falling back to expand.exe + DISM .cab." -f $Kb, $code) 'WARN'
                $dismRes = Install-DnMsuViaDismCab -MsuPath $file -Kb $Kb
                if ($dismRes.Installed) { return $dismRes }
            }
            switch ($code) {
                0 { return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false } }
                3010 { return [pscustomobject]@{ Installed = $true; RebootRequired = $true; Failed = $false } }
                0x80070BC2L {
                    # ERROR_SUCCESS_REBOOT_REQUIRED as HRESULT (-2147021886)
                    Write-DnLog ("KB{0}: wusa returned 0x80070BC2 (reboot required); treating as success." -f $Kb)
                    return [pscustomobject]@{ Installed = $true; RebootRequired = $true; Failed = $false }
                }
                0x00240006 { Write-DnLog ("KB{0} is already installed." -f $Kb); return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false } }
                0x80240016L {
                    Write-DnLog ("KB{0}: Windows Update busy (0x80240016 WU_E_INSTALL_NOT_ALLOWED / TiWorker). Waiting once for servicing to settle..." -f $Kb) 'WARN'
                    $deadline = (Get-Date).AddSeconds(120)
                    while ((Get-Date) -lt $deadline) {
                        $busy = @(Get-Process -Name wusa, TiWorker -ErrorAction SilentlyContinue)
                        if ($busy.Count -eq 0) { break }
                        Start-Sleep -Seconds 5
                    }
                    Write-DnLog ("Retrying wusa for KB{0} after busy wait..." -f $Kb) 'WARN'
                    $p2 = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wusa.exe') -ArgumentList ('"{0}"' -f $file), '/quiet', '/norestart' -PassThru -WindowStyle Hidden
                    $null = $p2.Handle
                    $done2 = $p2.WaitForExit($waitMs)
                    if (-not $done2 -or $null -eq $p2.ExitCode) {
                        Write-DnLog ("wusa retry failed/timed out for KB{0}." -f $Kb) 'ERROR'
                        try { if (-not $done2) { $p2.Kill() } } catch { }
                        return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true }
                    }
                    $code2 = [int64]$p2.ExitCode -band 0xFFFFFFFFL
                    Write-DnLog ("wusa retry exit code: 0x{0:X8}" -f $code2)
                    if ($code2 -eq 0) { return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false } }
                    if ($code2 -eq 3010 -or $code2 -eq 0x80070BC2L) { return [pscustomobject]@{ Installed = $true; RebootRequired = $true; Failed = $false } }
                    if ($code2 -eq 0x00240006) { return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false } }
                    if (Test-DnWusaWuServiceFailure -Code $code2) {
                        Write-DnLog ("KB{0}: wusa retry failed with Windows Update service error 0x{1:X8}; falling back to expand.exe + DISM .cab." -f $Kb, $code2) 'WARN'
                        $dismRes = Install-DnMsuViaDismCab -MsuPath $file -Kb $Kb
                        if ($dismRes.Installed) { return $dismRes }
                    }
                    Write-DnLog ("wusa retry failed for KB{0}." -f $Kb) 'ERROR'
                }
                0x8024001EL {
                    Write-DnLog ("KB{0}: wuauserv stopped (0x8024001E WU_E_SERVICE_STOP). Start the Windows Update service and re-run." -f $Kb) 'ERROR'
                }
                0x80240017L { Write-DnLog ("KB{0} package is not applicable to this PC." -f $Kb) 'WARN' }
                default { Write-DnLog ("wusa failed for KB{0}." -f $Kb) 'ERROR' }
            }
        }
        catch {
            Write-DnLog $_.Exception.Message 'ERROR'
        }
        finally {
            Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        }
    }
    return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true }
}

function Invoke-DotNetFrameworkUpdate {
    Write-Host ''
    Write-DnLog '===== .NET FRAMEWORK / ASP.NET ====='
    try { $global:DotNetUpdateNeedsReview = $false } catch { }
    $state = Get-DotNetFrameworkState
    if (-not $state.Fw -and -not $state.Net35) {
        Write-DnVerdict -Status '.NET FRAMEWORK - NOT DETECTED' -Detail 'No .NET Framework 3.5 or 4.x registration found.'
        Set-DnFrameworkToken -Token 'NOT_DETECTED'
        return 0
    }
    Write-DnLog ("Windows build {0}.{1} ({2}) {3} | .NET Framework 4.x={4} (Release {5}) | 3.5 enabled={6}" -f `
            $state.Build, $state.Ubr, $state.DisplayVersion, $state.Arch, $state.FwLabel, $state.Release, $state.Net35)

    if ([int]$state.Build -eq 22631) {
        Write-DnLog 'Windows 11 23H2 (build 22631): KB5137286 may be missing from the Update Catalog; System.Web.dll file versions are authoritative when the KB is not listed.' 'WARN'
    }

    $required = @(Get-FrameworkRequiredFixes -State $state)
    $record = Get-InstalledUpdateRecord
    if (@($InstalledWindowsKbs).Count -gt 0) {
        $listed = (@($InstalledWindowsKbs) | ForEach-Object { ([string]$_ -replace '(?i)^KB', 'KB') }) -join ', '
        Write-DnLog ("Caller staged/installed Windows KBs: {0} (PendingWindowsReboot={1})" -f $listed, [bool]$PendingWindowsReboot)
    }
    if ($required.Count -eq 0) {
        $synth = $null
        $fwKey = $null
        if ($state.Fw) { $fwKey = [string]$state.Fw }
        elseif ($state.Net35) { $fwKey = '35' }
        if ($fwKey) {
            try {
                $found = Resolve-CurrentFrameworkCatalogUpdate -State $state -Fw $fwKey
                $synth = New-FrameworkCatalogFallbackRow -Selected $found -State $state
            }
            catch {
                Write-DnLog ("Catalog lookup for Windows build {0} failed: {1}" -f $state.Build, $_.Exception.Message) 'WARN'
            }
        }
        if ($synth) {
            Write-DnLog ("No {0} table row for Windows build {1}. Catalog resolved current .NET Framework CU KB{2}." -f $FrameworkFixCve, $state.Build, $synth.Kb)
            $required = @($synth)
        }
        else {
            Write-DnLog ("No {0} security update is published for Windows build {1} with .NET Framework {2}. Upgrade Windows to a supported version." -f $FrameworkFixCve, $state.Build, $state.FwLabel) 'WARN'
        }
    }
    foreach ($r in $required) {
        $have = Test-FrameworkFixInstalled -Row $r -Record $record
        $viaAlso = $false
        if ($have) {
            foreach ($also in @($r.Also)) {
                $alsoN = [string]$also
                if (-not $alsoN) { continue }
                foreach ($extra in @($InstalledWindowsKbs)) {
                    $n = ([string]$extra -replace '(?i)^KB', '').Trim()
                    if ($n -and ($n -eq $alsoN)) {
                        $viaAlso = $true
                        Write-DnLog ("KB{0} satisfied by caller-staged Also=KB{1}; not re-running wusa for KB{0}." -f $r.Kb, $alsoN)
                    }
                }
            }
        }
        Write-DnLog ("{0} KB{1} {2}: {3}" -f $FrameworkFixCve, $r.Kb, $r.Product, $(if ($have) { $(if ($viaAlso) { 'INSTALLED (caller-staged Also KB)' } else { 'INSTALLED' }) } else { 'MISSING' }))
    }
    $kbMissing = @($required | Where-Object { -not (Test-FrameworkFixInstalled -Row $_ -Record $record) })
    $kbSaysInstalled = (($required.Count -gt 0) -and ($kbMissing.Count -eq 0))

    # File-version verification (CVE-2026-142748 System.Web.dll floors). Prefer UBR/file versions over stale hotpatch KB IDs.
    $fileCheck = Test-SystemWebSecurityFloor -State $state
    Write-W3wpSystemWebRestartWarning -FileCheck $fileCheck

    $filePatched = [bool]$fileCheck.AllRelevantPatched
    $fileChecked = [bool]$fileCheck.HasRelevantDlls
    $needsReview = $false
    if ($kbSaysInstalled -and $fileChecked -and -not $filePatched) {
        $needsReview = $true
        Write-DnLog ("{0}: KB/WU reports installed, but System.Web.dll is below the security floor. Do not trust KB alone." -f $FrameworkFixCve) 'WARN'
    }

    # Hotpatch / superseded-KB false-negatives: patched DLL counts as installed even when the
    # original KB ID is gone -- but ONLY when a pinned file-version floor was actually met.
    # Unpinned .NET 4.6.x floors must never clear a missing KB/UBR.
    $missing = @()
    if ($filePatched -and -not $fileCheck.V4FloorUnpinned -and $kbMissing.Count -gt 0) {
        foreach ($r in $kbMissing) {
            Write-DnLog ("KB{0} not listed, but System.Web.dll meets the {1} file-version floor; treating as installed." -f $r.Kb, $FrameworkFixCve)
        }
        $missing = @()
    }
    else {
        $missing = $kbMissing
    }

    # -CheckOnly: skip the live WU search when CVE-2026-142748 is already verified patched by
    # KB/UBR (and file versions when a floor is pinned). Searching all .NET Framework updates can
    # take several minutes on already-patched hosts (observed ~6 min on Server 2016).
    $skipWuSearch = $false
    if ($CheckOnly -and $missing.Count -eq 0 -and -not $needsReview) {
        $skipWuSearch = $true
        Write-DnLog ("Skipping Windows Update search in -CheckOnly: {0} already verified patched by KB/UBR." -f $FrameworkFixCve)
    }

    $wu = $null
    $offered = @()
    if (-not $skipWuSearch) {
        $wu = Find-FrameworkWuUpdates -MissingKbs @($missing | ForEach-Object { [string]$_.Kb })
        $offered = @(if ($wu) { $wu.Updates })
        foreach ($u in $offered) {
            Write-DnLog ("Windows Update offers: {0}" -f $u.Title)
        }
    }

    if ($CheckOnly) {
        if ($needsReview) {
            # Pre-reboot: KB/WU says installed but System.Web.dll is still the old on-disk copy.
            if ($PendingWindowsReboot) {
                $below = ($fileCheck.BelowFloor | ForEach-Object { "{0}={1} (min {2})" -f $_.Path, $_.FileVersion, $_.Minimum }) -join '; '
                Write-DnLog ("{0}: System.Web.dll still below floor because a reboot is pending ({1}); treating as PendingRestart (ResultCode=3), not NEEDS_REVIEW." -f $FrameworkFixCve, $below) 'WARN'
                Write-DnVerdict -Status '.NET FRAMEWORK - UP TO DATE (REBOOT PENDING)' `
                    -Detail ("{0} security update is installed/staged; System.Web.dll updates after reboot. ResultCode=3 (PendingRestart)." -f $FrameworkFixCve)
                Set-DnFrameworkToken -Token 'PENDING_REBOOT'
                return 3
            }
            try { $global:DotNetUpdateNeedsReview = $true } catch { }
            $below = ($fileCheck.BelowFloor | ForEach-Object { "{0}={1} (min {2})" -f $_.Path, $_.FileVersion, $_.Minimum }) -join '; '
            Write-DnVerdict -Status 'NEEDS_REVIEW' `
                -Detail ("{0}: KB/WU says installed but System.Web.dll is below floor. {1}. ResultCode=2 (Repair: check DotNetUpdateNeedsReview)." -f $FrameworkFixCve, $below)
            Set-DnFrameworkToken -Token 'NEEDS_REVIEW'
            return 2
        }
        if ($missing.Count -gt 0 -or $offered.Count -gt 0) {
            Write-DnVerdict -Status '.NET FRAMEWORK - UPDATE AVAILABLE' `
                -Detail ("{0} missing: {1}. Windows Update offers {2} .NET Framework update(s)." -f $FrameworkFixCve, $(if ($missing.Count) { ($missing | ForEach-Object { "KB$($_.Kb)" }) -join ', ' } else { 'none' }), $offered.Count)
            Set-DnFrameworkToken -Token 'UPDATE_AVAILABLE'
            return 2
        }
        if ($required.Count -eq 0) {
            if ($fileChecked -and $filePatched) {
                Write-DnVerdict -Status '.NET FRAMEWORK - UP TO DATE' `
                    -Detail ("No published KB row for build {0}, but System.Web.dll meets the {1} file-version floor." -f $state.Build, $FrameworkFixCve)
                Set-DnFrameworkToken -Token 'UP_TO_DATE'
                return 0
            }
            Write-DnVerdict -Status '.NET FRAMEWORK - NO PATCH FOR THIS WINDOWS VERSION' `
                -Detail ("Build {0} has no {1} update. Upgrade Windows." -f $state.Build, $FrameworkFixCve)
            Set-DnFrameworkToken -Token 'NO_PATCH'
            return 2
        }
        if ($PendingWindowsReboot) {
            Write-DnVerdict -Status '.NET FRAMEWORK - UP TO DATE (REBOOT PENDING)' -Detail ("{0} security update is installed (KB/WU and/or caller-staged Also KB); reboot required." -f $FrameworkFixCve)
            Set-DnFrameworkToken -Token 'PENDING_REBOOT'
            return 3
        }
        Write-DnVerdict -Status '.NET FRAMEWORK - UP TO DATE' -Detail ("{0} security update is installed (KB/WU and/or System.Web.dll file versions)." -f $FrameworkFixCve)
        Set-DnFrameworkToken -Token 'UP_TO_DATE'
        return 0
    }

    if (-not (Test-Path -LiteralPath $WorkingDirectory)) {
        New-Item -ItemType Directory -Path $WorkingDirectory -Force | Out-Null
    }

    $failures = 0
    $reboot = [bool]$PendingWindowsReboot
    if ($offered.Count -gt 0) {
        try {
            $res = Install-FrameworkWuUpdates -Session $wu.Session -Updates $offered
            if ($res.Failed) { $failures++ }
            if ($res.RebootRequired) { $reboot = $true }
        }
        catch {
            Write-DnLog ("Windows Update install failed: {0}" -f $_.Exception.Message) 'ERROR'
            $failures++
        }
    }

    $record = Get-InstalledUpdateRecord
    $fileCheck = Test-SystemWebSecurityFloor -State $state
    $filePatched = [bool]$fileCheck.AllRelevantPatched
    $installedNow = @{}
    foreach ($r in @($required | Where-Object { -not (Test-FrameworkFixInstalled -Row $_ -Record $record) })) {
        # Skip catalog when a pinned floor is met (hotpatch / CU already applied). Never skip when unpinned.
        if ($filePatched -and -not $fileCheck.V4FloorUnpinned) {
            Write-DnLog ("KB{0} not listed, but System.Web.dll is already at/above floor; skipping catalog install." -f $r.Kb)
            continue
        }
        $skipSuperseded = $false
        foreach ($also in @($r.Also)) {
            $alsoN = [string]$also
            if (-not $alsoN) { continue }
            if ($record.Kbs.Contains($alsoN)) { $skipSuperseded = $true }
            foreach ($extra in @($InstalledWindowsKbs)) {
                $n = ([string]$extra -replace '(?i)^KB', '').Trim()
                if ($n -and ($n -eq $alsoN)) { $skipSuperseded = $true }
            }
        }
        if ($skipSuperseded) {
            Write-DnLog ("Skipping superseded catalog LCU KB{0}; a newer Also= LCU is already staged/installed." -f $r.Kb) 'WARN'
            continue
        }
        $rowFw = Get-FrameworkRowPrimaryFw -Row $r
        $current = $null
        try { $current = Resolve-CurrentFrameworkCatalogUpdate -State $state -Fw $rowFw }
        catch { Write-DnLog ("Catalog lookup for KB{0} failed: {1}" -f $r.Kb, $_.Exception.Message) 'WARN' }
        $choice = Resolve-FrameworkCatalogInstallChoice -FloorKb $r.Kb -CurrentUpdate $current
        Write-DnLog ("KB{0} is still missing. Catalog choice KB{1} ({2})." -f $r.Kb, $choice.Kb, $choice.Source)
        try {
            $res = Install-FrameworkCatalogFix -Kb $choice.Kb -Arch $state.Arch
            if ($res.Failed -and $choice.FallbackKb) {
                Write-DnLog ("Current monthly KB{0} did not install. Falling back to KB{1}." -f $choice.Kb, $choice.FallbackKb) 'WARN'
                $res = Install-FrameworkCatalogFix -Kb $choice.FallbackKb -Arch $state.Arch
            }
            if ($res.Installed) { $installedNow[$r.Kb] = $true }
            if ($res.RebootRequired) { $reboot = $true }
            if ($res.Failed) { $failures++ }
            elseif ($res.CatalogMissing) {
                Write-DnLog ("Catalog package for KB{0} unavailable; continuing without treating it as a hard install failure." -f $choice.Kb) 'WARN'
            }
        }
        catch {
            Write-DnLog ("Catalog install of KB{0} failed: {1}" -f $choice.Kb, $_.Exception.Message) 'ERROR'
            $failures++
        }
    }

    $record = Get-InstalledUpdateRecord
    $fileCheck = Test-SystemWebSecurityFloor -State $state
    Write-W3wpSystemWebRestartWarning -FileCheck $fileCheck
    $filePatched = [bool]$fileCheck.AllRelevantPatched
    $fileChecked = [bool]$fileCheck.HasRelevantDlls

    $stillMissingKb = @($required | Where-Object { -not $installedNow.ContainsKey($_.Kb) -and -not (Test-FrameworkFixInstalled -Row $_ -Record $record) })
    if ($filePatched) { $stillMissing = @() } else { $stillMissing = $stillMissingKb }

    $kbSaysInstalledNow = (($required.Count -gt 0) -and ($stillMissingKb.Count -eq 0))
    $needsReview = ($kbSaysInstalledNow -and $fileChecked -and -not $filePatched)

    $rebootText = if ($reboot) { ' Reboot is required to finish. Not rebooting.' } else { '' }
    if ($reboot) { Write-DnLog 'PENDING_REBOOT' 'WARN' }

    if ($needsReview) {
        # On Server 2019/2022/2025, a clean .NET KB/WU install leaves System.Web.dll at the
        # pre-reboot version until restart. That is PendingRestart (3), not NEEDS_REVIEW (2).
        if ($reboot -or $PendingWindowsReboot) {
            $below = ($fileCheck.BelowFloor | ForEach-Object { "{0}={1} (min {2})" -f $_.Path, $_.FileVersion, $_.Minimum }) -join '; '
            Write-DnLog ("{0}: System.Web.dll still below floor because a reboot is pending ({1}); treating as PendingRestart (ResultCode=3), not NEEDS_REVIEW." -f $FrameworkFixCve, $below) 'WARN'
            Write-DnVerdict -Status '.NET FRAMEWORK - PATCHED (PENDING REBOOT)' `
                -Detail ("{0} security update is installed/staged; System.Web.dll updates after reboot.{1}" -f $FrameworkFixCve, $rebootText)
            Set-DnFrameworkToken -Token 'PENDING_REBOOT'
            return 3
        }
        try { $global:DotNetUpdateNeedsReview = $true } catch { }
        $below = ($fileCheck.BelowFloor | ForEach-Object { "{0}={1} (min {2})" -f $_.Path, $_.FileVersion, $_.Minimum }) -join '; '
        Write-DnVerdict -Status 'NEEDS_REVIEW' `
            -Detail ("{0}: KB/WU reports installed but System.Web.dll remains below floor. {1}.{2} ResultCode=2; DotNetUpdateNeedsReview=true." -f $FrameworkFixCve, $below, $rebootText)
        Set-DnFrameworkToken -Token 'NEEDS_REVIEW'
        return 2
    }
    if ($stillMissing.Count -gt 0) {
        $list = ($stillMissing | ForEach-Object { "KB$($_.Kb)" }) -join ', '
        if ($failures -gt 0) {
            Write-DnVerdict -Status '.NET FRAMEWORK - ERROR, PATCH NOT INSTALLED' -Detail ("{0} still missing: {1}.{2}" -f $FrameworkFixCve, $list, $rebootText)
            Set-DnFrameworkToken -Token 'ERROR'
            return 1
        }
        Write-DnVerdict -Status '.NET FRAMEWORK - STILL MISSING AFTER ATTEMPT' -Detail ("{0} still missing: {1}. Reboot or re-run -CheckOnly.{2}" -f $FrameworkFixCve, $list, $rebootText)
        Set-DnFrameworkToken -Token 'UPDATE_AVAILABLE'
        return 2
    }
    if ($required.Count -eq 0) {
        if ($fileChecked -and $filePatched) {
            Write-DnVerdict -Status '.NET FRAMEWORK - PATCHED' `
                -Detail ("No published KB row for build {0}, but System.Web.dll meets the {1} file-version floor.{2}" -f $state.Build, $FrameworkFixCve, $rebootText)
            if ($reboot) {
                Set-DnFrameworkToken -Token 'PENDING_REBOOT'
                return 3
            }
            Set-DnFrameworkToken -Token 'UP_TO_DATE'
            return 0
        }
        Write-DnVerdict -Status '.NET FRAMEWORK - NO PATCH FOR THIS WINDOWS VERSION' `
            -Detail ("Build {0} has no {1} update. Upgrade Windows.{2}" -f $state.Build, $FrameworkFixCve, $rebootText)
        Set-DnFrameworkToken -Token 'NO_PATCH'
        return 2
    }
    if ($failures -gt 0) {
        Write-DnLog ("Note: {0} install step(s) failed, but the {1} update is installed." -f $failures, $FrameworkFixCve) 'WARN'
    }
    Write-DnVerdict -Status '.NET FRAMEWORK - PATCHED' -Detail ("{0} security update is installed (KB/WU and/or System.Web.dll file versions).{1}" -f $FrameworkFixCve, $rebootText)
    if ($reboot) {
        Set-DnFrameworkToken -Token 'PENDING_REBOOT'
        return 3
    }
    Set-DnFrameworkToken -Token 'UP_TO_DATE'
    return 0
}

if ($MyInvocation.InvocationName -eq '.') { return }

# --- main ---
$script:DnSummaryLines = New-Object System.Collections.Generic.List[string]
$script:DnCoreToken = 'SKIPPED'
$script:DnFrameworkToken = 'UNKNOWN'
$script:DnEolMajors = @()
$script:DnStaleCount = 0
$script:DnHostingStatus = 'none'
$script:DnCoreAttention = $false
$script:DnScopeText = 'all'
$script:DnRemovedMajorsText = 'none'
$script:DnRunScope = $null
$dnLogFolder = Join-Path $env:ProgramData 'DotNetUpdate\Logs'
Initialize-DnLog -LogFolder $dnLogFolder
$finalCode = 1
$coreCode = 1
$frameworkCode = 1
try {
    Write-DnLog ("DotNetUpdate {0}" -f $ScriptVersion)
    Write-DnLog ("User: {0} | CheckOnly={1} Force={2} FrameworkOnly={3} SkipHosting={4} RemoveStale={5} Major={6} RemoveMajor={7}" -f `
            [Security.Principal.WindowsIdentity]::GetCurrent().Name, $CheckOnly, $Force, $FrameworkOnly, $SkipHosting, $RemoveStale, (($Major | ForEach-Object { $_ }) -join ','), (($RemoveMajor | ForEach-Object { $_ }) -join ','))
    $script:DnRunScope = Resolve-DnRunScope -Major $Major -RemoveMajor $RemoveMajor -FrameworkOnly:$FrameworkOnly
    if ($script:DnRunScope.Error) {
        Write-DnLog ([string]$script:DnRunScope.Error) 'ERROR'
        Add-DnSummaryLine ([string]$script:DnRunScope.Error)
        $script:DnCoreToken = 'ERROR'
        $script:DnFrameworkToken = 'ERROR'
        $finalCode = 1
        $coreCode = 1
        $frameworkCode = 1
    }
    else {
        $script:DnScopeText = [string]$script:DnRunScope.ScopeText
        $script:DnRemovedMajorsText = [string]$script:DnRunScope.RemoveText
        if ($SkipHosting) {
            Write-DnLog 'SkipHosting: ASP.NET Core Hosting Bundle updates will not be installed. IIS (WAS/W3SVC) will not be restarted by this run.' 'WARN'
            Add-DnSummaryLine 'SkipHosting is set. Hosting Bundle updates are skipped so IIS is not restarted.'
        }
        if ($RemoveStale -and $CheckOnly) {
            Write-DnLog 'RemoveStale with -CheckOnly: stale side-by-side versions are reported and not uninstalled.'
        }
        elseif ($RemoveStale) {
            Write-DnLog 'RemoveStale: stale side-by-side versions are uninstalled only through a registered uninstaller or dotnet-core-uninstall. Directories are not deleted.'
        }
        if (@($script:DnRunScope.RemoveMajors).Count -gt 0 -and $CheckOnly) {
            Write-DnLog 'RemoveMajor with -CheckOnly: matching .NET 6+ components are reported and not uninstalled.'
        }
        elseif (@($script:DnRunScope.RemoveMajors).Count -gt 0) {
            Write-DnLog 'RemoveMajor: listed .NET 6+ majors are uninstalled only through a registered uninstaller or dotnet-core-uninstall. Directories are not deleted. Those majors are not patched in this run.'
        }

        $coreCode = 0
        if ($script:DnRunScope.IncludeCore) {
            $coreCode = 1
            $script:DnCoreToken = 'ERROR'
            try { $coreCode = [int](@(Invoke-DotNetCoreUpdate)[-1]) }
            catch { Write-DnLog (".NET 6+ check failed: {0}" -f $_.Exception.Message) 'ERROR' }
        }
        else {
            $script:DnCoreToken = 'SKIPPED'
            if ($FrameworkOnly) { Add-DnSummaryLine '.NET 6+ skipped (-FrameworkOnly).' }
            else { Add-DnSummaryLine ('.NET 6+ skipped (-Major {0}).' -f $script:DnScopeText) }
        }

        $frameworkCode = 0
        if ($script:DnRunScope.IncludeFramework) {
            $frameworkCode = 1
            try { $frameworkCode = [int](@(Invoke-DotNetFrameworkUpdate)[-1]) }
            catch {
                Write-DnLog (".NET Framework check failed: {0}" -f $_.Exception.Message) 'ERROR'
                $script:DnFrameworkToken = 'ERROR'
            }
        }
        else {
            $script:DnFrameworkToken = 'SKIPPED'
            Add-DnSummaryLine ('.NET Framework skipped (-Major {0}).' -f $script:DnScopeText)
        }

        $finalCode = if ($coreCode -eq 1 -or $frameworkCode -eq 1) { 1 }
            elseif ($coreCode -eq 2 -or $frameworkCode -eq 2) { 2 }
            elseif ($coreCode -eq 3 -or $frameworkCode -eq 3) { 3 }
            else { 0 }
        # Attention (EOL, stale copies, skipped hosting) is not a clean all-clear.
        # It raises a clean 0 to 2 and does not replace an error (1) or a pending reboot (3).
        if ($finalCode -eq 0 -and $script:DnCoreAttention) {
            $finalCode = 2
            Write-DnLog 'Supported patches are current, but EOL majors, stale side-by-side copies, a skipped Hosting Bundle, or a pending -RemoveMajor still need attention. ResultCode=2.' 'WARN'
        }
    }

    $eolMajors = @()
    if ($script:DnEolMajors) { $eolMajors = @($script:DnEolMajors) }
    $scopeText = 'all'
    if ($script:DnScopeText) { $scopeText = [string]$script:DnScopeText }
    $removedText = 'none'
    if ($script:DnRemovedMajorsText) { $removedText = [string]$script:DnRemovedMajorsText }
    $resultLine = Format-DnResultLine -ExitCode $finalCode -CoreToken ([string]$script:DnCoreToken) `
        -FrameworkToken ([string]$script:DnFrameworkToken) -EolMajors $eolMajors `
        -StaleCount ([int]$script:DnStaleCount) -HostingStatus ([string]$script:DnHostingStatus) `
        -Scope $scopeText -RemovedMajors $removedText
    $summary = Format-DnRunSummary -Lines @($script:DnSummaryLines) -ResultLine $resultLine
    Write-Host ''
    Write-Host $summary
    Write-Host ''
    Write-DnLog (".NET 6+ result={0} | .NET Framework result={1} | ResultCode={2}" -f $coreCode, $frameworkCode, $finalCode)
    Write-DnLog $resultLine
}
finally {
    Close-DnLog
}
Complete-Dn -Code $finalCode
return
