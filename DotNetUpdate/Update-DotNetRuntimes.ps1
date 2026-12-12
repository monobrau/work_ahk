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
    win-x64 and/or win-x86. Default: architectures that appear installed (fallback win-x64).

.PARAMETER FrameworkOnly
    Patch .NET Framework 3.5 / 4.x only. Skips .NET 6+ and the IIS hosting bundle, whose
    installer restarts IIS.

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
    [string]$WorkingDirectory = (Join-Path $env:ProgramData 'DotNetUpdate'),
    [switch]$NoExit,
    [switch]$Exit,
    [string[]]$InstalledWindowsKbs = @(),
    [switch]$PendingWindowsReboot
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ScriptVersion = '1.3.7'
$MinMajor = 6
$ReleaseMetaBase = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata'
$CatalogBase = 'https://www.catalog.update.microsoft.com'

# Security update floor for .NET Framework (MSRC CVE-2026-142748, released 2026-12-08).
# Builds: Windows build number (28000 stands for 26H1 and newer). Fw: installed .NET Framework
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
    Write-Host "[$ts][$Level] $Message"
}

function Write-DnVerdict {
    param([string]$Status, [string]$Detail)
    Write-Host ''
    Write-Host ("======== DOTNET UPDATE STATUS: {0} ========" -f $Status)
    if ($Detail) { Write-Host $Detail }
    Write-Host '================================================'
    Write-Host ''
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

function Get-DotNetInstallRoots {
    @(
        (Join-Path $env:ProgramFiles 'dotnet')
        (Join-Path ${env:ProgramFiles(x86)} 'dotnet')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
}

function Get-InstalledDotNetComponents {
    $items = New-Object System.Collections.Generic.List[object]
    $roots = @(Get-DotNetInstallRoots)
    if ($roots.Count -eq 0) { return @() }

    # Aka slugs must match aka.ms/dotnet/{major}.0/{slug}-{arch}.exe
    # Wrong: runtime-win-x64.exe (tiny non-EXE). Correct: dotnet-runtime-win-x64.exe
    $map = @(
        [pscustomobject]@{ Kind = 'Runtime'; Rel = 'shared\Microsoft.NETCore.App'; Aka = 'dotnet-runtime' }
        [pscustomobject]@{ Kind = 'Desktop'; Rel = 'shared\Microsoft.WindowsDesktop.App'; Aka = 'windowsdesktop-runtime' }
        [pscustomobject]@{ Kind = 'AspNetCore'; Rel = 'shared\Microsoft.AspNetCore.App'; Aka = 'aspnetcore-runtime' }
        [pscustomobject]@{ Kind = 'SDK'; Rel = 'sdk'; Aka = 'dotnet-sdk' }
    )

    foreach ($root in $roots) {
        $arch = if ($root -match ' \(x86\)|Program Files \(x86\)') { 'win-x86' } else { 'win-x64' }
        foreach ($m in $map) {
            $dir = Join-Path $root $m.Rel
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $ver = ConvertTo-DnVersion $_.Name
                if (-not $ver) { return }
                if ($ver.Major -lt $MinMajor) { return }
                $items.Add([pscustomobject]@{
                        Kind         = $m.Kind
                        AkaSlug      = $m.Aka
                        Version      = $_.Name
                        VersionObj   = $ver
                        Major        = [int]$ver.Major
                        Architecture = $arch
                        Path         = $_.FullName
                    }) | Out-Null
            }
        }
    }

    # IIS hosting bundle (ASP.NET Core Module). The aspnetcore-runtime installer does not update it.
    $uninstallKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($key in $uninstallKeys) {
        foreach ($entry in @(Get-ItemProperty -Path $key -ErrorAction SilentlyContinue)) {
            $name = [string]$entry.DisplayName
            if ($name -notmatch '^Microsoft \.NET (?:Core )?(\d+\.\d+\.\d+)\S* - Windows Server Hosting$') { continue }
            $ver = ConvertTo-DnVersion $Matches[1]
            if (-not $ver -or $ver.Major -lt $MinMajor) { continue }
            $items.Add([pscustomobject]@{
                    Kind         = 'Hosting'
                    AkaSlug      = 'dotnet-hosting'
                    Version      = $Matches[1]
                    VersionObj   = $ver
                    Major        = [int]$ver.Major
                    Architecture = 'win'
                    Path         = $name
                }) | Out-Null
        }
    }

    # Prefer highest patch per Kind/Major/Arch
    $items | Group-Object Kind, Major, Architecture | ForEach-Object {
        $_.Group | Sort-Object VersionObj -Descending | Select-Object -First 1
    }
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
    # https://aka.ms/dotnet/8.0/dotnet-runtime-win-x64.exe
    return ("https://aka.ms/dotnet/{0}.0/{1}-{2}.exe" -f $Major, $AkaSlug, $Architecture)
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
        $exe = @($files) | Where-Object {
                $_.url -and
                ($_.name -like '*.exe') -and
                (($Kind -eq 'Hosting' -and $_.name -like 'dotnet-hosting*') -or
                 ($Kind -ne 'Hosting' -and $_.rid -eq $Architecture))
            } | Select-Object -First 1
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
        }) | Select-Object -First 1
}

function Invoke-DotNetCoreUpdate {
    Write-DnLog 'Policy: same-major security patches only for .NET 6+ (Runtime / Desktop / ASP.NET Core / IIS hosting bundle / SDK). Never jumps majors.'

    $installed = @(Get-InstalledDotNetComponents)
    if ($installed.Count -eq 0) {
        Write-DnVerdict -Status 'SKIPPED - NO .NET 6+ DETECTED' -Detail 'No Microsoft.NETCore / Desktop / AspNetCore / SDK majors >= 6 found under Program Files\dotnet.'
        return 0
    }

    if ($Architecture -and $Architecture.Count -gt 0) {
        $wantArch = @($Architecture | ForEach-Object { $_.ToLowerInvariant() })
        $installed = @($installed | Where-Object { $_.Architecture -eq 'win' -or $wantArch -contains $_.Architecture })
    }

    Write-DnLog ("Detected {0} component(s):" -f $installed.Count)
    foreach ($c in ($installed | Sort-Object Major, Kind, Architecture)) {
        Write-DnLog ("  {0,-12} major={1} arch={2} installed={3}" -f $c.Kind, $c.Major, $c.Architecture, $c.Version)
    }

    $metaCache = @{}
    $plan = New-Object System.Collections.Generic.List[object]
    $unknown = 0

    foreach ($c in $installed) {
        if (-not $metaCache.ContainsKey($c.Major)) {
            try {
                $metaCache[$c.Major] = Get-DotNetReleaseMetadata -Major $c.Major
            }
            catch {
                Write-DnLog ("Failed metadata for {0}.0: {1}" -f $c.Major, $_.Exception.Message) 'ERROR'
                $metaCache[$c.Major] = $null
                $unknown++
                continue
            }
        }
        $meta = $metaCache[$c.Major]
        if (-not $meta) { continue }

        $targetText = if ($c.Kind -eq 'SDK') { [string]$meta.'latest-sdk' } else { [string]$meta.'latest-runtime' }
        $target = ConvertTo-DnVersion $targetText
        $local = $c.VersionObj
        $needs = $false
        if ($Force) { $needs = $true }
        elseif ($local -and $target -and ($local -lt $target)) { $needs = $true }
        elseif (-not $target) { $unknown++; continue }

        $url = Resolve-DotNetInstallerUrl -Meta $meta -Kind $c.Kind -TargetVersion $targetText `
            -Architecture $c.Architecture -Major $c.Major -AkaSlug $c.AkaSlug
        $plan.Add([pscustomobject]@{
                Kind         = $c.Kind
                Major        = $c.Major
                Architecture = $c.Architecture
                Installed    = $c.Version
                Target       = $targetText
                NeedsUpdate  = $needs
                AkaSlug      = $c.AkaSlug
                Url          = $url
            }) | Out-Null
    }

    Write-Host ''
    Write-DnLog '===== ASSESSMENT (.NET 6+) ====='
    foreach ($p in $plan) {
        $state = if ($p.NeedsUpdate) { 'UPDATE_AVAILABLE' } else { 'UP_TO_DATE' }
        Write-DnLog ("{0,-12} {1}.x {2,-8} local={3,-12} latest={4,-12} {5}" -f `
                $p.Kind, $p.Major, $p.Architecture, $p.Installed, $p.Target, $state)
    }

    # The hosting bundle also installs the x64/x86 runtimes, so it goes first.
    $toUpdate = @($plan | Where-Object { $_.NeedsUpdate } | Sort-Object @{ Expression = { $_.Kind -ne 'Hosting' } })
    if ($toUpdate.Count -eq 0 -and $unknown -eq 0) {
        Write-DnVerdict -Status 'UP TO DATE - NO UPDATES NEEDED' `
            -Detail 'All installed .NET 6+ components are on/above the latest patch for their major.'
        return 0
    }

    if ($CheckOnly) {
        if ($toUpdate.Count -gt 0) {
            Write-DnVerdict -Status 'UPDATE AVAILABLE - UPDATES NEEDED' `
                -Detail ("{0} component(s) behind latest same-major security release." -f $toUpdate.Count)
            return 2
        }
        Write-DnVerdict -Status 'UNKNOWN - COULD NOT VERIFY' -Detail 'One or more majors failed release-metadata lookup.'
        return 1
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

    # Re-scan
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

    if ($stillBehind -gt 0) {
        if ($failures -gt 0) {
            Write-DnVerdict -Status 'ERROR - ONE OR MORE INSTALLS FAILED' `
                -Detail ("updated={0} failures={1} stillBehind={2}" -f $updated, $failures, $stillBehind)
            return 1
        }
        Write-DnVerdict -Status 'UPDATE AVAILABLE - STILL BEHIND AFTER ATTEMPT' `
            -Detail ("updated={0} stillBehind={1}. Reboot or re-run -CheckOnly." -f $updated, $stillBehind)
        return 2
    }

    # Host is current: do not ERROR on download attempts that Desktop (or another package) already covered.
    if ($failures -gt 0) {
        Write-DnLog ("Note: {0} install attempt(s) failed, but all targets are current after re-scan." -f $failures) 'WARN'
    }
    Write-DnVerdict -Status 'UPDATED - ON LATEST SAME-MAJOR PATCHES' `
        -Detail ("Successfully patched {0} component(s)." -f $updated)
    return 0
}

function Get-DotNetFrameworkState {
    $release = 0
    try { $release = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
    $net35 = $false
    try { $net35 = ([int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop).Install -eq 1) } catch { }
    $fw = if ($release -ge 533320) { '481' } elseif ($release -ge 528040) { '48' } elseif ($release -ge 461808) { '472' } elseif ($release -gt 0) { 'older' } else { $null }
    $label = switch ($fw) { '481' { '4.8.1' } '48' { '4.8' } '472' { '4.7.2' } 'older' { '4.6.2-4.7.1' } default { 'none' } }
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $nativeArch = $null
    try { $nativeArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    $arch = switch -Regex ($nativeArch) { '^ARM64$' { 'arm64' } '^x86$' { 'x86' } default { 'x64' } }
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

function Get-FrameworkRequiredFixes {
    param([Parameter(Mandatory)]$State)
    $key = if ($State.Build -ge 28000) { 28000 } else { $State.Build }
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

function Get-InstalledUpdateRecord {
    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($h in @(Get-HotFix -ErrorAction Stop)) {
            [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', ''))
        }
    }
    catch { }
    $latestMonth = ''
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                $title = [string]$h.Title
                foreach ($m in [regex]::Matches($title, 'KB(\d{6,8})')) { [void]$kbs.Add($m.Groups[1].Value) }
                if ($title -match '\.NET Framework' -and $title -match '^(\d{4}-\d{2}) ') {
                    if ($Matches[1] -gt $latestMonth) { $latestMonth = $Matches[1] }
                }
            }
        }
    }
    catch { }
    # Caller-staged KBs (e.g. Repair Step 2 KB5143581 pending reboot) satisfy Also= rows.
    foreach ($extra in @($InstalledWindowsKbs)) {
        $n = ([string]$extra -replace '(?i)^KB', '').Trim()
        if ($n) { [void]$kbs.Add($n) }
    }
    [pscustomobject]@{ Kbs = $kbs; LatestFrameworkMonth = $latestMonth }
}

function Test-FrameworkFixInstalled {
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Record)
    if ($Record.Kbs.Contains([string]$Row.Kb)) { return $true }
    foreach ($kb in @($Row.Also)) { if ($kb -and $Record.Kbs.Contains([string]$kb)) { return $true } }
    if ($Row.Cu -and $Record.LatestFrameworkMonth -and ($Record.LatestFrameworkMonth -ge $FrameworkFixMonth)) { return $true }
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
        for ($i = 0; $i -lt $result.Updates.Count; $i++) {
            $u = $result.Updates.Item($i)
            $title = [string]$u.Title
            $ids = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
            $isMissingFix = @($ids | Where-Object { $MissingKbs -contains $_ }).Count -gt 0
            $isFramework = ($title -match '\.NET Framework') -and ($title -notmatch '(?i)\bPreview\b')
            if ($isMissingFix -or $isFramework) { $picked.Add($u) | Out-Null }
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
    if ($wu -and $wu.StartType -eq 'Disabled') {
        Write-DnLog 'wusa needs the Windows Update service (wuauserv), and it is disabled.' 'ERROR'
        return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true }
    }
    foreach ($url in $urls) {
        $file = Join-Path $WorkingDirectory (($url -split '/')[-1])
        try {
            Write-DnLog ("Catalog: downloading {0}" -f $url)
            $wc = New-Object Net.WebClient
            $wc.Headers.Add('User-Agent', "DotNetUpdate/$ScriptVersion")
            $wc.DownloadFile($url, $file)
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
        Write-DnLog ("No {0} security update is published for Windows build {1} with .NET Framework {2}. Upgrade Windows to a supported version." -f $FrameworkFixCve, $state.Build, $state.FwLabel) 'WARN'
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
                return 3
            }
            try { $global:DotNetUpdateNeedsReview = $true } catch { }
            $below = ($fileCheck.BelowFloor | ForEach-Object { "{0}={1} (min {2})" -f $_.Path, $_.FileVersion, $_.Minimum }) -join '; '
            Write-DnVerdict -Status 'NEEDS_REVIEW' `
                -Detail ("{0}: KB/WU says installed but System.Web.dll is below floor. {1}. ResultCode=2 (Repair: check DotNetUpdateNeedsReview)." -f $FrameworkFixCve, $below)
            return 2
        }
        if ($missing.Count -gt 0 -or $offered.Count -gt 0) {
            Write-DnVerdict -Status '.NET FRAMEWORK - UPDATE AVAILABLE' `
                -Detail ("{0} missing: {1}. Windows Update offers {2} .NET Framework update(s)." -f $FrameworkFixCve, $(if ($missing.Count) { ($missing | ForEach-Object { "KB$($_.Kb)" }) -join ', ' } else { 'none' }), $offered.Count)
            return 2
        }
        if ($required.Count -eq 0) {
            if ($fileChecked -and $filePatched) {
                Write-DnVerdict -Status '.NET FRAMEWORK - UP TO DATE' `
                    -Detail ("No published KB row for build {0}, but System.Web.dll meets the {1} file-version floor." -f $state.Build, $FrameworkFixCve)
                return 0
            }
            Write-DnVerdict -Status '.NET FRAMEWORK - NO PATCH FOR THIS WINDOWS VERSION' `
                -Detail ("Build {0} has no {1} update. Upgrade Windows." -f $state.Build, $FrameworkFixCve)
            return 2
        }
        if ($PendingWindowsReboot) {
            Write-DnVerdict -Status '.NET FRAMEWORK - UP TO DATE (REBOOT PENDING)' -Detail ("{0} security update is installed (KB/WU and/or caller-staged Also KB); reboot required." -f $FrameworkFixCve)
            return 3
        }
        Write-DnVerdict -Status '.NET FRAMEWORK - UP TO DATE' -Detail ("{0} security update is installed (KB/WU and/or System.Web.dll file versions)." -f $FrameworkFixCve)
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
        Write-DnLog ("KB{0} is still missing. Trying the Microsoft Update Catalog." -f $r.Kb)
        try {
            $res = Install-FrameworkCatalogFix -Kb $r.Kb -Arch $state.Arch
            if ($res.Installed) { $installedNow[$r.Kb] = $true }
            if ($res.RebootRequired) { $reboot = $true }
            if ($res.Failed) { $failures++ }
            elseif ($res.CatalogMissing) {
                Write-DnLog ("Catalog package for KB{0} unavailable; continuing without treating it as a hard install failure." -f $r.Kb) 'WARN'
            }
        }
        catch {
            Write-DnLog ("Catalog install of KB{0} failed: {1}" -f $r.Kb, $_.Exception.Message) 'ERROR'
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
            return 3
        }
        try { $global:DotNetUpdateNeedsReview = $true } catch { }
        $below = ($fileCheck.BelowFloor | ForEach-Object { "{0}={1} (min {2})" -f $_.Path, $_.FileVersion, $_.Minimum }) -join '; '
        Write-DnVerdict -Status 'NEEDS_REVIEW' `
            -Detail ("{0}: KB/WU reports installed but System.Web.dll remains below floor. {1}.{2} ResultCode=2; DotNetUpdateNeedsReview=true." -f $FrameworkFixCve, $below, $rebootText)
        return 2
    }
    if ($stillMissing.Count -gt 0) {
        $list = ($stillMissing | ForEach-Object { "KB$($_.Kb)" }) -join ', '
        if ($failures -gt 0) {
            Write-DnVerdict -Status '.NET FRAMEWORK - ERROR, PATCH NOT INSTALLED' -Detail ("{0} still missing: {1}.{2}" -f $FrameworkFixCve, $list, $rebootText)
            return 1
        }
        Write-DnVerdict -Status '.NET FRAMEWORK - STILL MISSING AFTER ATTEMPT' -Detail ("{0} still missing: {1}. Reboot or re-run -CheckOnly.{2}" -f $FrameworkFixCve, $list, $rebootText)
        return 2
    }
    if ($required.Count -eq 0) {
        if ($fileChecked -and $filePatched) {
            Write-DnVerdict -Status '.NET FRAMEWORK - PATCHED' `
                -Detail ("No published KB row for build {0}, but System.Web.dll meets the {1} file-version floor.{2}" -f $state.Build, $FrameworkFixCve, $rebootText)
            if ($reboot) { return 3 }
            return 0
        }
        Write-DnVerdict -Status '.NET FRAMEWORK - NO PATCH FOR THIS WINDOWS VERSION' `
            -Detail ("Build {0} has no {1} update. Upgrade Windows.{2}" -f $state.Build, $FrameworkFixCve, $rebootText)
        return 2
    }
    if ($failures -gt 0) {
        Write-DnLog ("Note: {0} install step(s) failed, but the {1} update is installed." -f $failures, $FrameworkFixCve) 'WARN'
    }
    Write-DnVerdict -Status '.NET FRAMEWORK - PATCHED' -Detail ("{0} security update is installed (KB/WU and/or System.Web.dll file versions).{1}" -f $FrameworkFixCve, $rebootText)
    if ($reboot) { return 3 }
    return 0
}

if ($MyInvocation.InvocationName -eq '.') { return }

# --- main ---
Write-DnLog ("DotNetUpdate {0}" -f $ScriptVersion)
Write-DnLog ("User: {0} | CheckOnly={1} Force={2} FrameworkOnly={3}" -f `
        [Security.Principal.WindowsIdentity]::GetCurrent().Name, $CheckOnly, $Force, $FrameworkOnly)

$coreCode = 0
if (-not $FrameworkOnly) {
    $coreCode = 1
    try { $coreCode = [int](@(Invoke-DotNetCoreUpdate)[-1]) }
    catch { Write-DnLog (".NET 6+ check failed: {0}" -f $_.Exception.Message) 'ERROR' }
}

$frameworkCode = 1
try { $frameworkCode = [int](@(Invoke-DotNetFrameworkUpdate)[-1]) }
catch { Write-DnLog (".NET Framework check failed: {0}" -f $_.Exception.Message) 'ERROR' }

$finalCode = if ($coreCode -eq 1 -or $frameworkCode -eq 1) { 1 }
    elseif ($coreCode -eq 2 -or $frameworkCode -eq 2) { 2 }
    elseif ($coreCode -eq 3 -or $frameworkCode -eq 3) { 3 }
    else { 0 }
Write-DnLog (".NET 6+ result={0} | .NET Framework result={1} | ResultCode={2}" -f $coreCode, $frameworkCode, $finalCode)
Complete-Dn -Code $finalCode
return
