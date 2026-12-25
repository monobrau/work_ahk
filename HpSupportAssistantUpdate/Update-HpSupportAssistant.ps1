#Requires -Version 5.1
<#
.SYNOPSIS
    Updates (Win11) or uninstalls (Win10) HP Support Assistant for ScreenConnect / vuln-scan remediation.

.DESCRIPTION
    Designed for ConnectWise ScreenConnect Backstage (SYSTEM) and the Commands tab (#!ps).

    Recent HP advisories (e.g. CVE-2025-10578, CVE-2025-43019, CVE-2025-43026) are fixed only in
    HPSA builds around 9.44-9.47. The SoftPaq that carries those fixes often will not install on
    Windows 10. Win10 SoftPaqs remain below the fixed versions, so Windows 10 defaults to uninstall.

    Default action (no switches):
      - Windows 11: -Update (patched SoftPaq via winget-pkgs)
      - Windows 10: -Uninstall (v-scan remediation)
    Use -CheckOnly to inspect without changing the system. -Uninstall is always available on Win11.

.PARAMETER CheckOnly
    Detect / vuln-status only; do not update or uninstall.

.PARAMETER Uninstall
    Silently remove HP Support Assistant and HP Support Solutions Framework (v-scan remediation).

.PARAMETER Update
    Download and silently install when installed version is older than the OS-appropriate target.
    Refused on Windows 10 (use default uninstall or -Uninstall).

.PARAMETER Force
    With update: reinstall even if current. With uninstall: continue cleanup even if not detected.

.PARAMETER SoftPaqUrl
    Optional override SoftPaq URL (skips catalog/winget lookup). Still uses -LatestVersion if provided.

.PARAMETER LatestVersion
    Optional override for the "latest" version string used in comparisons (e.g. 9.47.41.0).

.PARAMETER WorkingDirectory
    Folder for download/extract. Default: %ProgramData%\HpSupportAssistantUpdate

.PARAMETER NoExit
    Do not call exit (keeps ScreenConnect Backstage PowerShell open). Implied automatically
    when the script is invoked via ScriptBlock in an interactive host.

.PARAMETER Exit
    Always call exit with the result code (use for ScreenConnect Commands / automation).
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Uninstall,
    [switch]$Update,
    [switch]$Force,
    [string]$SoftPaqUrl,
    [string]$LatestVersion,
    [string]$WorkingDirectory = (Join-Path $env:ProgramData 'HpSupportAssistantUpdate'),
    [switch]$NoExit,
    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'HpSupportAssistantUpdate'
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

$ScriptVersion = '1.2.2'
# winget moved this package from HPInc.HPSupportAssistant to HP.SupportAssistant.
$WingetPackageIds = @('HP.SupportAssistant', 'HPInc.HPSupportAssistant')
$WingetManifestApis = @(
    'https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests/h/HP/SupportAssistant'
    'https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests/h/HPInc/HPSupportAssistant'
)
# Used only when GitHub winget-pkgs cannot be read. Must stay at or above $PatchedMinimumVersion.
$Win11PatchedSoftPaq = [pscustomobject]@{
    Version      = '9.55.10.0'
    InstallerUrl = 'https://ftp.hp.com/pub/softpaq/sp174001-174500/sp174448.exe'
    SoftPaq      = 'sp174448'
    Note         = 'Pinned HPSA 9.55.10.0 when winget-pkgs cannot be read'
}
# Do NOT match "HP Support Solutions Framework" - that is a companion with a different version scheme (12.x vs HPSA 9.x).
$HpsaDisplayNamePattern = '^HP Support Assistant(\s|$)'
$FrameworkDisplayNamePattern = '^HP Support Solutions Framework(\s|$)'
# Builds below 9.55.10.0 are vulnerable (HPSBGN04141). The 2025 floor was 9.47.41.0.
$PatchedMinimumVersion = [version]'9.55.10.0'

# Kept for SoftPaqUrl / legacy override paths only. Windows 10 default action is uninstall, not these SoftPaqs.
$Win10SoftPaqCandidates = @(
    [pscustomobject]@{
        Version      = '9.39.17.0'
        InstallerUrl = 'https://ftp.hp.com/pub/softpaq/sp155001-155500/sp155262.exe'
        SoftPaq      = 'sp155262'
        Note         = 'HPSA 9.39 - CVA lists Windows 10 + 11'
    }
    [pscustomobject]@{
        Version      = '8.8.34.31'
        InstallerUrl = 'https://ftp.hp.com/pub/softpaq/sp114001-114500/sp114036.exe'
        SoftPaq      = 'sp114036'
        Note         = 'Legacy HPSA 8.8 - common Win10 fallback'
    }
)

$explicitCheckOnly = $CheckOnly.IsPresent
$explicitUninstall = $Uninstall.IsPresent
$explicitUpdate = $Update.IsPresent
$actionFlags = @($explicitCheckOnly, $explicitUninstall, $explicitUpdate) | Where-Object { $_ }
if (@($actionFlags).Count -gt 1) {
    throw 'Specify only one of -CheckOnly, -Uninstall, or -Update.'
}

# TLS 1.2 for Windows PowerShell 5.1 / older .NET; harmless on pwsh (.NET Core).
try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor
        [Net.SecurityProtocolType]::Tls12
    )
}
catch {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
}

function Write-HpsaLog {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    # Write-Host (not Write-Output): logs must not pollute function return values
    # (e.g. $uCode = Invoke-HpsaUninstall would become Object[] and break Complete-Hpsa -Code).
    Write-ScHost ("[{0}] {1}" -f $Level, $Message)
}

function Test-IsWindowsHost {
    if ($null -ne (Get-Variable -Name IsWindows -Scope Global -ErrorAction SilentlyContinue)) {
        return [bool]$IsWindows
    }
    return ($env:OS -like 'Windows*')
}

function Get-HpsaOsInfo {
    $nt = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $build = 0
    if ($nt -and $nt.CurrentBuildNumber) { [void][int]::TryParse([string]$nt.CurrentBuildNumber, [ref]$build) }
    $display = if ($nt -and $nt.DisplayVersion) { [string]$nt.DisplayVersion } else { '' }
    $product = if ($nt -and $nt.ProductName) { [string]$nt.ProductName } else { 'Windows' }
    $isWin11 = ($build -ge 22000)
    return [pscustomobject]@{
        ProductName  = $product
        DisplayVersion = $display
        Build        = $build
        IsWindows11  = $isWin11
        Channel      = if ($isWin11) { 'Windows11' } else { 'Windows10' }
        Summary      = ("{0} {1} (build {2})" -f $product, $display, $build).Trim()
    }
}

function Test-IsElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function ConvertTo-HpsaVersion {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = ($Text -replace '[^\d\.]', '').Trim('.')
    if ([string]::IsNullOrWhiteSpace($clean)) { return $null }
    # Force array: a single Split result is a [string] in Windows PowerShell (Count = length).
    $parts = @($clean.Split('.') | Where-Object { $_ -ne '' })
    while ($parts.Count -lt 2) { $parts += '0' }
    if ($parts.Count -gt 4) { $parts = $parts[0..3] }
    try { return [version](($parts -join '.')) } catch { return $null }
}

function ConvertTo-HpsaText {
    # Normalize Invoke-WebRequest Content for Windows PowerShell 5.1 and pwsh 7+.
    param($Content)
    if ($null -eq $Content) { return '' }
    if ($Content -is [byte[]]) {
        return [System.Text.Encoding]::UTF8.GetString($Content)
    }
    $text = [string]$Content
    if ($text.Length -gt 0 -and [int][char]$text[0] -eq 0xFEFF) {
        $text = $text.Substring(1)
    }
    return $text
}

function Invoke-HpsaWebRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [hashtable]$Headers,
        [string]$OutFile,
        [int]$TimeoutSec = 60
    )
    $params = @{
        Uri             = $Uri
        UseBasicParsing = $true
        TimeoutSec      = $TimeoutSec
    }
    if ($Headers) { $params['Headers'] = $Headers }
    if ($OutFile) { $params['OutFile'] = $OutFile }
    return Invoke-WebRequest @params
}

function Get-UninstallEntries {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($path in $paths) {
        Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
    }
}

function Get-HpSupportFrameworkCompanion {
    $hit = Get-UninstallEntries | Where-Object {
        $_.DisplayName -and ($_.DisplayName -match $FrameworkDisplayNamePattern)
    } | Select-Object -First 1

    if (-not $hit) { return $null }
    return [pscustomobject]@{
        DisplayName    = [string]$hit.DisplayName
        DisplayVersion = [string]$hit.DisplayVersion
        Version        = ConvertTo-HpsaVersion -Text ([string]$hit.DisplayVersion)
    }
}

function Get-HpsaVersionFromFiles {
    $candidates = @(
        "${env:ProgramFiles(x86)}\HP\HP Support Framework\HPSF.exe"
        "${env:ProgramFiles(x86)}\Hewlett-Packard\HP Support Framework\HPSF.exe"
        "${env:ProgramFiles(x86)}\HP\HP Support Framework\HPSupportAssistant.exe"
        "${env:ProgramFiles(x86)}\Hewlett-Packard\HP Support Framework\HPSupportAssistant.exe"
        "${env:ProgramFiles}\HP\HP Support Framework\HPSF.exe"
        "${env:ProgramFiles}\Hewlett-Packard\HP Support Framework\HPSF.exe"
    )

    foreach ($path in $candidates) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        try {
            $fv = [version](Get-Item -LiteralPath $path).VersionInfo.FileVersion
            # SoftPaq / winget HPSA versions are 9.x (sometimes 8.x). Framework binaries often report 12.x - skip those.
            if ($fv.Major -ge 8 -and $fv.Major -le 11) {
                return [pscustomobject]@{
                    DisplayName     = 'HP Support Assistant (file)'
                    DisplayVersion  = $fv.ToString()
                    Publisher       = 'HP'
                    UninstallString = ''
                    InstallLocation = [string](Split-Path -Parent $path)
                    Version         = $fv
                    Source          = "file:$path"
                }
            }
        }
        catch { }
    }
    return $null
}

function Get-HpsaVersionFromAppx {
    try {
        $pkg = Get-AppxPackage -Name '*HPSupportAssistant*' -ErrorAction SilentlyContinue |
            Sort-Object Version -Descending |
            Select-Object -First 1
        if (-not $pkg) {
            $pkg = Get-AppxPackage -AllUsers -Name '*HPSupportAssistant*' -ErrorAction SilentlyContinue |
                Sort-Object Version -Descending |
                Select-Object -First 1
        }
        if (-not $pkg) { return $null }

        $ver = ConvertTo-HpsaVersion -Text ([string]$pkg.Version)
        if (-not $ver) { return $null }
        return [pscustomobject]@{
            DisplayName     = [string]$pkg.Name
            DisplayVersion  = [string]$pkg.Version
            Publisher       = [string]$pkg.Publisher
            UninstallString = ''
            InstallLocation = [string]$pkg.InstallLocation
            Version         = $ver
            Source          = 'appx'
        }
    }
    catch { return $null }
}

function Get-InstalledHpSupportAssistant {
    # ARP: product name only (never Solutions Framework - different version lineage).
    $arpHits = @(
        Get-UninstallEntries | Where-Object {
            $_.DisplayName -and ($_.DisplayName -match $HpsaDisplayNamePattern)
        }
    )

    $bestArp = $arpHits |
        ForEach-Object {
            [pscustomobject]@{
                DisplayName     = [string]$_.DisplayName
                DisplayVersion  = [string]$_.DisplayVersion
                Publisher       = [string]$_.Publisher
                UninstallString = [string]$_.UninstallString
                InstallLocation = [string]$_.InstallLocation
                Version         = ConvertTo-HpsaVersion -Text ([string]$_.DisplayVersion)
                Source          = 'arp'
            }
        } |
        Where-Object { $_.Version } |
        Sort-Object Version -Descending |
        Select-Object -First 1

    if ($bestArp) { return $bestArp }

    $fromFile = Get-HpsaVersionFromFiles
    if ($fromFile) { return $fromFile }

    $fromAppx = Get-HpsaVersionFromAppx
    if ($fromAppx) { return $fromAppx }

    return $null
}

function Invoke-GitHubJson {
    param([Parameter(Mandatory)][string]$Uri)
    $headers = @{
        'User-Agent' = "HpSupportAssistantUpdate/$ScriptVersion"
        'Accept'     = 'application/vnd.github+json'
    }
    $resp = Invoke-HpsaWebRequest -Uri $Uri -Headers $headers -TimeoutSec 60
    $json = ConvertTo-HpsaText -Content $resp.Content
    return ($json | ConvertFrom-Json)
}

function Get-LatestHpSupportAssistantFromWingetCli {
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if (-not $winget) { return $null }

    foreach ($packageId in $WingetPackageIds) {
        $out = & winget.exe show --id $packageId --exact --accept-source-agreements 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($out)) { continue }

        $ver = $null
        $url = $null
        foreach ($line in ($out -split "`r?`n")) {
            if ($line -match '^\s*Version:\s*(.+)\s*$') { $ver = $Matches[1].Trim() }
            if ($line -match '^\s*Installer Url:\s*(.+)\s*$') { $url = $Matches[1].Trim() }
        }
        if (-not $ver -or -not $url) { continue }

        return [pscustomobject]@{
            Version      = $ver
            VersionObj   = ConvertTo-HpsaVersion -Text $ver
            InstallerUrl = $url
            Sha256       = $null
            Source       = 'winget-cli'
            PackageId    = $packageId
        }
    }
    return $null
}

function Get-HpsaPackageFromWingetManifestApi {
    param([Parameter(Mandatory)][string]$Uri)
    $dirs = @(Invoke-GitHubJson -Uri $Uri)
    $versionNames = @(
        $dirs |
            Where-Object { $_.type -eq 'dir' -and $_.name -match '^\d' } |
            ForEach-Object { [string]$_.name }
    )
    if ($versionNames.Count -eq 0) {
        throw "No version folders at $Uri."
    }

    $sorted = @($versionNames | Sort-Object { ConvertTo-HpsaVersion -Text $_ } -Descending)
    $latestName = [string]$sorted[0]
    $files = @(Invoke-GitHubJson -Uri "$Uri/$latestName")
    $installer = $files | Where-Object { $_.name -like '*.installer.yaml' } | Select-Object -First 1
    if (-not $installer) {
        throw "No installer.yaml found for winget package version $latestName."
    }

    $yamlUrl = [string]$installer.download_url
    if (-not $yamlUrl) {
        throw "No download URL for installer.yaml $latestName."
    }
    $yamlResp = Invoke-HpsaWebRequest -Uri $yamlUrl -TimeoutSec 60
    $yaml = ConvertTo-HpsaText -Content $yamlResp.Content
    $urlMatch = [regex]::Match($yaml, 'InstallerUrl:\s*(\S+)')
    $hashMatch = [regex]::Match($yaml, 'InstallerSha256:\s*([A-Fa-f0-9]{64})')
    $idMatch = [regex]::Match($yaml, 'PackageIdentifier:\s*(\S+)')
    if (-not $urlMatch.Success) {
        throw "InstallerUrl missing from manifest $latestName."
    }

    return [pscustomobject]@{
        Version      = $latestName
        VersionObj   = ConvertTo-HpsaVersion -Text $latestName
        InstallerUrl = $urlMatch.Groups[1].Value.Trim()
        Sha256       = if ($hashMatch.Success) { $hashMatch.Groups[1].Value.ToUpperInvariant() } else { $null }
        Source       = 'winget-pkgs'
        PackageId    = if ($idMatch.Success) { $idMatch.Groups[1].Value.Trim() } else { $WingetPackageIds[0] }
    }
}

function Get-LatestHpSupportAssistantFromWingetPkgs {
    $failures = New-Object System.Collections.Generic.List[string]
    foreach ($api in $WingetManifestApis) {
        try {
            return (Get-HpsaPackageFromWingetManifestApi -Uri $api)
        }
        catch {
            [void]$failures.Add("$($_.Exception.Message)")
        }
    }
    throw ($failures -join ' | ')
}

function Get-PinnedWin11HpSupportAssistant {
    return [pscustomobject]@{
        Version      = [string]$Win11PatchedSoftPaq.Version
        VersionObj   = ConvertTo-HpsaVersion -Text ([string]$Win11PatchedSoftPaq.Version)
        InstallerUrl = [string]$Win11PatchedSoftPaq.InstallerUrl
        Sha256       = $null
        Source       = ("pinned:{0}" -f $Win11PatchedSoftPaq.SoftPaq)
        PackageId    = $WingetPackageIds[0]
        SoftPaq      = [string]$Win11PatchedSoftPaq.SoftPaq
        Note         = [string]$Win11PatchedSoftPaq.Note
    }
}

function Get-LatestHpSupportAssistantFromWin10Catalog {
    param([int]$Index = 0)
    if ($Index -lt 0 -or $Index -ge $Win10SoftPaqCandidates.Count) {
        throw "Win10 SoftPaq catalog index $Index out of range."
    }
    $c = $Win10SoftPaqCandidates[$Index]
    return [pscustomobject]@{
        Version      = [string]$c.Version
        VersionObj   = ConvertTo-HpsaVersion -Text ([string]$c.Version)
        InstallerUrl = [string]$c.InstallerUrl
        Sha256       = $null
        Source       = ("win10-catalog:{0}" -f $c.SoftPaq)
        PackageId    = $WingetPackageIds[0]
        SoftPaq      = [string]$c.SoftPaq
        Note         = [string]$c.Note
        CatalogIndex = $Index
    }
}

function Get-LatestHpSupportAssistantPackage {
    param(
        [Parameter(Mandatory)]
        $OsInfo,
        [int]$Win10CatalogIndex = 0
    )

    if (-not $OsInfo.IsWindows11) {
        Write-HpsaLog 'Windows 10 detected - using Win10 SoftPaq catalog (winget latest SoftPaq often rejects Win10).'
        $pkg = Get-LatestHpSupportAssistantFromWin10Catalog -Index $Win10CatalogIndex
        if ($pkg.Note) { Write-HpsaLog ("SoftPaq note: {0}" -f $pkg.Note) }
        return $pkg
    }

    # Windows 11: prefer GitHub winget-pkgs (winget CLI is often missing/flaky as SYSTEM).
    $errors = New-Object System.Collections.Generic.List[string]

    try {
        return (Get-LatestHpSupportAssistantFromWingetPkgs)
    }
    catch { [void]$errors.Add("winget-pkgs: $($_.Exception.Message)") }

    try {
        $fromCli = Get-LatestHpSupportAssistantFromWingetCli
        if ($fromCli) { return $fromCli }
        [void]$errors.Add('winget-cli: no Version/Installer Url from winget show')
    }
    catch { [void]$errors.Add("winget-cli: $($_.Exception.Message)") }

    foreach ($err in $errors) { Write-HpsaLog $err 'WARN' }
    $pinned = Get-PinnedWin11HpSupportAssistant
    if (-not $pinned.VersionObj -or $pinned.VersionObj -lt $PatchedMinimumVersion) {
        throw ("Unable to resolve a patched HP Support Assistant package. " + ($errors -join ' | '))
    }
    Write-HpsaLog 'Win11 winget resolve failed. Using the pinned patched SoftPaq instead of the Windows 10 catalog.' 'WARN'
    if ($pinned.Note) { Write-HpsaLog ("SoftPaq note: {0}" -f $pinned.Note) }
    return $pinned
}

function Get-FileSha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Test-HpsaVersionVulnerable {
    param($Installed)
    if (-not $Installed -or -not $Installed.Version) {
        return [pscustomobject]@{ IsVulnerable = $false; Reason = 'not installed' }
    }
    if ($Installed.Version -lt $PatchedMinimumVersion) {
        return [pscustomobject]@{
            IsVulnerable = $true
            Reason       = ("{0} < patched minimum {1} (HPSBGN04141)" -f `
                    $Installed.Version, $PatchedMinimumVersion)
        }
    }
    return [pscustomobject]@{ IsVulnerable = $false; Reason = ("{0} >= {1}" -f $Installed.Version, $PatchedMinimumVersion) }
}

function Stop-HpsaServices {
    $names = @(
        'HPAppHelperCap', 'HPDiagsCap', 'HPNetworkCap', 'HPSysInfoCap',
        'HpTouchpointAnalyticsService', 'HPSupportSolutionsFrameworkService'
    )
    foreach ($n in $names) {
        try {
            $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -ne 'Stopped') {
                Write-HpsaLog ("Stopping service {0}" -f $n)
                Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
            }
        }
        catch { }
    }
}

function Get-HpsaVendorUninstaller {
    $candidates = @(
        "${env:ProgramFiles(x86)}\HP\HP Support Framework\UninstallHPSA.exe"
        "${env:ProgramFiles(x86)}\Hewlett-Packard\HP Support Framework\UninstallHPSA.exe"
        "${env:ProgramFiles}\HP\HP Support Framework\UninstallHPSA.exe"
        "${env:ProgramFiles}\Hewlett-Packard\HP Support Framework\UninstallHPSA.exe"
    )
    foreach ($p in $candidates) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return $null
}

function Uninstall-ArpProductByPattern {
    param([Parameter(Mandatory)][string]$Pattern)
    $hits = @(
        Get-UninstallEntries | Where-Object {
            $_.DisplayName -and ($_.DisplayName -match $Pattern)
        }
    )
    $code = 0
    foreach ($hit in $hits) {
        $name = [string]$hit.DisplayName
        $uninstall = [string]$hit.UninstallString
        $quietUninstall = $null
        try { $quietUninstall = [string]$hit.QuietUninstallString } catch { }
        Write-HpsaLog ("ARP uninstall: {0}" -f $name)

        if ($quietUninstall) {
            Write-HpsaLog ("Running QuietUninstallString for {0}" -f $name)
            $exit = Start-HpsaHiddenProcess -FilePath 'cmd.exe' -Arguments ('/c ' + $quietUninstall) -TimeoutSec 1800
            Write-HpsaLog ("QuietUninstall exit: {0}" -f $exit)
            if ($exit -ne 0 -and $exit -ne 3010) { $code = $exit }
            continue
        }

        if ($uninstall -match 'MsiExec\.exe.*?(\{[0-9A-Fa-f-]{36}\})') {
            $guid = $Matches[1]
            Write-HpsaLog ("msiexec /x {0} /qn /norestart" -f $guid)
            $exit = Start-HpsaHiddenProcess -FilePath 'msiexec.exe' -Arguments ("/x {0} /qn /norestart" -f $guid) -TimeoutSec 1800
            Write-HpsaLog ("msiexec exit: {0}" -f $exit)
            if ($exit -ne 0 -and $exit -ne 3010) { $code = $exit }
            continue
        }

        if ($uninstall) {
            Write-HpsaLog ("Running UninstallString (forced quiet) for {0}" -f $name)
            # Append quiet switches when the ARP string is a bare EXE path.
            $cmd = $uninstall
            if ($cmd -notmatch '/[Ss]\b|/qn|/quiet') {
                $cmd = $cmd.Trim() + ' /S /v"/qn /norestart REBOOT=ReallySuppress"'
            }
            $exit = Start-HpsaHiddenProcess -FilePath 'cmd.exe' -Arguments ('/c ' + $cmd) -TimeoutSec 1800
            Write-HpsaLog ("UninstallString exit: {0}" -f $exit)
            if ($exit -ne 0 -and $exit -ne 3010) { $code = $exit }
        }
    }
    return $code
}

function Remove-HpsaAppxPackages {
    try {
        $pkgs = @(Get-AppxPackage -AllUsers -Name '*HPSupportAssistant*' -ErrorAction SilentlyContinue)
        foreach ($pkg in $pkgs) {
            Write-HpsaLog ("Removing AppX {0} {1}" -f $pkg.Name, $pkg.Version)
            Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction SilentlyContinue
        }
    }
    catch {
        Write-HpsaLog ("AppX removal note: {0}" -f $_.Exception.Message) 'WARN'
    }
}

function Remove-HpsaResiduals {
    $paths = @(
        "${env:ProgramFiles(x86)}\HP\HP Support Framework"
        "${env:ProgramFiles(x86)}\Hewlett-Packard\HP Support Framework"
        "${env:ProgramFiles}\HP\HP Support Framework"
        "${env:ProgramData}\HP\HP Support Framework"
        'HKLM:\SOFTWARE\WOW6432Node\Hewlett-Packard\HPActiveSupport'
        'HKLM:\SOFTWARE\WOW6432Node\HP\HPActiveSupport'
        'HKLM:\SOFTWARE\Hewlett-Packard\HPActiveSupport'
        'HKLM:\SOFTWARE\HP\HPActiveSupport'
    )
    foreach ($p in $paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        Write-HpsaLog ("Removing residual {0}" -f $p)
        try {
            Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
        }
        catch {
            Write-HpsaLog ("Could not remove {0}: {1}" -f $p, $_.Exception.Message) 'WARN'
        }
    }
}

function Start-HpsaHiddenProcess {
    <#
      Launch with CreateNoWindow when possible. SoftPaq/InstallShield may still draw UI
      in the interactive Backstage session; this is best-effort silent.
    #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Arguments,
        [int]$TimeoutSec = 1800
    )

    Write-HpsaLog ("Exec (hidden): `"{0}`" {1}" -f $FilePath, $Arguments)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    $psi.RedirectStandardOutput = $false
    $psi.RedirectStandardError = $false
    $psi.WorkingDirectory = [string](Split-Path -Parent $FilePath)

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        try { $proc.Kill() } catch { }
        Write-HpsaLog ("Process timed out after {0}s: {1}" -f $TimeoutSec, $FilePath) 'ERROR'
        return 124
    }
    return [int]$proc.ExitCode
}

function Invoke-HpsaUninstall {
    Write-HpsaLog 'Starting silent uninstall (HPSA + Support Solutions Framework)...'
    Stop-HpsaServices

    $vendor = Get-HpsaVendorUninstaller
    $code = 0
    if ($vendor) {
        Write-HpsaLog ("Running vendor uninstaller: {0}" -f $vendor)
        # InstallShield: /S quiet wrapper, /v"..." passes msiexec-style props to nested MSI.
        $uninstArgs = '/S /v"/qn /norestart UninstallKeepPreferences=FALSE REBOOT=ReallySuppress"'
        $exit = Start-HpsaHiddenProcess -FilePath $vendor -Arguments $uninstArgs -TimeoutSec 1800
        Write-HpsaLog ("UninstallHPSA exit: {0}" -f $exit)
        if ($exit -ne 0 -and $exit -ne 3010) { $code = $exit }
    }
    else {
        Write-HpsaLog 'UninstallHPSA.exe not found; using ARP / msiexec fallbacks.' 'WARN'
    }

    $c1 = Uninstall-ArpProductByPattern -Pattern $HpsaDisplayNamePattern
    $c2 = Uninstall-ArpProductByPattern -Pattern $FrameworkDisplayNamePattern
    if ($c1 -ne 0) { $code = $c1 }
    if ($c2 -ne 0) { $code = $c2 }

    Remove-HpsaAppxPackages
    Remove-HpsaResiduals

    Start-Sleep -Seconds 2
    $stillHpsa = Get-InstalledHpSupportAssistant
    $stillFw = Get-HpSupportFrameworkCompanion
    if ($stillHpsa) {
        Write-HpsaLog ("HPSA still present after uninstall: {0} {1}" -f $stillHpsa.DisplayName, $stillHpsa.DisplayVersion) 'ERROR'
        return 1
    }
    if ($stillFw) {
        Write-HpsaLog ("Framework still present after uninstall: {0} {1}" -f $stillFw.DisplayName, $stillFw.DisplayVersion) 'WARN'
        # Treat leftover framework as incomplete remediation.
        return 1
    }

    Write-HpsaLog 'Uninstall complete - HPSA and Framework not detected.'
    if ($code -eq 3010) { return 3010 }
    return 0
}

function Invoke-SoftPaqSilentInstall {
    param(
        [Parameter(Mandatory)]
        [string]$SoftPaqPath,
        [Parameter(Mandatory)]
        [string]$ExtractDir
    )

    # SoftPaq.exe /s alone often shows a progress UI. Prefer silent extract + InstallHPSA /S /v"/qn".
    if (Test-Path -LiteralPath $ExtractDir) {
        Remove-Item -LiteralPath $ExtractDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null

    $extractArgs = '/s /e /f "' + $ExtractDir + '"'
    Write-HpsaLog 'Extracting SoftPaq silently (/s /e /f)...'
    $extractCode = Start-HpsaHiddenProcess -FilePath $SoftPaqPath -Arguments $extractArgs -TimeoutSec 1800
    Write-HpsaLog ("SoftPaq extract exit code: {0}" -f $extractCode)
    if ($extractCode -ne 0) {
        Write-HpsaLog 'Extract failed; trying SoftPaq /s as last resort (may show UI).' 'WARN'
        $fallback = Start-HpsaHiddenProcess -FilePath $SoftPaqPath -Arguments '/s' -TimeoutSec 1800
        Write-HpsaLog ("SoftPaq /s exit code: {0}" -f $fallback)
        return $fallback
    }

    $installer = Get-ChildItem -LiteralPath $ExtractDir -Recurse -Filter 'InstallHPSA.exe' -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $installer) {
        $installer = Get-ChildItem -LiteralPath $ExtractDir -Recurse -Filter 'setup.exe' -ErrorAction SilentlyContinue |
            Select-Object -First 1
    }
    if (-not $installer) {
        Write-HpsaLog 'InstallHPSA.exe not found after SoftPaq extract.' 'ERROR'
        return 2
    }

    $installArgs = '/S /v"/qn /norestart REBOOT=ReallySuppress"'
    Write-HpsaLog ("Running silent InstallHPSA: {0}" -f $installer.FullName)
    $installCode = Start-HpsaHiddenProcess -FilePath $installer.FullName -Arguments $installArgs -TimeoutSec 1800
    Write-HpsaLog ("InstallHPSA exit code: {0}" -f $installCode)
    return $installCode
}

function Test-HpsaShouldExitProcess {
    # exit kills the whole ScreenConnect Backstage console when invoked via ScriptBlock.
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    # File / -File invocation: exit so callers get a process code.
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    # ScriptBlock + interactive host (typical Backstage): keep the console open.
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Hpsa {
    param([Parameter(Mandatory)][int]$Code)
    Write-ScResult -Code $Code
    $global:LASTEXITCODE = $Code
    try { $global:HpsaResultCode = $Code } catch { }

    if (Test-HpsaShouldExitProcess) {
        exit $Code
    }

    Write-HpsaLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
    return
}

# --- main ---
$hostEdition = if ($PSVersionTable.PSEdition) { [string]$PSVersionTable.PSEdition } else { 'Desktop' }
Write-HpsaLog ("HpSupportAssistantUpdate {0}" -f $ScriptVersion)
Write-HpsaLog ("Host: PowerShell {0} ({1})" -f $PSVersionTable.PSVersion, $hostEdition)
if (-not (Test-IsWindowsHost)) {
    Write-HpsaLog 'Windows only.' 'ERROR'
    Complete-Hpsa -Code 1
    return
}

$osInfo = Get-HpsaOsInfo
Write-HpsaLog ("OS: {0} [{1}]" -f $osInfo.Summary, $osInfo.Channel)
if ($osInfo.IsWindows11 -and $osInfo.ProductName -match 'Windows 10') {
    Write-HpsaLog 'Registry ProductName still says Windows 10. Build 22000 or newer is Windows 11, so the update path is used.'
}

# OS defaults when no action switch was passed.
if (-not $explicitCheckOnly -and -not $explicitUninstall -and -not $explicitUpdate) {
    if ($osInfo.IsWindows11) {
        $Update = $true
        Write-HpsaLog 'Default action (Windows 11): Update'
    }
    else {
        $Uninstall = $true
        Write-HpsaLog 'Default action (Windows 10): Uninstall'
    }
}

Write-HpsaLog ("User: {0} | Elevated: {1} | Force={2} Update={3} Uninstall={4} CheckOnly={5}" -f `
        [Security.Principal.WindowsIdentity]::GetCurrent().Name, (Test-IsElevated), $Force, $Update, $Uninstall, $CheckOnly)

$framework = Get-HpSupportFrameworkCompanion
if ($framework) {
    Write-HpsaLog ("Companion present (not used for version compare): {0} {1}" -f `
            $framework.DisplayName, $framework.DisplayVersion)
}

$installed = Get-InstalledHpSupportAssistant
if ($installed) {
    $src = if ($installed.Source) { $installed.Source } else { 'arp' }
    Write-HpsaLog ("Installed HPSA: {0} {1} (source={2})" -f `
            $installed.DisplayName, $installed.DisplayVersion, $src)
}
else {
    Write-HpsaLog 'Installed HPSA: not found (Programs and Features / file / AppX)'
}

$vuln = Test-HpsaVersionVulnerable -Installed $installed
if ($vuln.IsVulnerable) {
    Write-HpsaLog ("Vuln status: VULNERABLE - {0}" -f $vuln.Reason) 'WARN'
    if (-not $osInfo.IsWindows11) {
        Write-HpsaLog 'Windows 10: uninstall is the remediation path (patched SoftPaq often will not install).' 'WARN'
    }
}
else {
    Write-HpsaLog ("Vuln status: {0}" -f $vuln.Reason)
}

if ($Uninstall) {
    if (-not (Test-IsElevated)) {
        Write-HpsaLog 'Elevation required for uninstall (run as SYSTEM / Administrator).' 'ERROR'
        Complete-Hpsa -Code 1
        return
    }
    if (-not $installed -and -not $framework -and -not $Force) {
        Write-HpsaLog 'Nothing to uninstall.'
        Complete-Hpsa -Code 0
        return
    }
    $uCode = Invoke-HpsaUninstall
    # Defensive: if any pipeline noise remains, take the last int-like value.
    if ($uCode -is [array]) { $uCode = @($uCode)[-1] }
    Complete-Hpsa -Code ([int]$uCode)
    return
}

try {
    if ($SoftPaqUrl) {
        $latest = [pscustomobject]@{
            Version      = if ($LatestVersion) { $LatestVersion } else { 'override' }
            VersionObj   = ConvertTo-HpsaVersion -Text $LatestVersion
            InstallerUrl = $SoftPaqUrl
            Sha256       = $null
            Source       = 'override'
            PackageId    = $WingetPackageIds[0]
            CatalogIndex = $null
        }
    }
    else {
        Write-HpsaLog 'Resolving SoftPaq for this OS...'
        $latest = Get-LatestHpSupportAssistantPackage -OsInfo $osInfo
    }
}
catch {
    Write-HpsaLog "Failed to resolve latest package: $($_.Exception.Message)" 'ERROR'
    Complete-Hpsa -Code 1
    return
}

Write-HpsaLog ("Target:  {0} ({1})" -f $latest.Version, $latest.Source)
Write-HpsaLog ("SoftPaq: {0}" -f $latest.InstallerUrl)

$targetVulnerable = $false
if ($latest.VersionObj -and $latest.VersionObj -lt $PatchedMinimumVersion) {
    $targetVulnerable = $true
    Write-HpsaLog ("Target SoftPaq {0} is below patched minimum {1}." -f $latest.Version, $PatchedMinimumVersion) 'WARN'
}

$needUpdate = $false
if (-not $installed -or -not $installed.Version) {
    $needUpdate = $true
    Write-HpsaLog 'Decision: install required (missing or unknown installed version).'
}
elseif ($Force) {
    $needUpdate = $true
    Write-HpsaLog 'Decision: Force reinstall requested.'
}
elseif ($latest.VersionObj -and $installed.Version -lt $latest.VersionObj) {
    $needUpdate = $true
    Write-HpsaLog ("Decision: update needed ({0} < {1})." -f $installed.Version, $latest.VersionObj)
}
elseif ($latest.VersionObj -and $installed.Version -ge $latest.VersionObj) {
    Write-HpsaLog ("Decision: already current for this OS channel ({0} >= {1})." -f $installed.Version, $latest.VersionObj)
}
else {
    # Latest version string not parseable (override without -LatestVersion)
    $needUpdate = $true
    Write-HpsaLog 'Decision: cannot compare versions cleanly; treat as update candidate.' 'WARN'
}

if ($CheckOnly -or -not $Update) {
    Write-HpsaLog 'Check-only complete.'
    if ($vuln.IsVulnerable) { Complete-Hpsa -Code 2 }
    elseif ($needUpdate) { Complete-Hpsa -Code 2 }
    else { Complete-Hpsa -Code 0 }
    return
}

if (-not $needUpdate) {
    Write-HpsaLog 'Nothing to do.'
    Complete-Hpsa -Code 0
    return
}

# Windows 10: never install/update via this tool. SoftPaqs that run on Win10 are still
# below the patched minimum, and HPSA installs have been seen to destabilize .NET on 22H2.
if (-not $osInfo.IsWindows11 -and -not $SoftPaqUrl) {
    Write-HpsaLog 'Refusing -Update on Windows 10.' 'ERROR'
    Write-HpsaLog 'Win10 SoftPaqs remain vulnerable; installs can also break .NET Framework.' 'ERROR'
    Write-HpsaLog 'Use -Uninstall for v-scan remediation, then repair .NET if needed.' 'ERROR'
    Complete-Hpsa -Code 3
    return
}

if ($targetVulnerable -and -not $SoftPaqUrl) {
    Write-HpsaLog 'Refusing -Update: OS-appropriate SoftPaq is still in the vulnerable range.' 'ERROR'
    Write-HpsaLog 'Use -Uninstall for v-scan remediation.' 'ERROR'
    Complete-Hpsa -Code 3
    return
}

if (-not (Test-IsElevated)) {
    Write-HpsaLog 'Elevation required for install (run as SYSTEM / Administrator).' 'ERROR'
    Complete-Hpsa -Code 1
    return
}

New-Item -ItemType Directory -Path $WorkingDirectory -Force | Out-Null

$attemptCount = 1
if (-not $SoftPaqUrl -and -not $osInfo.IsWindows11) {
    $attemptCount = $Win10SoftPaqCandidates.Count
}

$exitCode = 1
$extractDir = $null
try {
    for ($attempt = 0; $attempt -lt $attemptCount; $attempt++) {
        if ($attempt -gt 0) {
            Write-HpsaLog ("Previous SoftPaq failed (exit {0}); trying next Win10 catalog entry..." -f $exitCode) 'WARN'
            $latest = Get-LatestHpSupportAssistantFromWin10Catalog -Index $attempt
            Write-HpsaLog ("Target:  {0} ({1})" -f $latest.Version, $latest.Source)
            Write-HpsaLog ("SoftPaq: {0}" -f $latest.InstallerUrl)
            if ($latest.Note) { Write-HpsaLog ("SoftPaq note: {0}" -f $latest.Note) }
        }

        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $softpaqPath = Join-Path $WorkingDirectory ("sp_hpsa_$stamp.exe")
        $extractDir = Join-Path $WorkingDirectory ("extract_$stamp")

        Write-HpsaLog "Downloading SoftPaq to $softpaqPath"
        Invoke-HpsaWebRequest -Uri $latest.InstallerUrl -OutFile $softpaqPath -TimeoutSec 600 | Out-Null

        if ($latest.Sha256) {
            $actual = Get-FileSha256 -Path $softpaqPath
            if ($actual -ne $latest.Sha256) {
                throw "SHA256 mismatch. Expected $($latest.Sha256), got $actual"
            }
            Write-HpsaLog 'SHA256 verified.'
        }

        $exitCode = Invoke-SoftPaqSilentInstall -SoftPaqPath $softpaqPath -ExtractDir $extractDir
        Start-Sleep -Seconds 3
        $after = Get-InstalledHpSupportAssistant
        if ($after) {
            Write-HpsaLog ("Post-install: {0} {1}" -f $after.DisplayName, $after.DisplayVersion)
        }
        else {
            Write-HpsaLog 'Post-install: HP Support Assistant still not detected in uninstall registry.' 'WARN'
        }

        if ($exitCode -eq 0 -or $exitCode -eq 3010) {
            Write-HpsaLog 'Update completed successfully.'
            if ($exitCode -eq 3010) {
                Write-HpsaLog 'Exit 3010: reboot required to finish install.' 'WARN'
            }
            Complete-Hpsa -Code $exitCode
            return
        }

        if ($extractDir -and (Test-Path -LiteralPath $extractDir)) {
            Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        $extractDir = $null
    }

    Write-HpsaLog "Update finished with exit code $exitCode." 'ERROR'
    Complete-Hpsa -Code $exitCode
    return
}
catch {
    Write-HpsaLog $_.Exception.Message 'ERROR'
    Complete-Hpsa -Code 1
    return
}
finally {
    # Keep SoftPaq for troubleshooting on failure; remove extract tree always.
    if ($extractDir -and (Test-Path -LiteralPath $extractDir)) {
        Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
