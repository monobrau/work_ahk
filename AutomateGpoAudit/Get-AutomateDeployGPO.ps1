<#
.SYNOPSIS
    Read-only audit of Group Policy objects that deploy the ConnectWise Automate
    (LabTech) agent. Runs on a domain controller and reports to DepMap.

.DESCRIPTION
    Phase 1 of the Automate agent deployment GPO review. Nothing is changed:
    no GPO, SYSVOL, share, registry or service writes. Exits at once with
    "RESULT: not a domain controller" on machines that are not a DC or lack
    the GroupPolicy module.

    On a DC it checks every GPO (Get-GPO -All, Get-GPOReport XML, SYSVOL files)
    for Automate agent deployment by any route: software installation packages,
    computer startup scripts (scripts.ini / psscripts.ini), GPP scheduled tasks,
    files and registry, or any reference to LTSvc, LTService, LabTech, Automate,
    Agent_Install or hostedrmm.

    For each matching GPO: name, GUID, enabled state, links (enabled/enforced),
    WMI filter and its query, security filtering, modified date, deployment
    methods, and every referenced file. Deployment shares / folders are listed
    with share and NTFS permissions, reachability and every file. Scripts
    (bat/cmd/ps1/vbs) are parsed for the installer and arguments they call.
    MSI/MST Property tables are read for SERVERADDRESS / LOCATION / secrets.
    Secrets and tokens are never printed or sent: only a short SHA-256
    fingerprint.

    Misconfiguration flags: wrong server, wrong or default location ID, missing
    MST next to an MSI that needs it, unsigned payload, stale payload, unlinked
    or disabled GPO, WMI filter excluding all / servers only, duplicate GPOs,
    loopback processing, broken only-if-missing logic, uninstall/force logic,
    SMB1-only dialects, UNC paths by IP, share/NTFS write access for broad
    groups, Domain Computers lacking read, hardcoded credentials or tokens.

    Version 1.0.0. Windows PowerShell 5.1, Server 2012 R2 through 2025.
#>
[CmdletBinding()]
param(
    [string]$DepMapUrl,
    [string]$DepMapToken,
    [string]$Client,
    [string]$ExpectedServer = 'river-run.hostedrmm.com',
    [string]$ExpectedLocationIds = '',
    [int]$StaleDays = 90,
    [int]$MaxShareFiles = 300,
    [int]$MaxFileReadKB = 512,
    [string]$ExpectedScThumbprint = '8e1512c8736de3b9',
    [string]$ExpectedScHost = 'rrchelp.screenconnect.com',
    [string]$ExpectedScRelay = 'instance-py06tp-relay.screenconnect.com',
    [string]$ExpectedScVersion = '26.8.2.9832',
    [switch]$NoPost,
    [switch]$SaveJson,
    [switch]$SelfTest,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$ScriptVersion = '1.2.0'
$script:ConsoleBudget = 4800
$script:ConsoleUsed = 0
$script:Errors = New-Object 'System.Collections.Generic.List[string]'
$script:Warnings = New-Object 'System.Collections.Generic.List[string]'

$pdRoot = $env:ProgramData
if ([string]::IsNullOrWhiteSpace($pdRoot)) { $pdRoot = [IO.Path]::GetTempPath() }
if ([string]::IsNullOrWhiteSpace($pdRoot)) { $pdRoot = $env:TEMP }
$script:DataRoot = Join-Path $pdRoot 'AutomateGPO'
$script:LogDir = Join-Path $script:DataRoot 'Logs'
$script:Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$script:LogPath = Join-Path $script:LogDir ('gpo-audit-{0}.log' -f $script:Stamp)

# ---------------------------------------------------------------- logging
function Initialize-LogDir {
    try {
        if (-not (Test-Path -LiteralPath $script:LogDir)) {
            New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
        }
        # keep the newest 30 logs
        $old = Get-ChildItem -LiteralPath $script:LogDir -Filter 'gpo-audit-*.log' -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -Skip 30
        foreach ($o in $old) { Remove-Item -LiteralPath $o.FullName -Force -ErrorAction SilentlyContinue }
    }
    catch { }
}

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    try {
        $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Add-Content -LiteralPath $script:LogPath -Value ('[{0}][{1}] {2}' -f $ts, $Level, $Message) -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    catch { }
}

function Write-Con {
    param([string]$Message)
    if ($null -eq $Message) { return }
    $len = $Message.Length + 2
    if (($script:ConsoleUsed + $len) -gt $script:ConsoleBudget) {
        if (-not $script:ConsoleTruncated) {
            $script:ConsoleTruncated = $true
            Write-Output ('... console truncated; full detail in {0}' -f $script:LogPath)
        }
        return
    }
    $script:ConsoleUsed += $len
    Write-Output $Message
}

function Add-Err {
    param([string]$Message)
    if ($script:Errors.Count -lt 200) { $script:Errors.Add($Message) }
    Write-Log $Message 'ERROR'
}

function Add-Warn {
    param([string]$Message)
    if ($script:Warnings.Count -lt 200) { $script:Warnings.Add($Message) }
    Write-Log $Message 'WARN'
}

function Get-Sha256Hex {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $b = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
        return (([BitConverter]::ToString($b)) -replace '-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Get-Fingerprint {
    param([string]$Secret)
    if ([string]::IsNullOrWhiteSpace($Secret)) { return '' }
    return (Get-Sha256Hex $Secret).Substring(0, 12)
}

function Get-FileSha256 {
    param([string]$Path)
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
    catch { return '' }
}

function ConvertTo-Ascii {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $sb = New-Object Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 32 -and $c -le 126) { [void]$sb.Append($ch) }
        elseif ($c -eq 9) { [void]$sb.Append(' ') }
        else { [void]$sb.Append('?') }
    }
    return $sb.ToString()
}

function Limit-Text {
    param([string]$Text, [int]$Max = 300)
    if ($null -eq $Text) { return '' }
    $t = ConvertTo-Ascii $Text
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max) + '...' }
    return $t
}

function New-Map {
    return (New-Object 'System.Collections.Specialized.OrderedDictionary')
}

function New-List {
    return ,(New-Object 'System.Collections.Generic.List[object]')
}

# ---------------------------------------------------------------- secret masking
# Keys whose values are secrets. Values are replaced by <masked:fingerprint>.
$script:OtherRemoteTools = New-Object System.Collections.ArrayList
$null = $script:OtherRemoteTools.Add([string[]]('TeamViewer', '(?i)TeamViewer'))
$null = $script:OtherRemoteTools.Add([string[]]('AnyDesk', '(?i)AnyDesk'))
$null = $script:OtherRemoteTools.Add([string[]]('Splashtop', '(?i)Splashtop'))
$null = $script:OtherRemoteTools.Add([string[]]('NinjaOne', '(?i)NinjaRMM|NinjaOne|Ninja RMM'))
$null = $script:OtherRemoteTools.Add([string[]]('Datto RMM', '(?i)Datto'))
$null = $script:OtherRemoteTools.Add([string[]]('N-able', '(?i)N-able|N-central|SolarWinds MSP|Take Control'))
$null = $script:OtherRemoteTools.Add([string[]]('Kaseya', '(?i)Kaseya'))
$null = $script:OtherRemoteTools.Add([string[]]('Atera', '(?i)Atera'))
$null = $script:OtherRemoteTools.Add([string[]]('Syncro', '(?i)Syncro'))
$null = $script:OtherRemoteTools.Add([string[]]('Level', '(?i)Level\.io'))
$null = $script:OtherRemoteTools.Add([string[]]('Action1', '(?i)Action1'))
$null = $script:OtherRemoteTools.Add([string[]]('BeyondTrust', '(?i)BeyondTrust|Bomgar'))
$null = $script:OtherRemoteTools.Add([string[]]('LogMeIn', '(?i)LogMeIn|GoToAssist|GoTo Resolve'))
$script:SecretKeyPattern = '(?i)(serverpass(?:word)?|password|passwd|pwd|pass|installertoken|token|secret|apikey|api_key)'

function Hide-Secrets {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $t = $Text
    # key=value / key: value / key value (with optional quotes)
    $rx = [regex]('(?i)\b(' + 'serverpass(?:word)?|password|passwd|pwd|installertoken|token|secret' + ')(\s*[=:]\s*|\s+)("[^"]*"|''[^'']*''|[^\s"'';&|]+)')
    $t = $rx.Replace($t, {
        param($m)
        $v = $m.Groups[3].Value.Trim('"', "'")
        return ($m.Groups[1].Value + $m.Groups[2].Value + '<masked:' + (Get-Fingerprint $v) + '>')
    })
    # net use ... /user:NAME PASSWORD  (password after user)
    $rx2 = [regex]'(?i)(/user:\S+\s+)(\S+)'
    $t = $rx2.Replace($t, {
        param($m)
        return ($m.Groups[1].Value + '<masked:' + (Get-Fingerprint $m.Groups[2].Value) + '>')
    })
    # URL query tokens (?InstallerToken=..., &token=...)
    $rx3 = [regex]'(?i)([?&](?:installertoken|token|key|password)=)([^&\s"'']+)'
    $t = $rx3.Replace($t, {
        param($m)
        return ($m.Groups[1].Value + '<masked:' + (Get-Fingerprint $m.Groups[2].Value) + '>')
    })
    # credentials in URLs: scheme://user:pass followed by an at-sign and host
    $rx4 = [regex]'(?i)(https?://)([^/:\s]+):([^/\s]+)(?=[^/\s]*/|\s|$)'
    return (ConvertTo-Ascii $t)
}

function Find-SecretFindings {
    param([string]$Text, [string]$Where)
    $found = New-List
    if ([string]::IsNullOrEmpty($Text)) { return ,$found }
    $lines = $Text -split "`r?`n"
    $n = 0
    foreach ($line in $lines) {
        $n++
        $trim = $line.Trim()
        if ($trim -match '^(?i:rem)(\s|$)' -or $trim.StartsWith('::') -or $trim.StartsWith('#')) { continue }
        $hit = $null
        $m = [regex]::Match($line, '(?i)\b(serverpass(?:word)?|password|passwd|pwd|installertoken|token)\s*[=:]\s*("[^"]*"|''[^'']*''|[^\s"'';&|]+)')
        if ($m.Success) { $hit = $m }
        if (-not $hit) {
            $m = [regex]::Match($line, '(?i)([?&](?:installertoken|token)=)([^&\s"'']+)')
            if ($m.Success) { $hit = $m }
        }
        if (-not $hit) {
            $m = [regex]::Match($line, '(?i)/user:(\S+)\s+(\S+)')
            if ($m.Success) { $hit = $m }
        }
        if ($hit) {
            $val = $hit.Groups[$hit.Groups.Count - 1].Value.Trim('"', "'")
            if ($val -like '<masked*' -or $val -like '%*' -or $val -like '$*' -or $val.Length -lt 3) { continue }
            $kind = 'credential'
            if ($hit.Value -match '(?i)token') { $kind = 'token' }
            $f = New-Map
            $f['where'] = $Where
            $f['line'] = $n
            $f['kind'] = $kind
            $f['fingerprint'] = Get-Fingerprint $val
            $found.Add($f)
        }
    }
    return ,$found
}

# ---------------------------------------------------------------- command line parsing
function ConvertTo-NormalUnc {
    param([string]$P)
    if (-not $P) { return '' }
    $bs = [string][char]0x5C
    $t = $P
    while ($t.StartsWith($bs + $bs + $bs)) { $t = $t.Substring(1) }
    return $t
}

function Get-UncPaths {
    param([string]$Text)
    $out = New-List
    if ([string]::IsNullOrEmpty($Text)) { return ,$out }
    $rx = [regex]'(?i)\\\\[A-Za-z0-9._\-]+\\[^\s"''<>|,;)]+'
    foreach ($m in $rx.Matches($Text)) {
        $p = ConvertTo-NormalUnc ($m.Value.TrimEnd([char]'.', [char]0x5C))
        if ($p -and -not $out.Contains($p)) { $out.Add($p) }
    }
    # quoted paths with spaces: "\\srv\share\folder name\file.msi"
    $rx2 = [regex]'(?i)"(\\\\[^"<>|]+)"'
    foreach ($m in $rx2.Matches($Text)) {
        $p = ConvertTo-NormalUnc ($m.Groups[1].Value.Trim())
        if ($p -and -not $out.Contains($p)) { $out.Add($p) }
    }
    return ,$out
}

function Get-DeployInfo {
    <# Pulls server host, location ID, install mechanism and flags from a command line or script text. #>
    param([string]$Text)
    $info = New-Map
    $info['server_host'] = ''
    $info['location_id'] = ''
    $info['location_source'] = ''
    $info['uses_mst'] = $false
    $info['installers'] = New-List
    $info['downloads_from'] = New-List
    $info['checks_ltservice'] = $false
    $info['check_style'] = ''
    $info['uninstalls_first'] = $false
    $info['force_flag'] = $false
    $info['uses_net_use'] = $false
    if ([string]::IsNullOrEmpty($Text)) { return $info }

    $m = [regex]::Match($Text, '(?i)\bSERVER(?:ADDRESS)?\s*=\s*"?([^\s"'';&]+)')
    if ($m.Success) { $info['server_host'] = ConvertTo-ServerHost $m.Groups[1].Value }
    if (-not $info['server_host']) {
        $m = [regex]::Match($Text, '(?i)https?://([A-Za-z0-9.\-]+(?::\d+)?)/LabTech/')
        if ($m.Success) { $info['server_host'] = $m.Groups[1].Value.ToLowerInvariant() }
    }
    $m = [regex]::Match($Text, '(?i)\bLOCATION(?:ID)?\s*=\s*"?(\d+)')
    if ($m.Success) { $info['location_id'] = $m.Groups[1].Value; $info['location_source'] = 'command line' }
    if (-not $info['location_id']) {
        $m = [regex]::Match($Text, '(?i)/LabTech/Deployment\.aspx\?(?:[^\s"'']*&)?(?:Location(?:ID)?|loc)=(\d+)')
        if ($m.Success) { $info['location_id'] = $m.Groups[1].Value; $info['location_source'] = 'download URL' }
    }
    if ($Text -match '(?i)TRANSFORMS\s*=') { $info['uses_mst'] = $true }

    foreach ($m in [regex]::Matches($Text, '(?i)([^\s"''<>|]+\.(?:msi|exe|mst|zip|bat|cmd|ps1|vbs))')) {
        $v = $m.Groups[1].Value
        if (-not $info['installers'].Contains($v)) { $info['installers'].Add($v) }
    }
    foreach ($m in [regex]::Matches($Text, '(?i)https?://[^\s"''<>|]+')) {
        $v = Hide-Secrets $m.Value
        if (-not $info['downloads_from'].Contains($v)) { $info['downloads_from'].Add($v) }
    }

    if ($Text -match '(?i)LTService|LTSvc') {
        $info['checks_ltservice'] = $true
        if ($Text -match '(?i)sc(?:\.exe)?\s+query\s+"?LTService') { $info['check_style'] = 'sc query' }
        elseif ($Text -match '(?i)Get-Service\s+.*LTService') { $info['check_style'] = 'Get-Service' }
        elseif ($Text -match '(?i)Services\\LTService') { $info['check_style'] = 'registry' }
        elseif ($Text -match '(?i)Win32_Service') { $info['check_style'] = 'WMI' }
        else { $info['check_style'] = 'reference' }
    }
    if ($Text -match '(?i)(/uninstall|msiexec(?:\.exe)?\s+/x|Uninstall(?:Agent)?\.exe|LTSvc\.exe\s+-uninstall|-Force\b|/force\b)') { $info['uninstalls_first'] = $true }
    if ($Text -match '(?i)\s-Force\b|\s/force\b') { $info['force_flag'] = $true }
    if ($Text -match '(?i)\bnet(?:\.exe)?\s+use\b') { $info['uses_net_use'] = $true }
    return $info
}

function ConvertTo-ServerHost {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $v = $Value.Trim().Trim('"', "'")
    $v = $v -replace '(?i)^https?://', ''
    $v = ($v -split '/')[0]
    return $v.ToLowerInvariant().TrimEnd('.')
}

function Test-AutomateText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    return [bool]($Text -match '(?i)LTSvc|LTService|LabTech|LabTechRemoteAgent|Automate|Agent_Install|hostedrmm|Deployment\.aspx')
}

function Test-ScreenConnectText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    return [bool]($Text -match '(?i)ScreenConnect|ConnectWise Control|ScreenConnect\.ClientSetup')
}

function Get-ScThumbprint {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $m = [regex]::Match($Text, '(?i)ScreenConnect Client \(([0-9a-f]{8,32})\)')
    if ($m.Success) { return $m.Groups[1].Value.ToLowerInvariant() }
    return ''
}

function Get-PackageProduct {
    <# Classifies a software installation package / path as screenconnect, automate or other. #>
    param([string]$Text)
    if ($Text -match '(?i)ScreenConnect Client') { return 'screenconnect' }
    if ($Text -match '(?i)ConnectWise Automate|LabTech|Agent_Install|LTSvc') { return 'automate' }
    if (Test-ScreenConnectText $Text) { return 'screenconnect' }
    if (Test-AutomateText $Text) { return 'automate' }
    return 'other'
}

function Get-ContentProduct {
    <#
      Classifies a payload or package by what is inside it first (MSI ProductName, Manufacturer,
      UpgradeCode, properties, SC thumbprint / relay), and only then by names or paths.
      Returns automate, screenconnect, connectwise-rmm, other-remote:<name>, or other.
    #>
    param($Msi, [string]$NameText = '', [string]$PathText = '', [string]$BodyText = '')
    $pn = ''
    $mf = ''
    $uc = ''
    $tp = ''
    $hosts = 0
    $srv = ''
    $loc = ''
    $secrets = 0
    if ($null -ne $Msi) {
        if ($Msi['product_name']) { $pn = [string]$Msi['product_name'] }
        if ($Msi['manufacturer']) { $mf = [string]$Msi['manufacturer'] }
        if ($Msi.Contains('upgrade_code') -and $Msi['upgrade_code']) { $uc = ([string]$Msi['upgrade_code']).ToUpperInvariant() }
        if ($Msi['sc_thumbprint']) { $tp = [string]$Msi['sc_thumbprint'] }
        if ($Msi['sc_hosts']) { $hosts = $Msi['sc_hosts'].Count }
        if ($Msi['server_host']) { $srv = [string]$Msi['server_host'] }
        if ($Msi['location_id']) { $loc = [string]$Msi['location_id'] }
        if ($Msi['secret_properties']) { $secrets = $Msi['secret_properties'].Count }
    }
    $inside = ($pn + ' ' + $mf)
    # 1. Other RMM / remote tools, identified by their own product identity. Never ScreenConnect.
    if ($inside -match '(?i)ITSPlatform|Continuum|\bRMM\b' -and $inside -notmatch '(?i)hostedrmm') { return 'connectwise-rmm' }
    foreach ($pair in $script:OtherRemoteTools) {
        if ($inside -match $pair[1]) { return ('other-remote:' + $pair[0]) }
    }
    # 2. ScreenConnect: product identity, instance thumbprint or relay host inside the file
    if ($inside -match '(?i)ScreenConnect|ConnectWise Control') { return 'screenconnect' }
    if ($tp -or $hosts -gt 0) { return 'screenconnect' }
    # 3. Automate: product identity, or server + location properties typical of the agent MSI/MST
    if ($inside -match '(?i)LabTech|ConnectWise Automate|Automate Remote Agent|Remote Agent') { return 'automate' }
    if ($srv -match '(?i)hostedrmm|labtech|automate') { return 'automate' }
    if ($srv -and $loc -and $secrets -gt 0 -and $inside -notmatch '(?i)ITSPlatform') { return 'automate' }
    # 4. Names and paths only as a fallback, and never let a folder name decide
    $leaf = $PathText
    try { if ($PathText) { $leaf = [IO.Path]::GetFileName($PathText) } } catch { $leaf = $PathText }
    $names = ($NameText + ' ' + $leaf + ' ' + $BodyText)
    if ($names -match '(?i)ITSPlatform|PlatformAgentRepair|Continuum') { return 'connectwise-rmm' }
    foreach ($pair in $script:OtherRemoteTools) {
        if ($names -match $pair[1]) { return ('other-remote:' + $pair[0]) }
    }
    if ($names -match '(?i)ScreenConnect Client|ScreenConnect\.ClientSetup|ScreenConnect') { return 'screenconnect' }
    if ($names -match '(?i)ConnectWise Automate|LabTech|Agent_Install|LTSvc|LTService|hostedrmm|Deployment\.aspx') { return 'automate' }
    if ($BodyText -match '(?i)SERVER(ADDRESS)?\s*=' -and $BodyText -match '(?i)LOCATION(ID)?\s*=') { return 'automate' }
    return 'other'
}

function Test-RemoteToolProduct {
    param([string]$Product)
    return [bool]($Product -eq 'connectwise-rmm' -or $Product -like 'other-remote:*')
}

function Compare-VersionText {
    <# -1 if a<b, 0 equal, 1 if a>b, $null if not comparable. #>
    param([string]$A, [string]$B)
    try {
        $va = [version]([regex]::Match([string]$A, '\d+(\.\d+){1,3}').Value)
        $vb = [version]([regex]::Match([string]$B, '\d+(\.\d+){1,3}').Value)
        return $va.CompareTo($vb)
    }
    catch { return $null }
}

function Get-AutomateKeywords {
    param([string]$Text)
    $hits = New-List
    if ([string]::IsNullOrEmpty($Text)) { return ,$hits }
    foreach ($k in 'LTSvc', 'LTService', 'LabTech', 'Automate', 'Agent_Install', 'hostedrmm', 'Deployment.aspx') {
        if ($Text -match ('(?i)' + [regex]::Escape($k))) { $hits.Add($k) }
    }
    return ,$hits
}

# ---------------------------------------------------------------- scripts.ini / psscripts.ini
function ConvertFrom-ScriptsIni {
    <# Parses scripts.ini / psscripts.ini text. Returns list of entries: section, cmdline, parameters. #>
    param([string]$Text)
    $out = New-List
    if ([string]::IsNullOrEmpty($Text)) { return ,$out }
    $section = ''
    $entries = New-Object 'System.Collections.Specialized.OrderedDictionary'
    foreach ($raw in ($Text -split "`r?`n")) {
        $line = $raw.Trim().Trim([char]0)
        if ($line -eq '') { continue }
        if ($line -match '^\[(.+)\]$') { $section = $Matches[1].Trim(); continue }
        if ($line -match '^(\d+)(CmdLine|Parameters)\s*=\s*(.*)$') {
            $key = $section + '|' + $Matches[1]
            if (-not $entries.Contains($key)) {
                $e = New-Map
                $e['section'] = $section
                $e['index'] = [int]$Matches[1]
                $e['cmdline'] = ''
                $e['parameters'] = ''
                $entries[$key] = $e
            }
            if ($Matches[2] -eq 'CmdLine') { $entries[$key]['cmdline'] = $Matches[3].Trim() }
            else { $entries[$key]['parameters'] = $Matches[3].Trim() }
        }
    }
    foreach ($k in $entries.Keys) { $out.Add($entries[$k]) }
    return ,$out
}

function Read-TextFileSafe {
    param([string]$Path, [int]$MaxKB = 512)
    try {
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($fi.Length -gt ($MaxKB * 1024)) { return $null }
        $bytes = [IO.File]::ReadAllBytes($fi.FullName)
        if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2) }
        if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2) }
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3) }
        return [Text.Encoding]::Default.GetString($bytes)
    }
    catch { return $null }
}

# ---------------------------------------------------------------- GPO report XML
function Get-XmlText {
    param($Node)
    if ($null -eq $Node) { return '' }
    if ($Node -is [string]) { return $Node }
    try { return [string]$Node.InnerText } catch { return [string]$Node }
}

function Get-XmlBool {
    param($Node, [bool]$Default = $true)
    $t = (Get-XmlText $Node).Trim()
    if ($t -eq '') { return $Default }
    return ($t -match '^(?i:true|1|yes)$')
}

function Select-XmlNodes {
    param($Node, [string]$LocalName)
    $out = New-List
    if ($null -eq $Node) { return ,$out }
    try {
        foreach ($n in $Node.SelectNodes('.//*[local-name()="' + $LocalName + '"]')) { $out.Add($n) }
    }
    catch { }
    return ,$out
}

function ConvertFrom-GpoReportXml {
    <# Parses one Get-GPOReport XML document into a summary map (no AD calls). #>
    param([string]$Xml)
    $g = New-Map
    $g['name'] = ''
    $g['guid'] = ''
    $g['domain'] = ''
    $g['created'] = ''
    $g['modified'] = ''
    $g['computer_enabled'] = $true
    $g['user_enabled'] = $true
    $g['links'] = New-List
    $g['security_filtering'] = New-List
    $g['wmi_filter'] = ''
    $g['software_packages'] = New-List
    $g['report_scripts'] = New-List
    $g['loopback'] = ''
    $g['all_text'] = ''
    $g['parse_error'] = ''
    if ([string]::IsNullOrWhiteSpace($Xml)) { $g['parse_error'] = 'empty report'; return $g }
    try {
        $doc = New-Object Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.LoadXml($Xml)
    }
    catch {
        $g['parse_error'] = Limit-Text $_.Exception.Message 200
        return $g
    }
    $root = $doc.DocumentElement
    $g['all_text'] = [string]$doc.OuterXml
    foreach ($child in $root.ChildNodes) {
        switch ($child.LocalName) {
            'Name' { if (-not $g['name']) { $g['name'] = Get-XmlText $child } }
            'CreatedTime' { $g['created'] = Get-XmlText $child }
            'ModifiedTime' { $g['modified'] = Get-XmlText $child }
            'Identifier' {
                foreach ($c in $child.ChildNodes) {
                    if ($c.LocalName -eq 'Identifier' -and -not $g['guid']) { $g['guid'] = (Get-XmlText $c).Trim() }
                    if ($c.LocalName -eq 'Domain') { $g['domain'] = Get-XmlText $c }
                }
            }
            'LinksTo' {
                $l = New-Map
                $l['som_name'] = ''
                $l['som_path'] = ''
                $l['enabled'] = $true
                $l['enforced'] = $false
                foreach ($c in $child.ChildNodes) {
                    if ($c.LocalName -eq 'SOMName') { $l['som_name'] = Get-XmlText $c }
                    if ($c.LocalName -eq 'SOMPath') { $l['som_path'] = Get-XmlText $c }
                    if ($c.LocalName -eq 'Enabled') { $l['enabled'] = Get-XmlBool $c $true }
                    if ($c.LocalName -eq 'NoOverride') { $l['enforced'] = Get-XmlBool $c $false }
                }
                $g['links'].Add($l)
            }
            'Computer' { $g['computer_enabled'] = Get-XmlBool ($child.SelectSingleNode('*[local-name()="Enabled"]')) $true }
            'User' { $g['user_enabled'] = Get-XmlBool ($child.SelectSingleNode('*[local-name()="Enabled"]')) $true }
        }
    }
    if (-not $g['guid']) {
        $m = [regex]::Match($Xml, '(?i)\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}')
        if ($m.Success) { $g['guid'] = $m.Value }
    }
    $g['guid'] = $g['guid'].ToUpperInvariant()

    # Security filtering: trustees allowed to apply group policy
    foreach ($tp in (Select-XmlNodes $root 'TrusteePermissions')) {
        $trustee = ''
        $type = ''
        $access = ''
        foreach ($c in $tp.ChildNodes) {
            if ($c.LocalName -eq 'Trustee') {
                $nm = $c.SelectSingleNode('*[local-name()="Name"]')
                $trustee = Get-XmlText $nm
                if (-not $trustee) { $trustee = Get-XmlText ($c.SelectSingleNode('*[local-name()="SID"]')) }
            }
            if ($c.LocalName -eq 'Type') {
                $tn = $c.SelectSingleNode('*[local-name()="PermissionType"]')
                if ($tn) { $type = Get-XmlText $tn } else { $type = Get-XmlText $c }
            }
        }
        $acc = $tp.SelectSingleNode('.//*[local-name()="GPOGroupedAccessEnum"]')
        if ($acc) { $access = Get-XmlText $acc }
        if ($access -match '(?i)Apply' -and $type -notmatch '(?i)Deny') {
            if ($trustee -and -not $g['security_filtering'].Contains($trustee)) { $g['security_filtering'].Add($trustee) }
        }
    }

    # WMI filter
    $wf = $root.SelectSingleNode('*[local-name()="FilterName"]')
    if ($wf) { $g['wmi_filter'] = Get-XmlText $wf }

    # Software installation packages (computer and user).
    # Real reports use <q1:MsiApplication>; older exports used <q1:Application>. XPath local-name() is case-sensitive.
    $swApps = New-List
    foreach ($ln in 'MsiApplication', 'msiApplication') {
        foreach ($app in (Select-XmlNodes $root $ln)) { if (-not $swApps.Contains($app)) { $swApps.Add($app) } }
    }
    foreach ($app in (Select-XmlNodes $root 'Application')) {
        $isSw = $false
        $par = $app.ParentNode
        while ($par) {
            if ($par.LocalName -eq 'ExtensionData') {
                $en = $par.SelectSingleNode('*[local-name()="Name"]')
                if ($en -and (Get-XmlText $en) -match '(?i)Software Installation') { $isSw = $true }
                break
            }
            $par = $par.ParentNode
        }
        if ($isSw -and -not $swApps.Contains($app)) { $swApps.Add($app) }
    }
    foreach ($app in $swApps) {
        $p = New-Map
        $p['name'] = ''
        $p['path'] = ''
        $p['deployment_type'] = ''
        $p['major_version'] = ''
        $p['minor_version'] = ''
        $p['product_id'] = ''
        $p['identifier'] = ''
        $p['ui_level'] = ''
        $p['transforms'] = New-List
        $p['upgrades'] = New-List
        $p['upgrades_mandatory'] = $false
        $p['upgraded_by'] = New-List
        $p['scope'] = 'Computer'
        $par = $app.ParentNode
        while ($par) {
            if ($par.LocalName -eq 'User') { $p['scope'] = 'User'; break }
            if ($par.LocalName -eq 'Computer') { break }
            $par = $par.ParentNode
        }
        foreach ($c in $app.ChildNodes) {
            switch ($c.LocalName) {
                'Name' { if (-not $p['name']) { $p['name'] = Get-XmlText $c } }
                'Path' { if (-not $p['path']) { $p['path'] = Get-XmlText $c } }
                'DeploymentType' { $p['deployment_type'] = Get-XmlText $c }
                'MajorVersion' { $p['major_version'] = Get-XmlText $c }
                'MinorVersion' { $p['minor_version'] = Get-XmlText $c }
                'ProductId' { $p['product_id'] = Get-XmlText $c }
                'Identifier' { if (-not $p['identifier']) { $p['identifier'] = Get-XmlText $c } }
                'InstallationUILevel' { $p['ui_level'] = Get-XmlText $c }
                'Transforms' {
                    foreach ($t in $c.ChildNodes) { if ($t.LocalName -eq 'Path') { $tv = Get-XmlText $t; if ($tv) { $p['transforms'].Add($tv) } } }
                }
                'Upgrades' {
                    foreach ($t in $c.ChildNodes) {
                        if ($t.LocalName -eq 'Mandatory' -and (Get-XmlText $t) -match '(?i)^true$') { $p['upgrades_mandatory'] = $true }
                        if ($t.LocalName -eq 'PackageInfo') {
                            $un = Get-XmlText ($t.SelectSingleNode('*[local-name()="Name"]'))
                            if ($un) { $p['upgrades'].Add($un) }
                        }
                    }
                }
                'IsUpgradedBy' {
                    foreach ($t in $c.ChildNodes) {
                        if ($t.LocalName -eq 'PackageInfo') {
                            $un = Get-XmlText ($t.SelectSingleNode('*[local-name()="Name"]'))
                            if ($un) { $p['upgraded_by'].Add($un) }
                        }
                    }
                }
            }
        }
        if (-not $p['path'] -and $app.Attributes -and $app.Attributes['Path']) { $p['path'] = $app.Attributes['Path'].Value }
        $g['software_packages'].Add($p)
    }
    foreach ($app in (Select-XmlNodes $root 'zapApplication')) {
        $p = New-Map
        $p['name'] = ''
        $p['path'] = ''
        $p['deployment_type'] = 'ZAP'
        foreach ($c in $app.ChildNodes) {
            if ($c.LocalName -eq 'Name' -and -not $p['name']) { $p['name'] = Get-XmlText $c }
            if ($c.LocalName -eq 'Path') { $p['path'] = Get-XmlText $c }
        }
        $g['software_packages'].Add($p)
    }

    # Startup / shutdown / logon scripts as shown in the report
    foreach ($sc in (Select-XmlNodes $root 'Script')) {
        $s = New-Map
        $s['command'] = ''
        $s['parameters'] = ''
        $s['type'] = ''
        if ($sc.ParentNode) { $s['type'] = [string]$sc.ParentNode.LocalName }
        foreach ($c in $sc.ChildNodes) {
            if ($c.LocalName -eq 'Command') { $s['command'] = Get-XmlText $c }
            if ($c.LocalName -eq 'Parameters') { $s['parameters'] = Get-XmlText $c }
            if ($c.LocalName -eq 'Type') { $s['type'] = Get-XmlText $c }
        }
        if ($s['command']) { $g['report_scripts'].Add($s) }
    }

    # Loopback processing
    foreach ($pol in (Select-XmlNodes $root 'Policy')) {
        $nm = Get-XmlText ($pol.SelectSingleNode('*[local-name()="Name"]'))
        if ($nm -match '(?i)loopback') {
            $state = Get-XmlText ($pol.SelectSingleNode('*[local-name()="State"]'))
            $mode = ''
            $dd = $pol.SelectSingleNode('.//*[local-name()="Value"]')
            if ($dd) { $mode = Get-XmlText $dd }
            $g['loopback'] = ($state + ' ' + $mode).Trim()
        }
    }
    return $g
}

# ---------------------------------------------------------------- GPP XML (scheduled tasks, files, registry)
function ConvertFrom-GppXml {
    <# Returns list of maps: kind, name, text (commands/paths), disabled. #>
    param([string]$Xml, [string]$Kind)
    $out = New-List
    if ([string]::IsNullOrWhiteSpace($Xml)) { return ,$out }
    try {
        $doc = New-Object Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.LoadXml($Xml)
    }
    catch { return ,$out }
    foreach ($item in $doc.DocumentElement.ChildNodes) {
        if ($item.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
        $e = New-Map
        $e['kind'] = $Kind
        $e['item_type'] = [string]$item.LocalName
        $e['name'] = ''
        if ($item.Attributes -and $item.Attributes['name']) { $e['name'] = $item.Attributes['name'].Value }
        $e['disabled'] = $false
        if ($item.Attributes -and $item.Attributes['disabled'] -and $item.Attributes['disabled'].Value -eq '1') { $e['disabled'] = $true }
        $e['action'] = ''
        $texts = New-List
        foreach ($n in $item.SelectNodes('.//*')) {
            if ($n.Attributes) {
                foreach ($a in $n.Attributes) {
                    if ($a.Name -in 'fromPath', 'targetPath', 'fullPath', 'path', 'defaultValue', 'value', 'command', 'appName', 'runAs') {
                        if ($a.Value) { $texts.Add($a.Name + '=' + $a.Value) }
                    }
                    if ($a.Name -eq 'action' -and -not $e['action']) { $e['action'] = $a.Value }
                    if ($a.Name -eq 'disabled' -and $a.Value -eq '1') { $e['disabled'] = $true }
                }
            }
            if ($n.LocalName -in 'Command', 'Arguments', 'fromPath', 'targetPath') {
                if ($n.InnerText) { $texts.Add($n.LocalName + '=' + $n.InnerText) }
            }
            if ($n.LocalName -eq 'Properties' -and $n.Attributes -and $n.Attributes['action'] -and -not $e['action']) {
                $e['action'] = $n.Attributes['action'].Value
            }
        }
        $e['text'] = ($texts -join ' ')
        $e['filter_text'] = ''
        $flt = $item.SelectSingleNode('.//*[local-name()="Filters"]')
        if ($flt) { $e['filter_text'] = Limit-Text $flt.OuterXml 400 }
        $out.Add($e)
    }
    return ,$out
}

# ---------------------------------------------------------------- Windows-only inspection
function Get-SignatureInfo {
    param([string]$Path)
    $r = New-Map
    $r['status'] = 'unknown'
    $r['signer'] = ''
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $r['status'] = [string]$s.Status
        if ($s.SignerCertificate) {
            $subj = [string]$s.SignerCertificate.Subject
            $m = [regex]::Match($subj, 'CN=("[^"]+"|[^,]+)')
            if ($m.Success) { $r['signer'] = $m.Groups[1].Value.Trim('"') } else { $r['signer'] = Limit-Text $subj 80 }
        }
    }
    catch { $r['status'] = 'error' }
    return $r
}

function Invoke-MsiQuery {
    param($Db, [string]$Sql)
    $rows = New-List
    $view = $null
    try {
        $view = $Db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $Db, ([object[]](, $Sql)))
        [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
        while ($true) {
            $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
            if ($null -eq $rec) { break }
            $rows.Add($rec)
        }
    }
    catch { }
    finally {
        if ($view) { try { [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) } catch { } }
    }
    return ,$rows
}

function Get-RecString {
    param($Rec, [int]$Index)
    try { return [string]$Rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $Rec, ([object[]](, $Index))) }
    catch { return '' }
}

function Read-MsiProperties {
    <# Reads the Property table of an MSI, or of an MST (opens the transform read-only). #>
    param([string]$Path, [switch]$IsTransform)
    $res = New-Map
    $res['ok'] = $false
    $res['error'] = ''
    $res['product_name'] = ''
    $res['product_version'] = ''
    $res['manufacturer'] = ''
    $res['product_code'] = ''
    $res['upgrade_code'] = ''
    $res['server_host'] = ''
    $res['location_id'] = ''
    $res['secret_properties'] = New-List
    $res['property_names'] = New-List
    $res['sc_thumbprint'] = ''
    $res['sc_hosts'] = New-List
    $allValues = New-List
    $inst = $null
    $db = $null
    try {
        $inst = New-Object -ComObject WindowsInstaller.Installer
        $mode = 0
        if ($IsTransform) { $mode = 32 }
        $db = $inst.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $inst, ([object[]]($Path, $mode)))
        $props = New-Object 'System.Collections.Hashtable' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        foreach ($rec in (Invoke-MsiQuery $db 'SELECT `Property`, `Value` FROM `Property`')) {
            $k = Get-RecString $rec 1
            $v = Get-RecString $rec 2
            if ($k) { $props[$k] = $v; $res['property_names'].Add($k) }
            if ($v) { $allValues.Add([string]$v) }
        }
        # MST files can also carry rows in an embedded _Property table; try it when nothing was read
        if ($props.Count -eq 0 -and $IsTransform) {
            foreach ($rec in (Invoke-MsiQuery $db 'SELECT `Property`, `Value` FROM `_Property`')) {
                $k = Get-RecString $rec 1
                $v = Get-RecString $rec 2
                if ($k) { $props[$k] = $v; $res['property_names'].Add($k) }
            }
        }
        $res['ok'] = $true
        foreach ($k in 'ProductCode', 'UpgradeCode') {
            if ($props.ContainsKey($k)) { $res[$k.Substring(0, 7).ToLowerInvariant() + '_code'] = ([string]$props[$k]).Trim().ToUpperInvariant() }
        }
        foreach ($k in 'ProductName', 'ProductVersion', 'Manufacturer') {
            if ($props.ContainsKey($k)) {
                $name = ($k.Substring(0, 1).ToLowerInvariant() + $k.Substring(1)) -replace 'productName', 'product_name' -replace 'productVersion', 'product_version'
                $res[$name] = Limit-Text ([string]$props[$k]) 120
            }
        }
        foreach ($k in $props.Keys) {
            $v = [string]$props[$k]
            if ($k -match '(?i)^SERVER(ADDRESS)?$' -and $v) { $res['server_host'] = ConvertTo-ServerHost $v }
            if ($k -match '(?i)^LOCATION(ID)?$' -and $v) { $res['location_id'] = $v.Trim() }
        }
        foreach ($k in $props.Keys) {
            $v = [string]$props[$k]
            if ($k -match '(?i)PASS|TOKEN|SECRET|KEY$' -and -not [string]::IsNullOrWhiteSpace($v)) {
                $sp = New-Map
                $sp['property'] = [string]$k
                $sp['fingerprint'] = Get-Fingerprint $v
                $res['secret_properties'].Add($sp)
            }
        }
        # registry rows: Automate server, and ScreenConnect client settings / service command line
        foreach ($rec in (Invoke-MsiQuery $db 'SELECT `Key`, `Name`, `Value` FROM `Registry`')) {
            $nm = Get-RecString $rec 2
            $v = Get-RecString $rec 3
            if (-not $res['server_host'] -and $nm -match '(?i)^ServerAddress$' -and $v -and $v -notmatch '^\[') { $res['server_host'] = ConvertTo-ServerHost $v }
            if ($v) { $allValues.Add([string]$nm + ' ' + [string]$v) }
        }
        foreach ($rec in (Invoke-MsiQuery $db 'SELECT `Name`, `Data` FROM `CustomAction`')) {
            $v = Get-RecString $rec 2
            if ($v -and $v -match '(?i)screenconnect|h=') { $allValues.Add([string]$v) }
        }
        foreach ($v in $allValues) {
            $tp = Get-ScThumbprint $v
            if ($tp -and -not $res['sc_thumbprint']) { $res['sc_thumbprint'] = $tp }
            foreach ($hm in [regex]::Matches([string]$v, '(?i)[?&]h=([a-z0-9.\-]+)')) {
                $h = $hm.Groups[1].Value.ToLowerInvariant()
                if (-not $res['sc_hosts'].Contains($h)) { $res['sc_hosts'].Add($h) }
            }
            foreach ($hm in [regex]::Matches([string]$v, '(?i)\b([a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.screenconnect\.com)\b')) {
                $h = $hm.Groups[1].Value.ToLowerInvariant()
                if (-not $res['sc_hosts'].Contains($h)) { $res['sc_hosts'].Add($h) }
            }
        }
    }
    catch {
        $res['error'] = Limit-Text $_.Exception.Message 200
    }
    finally {
        if ($db) { try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db) } catch { } }
        if ($inst) { try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($inst) } catch { } }
    }
    return $res
}

function Get-AgeDays {
    param([datetime]$When)
    try { return [int][Math]::Floor(((Get-Date).ToUniversalTime() - $When.ToUniversalTime()).TotalDays) }
    catch { return -1 }
}

$script:PayloadCache = New-Object 'System.Collections.Hashtable' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)

function Get-PayloadInfo {
    <# One file: size, age, hash, signature, version, MSI/MST properties, zip listing. Read-only. #>
    param([string]$Path)
    if ($script:PayloadCache.ContainsKey($Path)) { return $script:PayloadCache[$Path] }
    $p = New-Map
    $p['path'] = ConvertTo-Ascii $Path
    $p['name'] = ''
    $p['kind'] = 'other'
    $p['exists'] = $false
    $p['is_dir'] = $false
    $p['size_bytes'] = 0
    $p['last_write_utc'] = ''
    $p['age_days'] = -1
    $p['sha256'] = ''
    $p['signature'] = ''
    $p['signer'] = ''
    $p['file_version'] = ''
    $p['product_version'] = ''
    $p['msi'] = $null
    $p['zip_entries'] = New-List
    $p['error'] = ''
    $p['access'] = 'unknown'
    try { $p['name'] = [IO.Path]::GetFileName($Path) } catch { }
    $ext = ''
    try { $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant() } catch { }
    switch ($ext) {
        '.msi' { $p['kind'] = 'msi' }
        '.mst' { $p['kind'] = 'mst' }
        '.exe' { $p['kind'] = 'exe' }
        '.zip' { $p['kind'] = 'zip' }
        '.bat' { $p['kind'] = 'script' }
        '.cmd' { $p['kind'] = 'script' }
        '.ps1' { $p['kind'] = 'script' }
        '.vbs' { $p['kind'] = 'script' }
    }
    try {
        $fi = $null
        try { $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
        catch {
            $em = [string]$_.Exception.Message
            if ($_.Exception -is [UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or $em -match '(?i)access is denied|access denied|unauthorized') { $p['access'] = 'denied'; $p['error'] = 'access denied' }
            elseif ($_.Exception -is [System.Management.Automation.ItemNotFoundException] -or $em -match '(?i)does not exist|cannot find') { $p['access'] = 'missing' }
            else { $p['access'] = 'error'; $p['error'] = Limit-Text $em 200 }
        }
        if ($fi) {
            $p['access'] = 'ok'
            $p['exists'] = $true
            if ($fi.PSIsContainer) { $p['is_dir'] = $true }
            else {
                $p['size_bytes'] = [int64]$fi.Length
                $p['last_write_utc'] = $fi.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                $p['age_days'] = Get-AgeDays $fi.LastWriteTimeUtc
                if ($fi.Length -lt 500MB) { $p['sha256'] = Get-FileSha256 $fi.FullName }
                if ($p['kind'] -in 'msi', 'exe', 'script', 'mst') {
                    $sig = Get-SignatureInfo $fi.FullName
                    $p['signature'] = $sig['status']
                    $p['signer'] = $sig['signer']
                }
                try {
                    $vi = $fi.VersionInfo
                    if ($vi) { $p['file_version'] = [string]$vi.FileVersion; if (-not $p['product_version']) { $p['product_version'] = [string]$vi.ProductVersion } }
                }
                catch { }
                if ($p['kind'] -eq 'msi') {
                    $mp = Read-MsiProperties $fi.FullName
                    $p['msi'] = $mp
                    if ($mp['product_version']) { $p['product_version'] = $mp['product_version'] }
                }
                elseif ($p['kind'] -eq 'mst') {
                    $p['msi'] = Read-MsiProperties $fi.FullName -IsTransform
                }
                elseif ($p['kind'] -eq 'zip') {
                    try {
                        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
                        $zip = [IO.Compression.ZipFile]::OpenRead($fi.FullName)
                        try {
                            foreach ($en in $zip.Entries) {
                                if ($p['zip_entries'].Count -ge 50) { break }
                                $ze = New-Map
                                $ze['name'] = ConvertTo-Ascii $en.FullName
                                $ze['size_bytes'] = [int64]$en.Length
                                $p['zip_entries'].Add($ze)
                            }
                        }
                        finally { $zip.Dispose() }
                    }
                    catch { $p['error'] = 'zip read failed' }
                }
            }
        }
    }
    catch { $p['error'] = Limit-Text $_.Exception.Message 200 }
    $script:PayloadCache[$Path] = $p
    return $p
}

function Get-ScriptAnalysis {
    <# Reads a script file and summarises what it does. Content is masked before it leaves the function. #>
    param([string]$Path)
    $a = New-Map
    $a['path'] = ConvertTo-Ascii $Path
    $a['readable'] = $false
    $a['line_count'] = 0
    $a['referenced_paths'] = New-List
    $a['info'] = $null
    $a['secret_findings'] = New-List
    $a['calls'] = New-List
    $a['only_if_missing_logic'] = 'none'
    $a['masked_excerpt'] = ''
    $text = Read-TextFileSafe -Path $Path -MaxKB $MaxFileReadKB
    if ($null -eq $text) { return $a }
    $a['readable'] = $true
    $a['line_count'] = ($text -split "`r?`n").Count
    $a['info'] = Get-DeployInfo $text
    foreach ($u in (Get-UncPaths $text)) { $a['referenced_paths'].Add($u) }
    foreach ($f in (Find-SecretFindings -Text $text -Where ([IO.Path]::GetFileName($Path)))) { $a['secret_findings'].Add($f) }
    foreach ($line in ($text -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -eq '' -or $t -match '^(?i)(rem\b|::|#)') { continue }
        if ($t -match '(?i)msiexec|Agent_Install|LTService|LTSvc|LabTech|Deployment\.aspx|DownloadFile|Start-BitsTransfer|Invoke-WebRequest|Expand-Archive|\\') {
            if ($a['calls'].Count -lt 25) { $a['calls'].Add((Limit-Text (Hide-Secrets $t) 300)) }
        }
    }
    # only-if-missing logic: does the script skip the install when LTService exists?
    if ($a['info']['checks_ltservice']) {
        $a['only_if_missing_logic'] = 'checks LTService'
        if ($text -match '(?is)if\s+not\s+errorlevel\s+1\s*\(\s*(?:echo[^\r\n]*\s*)?(?:exit|goto)' -or
            $text -match '(?is)if\s+exist[^\r\n]*LTService[^\r\n]*\s*(?:exit|goto)' -or
            $text -match '(?is)if\s*\(\s*(?:Get-Service|\(Get-Service)[^)]*LTService[^)]*\)\s*\{\s*(?:[^}]*)(?:return|exit)' -or
            $text -match '(?i)LTService[^\r\n]*(?:already|present|installed|exists)') {
            $a['only_if_missing_logic'] = 'skips install when LTService present'
        }
        if ($text -match '(?is)if\s+errorlevel\s+1\s*\(\s*(?:echo[^\r\n]*\s*)?(?:exit|goto)\b' ) {
            $a['only_if_missing_logic'] = 'inverted: exits when LTService is missing'
        }
    }
    $masked = Hide-Secrets $text
    $a['masked_excerpt'] = Limit-Text ($masked -replace "`r?`n", ' | ') 600
    return $a
}

function Get-ShareRoot {
    <# \\server\share\folder\file -> \\server\share ; also returns server and share. #>
    param([string]$Unc)
    $m = [regex]::Match([string]$Unc, '^\\\\([^\\]+\\[^\\]+)')
    if ($m.Success) { return ('\\' + $m.Groups[1].Value) }
    return ''
}

function Test-UncByIp {
    param([string]$Unc)
    return [bool]([string]$Unc -match '^\\\\\d{1,3}(\.\d{1,3}){3}\\')
}

function ConvertTo-PrincipalLabel {
    param([string]$Name)
    if (-not $Name) { return '' }
    return (ConvertTo-Ascii $Name)
}

function Get-NtfsPermissionSummary {
    param([string]$Path)
    $s = New-Map
    $s['ok'] = $false
    $s['entries'] = New-List
    $s['domain_computers_read'] = 'unknown'
    $s['broad_write'] = New-List
    $s['error'] = ''
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $s['ok'] = $true
        $dcRead = $false
        $dcSeen = $false
        foreach ($ace in $acl.Access) {
            $id = ConvertTo-PrincipalLabel ([string]$ace.IdentityReference)
            $rights = [string]$ace.FileSystemRights
            $type = [string]$ace.AccessControlType
            if ($s['entries'].Count -lt 40) {
                $e = New-Map
                $e['identity'] = $id
                $e['rights'] = $rights
                $e['type'] = $type
                $e['inherited'] = [bool]$ace.IsInherited
                $s['entries'].Add($e)
            }
            $isBroad = ($id -match '(?i)\\(Everyone|Authenticated Users|Domain Users|Users)$' -or $id -match '(?i)^(Everyone|Authenticated Users)$')
            $isDC = ($id -match '(?i)Domain Computers$' -or $id -match '(?i)\\Domain Computers$')
            $canRead = ($rights -match '(?i)Read|FullControl|Modify|GenericAll|GenericRead')
            $canWrite = ($rights -match '(?i)Write|FullControl|Modify|ChangePermissions|TakeOwnership|Delete|GenericAll|CreateFiles|AppendData')
            if ($isDC) {
                $dcSeen = $true
                if ($type -eq 'Allow' -and $canRead) { $dcRead = $true }
                if ($type -eq 'Deny' -and $canRead) { $dcRead = $false }
            }
            if ($id -match '(?i)\\(Authenticated Users|Everyone)$' -and $type -eq 'Allow' -and $canRead -and -not $dcSeen) {
                # Authenticated Users includes Domain Computers
                $dcRead = $true
            }
            if ($isBroad -and $type -eq 'Allow' -and $canWrite) {
                if (-not $s['broad_write'].Contains($id)) { $s['broad_write'].Add($id) }
            }
        }
        if ($dcRead) { $s['domain_computers_read'] = 'yes' } else { $s['domain_computers_read'] = 'no' }
    }
    catch { $s['error'] = Limit-Text $_.Exception.Message 200 }
    return $s
}

function Get-SharePermissionSummary {
    param([string]$Server, [string]$Share)
    $s = New-Map
    $s['ok'] = $false
    $s['entries'] = New-List
    $s['domain_computers_read'] = 'unknown'
    $s['broad_write'] = New-List
    $s['error'] = ''
    try {
        $acc = $null
        if (Get-Command Get-SmbShareAccess -ErrorAction SilentlyContinue) {
            $local = ([string]$env:COMPUTERNAME)
            if ($Server -ieq $local -or $Server -ieq [string]$env:USERDNSDOMAIN -or $Server -match '^\d+\.\d+\.\d+\.\d+$' -or $Share -match '^(?i:SYSVOL|NETLOGON)$') {
                try { $acc = Get-SmbShareAccess -Name $Share -ErrorAction Stop }
                catch {
                    try { $acc = Get-SmbShareAccess -Name $Share -CimSession $Server -ErrorAction Stop } catch { $acc = $null }
                }
            }
            else {
                try { $acc = Get-SmbShareAccess -Name $Share -CimSession $Server -ErrorAction Stop } catch { $acc = $null }
            }
        }
        if ($null -eq $acc) { $s['error'] = 'share permissions not readable'; return $s }
        $s['ok'] = $true
        $dcRead = $false
        foreach ($a in $acc) {
            $id = ConvertTo-PrincipalLabel ([string]$a.AccountName)
            $right = [string]$a.AccessRight
            $type = [string]$a.AccessControlType
            if ($s['entries'].Count -lt 40) {
                $e = New-Map
                $e['identity'] = $id
                $e['rights'] = $right
                $e['type'] = $type
                $s['entries'].Add($e)
            }
            $canRead = ($right -match '(?i)Read|Change|Full')
            $canWrite = ($right -match '(?i)Change|Full')
            if ($type -eq 'Allow' -and $canRead -and $id -match '(?i)Domain Computers$|Authenticated Users$|Everyone$') { $dcRead = $true }
            if ($type -eq 'Allow' -and $canWrite -and $id -match '(?i)\\(Everyone|Authenticated Users|Domain Users|Users)$|^(Everyone|Authenticated Users)$') {
                if (-not $s['broad_write'].Contains($id)) { $s['broad_write'].Add($id) }
            }
        }
        if ($dcRead) { $s['domain_computers_read'] = 'yes' } else { $s['domain_computers_read'] = 'no' }
    }
    catch { $s['error'] = Limit-Text $_.Exception.Message 200 }
    return $s
}

function Get-FolderListing {
    param([string]$Path, [int]$Max = 300)
    $out = New-List
    $script:ListingTruncated = $false
    try {
        $items = Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue | Sort-Object FullName
        foreach ($i in $items) {
            if ($out.Count -ge $Max) { $script:ListingTruncated = $true; break }
            $f = New-Map
            $f['path'] = ConvertTo-Ascii ([string]$i.FullName)
            $f['is_dir'] = [bool]$i.PSIsContainer
            if ($i.PSIsContainer) { $f['size_bytes'] = 0; $f['age_days'] = Get-AgeDays $i.LastWriteTimeUtc }
            else {
                $pi = Get-PayloadInfo $i.FullName
                $f['size_bytes'] = $pi['size_bytes']
                $f['age_days'] = $pi['age_days']
                $f['kind'] = $pi['kind']
                $f['signature'] = $pi['signature']
                $f['signer'] = $pi['signer']
                $f['product_version'] = $pi['product_version']
                $f['sha256'] = $pi['sha256']
            }
            $f['last_write_utc'] = $i.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            $out.Add($f)
        }
    }
    catch { }
    return ,$out
}

function Resolve-GpoFilePath {
    <# Turns a script reference into a readable path. Relative names are relative to the GPO startup folder. #>
    param([string]$Ref, [string]$StartupDir, [string]$ScriptsDir)
    if ([string]::IsNullOrWhiteSpace($Ref)) { return '' }
    $r = $Ref.Trim().Trim('"')
    $r = [Environment]::ExpandEnvironmentVariables($r)
    if ($r -match '^\\\\' -or $r -match '^[A-Za-z]:\\') { return $r }
    if ($StartupDir -and (Test-Path -LiteralPath (Join-Path $StartupDir $r))) { return (Join-Path $StartupDir $r) }
    if ($ScriptsDir -and (Test-Path -LiteralPath (Join-Path $ScriptsDir $r))) { return (Join-Path $ScriptsDir $r) }
    if ($StartupDir) { return (Join-Path $StartupDir $r) }
    return $r
}

# ---------------------------------------------------------------- DC discovery (read-only)
function Get-DomainInfo {
    $d = New-Map
    $d['dns'] = ''
    $d['dn'] = ''
    $d['netbios'] = ''
    $d['sysvol_root'] = ''
    try {
        $dom = [DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
        $d['dns'] = [string]$dom.Name
    }
    catch { }
    if (-not $d['dns']) { $d['dns'] = [string]$env:USERDNSDOMAIN }
    try {
        $root = [ADSI]'LDAP://RootDSE'
        $d['dn'] = [string]$root.Properties['defaultNamingContext'].Value
    }
    catch { }
    if ($d['dns']) { $d['sysvol_root'] = '\\' + $d['dns'] + '\SYSVOL\' + $d['dns'] + '\Policies' }
    try { $d['netbios'] = [string]$env:USERDOMAIN } catch { }
    return $d
}

function Get-LdapObject {
    param([string]$Dn)
    try { return ([ADSI]('LDAP://' + $Dn)) } catch { return $null }
}

function Get-GpoAdAttributes {
    param([string]$Guid, [string]$DomainDn)
    $r = New-Map
    $r['wmi_filter_ref'] = ''
    $r['flags'] = ''
    if (-not $Guid -or -not $DomainDn) { return $r }
    $o = Get-LdapObject ('CN=' + $Guid + ',CN=Policies,CN=System,' + $DomainDn)
    if ($o) {
        try { $r['wmi_filter_ref'] = [string]$o.Properties['gPCWQLFilter'].Value } catch { }
        try { $r['flags'] = [string]$o.Properties['flags'].Value } catch { }
    }
    return $r
}

function Get-WmiFilterInfo {
    <# gPCWQLFilter looks like [domain;{GUID};0]. Returns name + query. #>
    param([string]$Ref, [string]$DomainDn)
    $r = New-Map
    $r['name'] = ''
    $r['query'] = ''
    $r['id'] = ''
    if ([string]::IsNullOrWhiteSpace($Ref) -or -not $DomainDn) { return $r }
    $m = [regex]::Match($Ref, '\{([0-9A-Fa-f\-]+)\}')
    if (-not $m.Success) { return $r }
    $r['id'] = '{' + $m.Groups[1].Value.ToUpperInvariant() + '}'
    try {
        $searcher = New-Object DirectoryServices.DirectorySearcher
        $searcher.SearchRoot = [ADSI]('LDAP://CN=SOM,CN=WMIPolicy,CN=System,' + $DomainDn)
        $searcher.Filter = '(msWMI-ID=' + $r['id'] + ')'
        [void]$searcher.PropertiesToLoad.Add('msWMI-Name')
        [void]$searcher.PropertiesToLoad.Add('msWMI-Parm2')
        $hit = $searcher.FindOne()
        if ($hit) {
            $r['name'] = [string]$hit.Properties['mswmi-name'][0]
            $r['query'] = [string]$hit.Properties['mswmi-parm2'][0]
        }
    }
    catch { Add-Warn ('WMI filter lookup failed: ' + $_.Exception.Message) }
    return $r
}

function Get-WmiFilterVerdict {
    <# Rough read of a WMI filter query: does it exclude everything, or only servers? #>
    param([string]$Query)
    if ([string]::IsNullOrWhiteSpace($Query)) { return '' }
    $q = $Query
    if ($q -match '(?i)ProductType\s*=\s*"?1"?' -and $q -notmatch '(?i)ProductType\s*=\s*"?[23]"?') { return 'workstations only' }
    if ($q -match '(?i)ProductType\s*=\s*"?[23]"?' -and $q -notmatch '(?i)ProductType\s*=\s*"?1"?') { return 'servers/DCs only' }
    if ($q -match '(?i)ProductType\s*=\s*"?1"?.*ProductType\s*=\s*"?[23]"?' -or $q -match '(?i)ProductType\s*=\s*"?[23]"?.*ProductType\s*=\s*"?1"?') { return 'workstations and servers' }
    if ($q -match '(?i)WHERE\s+1\s*=\s*0' -or $q -match '(?i)FALSE') { return 'excludes everything' }
    return 'custom'
}

function Get-LinkComputerCount {
    param([string]$SomDn, [string]$DomainDn)
    if (-not $SomDn) { return -1 }
    try {
        $searcher = New-Object DirectoryServices.DirectorySearcher
        $searcher.SearchRoot = [ADSI]('LDAP://' + $SomDn)
        $searcher.Filter = '(&(objectCategory=computer))'
        $searcher.PageSize = 500
        $searcher.SearchScope = 'Subtree'
        [void]$searcher.PropertiesToLoad.Add('cn')
        $n = 0
        foreach ($x in $searcher.FindAll()) { $n++ }
        return $n
    }
    catch { return -1 }
}

function ConvertTo-SomDn {
    <# SOMPath in reports is like "domain/OU" or the domain name; resolve via LDAP search on canonical-ish names is unreliable,
       so use the gPLink scan results instead when available. #>
    param([string]$SomPath)
    return ''
}

function Get-GpLinkMap {
    <# Scans domain, OUs and sites for gPLink. Returns GUID -> list of links with DN, enabled, enforced, computer count. #>
    param([string]$DomainDn)
    $map = New-Object 'System.Collections.Hashtable' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    if (-not $DomainDn) { return $map }
    $roots = New-List
    $roots.Add($DomainDn)
    try {
        $conf = [string]([ADSI]'LDAP://RootDSE').Properties['configurationNamingContext'].Value
        if ($conf) { $roots.Add('CN=Sites,' + $conf) }
    }
    catch { }
    foreach ($base in $roots) {
        try {
            $searcher = New-Object DirectoryServices.DirectorySearcher
            $searcher.SearchRoot = [ADSI]('LDAP://' + $base)
            $searcher.Filter = '(gPLink=*)'
            $searcher.PageSize = 500
            [void]$searcher.PropertiesToLoad.Add('gPLink')
            [void]$searcher.PropertiesToLoad.Add('distinguishedName')
            [void]$searcher.PropertiesToLoad.Add('name')
            foreach ($hit in $searcher.FindAll()) {
                $dn = [string]$hit.Properties['distinguishedname'][0]
                $gpl = [string]$hit.Properties['gplink'][0]
                foreach ($m in [regex]::Matches($gpl, '(?i)\[LDAP://[^;]*?(\{[0-9A-F\-]{36}\})[^;]*;(\d)\]')) {
                    $guid = $m.Groups[1].Value.ToUpperInvariant()
                    $opt = [int]$m.Groups[2].Value
                    $l = New-Map
                    $l['target_dn'] = ConvertTo-Ascii $dn
                    $l['enabled'] = -not (($opt -band 1) -eq 1)
                    $l['enforced'] = (($opt -band 2) -eq 2)
                    $l['computer_count'] = -1
                    if (-not $map.ContainsKey($guid)) { $map[$guid] = (New-List) }
                    $map[$guid].Add($l)
                }
            }
        }
        catch { Add-Warn ('gPLink scan failed on ' + $base + ': ' + $_.Exception.Message) }
    }
    return $map
}

function Get-DomainComputerCount {
    param([string]$DomainDn)
    if (-not $DomainDn) { return -1 }
    return (Get-LinkComputerCount -SomDn $DomainDn -DomainDn $DomainDn)
}

function Get-SmbDialectInfo {
    $r = New-Map
    $r['smb1_server_enabled'] = 'unknown'
    try {
        $k = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction Stop
        if ($null -ne $k.SMB1) { if ([int]$k.SMB1 -eq 0) { $r['smb1_server_enabled'] = 'no' } else { $r['smb1_server_enabled'] = 'yes' } }
        else { $r['smb1_server_enabled'] = 'default' }
    }
    catch { }
    return $r
}

# ---------------------------------------------------------------- per-GPO analysis
function Add-Finding {
    param($List, [string]$Severity, [string]$Code, [string]$Message)
    $f = New-Map
    $f['severity'] = $Severity
    $f['code'] = $Code
    $f['message'] = Limit-Text $Message 700
    foreach ($x in $List) { if ($x['code'] -eq $Code -and $x['message'] -eq $f['message']) { return } }
    $List.Add($f)
}

function Get-ExpectedLocationList {
    $out = New-List
    foreach ($p in ([string]$ExpectedLocationIds -split '[,; ]+')) {
        if ($p -match '^\d+$') { $out.Add($p) }
    }
    return ,$out
}

function Test-ExpectedLocation {
    param([string]$LocationId)
    $exp = Get-ExpectedLocationList
    if ($exp.Count -eq 0 -or -not $LocationId) { return 'unknown' }
    if ($exp.Contains($LocationId)) { return 'match' }
    return 'mismatch'
}

function Get-SysvolFiles {
    param([string]$PolicyDir)
    $out = New-List
    if (-not $PolicyDir -or -not (Test-Path -LiteralPath $PolicyDir)) { return ,$out }
    try {
        foreach ($f in (Get-ChildItem -LiteralPath $PolicyDir -Recurse -File -Force -ErrorAction SilentlyContinue)) {
            if ($out.Count -ge 400) { break }
            $out.Add($f)
        }
    }
    catch { }
    return ,$out
}

function Invoke-GpoScan {
    param($Gpo, $Domain, $LinkMap)
    $guid = ([string]$Gpo.Id).ToUpperInvariant()
    if ($guid -and -not $guid.StartsWith('{')) { $guid = '{' + $guid + '}' }
    $xml = ''
    try { $xml = [string](Get-GPOReport -Guid $Gpo.Id -ReportType Xml -ErrorAction Stop) }
    catch { Add-Warn ('Get-GPOReport failed for ' + $Gpo.DisplayName + ': ' + $_.Exception.Message) }
    $rep = ConvertFrom-GpoReportXml $xml
    if (-not $rep['name']) { $rep['name'] = [string]$Gpo.DisplayName }
    if (-not $rep['guid']) { $rep['guid'] = $guid }
    $policyDir = ''
    if ($Domain['sysvol_root']) { $policyDir = Join-Path $Domain['sysvol_root'] $guid }
    $files = Get-SysvolFiles $policyDir

    $methods = New-List
    $keywords = New-List
    $refs = New-List          # referenced paths (UNC or resolved)
    $scripts = New-List       # script analyses
    $gppItems = New-List
    $evidence = New-List
    $matched = $false

    foreach ($k in (Get-AutomateKeywords ($rep['name'] + ' ' + [string]$Gpo.Description))) { if (-not $keywords.Contains($k)) { $keywords.Add($k) } ; $matched = $true }

    # software installation (Automate agent or ScreenConnect client packages)
    $swMatched = $false
    foreach ($pkg in $rep['software_packages']) {
        $txt = [string]$pkg['name'] + ' ' + [string]$pkg['path']
        $msiEv = $null
        if ([string]$pkg['path'] -match '(?i)\.msi$') {
            $ppi = Get-PayloadInfo ([string]$pkg['path'])
            if ($ppi['msi']) { $msiEv = $ppi['msi'] }
        }
        $prod = Get-ContentProduct -Msi $msiEv -NameText ([string]$pkg['name']) -PathText ([string]$pkg['path'])
        $pkg['product'] = $prod
        if ($prod -eq 'automate' -or $prod -eq 'screenconnect') {
            $matched = $true
            $swMatched = $true
            if (-not $methods.Contains('software-installation')) { $methods.Add('software-installation') }
            foreach ($k in (Get-AutomateKeywords $txt)) { if (-not $keywords.Contains($k)) { $keywords.Add($k) } }
            if ($prod -eq 'screenconnect' -and -not $keywords.Contains('ScreenConnect')) { $keywords.Add('ScreenConnect') }
            $evidence.Add('software installation: ' + (Limit-Text $txt 200))
        }
    }
    if ($swMatched) {
        # exact paths from the report (keeps spaces, e.g. "ClientSetup (5).msi"); include sibling packages of the same GPO
        foreach ($pkg in $rep['software_packages']) {
            if ($pkg['path'] -and -not $refs.Contains([string]$pkg['path'])) { $refs.Add([string]$pkg['path']) }
            foreach ($t in $pkg['transforms']) { if ($t -and -not $refs.Contains([string]$t)) { $refs.Add([string]$t) } }
        }
    }

    # report scripts (startup etc.)
    foreach ($s in $rep['report_scripts']) {
        $line = [string]$s['command'] + ' ' + [string]$s['parameters']
        if ((Test-AutomateText $line) -or (Test-ScreenConnectText $line)) {
            $matched = $true
            if (-not $methods.Contains('startup-script')) { $methods.Add('startup-script') }
        }
    }

    # SYSVOL files: scripts.ini, psscripts.ini, GPP xml, script files
    $scriptsDir = ''
    $startupDir = ''
    if ($policyDir) {
        $scriptsDir = Join-Path $policyDir 'Machine\Scripts'
        $startupDir = Join-Path $scriptsDir 'Startup'
    }
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($policyDir.Length).TrimStart('\')
        $leaf = $f.Name
        if ($leaf -match '^(?i:scripts\.ini|psscripts\.ini)$') {
            $txt = Read-TextFileSafe $f.FullName
            $scope = 'Machine'
            if ($rel -match '^(?i:User\\)') { $scope = 'User' }
            $isPs = ($leaf -match '^(?i:psscripts\.ini)$')
            foreach ($e in (ConvertFrom-ScriptsIni $txt)) {
                $line = [string]$e['cmdline'] + ' ' + [string]$e['parameters']
                $resolved = Resolve-GpoFilePath -Ref ([string]$e['cmdline']) -StartupDir $startupDir -ScriptsDir $scriptsDir
                $body = ''
                if ($resolved -and (Test-Path -LiteralPath $resolved -PathType Leaf)) { $body = [string](Read-TextFileSafe -Path $resolved -MaxKB $MaxFileReadKB) }
                $msiProd = ''
                foreach ($u in (Get-UncPaths ($line + "`n" + $body))) {
                    if ($u -match '(?i)\.(msi|mst)$') {
                        $upi = Get-PayloadInfo $u
                        $cp = Get-ContentProduct -Msi $upi['msi'] -PathText $u
                        if ($cp -eq 'automate' -or $cp -eq 'screenconnect') { $msiProd = $cp }
                    }
                }
                if ($msiProd -or (Test-AutomateText $line) -or (Test-AutomateText $body) -or (Test-AutomateText ([string]$e['cmdline'])) -or (Test-ScreenConnectText ($line + ' ' + $body))) {
                    $matched = $true
                    $meth = $scope.ToLowerInvariant() + '-' + ([string]$e['section']).ToLowerInvariant() + '-script'
                    if ($isPs) { $meth = $meth + ' (PowerShell)' }
                    if (-not $methods.Contains($meth)) { $methods.Add($meth) }
                    foreach ($k in (Get-AutomateKeywords ($line + ' ' + $body))) { if (-not $keywords.Contains($k)) { $keywords.Add($k) } }
                    $sa = New-Map
                    $sa['source'] = ConvertTo-Ascii $rel
                    $sa['section'] = [string]$e['section']
                    $sa['scope'] = $scope
                    $sa['cmdline'] = Limit-Text (Hide-Secrets ([string]$e['cmdline'])) 300
                    $sa['parameters'] = Limit-Text (Hide-Secrets ([string]$e['parameters'])) 300
                    $sa['resolved_path'] = ConvertTo-Ascii $resolved
                    $sa['script_exists'] = [bool]($resolved -and (Test-Path -LiteralPath $resolved -PathType Leaf))
                    $sa['analysis'] = $null
                    if ($sa['script_exists']) { $sa['analysis'] = Get-ScriptAnalysis $resolved }
                    else { $sa['analysis'] = $null }
                    $sa['line_info'] = Get-DeployInfo ($line + "`n" + $body)
                    foreach ($u in (Get-UncPaths ($line + "`n" + $body))) { if (-not $refs.Contains($u)) { $refs.Add($u) } }
                    if ($sa['analysis']) { foreach ($u in $sa['analysis']['referenced_paths']) { if (-not $refs.Contains($u)) { $refs.Add($u) } } }
                    $scripts.Add($sa)
                }
            }
            continue
        }
        if ($leaf -match '(?i)\.xml$' -and $rel -match '(?i)Preferences') {
            $kind = 'gpp'
            if ($rel -match '(?i)ScheduledTasks') { $kind = 'gpp-scheduled-task' }
            elseif ($rel -match '(?i)\\Files\\') { $kind = 'gpp-files' }
            elseif ($rel -match '(?i)Registry') { $kind = 'gpp-registry' }
            elseif ($rel -match '(?i)Services') { $kind = 'gpp-services' }
            $txt = Read-TextFileSafe $f.FullName
            foreach ($it in (ConvertFrom-GppXml -Xml $txt -Kind $kind)) {
                $t = [string]$it['name'] + ' ' + [string]$it['text']
                # scheduled tasks often call a script stored in the GPO; follow it
                $body = ''
                foreach ($u in (Get-UncPaths $t)) {
                    if ($u -match '(?i)\.(bat|cmd|ps1|vbs)$' -and (Test-Path -LiteralPath $u -PathType Leaf)) { $body += "`n" + [string](Read-TextFileSafe -Path $u -MaxKB $MaxFileReadKB) }
                }
                $msiProd = ''
                foreach ($u in (Get-UncPaths ($t + "`n" + $body))) {
                    if ($u -match '(?i)\.(msi|mst)$') {
                        $upi = Get-PayloadInfo $u
                        $cp = Get-ContentProduct -Msi $upi['msi'] -PathText $u
                        if ($cp -eq 'automate' -or $cp -eq 'screenconnect') { $msiProd = $cp }
                    }
                }
                if ($msiProd -or (Test-AutomateText $t) -or (Test-AutomateText $body) -or (Test-ScreenConnectText ($t + ' ' + $body))) {
                    $matched = $true
                    if (-not $methods.Contains($kind)) { $methods.Add($kind) }
                    foreach ($k in (Get-AutomateKeywords ($t + $body))) { if (-not $keywords.Contains($k)) { $keywords.Add($k) } }
                    $gi = New-Map
                    $gi['kind'] = $kind
                    $gi['item_type'] = [string]$it['item_type']
                    $gi['name'] = Limit-Text ([string]$it['name']) 120
                    $gi['action'] = [string]$it['action']
                    $gi['disabled'] = [bool]$it['disabled']
                    $gi['text'] = Limit-Text (Hide-Secrets $t) 500
                    $gi['info'] = Get-DeployInfo ($t + $body)
                    $gi['called_scripts'] = New-List
                    foreach ($u in (Get-UncPaths ($t + $body))) { if (-not $refs.Contains($u)) { $refs.Add($u) } }
                    foreach ($u in (Get-UncPaths $t)) {
                        if ($u -match '(?i)\.(bat|cmd|ps1|vbs)$') {
                            $cs = New-Map
                            $cs['path'] = ConvertTo-Ascii $u
                            $cs['exists'] = [bool](Test-Path -LiteralPath $u -PathType Leaf)
                            $cs['analysis'] = $null
                            if ($cs['exists']) { $cs['analysis'] = Get-ScriptAnalysis $u }
                            $gi['called_scripts'].Add($cs)
                        }
                    }
                    $gppItems.Add($gi)
                }
            }
            continue
        }
        if ($leaf -match '(?i)\.(bat|cmd|ps1|vbs)$') {
            $body = [string](Read-TextFileSafe -Path $f.FullName -MaxKB $MaxFileReadKB)
            if ((Test-AutomateText $body) -or (Test-ScreenConnectText $body)) {
                $matched = $true
                foreach ($k in (Get-AutomateKeywords $body)) { if (-not $keywords.Contains($k)) { $keywords.Add($k) } }
                $already = $false
                foreach ($s in $scripts) { if ([string]$s['resolved_path'] -ieq $f.FullName) { $already = $true } }
                foreach ($gi in $gppItems) { foreach ($cs in $gi['called_scripts']) { if ([string]$cs['path'] -ieq $f.FullName) { $already = $true } } }
                if (-not $already) {
                    $sa = New-Map
                    $sa['source'] = ConvertTo-Ascii $rel
                    $sa['section'] = ''
                    $sa['scope'] = ''
                    $sa['cmdline'] = ConvertTo-Ascii $leaf
                    $sa['parameters'] = ''
                    $sa['resolved_path'] = ConvertTo-Ascii $f.FullName
                    $sa['script_exists'] = $true
                    $sa['analysis'] = Get-ScriptAnalysis $f.FullName
                    $sa['line_info'] = Get-DeployInfo $body
                    $sa['orphan'] = $true
                    foreach ($u in (Get-UncPaths $body)) { if (-not $refs.Contains($u)) { $refs.Add($u) } }
                    $scripts.Add($sa)
                    if ($methods.Count -eq 0) { $methods.Add('script-file-in-sysvol (not referenced by scripts.ini)') }
                }
            }
            continue
        }
        $fileProd = ''
        if ($leaf -match '(?i)\.(msi|mst)$') {
            $fpi = Get-PayloadInfo $f.FullName
            $fileProd = Get-ContentProduct -Msi $fpi['msi'] -PathText $leaf
        }
        if ($leaf -match '(?i)\.(msi|mst|exe|zip)$' -and ($fileProd -eq 'automate' -or $fileProd -eq 'screenconnect' -or (Test-AutomateText $leaf) -or (Test-ScreenConnectText $leaf))) {
            $matched = $true
            if (-not $refs.Contains($f.FullName)) { $refs.Add($f.FullName) }
        }
    }

    # fallback: any Automate keyword anywhere in the report XML (registry settings etc.)
    if (-not $matched -and (Test-AutomateText $rep['all_text'])) {
        # ignore the word Automate in unrelated contexts only if nothing else matches? keep, flagged as reference
        $kw = Get-AutomateKeywords $rep['all_text']
        $strong = $false
        foreach ($k in $kw) { if ($k -ne 'Automate') { $strong = $true } }
        if ($strong -or ($rep['name'] -match '(?i)automate|labtech')) {
            $matched = $true
            if (-not $methods.Contains('other-reference')) { $methods.Add('other-reference') }
            foreach ($k in $kw) { if (-not $keywords.Contains($k)) { $keywords.Add($k) } }
            foreach ($u in (Get-UncPaths $rep['all_text'])) { if ($u -notmatch '(?i)\.aas$' -and -not $refs.Contains($u)) { $refs.Add($u) } }
        }
    }
    # ScreenConnect: scripts / scheduled tasks / any report reference
    if (-not $matched -and (Test-ScreenConnectText $rep['all_text'])) {
        $matched = $true
        if (-not $methods.Contains('other-reference')) { $methods.Add('other-reference') }
        if (-not $keywords.Contains('ScreenConnect')) { $keywords.Add('ScreenConnect') }
        foreach ($u in (Get-UncPaths $rep['all_text'])) { if ($u -notmatch '(?i)\.aas$' -and -not $refs.Contains($u)) { $refs.Add($u) } }
    }
    if (-not $matched) { return $null }

    $g = New-Map
    $g['name'] = ConvertTo-Ascii $rep['name']
    $g['guid'] = $rep['guid']
    $g['status'] = [string]$Gpo.GpoStatus
    $g['computer_enabled'] = [bool]$rep['computer_enabled']
    $g['user_enabled'] = [bool]$rep['user_enabled']
    $g['created'] = [string]$rep['created']
    $g['modified'] = [string]$rep['modified']
    if (-not $g['modified']) { try { $g['modified'] = $Gpo.ModificationTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { } }
    $g['methods'] = $methods
    $g['keywords'] = $keywords
    $g['evidence'] = $evidence
    $g['loopback'] = [string]$rep['loopback']
    $g['report_parse_error'] = [string]$rep['parse_error']

    # links: prefer gPLink scan (has DN + options); fall back to report LinksTo
    $links = New-List
    if ($LinkMap -and $LinkMap.ContainsKey($rep['guid'])) {
        foreach ($l in $LinkMap[$rep['guid']]) {
            $l['computer_count'] = Get-LinkComputerCount -SomDn $l['target_dn'] -DomainDn $Domain['dn']
            $links.Add($l)
        }
    }
    elseif ($rep['links'].Count -gt 0) {
        foreach ($l in $rep['links']) {
            $x = New-Map
            $x['target_dn'] = ConvertTo-Ascii ([string]$l['som_path'])
            $x['som_name'] = ConvertTo-Ascii ([string]$l['som_name'])
            $x['enabled'] = [bool]$l['enabled']
            $x['enforced'] = [bool]$l['enforced']
            $x['computer_count'] = -1
            $links.Add($x)
        }
    }
    $g['links'] = $links
    $sec = New-List
    foreach ($s in $rep['security_filtering']) { $sec.Add((ConvertTo-Ascii $s)) }
    $g['security_filtering'] = $sec

    $ad = Get-GpoAdAttributes -Guid $rep['guid'] -DomainDn $Domain['dn']
    $wf = Get-WmiFilterInfo -Ref $ad['wmi_filter_ref'] -DomainDn $Domain['dn']
    if (-not $wf['name'] -and $rep['wmi_filter']) { $wf['name'] = $rep['wmi_filter'] }
    $wf['verdict'] = Get-WmiFilterVerdict $wf['query']
    $wf['name'] = ConvertTo-Ascii $wf['name']
    $wf['query'] = Limit-Text $wf['query'] 400
    $g['wmi_filter'] = $wf

    $g['scripts'] = $scripts
    $g['gpp_items'] = $gppItems
    $g['software_packages'] = New-List
    $products = New-List
    foreach ($pkg in $rep['software_packages']) {
        $txt = [string]$pkg['name'] + ' ' + [string]$pkg['path']
        $msiEv = $null
        if ([string]$pkg['path'] -match '(?i)\.msi$') {
            $ppi = Get-PayloadInfo ([string]$pkg['path'])
            if ($ppi['msi']) { $msiEv = $ppi['msi'] }
        }
        foreach ($t in $pkg['transforms']) {
            if ($null -eq $msiEv -and $t -and ([string]$t -match '(?i)\.mst$')) {
                $tpi = Get-PayloadInfo ([string]$t)
                if ($tpi['msi']) { $msiEv = $tpi['msi'] }
            }
        }
        $prod = Get-ContentProduct -Msi $msiEv -NameText ([string]$pkg['name']) -PathText ([string]$pkg['path'])
        $sp = New-Map
        $sp['content_product_name'] = ''
        $sp['content_manufacturer'] = ''
        if ($msiEv) {
            if ($msiEv['product_name']) { $sp['content_product_name'] = ConvertTo-Ascii ([string]$msiEv['product_name']) }
            if ($msiEv['manufacturer']) { $sp['content_manufacturer'] = ConvertTo-Ascii ([string]$msiEv['manufacturer']) }
        }
        $sp['name'] = ConvertTo-Ascii ([string]$pkg['name'])
        $sp['path'] = ConvertTo-Ascii ([string]$pkg['path'])
        $sp['deployment_type'] = ConvertTo-Ascii ([string]$pkg['deployment_type'])
        $sp['product'] = $prod
        $sp['scope'] = [string]$pkg['scope']
        $sp['package_version'] = ([string]$pkg['major_version'] + '.' + [string]$pkg['minor_version']).Trim('.')
        $sp['ui_level'] = ConvertTo-Ascii ([string]$pkg['ui_level'])
        $sp['product_id'] = ConvertTo-Ascii ([string]$pkg['product_id'])
        $sp['transforms'] = New-List
        foreach ($t in $pkg['transforms']) { $sp['transforms'].Add((ConvertTo-Ascii ([string]$t))) }
        $sp['upgrades'] = New-List
        foreach ($t in $pkg['upgrades']) { $sp['upgrades'].Add((ConvertTo-Ascii ([string]$t))) }
        $sp['upgrades_mandatory'] = [bool]$pkg['upgrades_mandatory']
        $sp['upgraded_by'] = New-List
        foreach ($t in $pkg['upgraded_by']) { $sp['upgraded_by'].Add((ConvertTo-Ascii ([string]$t))) }
        $sp['sc_thumbprint'] = Get-ScThumbprint ([string]$pkg['name'])
        $g['software_packages'].Add($sp)
        if ($prod -ne 'other' -and -not $products.Contains($prod)) { $products.Add($prod) }
    }
    foreach ($sc in $scripts) {
        $t = [string]$sc['cmdline'] + ' ' + [string]$sc['parameters']
        if ($sc['analysis']) { $t = $t + ' ' + [string]$sc['analysis']['path'] }
        if ((Test-ScreenConnectText $t) -and -not $products.Contains('screenconnect')) { $products.Add('screenconnect') }
    }
    # keyword fallbacks only when no package was identified by its contents as another remote tool
    $onlyOtherTools = ($products.Count -gt 0)
    foreach ($pp in $products) { if (-not (Test-RemoteToolProduct ([string]$pp))) { $onlyOtherTools = $false } }
    if (-not $onlyOtherTools -and ($products.Count -eq 0 -or ($keywords -contains 'ScreenConnect' -and -not $products.Contains('screenconnect')))) {
        if ($keywords -contains 'ScreenConnect') { if (-not $products.Contains('screenconnect')) { $products.Add('screenconnect') } }
    }
    $autoKw = $false
    foreach ($k in $keywords) { if ($k -ne 'ScreenConnect') { $autoKw = $true } }
    if (-not $onlyOtherTools -and $autoKw -and -not $products.Contains('automate')) {
        # keyword-only Automate match; but a GPO whose only Automate keyword is a package name inside an SC GPO still counts
        $products.Add('automate')
    }
    if ($products.Count -eq 0) { $products.Add('automate') }
    $g['products'] = $products

    # referenced payloads
    $payloads = New-List
    $seen = New-Object 'System.Collections.Hashtable' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $refs) {
        $path = [string]$r
        if ($path -match '(?i)\.(bat|cmd|ps1|vbs|aas)$') { continue }
        if ($seen.ContainsKey($path)) { continue }
        $seen[$path] = 1
        $pi = Get-PayloadInfo $path
        $pi['unc_by_ip'] = Test-UncByIp $path
        $payloads.Add($pi)
    }
    $g['payloads'] = $payloads
    $g['referenced_paths'] = New-List
    foreach ($r in $refs) { $g['referenced_paths'].Add((ConvertTo-Ascii ([string]$r))) }
    $g['findings'] = New-List
    return $g
}

# ---------------------------------------------------------------- deployment locations (shares / folders)
function Get-DeploymentFolder {
    <# Folder that holds a referenced payload, or the path itself if it is a folder. Local drive paths are mapped to the local SYSVOL/NETLOGON share when possible. #>
    param([string]$Path, $Domain)
    $p = [string]$Path
    if (-not $p) { return '' }
    if ($p -match '^(?i:[A-Z]:\\Windows\\SYSVOL\\)') {
        $p = '\\' + $Domain['dns'] + '\' + ($p.Substring(3))
    }
    if ($p -match '^(?i:[A-Z]:\\)') { return '' }
    if ($p -notmatch '^\\\\') { return '' }
    $isFile = ($p -match '(?i)\.[a-z0-9]{2,4}$')
    if ($isFile) {
        $i = $p.LastIndexOf('\')
        if ($i -gt 1) { $p = $p.Substring(0, $i) }
    }
    return $p.TrimEnd('\')
}

function Build-LocationReports {
    param($Gpos, $Domain)
    $locs = New-Object 'System.Collections.Specialized.OrderedDictionary' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($g in $Gpos) {
        foreach ($r in $g['referenced_paths']) {
            $folder = Get-DeploymentFolder -Path ([string]$r) -Domain $Domain
            if (-not $folder) { continue }
            # a GPO's own SYSVOL folder holds scripts; still list it, but mark it
            if (-not $locs.Contains($folder)) {
                $l = New-Map
                $l['path'] = ConvertTo-Ascii $folder
                $l['share_root'] = ConvertTo-Ascii (Get-ShareRoot $folder)
                $l['unc_by_ip'] = Test-UncByIp $folder
                $l['used_by_gpos'] = New-List
                $locs[$folder] = $l
            }
            if (-not $locs[$folder]['used_by_gpos'].Contains($g['name'])) { $locs[$folder]['used_by_gpos'].Add($g['name']) }
        }
    }
    $out = New-List
    foreach ($k in $locs.Keys) {
        $l = $locs[$k]
        $l['reachable'] = $false
        $l['access'] = 'unknown'
        $l['findings'] = New-List
        try { $null = Get-Item -LiteralPath $k -Force -ErrorAction Stop; $l['reachable'] = $true; $l['access'] = 'ok' }
        catch {
            $em = [string]$_.Exception.Message
            if ($_.Exception -is [UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or $em -match '(?i)access is denied|unauthorized') { $l['access'] = 'denied' }
            elseif ($_.Exception -is [System.Management.Automation.ItemNotFoundException] -or $em -match '(?i)does not exist|cannot find') { $l['access'] = 'missing' }
            else { $l['access'] = 'error' }
        }
        $sr = Get-ShareRoot $k
        $server = ''
        $share = ''
        $m = [regex]::Match($sr, '^\\\\([^\\]+)\\([^\\]+)$')
        if ($m.Success) { $server = $m.Groups[1].Value; $share = $m.Groups[2].Value }
        $l['share_permissions'] = $null
        $l['ntfs_permissions'] = $null
        $l['files'] = New-List
        $l['files_truncated'] = $false
        $l['payloads'] = New-List
        $l['scripts'] = New-List
        if ($share) { $l['share_permissions'] = Get-SharePermissionSummary -Server $server -Share $share }
        if ($l['reachable']) {
            $l['ntfs_permissions'] = Get-NtfsPermissionSummary $k
            $l['files'] = Get-FolderListing -Path $k -Max $MaxShareFiles
            $l['files_truncated'] = [bool]$script:ListingTruncated
            foreach ($f in $l['files']) {
                if ($f['is_dir']) { continue }
                $full = [string]$f['path']
                if ($f['kind'] -in 'msi', 'mst', 'exe', 'zip') {
                    $pi = Get-PayloadInfo $full
                    # only describe Automate payloads in detail, but list every file above
                    $l['payloads'].Add($pi)
                }
                elseif ($f['kind'] -eq 'script') {
                    $l['scripts'].Add((Get-ScriptAnalysis $full))
                }
            }
        }
        elseif ($l['access'] -eq 'denied') {
            Add-Finding $l['findings'] 'amber' 'location-access-denied' ('Deployment folder exists but this DC (SYSTEM) is denied access, so its contents and permissions could not be checked: ' + $k + '. Domain computers may still be able to read it; check the folder permissions from an admin session.')
        }
        else {
            Add-Finding $l['findings'] 'red' 'location-unreachable' ('Deployment folder not reachable from this DC: ' + $k)
        }
        if ($l['unc_by_ip']) { Add-Finding $l['findings'] 'amber' 'unc-by-ip' ('Path uses an IP address instead of a name (breaks with SMB signing/DFS changes): ' + $k) }
        $isSysvol = ($sr -match '(?i)^\\\\[^\\]+\\(SYSVOL|NETLOGON)$')
        foreach ($pk in 'share_permissions', 'ntfs_permissions') {
            $perm = $l[$pk]
            if ($null -eq $perm) { continue }
            if ($pk -eq 'share_permissions' -and $isSysvol) { continue }
            $label = 'share'
            if ($pk -eq 'ntfs_permissions') { $label = 'NTFS' }
            foreach ($bw in $perm['broad_write']) {
                Add-Finding $l['findings'] 'red' 'broad-write' ('Security: ' + $bw + ' has ' + $label + ' write/modify access on ' + $k + '. Any user could replace the installer that runs as SYSTEM.')
            }
            if ($perm['domain_computers_read'] -eq 'no') {
                Add-Finding $l['findings'] 'amber' 'computers-no-read' ('Domain Computers do not appear to have ' + $label + ' read access on ' + $k)
            }
        }
        # payload pairing: MSI without MST when the MSI has no embedded server
        $hasMst = $false
        foreach ($p in $l['payloads']) { if ($p['kind'] -eq 'mst' -and $p['exists']) { $hasMst = $true } }
        $l['has_mst'] = $hasMst
        $out.Add($l)
    }
    return ,$out
}

# ---------------------------------------------------------------- misconfiguration evaluation
function Get-GpoServerAndLocation {
    param($G)
    $r = New-Map
    $r['server_hosts'] = New-List
    $r['location_ids'] = New-List
    $r['location_sources'] = New-List
    $addS = { param($v) if ($v -and -not $r['server_hosts'].Contains([string]$v)) { $r['server_hosts'].Add([string]$v) } }
    $addL = { param($v, $src) if ($v -and -not $r['location_ids'].Contains([string]$v)) { $r['location_ids'].Add([string]$v); $r['location_sources'].Add([string]$src) } }
    foreach ($s in $G['scripts']) {
        if ($s['line_info']) { & $addS $s['line_info']['server_host']; & $addL $s['line_info']['location_id'] 'script command line' }
        if ($s['analysis'] -and $s['analysis']['info']) { & $addS $s['analysis']['info']['server_host']; & $addL $s['analysis']['info']['location_id'] 'script' }
    }
    foreach ($gi in $G['gpp_items']) {
        if ($gi['info']) { & $addS $gi['info']['server_host']; & $addL $gi['info']['location_id'] 'GPP item' }
        foreach ($cs in $gi['called_scripts']) {
            if ($cs['analysis'] -and $cs['analysis']['info']) { & $addS $cs['analysis']['info']['server_host']; & $addL $cs['analysis']['info']['location_id'] 'script' }
        }
    }
    foreach ($p in $G['payloads']) {
        if ($p['msi']) { & $addS $p['msi']['server_host']; & $addL $p['msi']['location_id'] ([string]$p['kind'] + ' properties') }
    }
    return $r
}

function Add-LocationPayloadData {
    <# Adds payload info found in the deployment folders to the GPO that uses them. #>
    param($G, $Locations)
    $extra = New-List
    foreach ($l in $Locations) {
        if (-not $l['used_by_gpos'].Contains($G['name'])) { continue }
        foreach ($p in $l['payloads']) { $extra.Add($p) }
    }
    return ,$extra
}

function Add-ScreenConnectFindings {
    <# ScreenConnect client deployment: thumbprint, relay/host, version, duplicates, upgrade relationships. Read-only. #>
    param($G, $F, $AllGpos, $Payloads)
    $sc = New-Map
    $sc['packages'] = New-List
    $sc['thumbprints'] = New-List
    $sc['hosts'] = New-List
    $sc['versions'] = New-List
    $sc['expected_thumbprint'] = ([string]$ExpectedScThumbprint).ToLowerInvariant()
    $sc['expected_host'] = ([string]$ExpectedScHost).ToLowerInvariant()
    $sc['expected_relay'] = ([string]$ExpectedScRelay).ToLowerInvariant()
    $sc['current_version'] = [string]$ExpectedScVersion
    $expTp = $sc['expected_thumbprint']

    $findPayload = {
        param([string]$Path)
        foreach ($p in $Payloads) { if ([string]$p['path'] -ieq $Path) { return $p } }
        return $null
    }

    foreach ($sp in $G['software_packages']) {
        $prod = [string]$sp['product']
        # upgrade relationships: a package set to upgrade a package of the other product
        foreach ($u in $sp['upgrades']) {
            $up = Get-PackageProduct ([string]$u)
            if ($prod -ne 'other' -and $up -ne 'other' -and $prod -ne $up) {
                $mand = ''
                if ($sp['upgrades_mandatory']) { $mand = ' (mandatory upgrade)' }
                Add-Finding $F 'red' 'cross-product-upgrade' ('Broken upgrade relationship: "' + $sp['name'] + '" (' + $prod + ') is set to upgrade "' + $u + '" (' + $up + ')' + $mand + '. In GPO software installation, when a package upgrades another, installing it removes the upgraded package from the computer. So installing one product removes the other, and the two deployment packages work against each other.')
            }
        }
        if ($prod -ne 'screenconnect') { continue }
        $e = New-Map
        $e['name'] = [string]$sp['name']
        $e['path'] = [string]$sp['path']
        $e['scope'] = [string]$sp['scope']
        $e['deployment_type'] = [string]$sp['deployment_type']
        $e['package_version'] = [string]$sp['package_version']
        $e['thumbprint'] = [string]$sp['sc_thumbprint']
        $e['thumbprint_source'] = ''
        if ($e['thumbprint']) { $e['thumbprint_source'] = 'package name' }
        $e['hosts'] = New-List
        $e['file_version'] = ''
        $e['access'] = ''
        $pi = & $findPayload ([string]$sp['path'])
        if ($pi) {
            $e['access'] = [string]$pi['access']
            if ($pi['product_version']) { $e['file_version'] = [string]$pi['product_version'] }
            if ($pi['msi']) {
                if ($pi['msi']['sc_thumbprint'] -and -not $e['thumbprint']) { $e['thumbprint'] = [string]$pi['msi']['sc_thumbprint']; $e['thumbprint_source'] = 'MSI properties' }
                elseif ($pi['msi']['sc_thumbprint'] -and $pi['msi']['sc_thumbprint'] -ne $e['thumbprint']) { $e['msi_thumbprint'] = [string]$pi['msi']['sc_thumbprint'] }
                foreach ($h in $pi['msi']['sc_hosts']) { if (-not $e['hosts'].Contains([string]$h)) { $e['hosts'].Add([string]$h) } }
            }
        }
        $sc['packages'].Add($e)
    }
    # SC installers referenced by scripts/tasks but not by software installation
    foreach ($p in $Payloads) {
        if ($p['product'] -ne 'screenconnect' -or $p['kind'] -notin 'msi', 'exe', 'zip') { continue }
        $known = $false
        foreach ($e in $sc['packages']) { if ([string]$e['path'] -ieq [string]$p['path']) { $known = $true } }
        if ($known) { continue }
        $e = New-Map
        $e['name'] = [string]$p['name']
        $e['path'] = [string]$p['path']
        $e['scope'] = ''
        $e['deployment_type'] = 'script/task/file'
        $e['package_version'] = ''
        $e['thumbprint'] = Get-ScThumbprint ([string]$p['path'])
        $e['thumbprint_source'] = ''
        if ($e['thumbprint']) { $e['thumbprint_source'] = 'file path' }
        $e['hosts'] = New-List
        $e['file_version'] = [string]$p['product_version']
        $e['access'] = [string]$p['access']
        if ($p['msi']) {
            if ($p['msi']['sc_thumbprint'] -and -not $e['thumbprint']) { $e['thumbprint'] = [string]$p['msi']['sc_thumbprint']; $e['thumbprint_source'] = 'MSI properties' }
            foreach ($h in $p['msi']['sc_hosts']) { if (-not $e['hosts'].Contains([string]$h)) { $e['hosts'].Add([string]$h) } }
        }
        $sc['packages'].Add($e)
    }
    # thumbprints in scripts / tasks text
    $texts = New-List
    foreach ($s in $G['scripts']) { $texts.Add([string]$s['cmdline'] + ' ' + [string]$s['parameters']) }
    foreach ($gi in $G['gpp_items']) { $texts.Add([string]$gi['text']) }
    foreach ($t in $texts) {
        $tp = Get-ScThumbprint $t
        if ($tp -and -not $sc['thumbprints'].Contains($tp)) { $sc['thumbprints'].Add($tp) }
    }

    foreach ($e in $sc['packages']) {
        $tp = [string]$e['thumbprint']
        if ($tp -and -not $sc['thumbprints'].Contains($tp)) { $sc['thumbprints'].Add($tp) }
        if ($e['msi_thumbprint'] -and -not $sc['thumbprints'].Contains([string]$e['msi_thumbprint'])) { $sc['thumbprints'].Add([string]$e['msi_thumbprint']) }
        foreach ($h in $e['hosts']) { if (-not $sc['hosts'].Contains([string]$h)) { $sc['hosts'].Add([string]$h) } }
        if (-not $tp) {
            Add-Finding $F 'amber' 'sc-thumbprint-unknown' ('Could not determine the ScreenConnect instance thumbprint for "' + $e['name'] + '"')
        }
        elseif ($expTp -and $tp -ne $expTp) {
            Add-Finding $F 'red' 'sc-foreign-thumbprint' ('Security: ScreenConnect package "' + $e['name'] + '" belongs to instance ' + $tp + ', not River Run instance ' + $expTp + ' (rrchelp.screenconnect.com). A foreign or unknown ScreenConnect instance can remotely control these computers.')
        }
        if ($e['msi_thumbprint'] -and $expTp -and $e['msi_thumbprint'] -ne $expTp -and $e['msi_thumbprint'] -ne $tp) {
            Add-Finding $F 'red' 'sc-foreign-thumbprint' ('Security: the MSI for "' + $e['name'] + '" carries instance thumbprint ' + $e['msi_thumbprint'] + ', not River Run instance ' + $expTp)
        }
        foreach ($h in $e['hosts']) {
            $ok = ($h -eq $sc['expected_host'] -or $h -eq $sc['expected_relay'] -or $h -eq 'relay.screenconnect.com')
            if (-not $ok) { Add-Finding $F 'red' 'sc-foreign-host' ('Security: ScreenConnect package "' + $e['name'] + '" points at ' + $h + ', not ' + $sc['expected_host']) }
        }
        $ver = [string]$e['file_version']
        $vsrc = 'MSI'
        if (-not $ver -and $e['package_version']) { $ver = [string]$e['package_version']; $vsrc = 'GPO package version' }
        if ($ver) {
            if (-not $sc['versions'].Contains($ver)) { $sc['versions'].Add($ver) }
            $cmp = Compare-VersionText $ver $ExpectedScVersion
            if ($null -ne $cmp -and $cmp -lt 0) {
                Add-Finding $F 'amber' 'sc-stale-version' ('ScreenConnect client "' + $e['name'] + '" is version ' + $ver + ' (' + $vsrc + '); current River Run client is ' + $ExpectedScVersion)
            }
        }
    }
    # duplicates: other GPOs deploying ScreenConnect
    foreach ($o in $AllGpos) {
        if ($o['guid'] -eq $G['guid']) { continue }
        if (-not ($o['products'] -contains 'screenconnect')) { continue }
        Add-Finding $F 'amber' 'sc-duplicate-gpo' ('ScreenConnect client is also deployed by GPO "' + $o['name'] + '"')
    }
    $G['screenconnect'] = $sc
}

function Test-GpoFindings {
    param($G, $Locations, $AllGpos, $Domain)
    $F = $G['findings']
    $activeLinks = 0
    foreach ($l in $G['links']) { if ($l['enabled']) { $activeLinks++ } }
    if ($G['links'].Count -eq 0) { Add-Finding $F 'amber' 'unlinked' 'GPO is not linked anywhere' }
    elseif ($activeLinks -eq 0) { Add-Finding $F 'amber' 'links-disabled' 'All links of this GPO are disabled' }
    if (-not $G['computer_enabled'] -or [string]$G['status'] -match '(?i)ComputerSettingsDisabled|AllSettingsDisabled') {
        Add-Finding $F 'amber' 'computer-disabled' 'Computer settings are disabled in this GPO'
    }
    $sec = $G['security_filtering']
    if ($sec.Count -gt 0) {
        $broad = $false
        foreach ($s in $sec) { if ($s -match '(?i)Authenticated Users|Domain Computers|Everyone') { $broad = $true } }
        if (-not $broad) { Add-Finding $F 'amber' 'security-filtering' ('Security filtering limits this GPO to: ' + (($sec.ToArray()) -join ', ')) }
    }
    $wf = $G['wmi_filter']
    if ($wf['name']) {
        if ($wf['verdict'] -eq 'excludes everything') { Add-Finding $F 'red' 'wmi-excludes-all' ('WMI filter "' + $wf['name'] + '" excludes everything') }
        elseif ($wf['verdict'] -eq 'servers/DCs only') { Add-Finding $F 'amber' 'wmi-servers-only' ('WMI filter "' + $wf['name'] + '" matches servers/DCs only, not workstations') }
        elseif (-not $wf['query']) { Add-Finding $F 'amber' 'wmi-missing' ('WMI filter "' + $wf['name'] + '" is referenced but could not be read (deleted filter?)') }
    }
    if ($G['loopback'] -and $G['loopback'] -notmatch '^(?i:disabled)') { Add-Finding $F 'amber' 'loopback' ('Loopback processing is set in this GPO: ' + $G['loopback']) }

    # duplicates: another matching GPO for the same product linked to the same target
    foreach ($o in $AllGpos) {
        if ($o['guid'] -eq $G['guid']) { continue }
        $sameProduct = $false
        foreach ($pp in $G['products']) { if ($o['products'] -contains $pp) { $sameProduct = $true } }
        if (-not $sameProduct) { continue }
        foreach ($l1 in $G['links']) {
            foreach ($l2 in $o['links']) {
                if ($l1['enabled'] -and $l2['enabled'] -and ([string]$l1['target_dn'] -ieq [string]$l2['target_dn'])) {
                    Add-Finding $F 'amber' 'duplicate' ('Overlaps with deployment GPO "' + $o['name'] + '" on ' + $l1['target_dn'])
                }
            }
        }
    }

    # scripts: existence, only-if-missing logic, uninstall, secrets, downloads
    $scriptList = New-List
    foreach ($s in $G['scripts']) {
        if (-not $s['script_exists'] -and $s['resolved_path']) { Add-Finding $F 'red' 'script-missing' ('Startup script file is missing: ' + $s['resolved_path']) }
        if ($s['analysis']) { $scriptList.Add($s['analysis']) }
        if ($s['orphan']) { Add-Finding $F 'amber' 'orphan-script' ('Automate script in SYSVOL is not referenced by scripts.ini or a task: ' + $s['source']) }
    }
    foreach ($gi in $G['gpp_items']) {
        if ($gi['disabled']) { Add-Finding $F 'amber' 'gpp-item-disabled' ('GPP item "' + $gi['name'] + '" is disabled') }
        foreach ($cs in $gi['called_scripts']) {
            if (-not $cs['exists']) { Add-Finding $F 'red' 'script-missing' ('Task calls a script that is missing: ' + $cs['path']) }
            elseif ($cs['analysis']) { $scriptList.Add($cs['analysis']) }
        }
        if ($gi['info'] -and $gi['info']['downloads_from'].Count -gt 0) {
            foreach ($d in $gi['info']['downloads_from']) { Add-Finding $F 'amber' 'downloads-from-web' ('Deploys by downloading from ' + $d + ' (needs internet on every client)') }
        }
    }
    foreach ($sa in $scriptList) {
        $logic = [string]$sa['only_if_missing_logic']
        if ($logic -eq 'inverted: exits when LTService is missing') { Add-Finding $F 'red' 'logic-inverted' ('Script ' + $sa['path'] + ' exits when LTService is missing, so it never installs') }
        elseif ($logic -eq 'none') { Add-Finding $F 'amber' 'no-missing-check' ('Script ' + $sa['path'] + ' does not check for LTService first (reinstalls on every run?)') }
        elseif ($logic -eq 'checks LTService') { Add-Finding $F 'amber' 'unclear-missing-check' ('Script ' + $sa['path'] + ' references LTService but the skip-if-present logic could not be confirmed') }
        if ($sa['info']) {
            if ($sa['info']['uninstalls_first']) { Add-Finding $F 'amber' 'uninstall-or-force' ('Script ' + $sa['path'] + ' contains uninstall or force logic (rip-and-replace)') }
            if ($sa['info']['uses_net_use']) { Add-Finding $F 'amber' 'net-use' ('Script ' + $sa['path'] + ' maps a drive with net use') }
            foreach ($d in $sa['info']['downloads_from']) { Add-Finding $F 'amber' 'downloads-from-web' ('Script ' + $sa['path'] + ' downloads from ' + $d) }
        }
        foreach ($sf in $sa['secret_findings']) {
            Add-Finding $F 'red' 'hardcoded-secret' ('Hardcoded ' + $sf['kind'] + ' in ' + $sf['where'] + ' line ' + $sf['line'] + ' (fingerprint ' + $sf['fingerprint'] + ')')
        }
    }

    # payloads referenced directly plus those in the folders this GPO uses
    $pays = New-List
    foreach ($p in $G['payloads']) { $pays.Add($p) }
    foreach ($p in (Add-LocationPayloadData -G $G -Locations $Locations)) {
        $dup = $false
        foreach ($q in $pays) { if ([string]$q['path'] -ieq [string]$p['path']) { $dup = $true } }
        if (-not $dup) { $pays.Add($p) }
    }
    $G['all_payloads'] = $pays
    $isAutomate = ($G['products'] -contains 'automate')
    $isSc = ($G['products'] -contains 'screenconnect')
    # payload product: from the software package that references it, else from its name/path
    $pkgProduct = New-Object 'System.Collections.Hashtable' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $swTransforms = New-List
    foreach ($sp in $G['software_packages']) {
        if ($sp['path']) { $pkgProduct[[string]$sp['path']] = [string]$sp['product'] }
        foreach ($t in $sp['transforms']) { $pkgProduct[[string]$t] = [string]$sp['product']; if ($sp['product'] -eq 'automate') { $swTransforms.Add([string]$t) } }
    }
    foreach ($p in $pays) {
        $pp = Get-ContentProduct -Msi $p['msi'] -PathText ([string]$p['path'])
        if ($pp -eq 'other' -and $pkgProduct.ContainsKey([string]$p['path'])) {
            # the software package that installs this exact file was classified already
            $pp = [string]$pkgProduct[[string]$p['path']]
        }
        $p['product'] = $pp
    }
    $installers = 0
    $reachableInstallers = 0
    $hasMsi = $false
    $hasMst = $false
    $msiHasServer = $false
    if ($swTransforms.Count -gt 0) { $hasMst = $true }
    foreach ($p in $pays) {
        $autoPay = ($p['product'] -eq 'automate' -or $p['product'] -eq 'other')
        if ($p['kind'] -in 'msi', 'exe', 'zip') { $installers++ ; if ($p['exists']) { $reachableInstallers++ } }
        if ($p['kind'] -eq 'msi' -and $autoPay) { $hasMsi = $true; if ($p['msi'] -and $p['msi']['server_host']) { $msiHasServer = $true } }
        if ($p['kind'] -eq 'mst' -and $autoPay) { $hasMst = $true }
        if (-not $p['exists']) {
            if ($p['access'] -eq 'denied') { Add-Finding $F 'amber' 'installer-access-denied' ('Referenced installer could not be read from this DC (access denied), so it may or may not exist: ' + $p['path']) }
            else { Add-Finding $F 'red' 'installer-missing' ('Referenced installer not reachable: ' + $p['path']) }
            continue
        }
        if ($p['unc_by_ip']) { Add-Finding $F 'amber' 'unc-by-ip' ('Installer path uses an IP address: ' + $p['path']) }
        if ($p['age_days'] -gt $StaleDays) { Add-Finding $F 'amber' 'stale-installer' ('Installer ' + $p['name'] + ' is ' + $p['age_days'] + ' days old (threshold ' + $StaleDays + ')') }
        if ($p['kind'] -in 'msi', 'exe') {
            if ($p['signature'] -eq 'NotSigned') { Add-Finding $F 'amber' 'unsigned' ('Payload ' + $p['name'] + ' is not signed') }
            elseif ($p['signature'] -eq 'HashMismatch') { Add-Finding $F 'red' 'tampered' ('Payload ' + $p['name'] + ' signature hash mismatch (modified after signing)') }
            elseif ($p['signature'] -and $p['signature'] -notin 'Valid', 'NotSigned', 'unknown', '') { Add-Finding $F 'amber' 'signature-' + $p['signature'] ('Payload ' + $p['name'] + ' signature status: ' + $p['signature']) }
        }
        if ($p['msi'] -and $p['msi']['ok'] -eq $false -and $p['kind'] -eq 'msi') { Add-Finding $F 'amber' 'msi-unreadable' ('Could not read MSI properties of ' + $p['name'] + ': ' + $p['msi']['error']) }
    }
    if ($installers -eq 0) {
        $downloads = $false
        foreach ($gi in $G['gpp_items']) { if ($gi['info'] -and $gi['info']['downloads_from'].Count -gt 0) { $downloads = $true } }
        foreach ($sa in $scriptList) { if ($sa['info'] -and $sa['info']['downloads_from'].Count -gt 0) { $downloads = $true } }
        if (-not $downloads) { Add-Finding $F 'amber' 'no-installer-found' 'No installer file (MSI/EXE/ZIP) could be tied to this GPO' }
    }
    if ($isAutomate -and $hasMsi -and -not $hasMst -and -not $msiHasServer) {
        Add-Finding $F 'red' 'mst-missing' 'MSI has no embedded server/location and no MST transform is next to it'
    }

    # Legacy EXE installer: Automate went MSI-only (probe push-deploy removed), so any
    # deployment still using the .EXE agent installer is a misconfiguration.
    $exeHits = New-List
    foreach ($p in $pays) {
        if ($p['kind'] -eq 'exe' -and ([string]$p['name'] -match '(?i)agent|labtech|automate|ltsvc|install')) {
            if (-not $exeHits.Contains([string]$p['path'])) { $exeHits.Add([string]$p['path']) }
        }
        if ($p['kind'] -eq 'zip') {
            foreach ($ze in $p['zip_entries']) {
                if ([string]$ze['name'] -match '(?i)(agent_install|labtechremoteagent|automate).*\.exe$') {
                    $zn = [string]$p['path'] + '!' + [string]$ze['name']
                    if (-not $exeHits.Contains($zn)) { $exeHits.Add($zn) }
                }
            }
        }
    }
    $cmdTexts = New-List
    foreach ($sp in $G['software_packages']) { $cmdTexts.Add([string]$sp['path'] + ' ' + [string]$sp['name']) }
    foreach ($sc in $G['scripts']) {
        $cmdTexts.Add([string]$sc['cmdline'] + ' ' + [string]$sc['parameters'])
        if ($sc['analysis']) { foreach ($c in $sc['analysis']['calls']) { $cmdTexts.Add([string]$c) } }
    }
    foreach ($gi in $G['gpp_items']) {
        $cmdTexts.Add([string]$gi['text'])
        foreach ($cs in $gi['called_scripts']) { if ($cs['analysis']) { foreach ($c in $cs['analysis']['calls']) { $cmdTexts.Add([string]$c) } } }
    }
    foreach ($t in $cmdTexts) {
        foreach ($m in [regex]::Matches([string]$t, '(?i)([^\s"''<>|/\\]*(agent_install|labtechremoteagent|remoteagent|automate[_-]?agent|agent[_-]?install)[^\s"''<>|]*\.exe)')) {
            $v = $m.Groups[1].Value
            if (-not $exeHits.Contains($v)) { $exeHits.Add($v) }
        }
    }
    $G['legacy_exe'] = $exeHits
    foreach ($e in $exeHits) {
        Add-Finding $F 'red' 'legacy-exe-installer' ('Uses the old .EXE agent installer (' + $e + '). Automate is MSI-only now; deploy the MSI with its per-location MST instead.')
    }
    if ($hasMsi -and $exeHits.Count -eq 0) { $G['installer_type'] = 'msi' }
    elseif ($exeHits.Count -gt 0 -and -not $hasMsi) { $G['installer_type'] = 'exe (legacy)' }
    elseif ($exeHits.Count -gt 0) { $G['installer_type'] = 'msi + legacy exe' }
    else { $G['installer_type'] = 'unknown' }

    # server / location checks
    $sl = Get-GpoServerAndLocation $G
    foreach ($p in $pays) {
        if ($p['msi']) {
            if ($p['msi']['server_host'] -and -not $sl['server_hosts'].Contains([string]$p['msi']['server_host'])) { $sl['server_hosts'].Add([string]$p['msi']['server_host']) }
            if ($p['msi']['location_id'] -and -not $sl['location_ids'].Contains([string]$p['msi']['location_id'])) { $sl['location_ids'].Add([string]$p['msi']['location_id']); $sl['location_sources'].Add([string]$p['kind'] + ' properties') }
        }
    }
    $G['server_hosts'] = $sl['server_hosts']
    $G['location_ids'] = $sl['location_ids']
    $G['location_sources'] = $sl['location_sources']
    $exp = ([string]$ExpectedServer).ToLowerInvariant()
    foreach ($h in $sl['server_hosts']) {
        if ($exp -and $h -ne $exp) { Add-Finding $F 'red' 'wrong-server' ('Installer points at server ' + $h + ' instead of ' + $exp) }
    }
    if ($isAutomate -and $sl['server_hosts'].Count -eq 0) { Add-Finding $F 'amber' 'server-unknown' 'Could not determine the Automate server from scripts or installer properties' }
    foreach ($lid in $sl['location_ids']) {
        $chk = Test-ExpectedLocation $lid
        if ($chk -eq 'mismatch') { Add-Finding $F 'red' 'wrong-location' ('Installer location ID ' + $lid + ' is not one of the expected IDs (' + $ExpectedLocationIds + ')') }
        elseif ($lid -eq '1') { Add-Finding $F 'amber' 'default-location' 'Installer uses location ID 1 (the default "New Computers" location?) - confirm this is intended' }
    }
    if ($isAutomate -and $sl['location_ids'].Count -eq 0) { Add-Finding $F 'amber' 'location-unknown' 'Could not determine the location ID from scripts or installer properties' }
    if ($sl['location_ids'].Count -gt 1) { Add-Finding $F 'amber' 'multiple-locations' ('More than one location ID found: ' + (($sl['location_ids'].ToArray()) -join ', ')) }

    # ScreenConnect client deployment checks
    if ($isSc) { Add-ScreenConnectFindings -G $G -F $F -AllGpos $AllGpos -Payloads $pays }

    # locations findings bubble up
    foreach ($l in $Locations) {
        if (-not $l['used_by_gpos'].Contains($G['name'])) { continue }
        foreach ($fd in $l['findings']) { Add-Finding $F $fd['severity'] $fd['code'] $fd['message'] }
    }

    $sev = 'green'
    foreach ($fd in $F) {
        if ($fd['severity'] -eq 'red') { $sev = 'red'; break }
        if ($fd['severity'] -eq 'amber') { $sev = 'amber' }
    }
    $G['health'] = $sev
}

# ---------------------------------------------------------------- DepMap config + post
function Resolve-DepMapConfig {
    param([string]$Url, [string]$Token, [string]$ClientName)
    $cfgUrl = $Url
    $cfgToken = $Token
    $cfgClient = $ClientName
    if ([string]::IsNullOrWhiteSpace($cfgUrl)) { $cfgUrl = [Environment]::GetEnvironmentVariable('DEPMAP_URL') }
    if ([string]::IsNullOrWhiteSpace($cfgToken)) { $cfgToken = [Environment]::GetEnvironmentVariable('DEPMAP_TOKEN') }
    if ([string]::IsNullOrWhiteSpace($cfgClient)) { $cfgClient = [Environment]::GetEnvironmentVariable('DEPMAP_CLIENT') }
    $jsonPath = Join-Path $pdRoot 'DepMap\config.json'
    if (([string]::IsNullOrWhiteSpace($cfgUrl) -or [string]::IsNullOrWhiteSpace($cfgToken) -or [string]::IsNullOrWhiteSpace($cfgClient)) -and (Test-Path -LiteralPath $jsonPath)) {
        try {
            $obj = [IO.File]::ReadAllText($jsonPath) | ConvertFrom-Json
            if ([string]::IsNullOrWhiteSpace($cfgUrl) -and $obj.DepMapUrl) { $cfgUrl = [string]$obj.DepMapUrl }
            if ([string]::IsNullOrWhiteSpace($cfgToken) -and $obj.DepMapToken) { $cfgToken = [string]$obj.DepMapToken }
            if ([string]::IsNullOrWhiteSpace($cfgClient) -and $obj.Client) { $cfgClient = [string]$obj.Client }
        }
        catch { Add-Warn ('DepMap config.json parse failed: ' + $_.Exception.Message) }
    }
    $r = New-Map
    $r['url'] = ''
    $r['token'] = ''
    $r['client'] = ''
    if ($cfgUrl) { $r['url'] = ([string]$cfgUrl).Trim() }
    if ($cfgToken) { $r['token'] = ([string]$cfgToken).Trim() }
    if ($cfgClient) { $r['client'] = ([string]$cfgClient).Trim() }
    return $r
}

function Get-GpoEndpoint {
    param([string]$Url)
    $e = ([string]$Url).TrimEnd('/')
    if ($e -match '(?i)/api/v1/inventory$') { $e = $e -replace '(?i)/api/v1/inventory$', '' }
    if ($e -notmatch '(?i)/api/v1/gpo$') { $e = $e + '/api/v1/gpo' }
    return $e
}

function Send-GpoPayload {
    param([string]$Url, [string]$Token, [string]$Json)
    $endpoint = Get-GpoEndpoint $Url
    Write-Log ('Posting GPO audit to ' + $endpoint + '; token fingerprint ' + (Get-Fingerprint $Token))
    $bytes = [Text.Encoding]::UTF8.GetBytes($Json)
    try {
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }
        $req = [Net.HttpWebRequest]::Create($endpoint)
        $req.Method = 'POST'
        $req.ContentType = 'application/json; charset=utf-8'
        $req.Headers.Add('Authorization', ('Bearer ' + $Token))
        $req.Timeout = 60000
        $req.ReadWriteTimeout = 60000
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream()
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Close() }
        $resp = $null
        try {
            $resp = $req.GetResponse()
            Write-Log ('Post ok; http=' + [int]$resp.StatusCode)
            return ('posted http ' + [int]$resp.StatusCode)
        }
        finally { if ($resp) { $resp.Close() } }
    }
    catch {
        $msg = $_.Exception.Message
        try {
            $wr = $_.Exception.Response
            if ($wr) { $msg = $msg + ' (http ' + [int]$wr.StatusCode + ')' }
        }
        catch { }
        Add-Err ('DepMap post failed: ' + $msg)
        return 'post failed'
    }
}

function ConvertTo-Plain {
    param($Obj)
    # OrderedDictionary / List convert fine with ConvertTo-Json; normalize secrets defensively in strings.
    return $Obj
}

# ---------------------------------------------------------------- self test (synthetic inputs, no AD, no post)
function Invoke-SelfTest {
    $pass = 0
    $fail = 0
    $check = {
        param([string]$Name, [bool]$Ok)
        if ($Ok) { $script:stPass++; Write-Log ('PASS ' + $Name); if ($env:GPOAUDIT_TEST_VERBOSE) { Write-Output ('PASS ' + $Name) } } else { $script:stFail++; Write-Output ('FAIL ' + $Name) }
    }
    $script:stPass = 0
    $script:stFail = 0

    $xml = ('<?xml version="1.0" encoding="utf-8"?>' + "`n" + '<GPO xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://www.microsoft.com/GroupPolicy/Settings">' + "`n" + '  <Identifier><Identifier xmlns="http://www.microsoft.com/GroupPolicy/Types">{31B2F340-016D-11D2-945F-00C04FB984F9}</Identifier><Domain xmlns="http://www.microsoft.com/GroupPolicy/Types">contoso.local</Domain></Identifier>' + "`n" + '  <Name>Deploy Automate - Contoso Main (42)</Name>' + "`n" + '  <IncludeComments>true</IncludeComments>' + "`n" + '  <CreatedTime>2025-01-02T03:04:05</CreatedTime>' + "`n" + '  <ModifiedTime>2026-11-01T10:00:00</ModifiedTime>' + "`n" + '  <SecurityDescriptor>' + "`n" + '    <Permissions>' + "`n" + '      <TrusteePermissions><Trustee><Sid xmlns="http://www.microsoft.com/GroupPolicy/Types/Security"><![CDATA[S-1-5-11]]></Sid><Name xmlns="http://www.microsoft.com/GroupPolicy/Types/Security"><![CDATA[NT AUTHORITY\Authenticated Users]]></Name></Trustee><Type><PermissionType xmlns="http://www.microsoft.com/GroupPolicy/Types/Security">Allow</PermissionType></Type><Standard><GPOGroupedAccessEnum xmlns="http://www.microsoft.com/GroupPolicy/Types/Security">Apply Group Policy</GPOGroupedAccessEnum></Standard></TrusteePermissions>' + "`n" + '      <TrusteePermissions><Trustee><Name xmlns="http://www.microsoft.com/GroupPolicy/Types/Security"><![CDATA[CONTOSO\Domain Admins]]></Name></Trustee><Type><PermissionType xmlns="http://www.microsoft.com/GroupPolicy/Types/Security">Allow</PermissionType></Type><Standard><GPOGroupedAccessEnum xmlns="http://www.microsoft.com/GroupPolicy/Types/Security">Edit settings, delete, modify security</GPOGroupedAccessEnum></Standard></TrusteePermissions>' + "`n" + '    </Permissions>' + "`n" + '  </SecurityDescriptor>' + "`n" + '  <FilterDataAvailable>true</FilterDataAvailable>' + "`n" + '  <Computer><VersionDirectory>3</VersionDirectory><VersionSysvol>3</VersionSysvol><Enabled>true</Enabled>' + "`n" + '    <ExtensionData><Extension xmlns:q1="http://www.microsoft.com/GroupPolicy/Settings/Applications" xsi:type="q1:ApplicationManagementSettings"><q1:Application><q1:Name>LabTech Remote Agent</q1:Name><q1:Path>\\contoso.local\NETLOGON\Agent_Install.msi</q1:Path><q1:DeploymentType>Assign</q1:DeploymentType></q1:Application></Extension><Name>Software Installation</Name></ExtensionData>' + "`n" + '  </Computer>' + "`n" + '  <User><VersionDirectory>0</VersionDirectory><VersionSysvol>0</VersionSysvol><Enabled>true</Enabled></User>' + "`n" + '  <LinksTo><SOMName>contoso.local</SOMName><SOMPath>contoso.local</SOMPath><Enabled>true</Enabled><NoOverride>false</NoOverride></LinksTo>' + "`n" + '  <LinksTo><SOMName>Servers</SOMName><SOMPath>contoso.local/Servers</SOMPath><Enabled>false</Enabled><NoOverride>true</NoOverride></LinksTo>' + "`n" + '</GPO>')
    $g = ConvertFrom-GpoReportXml $xml
    & $check 'xml name' ($g['name'] -eq 'Deploy Automate - Contoso Main (42)')
    & $check 'xml guid' ($g['guid'] -eq '{31B2F340-016D-11D2-945F-00C04FB984F9}')
    & $check 'xml domain' ($g['domain'] -eq 'contoso.local')
    & $check 'xml modified' ($g['modified'] -eq '2026-11-01T10:00:00')
    & $check 'xml links count' ($g['links'].Count -eq 2)
    & $check 'xml link disabled' ($g['links'][1]['enabled'] -eq $false)
    & $check 'xml link enforced' ($g['links'][1]['enforced'] -eq $true)
    & $check 'xml security filtering' ($g['security_filtering'].Count -eq 1 -and $g['security_filtering'][0] -match 'Authenticated Users')
    & $check 'xml software package' ($g['software_packages'].Count -eq 1 -and $g['software_packages'][0]['path'] -eq '\\contoso.local\NETLOGON\Agent_Install.msi')
    & $check 'xml computer enabled' ($g['computer_enabled'] -eq $true)

    $bad = ConvertFrom-GpoReportXml '<GPO><Name>broken'
    & $check 'xml parse error captured' ($bad['parse_error'] -ne '')

    $ini = "[Startup]`r`n0CmdLine=Install-Automate.cmd`r`n0Parameters=`r`n1CmdLine=\\\\contoso.local\\NETLOGON\\Other.bat`r`n1Parameters=/quiet`r`n[Shutdown]`r`n0CmdLine=bye.cmd`r`n0Parameters=`r`n"
    $ents = ConvertFrom-ScriptsIni $ini
    & $check 'scripts.ini entries' ($ents.Count -eq 3)
    & $check 'scripts.ini first cmdline' ($ents[0]['cmdline'] -eq 'Install-Automate.cmd' -and $ents[0]['section'] -eq 'Startup')
    & $check 'scripts.ini parameters' ($ents[1]['parameters'] -eq '/quiet')
    & $check 'scripts.ini shutdown section' ($ents[2]['section'] -eq 'Shutdown')

    $info = Get-DeployInfo 'Agent_Install.exe /s SERVERADDRESS=https://river-run.hostedrmm.com/ LOCATION=42 SERVERPASS=Sup3rSecret!'
    & $check 'cmdline server host' ($info['server_host'] -eq 'river-run.hostedrmm.com')
    & $check 'cmdline location' ($info['location_id'] -eq '42')
    $masked = Hide-Secrets 'Agent_Install.exe /s SERVER=river-run.hostedrmm.com LOCATION=42 SERVERPASS=Sup3rSecret!'
    & $check 'secret masked' ($masked -notmatch 'Sup3rSecret' -and $masked -match '<masked:[0-9a-f]{12}>')
    $masked2 = Hide-Secrets 'powershell -c "(New-Object Net.WebClient).DownloadFile(''https://river-run.hostedrmm.com/LabTech/Deployment.aspx?InstallerToken=abc123XYZ'', ''c:\x.zip'')"'
    & $check 'url token masked' ($masked2 -notmatch 'abc123XYZ')
    $masked3 = Hide-Secrets 'net use Z: \\10.0.0.5\share /user:CONTOSO\svc P-a-s-s-1'
    & $check 'net use password masked' ($masked3 -notmatch 'P-a-s-s-1')
    $sf = Find-SecretFindings -Text "rem password=ignored`r`nmsiexec /i x.msi SERVERPASS=hunter22 /qn`r`necho ok" -Where 'test.cmd'
    & $check 'secret finding detected' ($sf.Count -eq 1 -and $sf[0]['line'] -eq 2)
    & $check 'fingerprint stable' ((Get-Fingerprint 'hunter22') -eq (Get-Fingerprint 'hunter22') -and (Get-Fingerprint 'hunter22').Length -eq 12)

    $unc = Get-UncPaths 'msiexec /i "\\contoso.local\NETLOGON\Automate\Contoso-Main-42\Agent_Install.msi" /qn'
    & $check 'unc path with quotes' ($unc.Count -ge 1 -and $unc[0] -eq '\\contoso.local\NETLOGON\Automate\Contoso-Main-42\Agent_Install.msi')
    & $check 'share root' ((Get-ShareRoot '\\contoso.local\NETLOGON\Automate\x\Agent_Install.msi') -eq '\\contoso.local\NETLOGON')
    & $check 'unc by ip' ((Test-UncByIp '\\10.1.2.3\share\a.msi') -and -not (Test-UncByIp '\\srv\share\a.msi'))

    $logic = Get-DeployInfo "sc query LTService >nul 2>&1`r`nif not errorlevel 1 exit /b 0`r`nmsiexec /i x.msi TRANSFORMS=x.mst /qn"
    & $check 'ltservice check detected' ($logic['checks_ltservice'] -and $logic['check_style'] -eq 'sc query')
    & $check 'mst usage detected' ($logic['uses_mst'] -eq $true)

    $gpp = ('<?xml version="1.0" encoding="utf-8"?>' + "`n" + '<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">' + "`n" + '  <ImmediateTaskV2 clsid="{9756B581-76EC-451C-9E12-DFF9B5CA5C32}" name="Install Automate" changed="2026-01-01 00:00:00" uid="{11111111-2222-3333-4444-555555555555}">' + "`n" + '    <Properties action="U" name="Install Automate" runAs="NT AUTHORITY\System">' + "`n" + '      <Task version="1.3"><Actions Context="Author"><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c "\contoso.local\SYSVOL\contoso.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Scripts\Install-Automate.cmd"</Arguments></Exec></Actions></Task>' + "`n" + '    </Properties>' + "`n" + '  </ImmediateTaskV2>' + "`n" + '  <TaskV2 clsid="{00000000-0000-0000-0000-000000000000}" name="Other" disabled="1"><Properties action="C" name="Other"><Task><Actions><Exec><Command>notepad.exe</Command></Exec></Actions></Task></Properties></TaskV2>' + "`n" + '</ScheduledTasks>')
    $items = ConvertFrom-GppXml -Xml $gpp -Kind 'gpp-scheduled-task'
    & $check 'gpp items' ($items.Count -eq 2)
    & $check 'gpp task command' ($items[0]['text'] -match 'Install-Automate\.cmd')
    & $check 'gpp disabled flag' ($items[1]['disabled'] -eq $true)
    & $check 'gpp action' ($items[0]['action'] -eq 'U')

    & $check 'wmi verdict workstations' ((Get-WmiFilterVerdict 'SELECT * FROM Win32_ComputerSystem WHERE ProductType = "1"') -eq 'workstations only')
    & $check 'wmi verdict servers' ((Get-WmiFilterVerdict 'select * from Win32_ComputerSystem where ProductType = "3"') -eq 'servers/DCs only')
    & $check 'automate keyword match' ((Test-AutomateText 'sc query LTService') -and -not (Test-AutomateText 'notepad'))
    $mIts = New-Map
    $mIts['product_name'] = 'ITSPlatform Agent'
    $mIts['manufacturer'] = 'Continuum Managed Services'
    $mIts['ok'] = $true
    & $check 'content ITSPlatform is connectwise-rmm' ((Get-ContentProduct -Msi $mIts -PathText '\\marcus.local\SYSVOL\marcus.local\scripts\ScreenConnect\x.msi') -eq 'connectwise-rmm')
    & $check 'ITSPlatform file name not screenconnect' ((Get-ContentProduct -PathText '\\srv\share\Jack_L_Marcus_Windows_OS_ITSPlatform_TKN.msi') -eq 'connectwise-rmm')
    & $check 'PlatformAgentRepair not screenconnect' ((Get-ContentProduct -PathText 'PlatformAgentRepair.msi') -eq 'connectwise-rmm')
    $mSc = New-Map
    $mSc['product_name'] = 'ScreenConnect Client (8e1512c8736de3b9)'
    $mSc['manufacturer'] = 'ScreenConnect Software'
    & $check 'content ScreenConnect' ((Get-ContentProduct -Msi $mSc -PathText '\\srv\deploy\setup.msi') -eq 'screenconnect')
    $mAuto = New-Map
    $mAuto['product_name'] = 'ConnectWise Automate Remote Agent'
    $mAuto['manufacturer'] = 'ConnectWise'
    & $check 'content Automate' ((Get-ContentProduct -Msi $mAuto -PathText '\\srv\ScreenConnect\Agent_Install.msi') -eq 'automate')
    $mTv = New-Map
    $mTv['product_name'] = 'TeamViewer'
    $mTv['manufacturer'] = 'TeamViewer'
    & $check 'content TeamViewer is other remote' ((Get-ContentProduct -Msi $mTv) -eq 'other-remote:TeamViewer')
    & $check 'renamed Automate by server and location in script' ((Get-ContentProduct -BodyText 'msiexec /i setup.msi /qn SERVERADDRESS=river-run.hostedrmm.com LOCATION=12') -eq 'automate')
    & $check 'remote tool flag' ((Test-RemoteToolProduct 'connectwise-rmm') -and (Test-RemoteToolProduct 'other-remote:AnyDesk') -and -not (Test-RemoteToolProduct 'screenconnect'))

    & $check 'endpoint builder' ((Get-GpoEndpoint 'https://depmap.lab.river-run.com/') -eq 'https://depmap.lab.river-run.com/api/v1/gpo' -and (Get-GpoEndpoint 'https://depmap.lab.river-run.com/api/v1/inventory') -eq 'https://depmap.lab.river-run.com/api/v1/gpo')
    & $check 'server host normalize' ((ConvertTo-ServerHost 'https://River-Run.HostedRMM.com/') -eq 'river-run.hostedrmm.com')

    Write-Output ('SELFTEST: {0} passed, {1} failed' -f $script:stPass, $script:stFail)
    if ($script:stFail -gt 0) { return 1 }
    return 0
}

# ---------------------------------------------------------------- main
function Finish {
    param([string]$Result, [int]$Code = 0)
    Write-Log $Result
    Write-Output $Result
    if ($Exit) { exit $Code }
}

Initialize-LogDir

if ($SelfTest) {
    $null = Invoke-SelfTest
    $rc = [int]$script:stFail
    Finish ('RESULT: selftest ' + $script:stPass + ' passed, ' + $script:stFail + ' failed') ([int]($script:stFail -gt 0))
    return
}

$hostName = [string]$env:COMPUTERNAME
Write-Log ('Get-AutomateDeployGPO ' + $ScriptVersion + ' on ' + $hostName)

# fast exit unless this is a domain controller with the GroupPolicy module
$domainRole = -1
try { $domainRole = [int](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole }
catch {
    try { $domainRole = [int](Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop).DomainRole } catch { $domainRole = -1 }
}
$isDc = ($domainRole -eq 4 -or $domainRole -eq 5)
$hasGp = $false
if ($isDc) { $hasGp = [bool](Get-Module -ListAvailable -Name GroupPolicy) }
if (-not $isDc -or -not $hasGp) {
    $why = 'not a domain controller'
    if ($isDc -and -not $hasGp) { $why = 'not a domain controller (GroupPolicy module missing)' }
    Write-Con ('Host: ' + $hostName + '; DomainRole=' + $domainRole)
    Write-Con ('Log: ' + $script:LogPath)
    Finish ('RESULT: ' + $why) 0
    return
}

try { Import-Module GroupPolicy -ErrorAction Stop }
catch {
    Write-Con ('Log: ' + $script:LogPath)
    Finish 'RESULT: not a domain controller (GroupPolicy module failed to load)' 0
    return
}

$osCaption = ''
try { $osCaption = [string](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption } catch { }

$domain = Get-DomainInfo
Write-Log ('Domain ' + $domain['dns'] + ' DN ' + $domain['dn'])
$linkMap = Get-GpLinkMap -DomainDn $domain['dn']

$allGpos = New-List
try {
    foreach ($gpo in (Get-GPO -All -ErrorAction Stop)) { $allGpos.Add($gpo) }
}
catch { Add-Err ('Get-GPO -All failed: ' + $_.Exception.Message) }

$matched = New-List
foreach ($gpo in $allGpos) {
    try {
        $res = Invoke-GpoScan -Gpo $gpo -Domain $domain -LinkMap $linkMap
        if ($res) { $matched.Add($res); Write-Log ('Matched GPO: ' + $res['name'] + ' methods=' + (($res['methods'].ToArray()) -join ',')) }
    }
    catch { Add-Err ('GPO scan failed for ' + $gpo.DisplayName + ': ' + $_.Exception.Message + ' line ' + $_.InvocationInfo.ScriptLineNumber) }
}

$locations = New-List
try { foreach ($l in (Build-LocationReports -Gpos $matched -Domain $domain)) { $locations.Add($l) } }
catch { Add-Err ('Deployment folder analysis failed: ' + $_.Exception.Message + ' line ' + $_.InvocationInfo.ScriptLineNumber) }

foreach ($g in $matched) {
    try { Test-GpoFindings -G $g -Locations $locations -AllGpos $matched -Domain $domain }
    catch { Add-Err ('Finding evaluation failed for ' + $g['name'] + ': ' + $_.Exception.Message + ' line ' + $_.InvocationInfo.ScriptLineNumber) }
}

$domainFindings = New-List
$autoGpos = New-List
$scGpos = New-List
foreach ($g in $matched) {
    if ($g['products'] -contains 'automate') { $autoGpos.Add($g) }
    if ($g['products'] -contains 'screenconnect') { $scGpos.Add($g) }
}
if ($autoGpos.Count -eq 0) { Add-Finding $domainFindings 'red' 'no-deployment-gpo' 'No GPO that deploys the Automate agent was found in this domain' }
if ($autoGpos.Count -gt 1) { Add-Finding $domainFindings 'amber' 'multiple-deployment-gpos' ([string]$autoGpos.Count + ' GPOs deploy the Automate agent; check for duplicates or per-location GPOs') }
if ($scGpos.Count -eq 0) { Add-Finding $domainFindings 'amber' 'no-sc-deployment-gpo' 'No GPO that deploys the ScreenConnect client was found in this domain' }
if ($scGpos.Count -gt 1) { Add-Finding $domainFindings 'amber' 'multiple-sc-gpos' ([string]$scGpos.Count + ' GPOs deploy the ScreenConnect client; check for duplicates') }
$scThumbprints = New-List
foreach ($g in $scGpos) {
    if ($g['screenconnect']) { foreach ($t in $g['screenconnect']['thumbprints']) { if (-not $scThumbprints.Contains([string]$t)) { $scThumbprints.Add([string]$t) } } }
}
$scOverall = 'none'
if ($scGpos.Count -gt 0) {
    $scOverall = 'green'
    foreach ($g in $scGpos) {
        if ($g['health'] -eq 'red') { $scOverall = 'red' }
        elseif ($g['health'] -eq 'amber' -and $scOverall -ne 'red') { $scOverall = 'amber' }
    }
}

$overall = 'green'
if ($matched.Count -eq 0) { $overall = 'red' }
foreach ($g in $matched) {
    if ($g['health'] -eq 'red') { $overall = 'red' }
    elseif ($g['health'] -eq 'amber' -and $overall -ne 'red') { $overall = 'amber' }
}
if ($matched.Count -gt 1) {
    $anyGood = $false
    foreach ($g in $matched) { if ($g['health'] -eq 'green') { $anyGood = $true } }
    if ($anyGood -and $overall -eq 'red') { $overall = 'amber' }
}
foreach ($f in $domainFindings) { if ($f['severity'] -eq 'amber' -and $overall -eq 'green') { $overall = 'amber' } }

$cfg = Resolve-DepMapConfig -Url $DepMapUrl -Token $DepMapToken -ClientName $Client

$payload = New-Map
$payload['schema_version'] = 1
$payload['report_type'] = 'automate-gpo-audit'
$payload['scanner_version'] = $ScriptVersion
$payload['collected_utc'] = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$payload['client'] = $cfg['client']
$payload['hostname'] = $hostName
$payload['os'] = ConvertTo-Ascii $osCaption
$payload['domain'] = ConvertTo-Ascii $domain['dns']
$payload['domain_dn'] = ConvertTo-Ascii $domain['dn']
$payload['is_domain_controller'] = $true
$payload['expected_server'] = ConvertTo-Ascii $ExpectedServer
$payload['expected_location_ids'] = ConvertTo-Ascii $ExpectedLocationIds
$payload['stale_days'] = $StaleDays
$payload['gpo_total'] = $allGpos.Count
$payload['domain_computer_count'] = Get-DomainComputerCount -DomainDn $domain['dn']
$payload['smb'] = Get-SmbDialectInfo
$payload['gpos'] = $matched
$payload['locations'] = $locations
$payload['domain_findings'] = $domainFindings
$payload['overall'] = $overall
$payload['automate_gpo_count'] = $autoGpos.Count
$payload['screenconnect_gpo_count'] = $scGpos.Count
$payload['screenconnect_overall'] = $scOverall
$payload['screenconnect_thumbprints'] = $scThumbprints
$payload['expected_sc_thumbprint'] = ([string]$ExpectedScThumbprint).ToLowerInvariant()
$payload['expected_sc_version'] = [string]$ExpectedScVersion
$payload['coverage_note'] = 'Domain computers lacking LTService are not checked here (needs remote queries); DepMap cross-checks its own device data instead.'
$payload['errors'] = $script:Errors
$payload['warnings'] = $script:Warnings

$json = ''
try { $json = ConvertTo-Json -InputObject $payload -Depth 16 -Compress }
catch { Add-Err ('JSON conversion failed: ' + $_.Exception.Message) }

if ($SaveJson -or $NoPost) {
    try {
        $jp = Join-Path $script:DataRoot ('gpo-audit-' + $script:Stamp + '.json')
        [IO.File]::WriteAllText($jp, $json, (New-Object Text.UTF8Encoding $false))
        Write-Log ('Saved JSON ' + $jp)
    }
    catch { Add-Warn ('Saving JSON failed: ' + $_.Exception.Message) }
}

$postState = 'not posted'
if ($NoPost) { $postState = 'not posted (-NoPost)' }
elseif (-not $cfg['url'] -or -not $cfg['token']) { $postState = 'not posted (DepMap URL or token not configured)'; Add-Warn $postState }
else { $postState = Send-GpoPayload -Url $cfg['url'] -Token $cfg['token'] -Json $json }

# ---------------------------------------------------------------- console summary
Write-Con ('Automate / ScreenConnect deployment GPO audit ' + $ScriptVersion + ' on ' + $hostName + ' (' + $osCaption + ')')
Write-Con ('Domain: ' + $domain['dns'] + '; GPOs: ' + $allGpos.Count + '; deployment GPOs: ' + $matched.Count + ' (Automate ' + $autoGpos.Count + ', ScreenConnect ' + $scGpos.Count + '); domain computers: ' + $payload['domain_computer_count'])
Write-Con ('Client: ' + $cfg['client'] + '; expected server: ' + $ExpectedServer + '; stale threshold: ' + $StaleDays + ' days')
Write-Con ('Log: ' + $script:LogPath)
foreach ($g in $matched) {
    $lk = New-List
    foreach ($l in $g['links']) {
        $st = 'on'
        if (-not $l['enabled']) { $st = 'off' }
        if ($l['enforced']) { $st = $st + '/enforced' }
        $lk.Add([string]$l['target_dn'] + ' [' + $st + ']')
    }
    Write-Con ''
    Write-Con ('GPO: ' + $g['name'] + ' ' + $g['guid'] + ' [' + $g['health'] + '] deploys: ' + (($g['products'].ToArray()) -join ', '))
    foreach ($sp in $g['software_packages']) {
        $tx = ''
        if ($sp['transforms'].Count -gt 0) { $tx = '; transforms: ' + (($sp['transforms'].ToArray()) -join ', ') }
        $up = ''
        if ($sp['upgrades'].Count -gt 0) { $up = '; upgrades: ' + (($sp['upgrades'].ToArray()) -join ', ') }
        Write-Con ('  package: ' + $sp['name'] + ' (' + $sp['product'] + ', ' + $sp['deployment_type'] + ', v' + $sp['package_version'] + ') ' + $sp['path'] + $tx + $up)
    }
    if ($g['screenconnect']) {
        Write-Con ('  ScreenConnect: thumbprints ' + (($g['screenconnect']['thumbprints'].ToArray()) -join ', ') + '; hosts ' + (($g['screenconnect']['hosts'].ToArray()) -join ', ') + '; versions ' + (($g['screenconnect']['versions'].ToArray()) -join ', '))
    }
    Write-Con ('  status: ' + $g['status'] + '; modified: ' + $g['modified'] + '; methods: ' + (($g['methods'].ToArray()) -join ', '))
    Write-Con ('  links: ' + (($lk.ToArray()) -join '; '))
    $w = 'none'
    if ($g['wmi_filter']['name']) { $w = $g['wmi_filter']['name'] + ' (' + $g['wmi_filter']['verdict'] + ')' }
    Write-Con ('  WMI filter: ' + $w + '; security filtering: ' + (($g['security_filtering'].ToArray()) -join ', '))
    Write-Con ('  server: ' + (($g['server_hosts'].ToArray()) -join ', ') + '; location IDs: ' + (($g['location_ids'].ToArray()) -join ', '))
    foreach ($p in $g['all_payloads']) {
        $ex = 'missing'
        if ($p['exists']) { $ex = 'present' }
        elseif ($p['access'] -eq 'denied') { $ex = 'access denied' }
        Write-Con ('  payload: ' + $p['path'] + ' ' + $ex + ' ' + $p['size_bytes'] + ' bytes, age ' + $p['age_days'] + 'd, ver ' + $p['product_version'] + ', sig ' + $p['signature'])
    }
    foreach ($f in $g['findings']) { Write-Con ('  [' + $f['severity'] + '] ' + $f['message']) }
}
foreach ($l in $locations) {
    $rc = 'unreachable'
    if ($l['reachable']) { $rc = 'reachable' }
    elseif ($l['access'] -eq 'denied') { $rc = 'access denied' }
    Write-Con ('Folder: ' + $l['path'] + ' ' + $rc + '; files: ' + $l['files'].Count)
}
foreach ($f in $domainFindings) { Write-Con ('[' + $f['severity'] + '] ' + $f['message']) }
if ($script:Errors.Count -gt 0) { Write-Con ('Errors: ' + $script:Errors.Count + ' (see log)') }
Write-Con ('DepMap: ' + $postState)
Write-Log ('JSON bytes: ' + $json.Length)
Finish ('RESULT: ' + $overall + '; deployment GPOs=' + $matched.Count + ' (Automate ' + $autoGpos.Count + ', ScreenConnect ' + $scGpos.Count + ', SC ' + $scOverall + '); folders=' + $locations.Count + '; errors=' + $script:Errors.Count + '; ' + $postState) 0
