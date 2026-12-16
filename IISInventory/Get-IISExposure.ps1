<#
.SYNOPSIS
    Read-only inventory of IIS public exposure and ASP.NET key rotation (IISInventory v1.0.0).

.DESCRIPTION
    Reports whether IIS / W3SVC is installed, every site with its state, bindings, app pools
    and CLR versions, https certificates (subject, expiry, thumbprint fingerprint), local IPs
    with public ones flagged, the egress public IP (one HTTPS call, 5 s timeout), Windows
    Firewall inbound allow rules for 80/443, OS and patch level, recent public client IPs in
    IIS logs, and ASP.NET machineKey / AutoGenKeys rotation status (fingerprints only, never
    key values).

    Posts one JSON document to DepMap through the existing token-protected ingest path
    (POST /api/v1/inventory?kind=iis with payload_type iis_exposure).

    Changes nothing on the machine except its own log / last-inventory.json under
    %ProgramData%\IISInventory\. Workstations exit at once. Servers without IIS exit fast
    with "RESULT: IIS not present" (and post a small not-present record so the server
    counts as polled).

    Strict 7-bit ASCII, PowerShell 4.0/5.1, Windows Server 2012 R2 through 2025.

.PARAMETER DepMapUrl
    DepMap base URL (https://depmap.lab.river-run.com) or full /api/v1/inventory URL.
    Falls back to DEPMAP_URL, then %ProgramData%\DepMap\config.json (same as RuntimeInventory).

.PARAMETER DepMapToken
    Write-only DepMap ingest token (only a fingerprint is logged).

.PARAMETER Client
    Client name for DepMap. Automate may pass %clientname%.

.PARAMETER NoPost
    Collect and print only; do not post to DepMap.

.PARAMETER NoEgress
    Skip the single egress-IP lookup.

.PARAMETER IncludeWorkstations
    Also inventory IIS on workstations (default: workstations exit at once).

.PARAMETER LogDays
    How many days of IIS logs to sample for public client IPs. Default 7.

.PARAMETER Exit
    Always exit with the result code (ScreenConnect / RMM).

.PARAMETER NoExit
    Never call exit (Backstage). Code is left in LASTEXITCODE.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File Get-IISExposure.ps1 -NoPost -Exit
#>
[CmdletBinding()]
param(
    [string]$DepMapUrl,
    [string]$DepMapToken,
    [string]$Client,
    [switch]$NoPost,
    [switch]$NoEgress,
    [switch]$IncludeWorkstations,
    [int]$LogDays = 7,
    [switch]$Exit,
    [switch]$NoExit
)

$ScriptVersion = '1.0.0'
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$script:DataRoot = Join-Path $env:ProgramData 'IISInventory'
$script:LogPath = $null
$script:Errors = New-Object System.Collections.Generic.List[string]
$script:Out = New-Object System.Text.StringBuilder
$NL = [Environment]::NewLine

function Complete-Run {
    param([int]$Code)
    # Always leave the code for the host; only terminate the process when -Exit is passed
    # (ScreenConnect / RMM). Without -Exit, return so an interactive or Backstage host survives.
    $global:LASTEXITCODE = $Code
    if ($Exit) { exit $Code }
}

# ---- 64-bit relaunch (ScreenConnect / Automate may start 32-bit PowerShell) ----
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps64) {
        $relaunch = New-Object System.Collections.Generic.List[string]
        foreach ($a in (('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath))) { [void]$relaunch.Add($a) }
        foreach ($k in $PSBoundParameters.Keys) {
            $v = $PSBoundParameters[$k]
            if ($v -is [System.Management.Automation.SwitchParameter]) {
                if ($v.IsPresent) { [void]$relaunch.Add('-' + $k) }
            } else {
                [void]$relaunch.Add('-' + $k)
                [void]$relaunch.Add([string]$v)
            }
        }
        & $ps64 $relaunch.ToArray()
        $rc = $LASTEXITCODE
        Complete-Run $rc
        return
    }
}

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogPath) {
        try { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding Ascii } catch { }
    }
}

function Out-Line {
    param([string]$Text)
    [void]$script:Out.AppendLine($Text)
    Write-Log $Text
}

function Add-Err {
    param([string]$Where, $Err)
    $msg = '{0}: {1}' -f $Where, ([string]$Err)
    if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
    [void]$script:Errors.Add($msg)
    Write-Log $msg 'WARN'
}

function Initialize-Log {
    try {
        $logDir = Join-Path $script:DataRoot 'Logs'
        if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
        $script:LogPath = Join-Path $logDir ('IISInventory-{0}-{1}.log' -f $env:COMPUTERNAME, (Get-Date).ToString('yyyyMMdd-HHmmss'))
        Set-Content -LiteralPath $script:LogPath -Value ('IISInventory {0} log' -f $ScriptVersion) -Encoding Ascii
        $old = Get-ChildItem -LiteralPath $logDir -Filter 'IISInventory-*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -Skip 30
        foreach ($o in $old) { try { Remove-Item -LiteralPath $o.FullName -Force -ErrorAction SilentlyContinue } catch { } }
    } catch { $script:LogPath = $null }
}

function New-Map { return ,(New-Object System.Collections.Specialized.OrderedDictionary) }
function New-List { return ,(New-Object System.Collections.Generic.List[object]) }

function Get-ShortHash {
    param($Material, [int]$HexChars = 12)
    if ($null -eq $Material) { return '' }
    $bytes = $null
    if ($Material -is [byte[]]) { $bytes = $Material } else { $bytes = [Text.Encoding]::UTF8.GetBytes([string]$Material) }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        $sb = New-Object System.Text.StringBuilder
        foreach ($b in $hash) { [void]$sb.Append($b.ToString('x2')) }
        $hex = $sb.ToString()
        if ($HexChars -gt 0 -and $HexChars -lt $hex.Length) { return $hex.Substring(0, $HexChars) }
        return $hex
    } finally { $sha.Dispose() }
}

function Resolve-AutomateText {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $t = $Value.Trim()
    if ($t -match '^%[A-Za-z0-9_]+%$') { return '' }
    return $t
}

function Get-IpScope {
    # public | private | cgnat | loopback | linklocal | reserved | wildcard | invalid
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text -eq '*' -or $Text -eq '0.0.0.0' -or $Text -eq '::' -or $Text -eq '[::]') { return 'wildcard' }
    $t = $Text.Trim('[', ']')
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($t, [ref]$ip)) { return 'invalid' }
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6 -and $ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        if ($b[0] -eq 127) { return 'loopback' }
        if ($b[0] -eq 10) { return 'private' }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return 'private' }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return 'private' }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return 'cgnat' }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return 'linklocal' }
        if ($b[0] -eq 0 -or $b[0] -ge 224) { return 'reserved' }
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and ($b[2] -eq 0 -or $b[2] -eq 2)) { return 'reserved' }
        if ($b[0] -eq 198 -and ($b[1] -eq 18 -or $b[1] -eq 19)) { return 'reserved' }
        if ($b[0] -eq 198 -and $b[1] -eq 51 -and $b[2] -eq 100) { return 'reserved' }
        if ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113) { return 'reserved' }
        return 'public'
    }
    $allZero = $true
    for ($i = 0; $i -lt 15; $i++) { if ($b[$i] -ne 0) { $allZero = $false; break } }
    if ($allZero -and $b[15] -eq 1) { return 'loopback' }
    if ($allZero -and $b[15] -eq 0) { return 'wildcard' }
    if (($b[0] -band 0xFE) -eq 0xFC) { return 'private' }
    if ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) { return 'linklocal' }
    if ($b[0] -eq 0xFF) { return 'reserved' }
    if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0D -and $b[3] -eq 0xB8) { return 'reserved' }
    if (($b[0] -band 0xE0) -eq 0x20) { return 'public' }
    return 'reserved'
}

function Resolve-DepMapConfig {
    $u = Resolve-AutomateText $DepMapUrl
    $t = Resolve-AutomateText $DepMapToken
    $c = Resolve-AutomateText $Client
    if (-not $u) { $u = Resolve-AutomateText ([Environment]::GetEnvironmentVariable('DEPMAP_URL')) }
    if (-not $t) { $t = Resolve-AutomateText ([Environment]::GetEnvironmentVariable('DEPMAP_TOKEN')) }
    if (-not $c) { $c = Resolve-AutomateText ([Environment]::GetEnvironmentVariable('DEPMAP_CLIENT')) }
    $jsonPath = Join-Path $env:ProgramData 'DepMap\config.json'
    if ((-not $u -or -not $t -or -not $c) -and (Test-Path -LiteralPath $jsonPath)) {
        try {
            $obj = (Get-Content -LiteralPath $jsonPath -Raw) | ConvertFrom-Json
            if (-not $u -and $obj.DepMapUrl) { $u = ([string]$obj.DepMapUrl).Trim() }
            if (-not $t -and $obj.DepMapToken) { $t = ([string]$obj.DepMapToken).Trim() }
            if (-not $c -and $obj.Client) { $c = ([string]$obj.Client).Trim() }
        } catch { Add-Err 'config.json' $_.Exception.Message }
    }
    $r = New-Object PSObject
    $r | Add-Member -NotePropertyName Url -NotePropertyValue $u
    $r | Add-Member -NotePropertyName Token -NotePropertyValue $t
    $r | Add-Member -NotePropertyName Client -NotePropertyValue $c
    return $r
}

function Get-IngestUrl {
    param([string]$Base)
    $b = $Base.Trim().TrimEnd('/')
    if ($b -match '(?i)/api/v1/inventory$') { return ($b + '?kind=iis') }
    if ($b -match '(?i)/api/v1/inventory\?') { return $b }
    return ($b + '/api/v1/inventory?kind=iis')
}

# ------------------------------------------------------------------ start
Initialize-Log
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }

$osInfo = New-Map
$productType = 0
try {
    $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
    $productType = [int]$os.ProductType
    $osInfo['caption'] = [string]$os.Caption
    $osInfo['version'] = [string]$os.Version
    $osInfo['build'] = [string]$os.BuildNumber
    $osInfo['product_type'] = $productType
    $osInfo['is_server'] = ($productType -ne 1)
    try { $osInfo['last_boot_utc'] = ([Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { }
} catch { Add-Err 'os' $_.Exception.Message }
try {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    if ($null -ne $cv.UBR) { $osInfo['ubr'] = [int]$cv.UBR }
    if ($cv.DisplayVersion) { $osInfo['display_version'] = [string]$cv.DisplayVersion } elseif ($cv.ReleaseId) { $osInfo['display_version'] = [string]$cv.ReleaseId }
} catch { }

Out-Line ('IISInventory {0} on {1} (read-only)' -f $ScriptVersion, $env:COMPUTERNAME)
if ($script:LogPath) { Out-Line ('Full log: {0}' -f $script:LogPath) }

if ($productType -eq 1 -and -not $IncludeWorkstations) {
    Write-Host $script:Out.ToString()
    Write-Host 'RESULT: IIS not present (workstation, skipped)'
    Write-Log 'RESULT: IIS not present (workstation, skipped)'
    Complete-Run 0
    return
}

$cfg = Resolve-DepMapConfig
$clientName = if ($cfg.Client) { $cfg.Client } else { 'unknown' }
$deviceId = ''
try { $deviceId = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -ErrorAction Stop).MachineGuid } catch { }
if (-not $deviceId) { $deviceId = $env:COMPUTERNAME }

$payload = New-Map
$payload['schema_version'] = 1
$payload['payload_type'] = 'iis_exposure'
$payload['scanner'] = 'Get-IISExposure'
$payload['scanner_version'] = $ScriptVersion
$payload['collected_utc'] = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$payload['client'] = $clientName
$payload['hostname'] = $env:COMPUTERNAME
$payload['device_id'] = $deviceId
try { $payload['domain'] = [string](Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop).Domain } catch { }
$payload['os'] = $osInfo

function Send-Payload {
    param($Map, [string]$Note)
    if ($NoPost) { return 'skipped (-NoPost)' }
    if (-not $cfg.Url -or -not $cfg.Token) { return 'skipped (no DepMap URL/token)' }
    $url = Get-IngestUrl $cfg.Url
    Write-Log ('Posting to {0} token fp {1} ({2})' -f $url, (Get-ShortHash $cfg.Token 8), $Note)
    try {
        $json = $Map | ConvertTo-Json -Depth 8 -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $req = [Net.HttpWebRequest]::Create($url)
        $req.Method = 'POST'
        $req.ContentType = 'application/json; charset=utf-8'
        $req.Timeout = 30000
        $req.ReadWriteTimeout = 30000
        $req.UserAgent = 'IISInventory/' + $ScriptVersion
        $req.Headers.Add('Authorization', 'Bearer ' + $cfg.Token)
        $req.ContentLength = $bytes.Length
        $s = $req.GetRequestStream()
        try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Close() }
        $resp = $req.GetResponse()
        try {
            $sr = New-Object IO.StreamReader($resp.GetResponseStream())
            $body = $sr.ReadToEnd()
            $sr.Close()
        } finally { $resp.Close() }
        Write-Log ('DepMap response: {0}' -f $body)
        if ($body -match '"kind"\s*:\s*"iis"') { return 'ok' }
        return 'posted (server did not confirm kind=iis; update DepMap)'
    } catch {
        $ex = $_.Exception
        if ($ex.InnerException) { $ex = $ex.InnerException }
        $m = [string]$ex.Message
        if ($m.Length -gt 160) { $m = $m.Substring(0, 160) }
        Add-Err 'post' $m
        return ('failed ({0})' -f $m)
    }
}

# ---- IIS presence ----
$appHostPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$svc = $null
try { $svc = Get-WmiObject -Class Win32_Service -Filter "Name='W3SVC'" -ErrorAction Stop } catch { }
$iis = New-Map
$iis['present'] = [bool]($svc -or (Test-Path -LiteralPath $appHostPath))
if (-not $iis['present']) {
    $payload['iis'] = $iis
    $payload['errors'] = $script:Errors.ToArray()
    $post = Send-Payload $payload 'not-present'
    Out-Line ('IIS: not present | DepMap post: {0}' -f $post)
    Write-Host $script:Out.ToString()
    Write-Host 'RESULT: IIS not present'
    Write-Log 'RESULT: IIS not present'
    Complete-Run 0
    return
}
if ($svc) {
    $iis['w3svc_state'] = [string]$svc.State
    $iis['w3svc_start'] = [string]$svc.StartMode
} else {
    $iis['w3svc_state'] = 'Missing'
    $iis['w3svc_start'] = ''
}
try {
    $inet = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction Stop
    $iis['version'] = ('{0}.{1}' -f $inet.MajorVersion, $inet.MinorVersion)
} catch { }
# ---- applicationHost.config (follow IIS Shared Configuration via redirection.config) ----
$redirConfigPath = Join-Path $env:windir 'System32\inetsrv\config\redirection.config'
$sharedConfigEnabled = $false
$sharedConfigUnreadable = $false
$sharedConfigPath = ''
try {
    if (Test-Path -LiteralPath $redirConfigPath) {
        [xml]$redirXml = Get-Content -LiteralPath $redirConfigPath -Raw -ErrorAction Stop
        $redirNode = $redirXml.SelectSingleNode('//configurationRedirection')
        if ($redirNode -and ([string]$redirNode.GetAttribute('enabled') -eq 'true')) {
            $sharedConfigEnabled = $true
            $sharedConfigPath = [string]$redirNode.GetAttribute('path')
        }
    }
} catch {
    Add-Err 'redirection.config' $_.Exception.Message
}
$iis['shared_config'] = $sharedConfigEnabled
if ($sharedConfigPath) { $iis['shared_config_path'] = $sharedConfigPath }

$xml = $null
if ($sharedConfigEnabled) {
    $remoteAppHost = ''
    if ($sharedConfigPath) { $remoteAppHost = Join-Path $sharedConfigPath 'applicationHost.config' }
    if ($remoteAppHost) { $iis['shared_config_file'] = $remoteAppHost }
    $loadedShared = $false
    if ($remoteAppHost) {
        try {
            if (Test-Path -LiteralPath $remoteAppHost) {
                [xml]$xml = Get-Content -LiteralPath $remoteAppHost -Raw -ErrorAction Stop
                $loadedShared = $true
                $appHostPath = $remoteAppHost
            }
        } catch {
            Add-Err 'shared applicationHost.config' $_.Exception.Message
        }
    }
    if (-not $loadedShared) {
        $sharedConfigUnreadable = $true
        Add-Err 'shared config' 'shared config unreadable'
    }
} else {
    try { [xml]$xml = Get-Content -LiteralPath $appHostPath -Raw -ErrorAction Stop } catch { Add-Err 'applicationHost.config' $_.Exception.Message }
}
$iis['shared_config_readable'] = [bool](-not $sharedConfigUnreadable)

# runtime states via appcmd (read-only list)
$siteState = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
$poolState = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
$appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
if (Test-Path -LiteralPath $appcmd) {
    try {
        [xml]$sx = (& $appcmd list site /xml 2>$null) -join $NL
        foreach ($n in $sx.SelectNodes('//SITE')) { $siteState[[string]$n.GetAttribute('SITE.NAME')] = [string]$n.GetAttribute('state') }
    } catch { Add-Err 'appcmd site' $_.Exception.Message }
    try {
        [xml]$px = (& $appcmd list apppool /xml 2>$null) -join $NL
        foreach ($n in $px.SelectNodes('//APPPOOL')) { $poolState[[string]$n.GetAttribute('APPPOOL.NAME')] = [string]$n.GetAttribute('state') }
    } catch { Add-Err 'appcmd apppool' $_.Exception.Message }
}

# netsh http sslcert map (ipport / hostnameport -> hash, store)
$sslMap = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
try {
    $cur = $null
    foreach ($line in (& netsh.exe http show sslcert 2>$null)) {
        if ($line -match '^\s*(IP:port|Hostname:port|Central Certificate Store)\s*:\s*(\S+)') {
            $cur = New-Object PSObject
            $cur | Add-Member -NotePropertyName Key -NotePropertyValue ([string]$Matches[2])
            $cur | Add-Member -NotePropertyName Hash -NotePropertyValue ''
            $cur | Add-Member -NotePropertyName Store -NotePropertyValue ''
            $sslMap[[string]$Matches[2]] = $cur
        } elseif ($cur -and $line -match '^\s*Certificate Hash\s*:\s*([0-9a-fA-F]+)') {
            $cur.Hash = $Matches[1]
        } elseif ($cur -and $line -match '^\s*Certificate Store Name\s*:\s*(\S+)') {
            $cur.Store = $Matches[1]
        }
    }
} catch { Add-Err 'netsh sslcert' $_.Exception.Message }

function Get-CertInfo {
    param([string]$Hash, [string]$Store)
    $ci = New-Map
    if (-not $Hash) { $ci['found'] = $false; return $ci }
    $h = ($Hash -replace '\s', '').ToUpperInvariant()
    $ci['thumb_fp'] = $h.Substring(0, [Math]::Min(12, $h.Length))
    $stores = New-Object System.Collections.Generic.List[string]
    if ($Store -and $Store -ne '(null)') { [void]$stores.Add($Store) }
    foreach ($s in (('My', 'WebHosting'))) { if (-not $stores.Contains($s)) { [void]$stores.Add($s) } }
    $ci['found'] = $false
    foreach ($s in $stores) {
        $p = 'Cert:\LocalMachine\' + $s + '\' + $h
        if (Test-Path -LiteralPath $p) {
            try {
                $c = Get-Item -LiteralPath $p -ErrorAction Stop
                $ci['found'] = $true
                $ci['store'] = $s
                $ci['subject'] = [string]$c.Subject
                $ci['issuer'] = [string]$c.Issuer
                $ci['not_after_utc'] = $c.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                $ci['days_left'] = [int][Math]::Floor(($c.NotAfter - (Get-Date)).TotalDays)
                $ci['self_signed'] = ($c.Subject -eq $c.Issuer)
                try {
                    $san = $c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
                    if ($san) { $t = $san.Format($false); if ($t.Length -gt 300) { $t = $t.Substring(0, 300) }; $ci['san'] = $t }
                } catch { }
            } catch { Add-Err 'cert' $_.Exception.Message }
            break
        }
    }
    return $ci
}

$poolDefaults = New-Map
$poolDefaults['clr'] = 'v4.0'
$poolDefaults['pipeline'] = 'Integrated'
$poolDefaults['identity'] = 'ApplicationPoolIdentity'
$appPools = New-List
$sites = New-List
$bindingCount = 0
$httpsCount = 0
$startedSites = 0
$publicBinding = $false
$wildcardBinding = $false
$hostHeaders = New-Object System.Collections.Generic.List[string]
$certSummary = New-List
$logDirDefault = '%SystemDrive%\inetpub\logs\LogFiles'

if ($xml) {
    try {
        $pd = $xml.SelectSingleNode('//system.applicationHost/applicationPools/applicationPoolDefaults')
        if ($pd) {
            if ($pd.HasAttribute('managedRuntimeVersion')) { $poolDefaults['clr'] = [string]$pd.GetAttribute('managedRuntimeVersion') }
            if ($pd.GetAttribute('managedPipelineMode')) { $poolDefaults['pipeline'] = [string]$pd.GetAttribute('managedPipelineMode') }
            $pm = $pd.SelectSingleNode('processModel')
            if ($pm -and $pm.GetAttribute('identityType')) { $poolDefaults['identity'] = [string]$pm.GetAttribute('identityType') }
        }
        foreach ($p in $xml.SelectNodes('//system.applicationHost/applicationPools/add')) {
            $o = New-Map
            $o['name'] = [string]$p.GetAttribute('name')
            $o['state'] = if ($poolState.ContainsKey($o['name'])) { $poolState[$o['name']] } else { 'Unknown' }
            $o['clr'] = if ($p.HasAttribute('managedRuntimeVersion')) { [string]$p.GetAttribute('managedRuntimeVersion') } else { $poolDefaults['clr'] }
            if ($o['clr'] -eq '') { $o['clr'] = 'No Managed Code' }
            $o['pipeline'] = if ($p.GetAttribute('managedPipelineMode')) { [string]$p.GetAttribute('managedPipelineMode') } else { $poolDefaults['pipeline'] }
            $pm = $p.SelectSingleNode('processModel')
            $o['identity'] = if ($pm -and $pm.GetAttribute('identityType')) { [string]$pm.GetAttribute('identityType') } else { $poolDefaults['identity'] }
            $o['enable32bit'] = ([string]$p.GetAttribute('enable32BitAppOnWin64') -eq 'true')
            $appPools.Add($o)
        }
        $sd = $xml.SelectSingleNode('//system.applicationHost/sites/siteDefaults/logFile')
        if ($sd -and $sd.GetAttribute('directory')) { $logDirDefault = [string]$sd.GetAttribute('directory') }
    } catch { Add-Err 'apppools' $_.Exception.Message }

    foreach ($s in $xml.SelectNodes('//system.applicationHost/sites/site')) {
        try {
            $site = New-Map
            $site['id'] = [string]$s.GetAttribute('id')
            $site['name'] = [string]$s.GetAttribute('name')
            $st = if ($siteState.ContainsKey($site['name'])) { $siteState[$site['name']] } else { 'Unknown' }
            if ($iis['w3svc_state'] -ne 'Running' -and $st -eq 'Unknown') { $st = 'Stopped (W3SVC ' + $iis['w3svc_state'] + ')' }
            $site['state'] = $st
            $isStarted = ($st -eq 'Started')
            if ($isStarted) { $startedSites++ }
            $apps = New-List
            foreach ($a in $s.SelectNodes('application')) {
                $ao = New-Map
                $ao['path'] = [string]$a.GetAttribute('path')
                $ao['pool'] = if ($a.GetAttribute('applicationPool')) { [string]$a.GetAttribute('applicationPool') } else { 'DefaultAppPool' }
                $vd = $a.SelectSingleNode("virtualDirectory[" + [char]64 + "path='/']")
                if ($vd) { $ao['physical_path'] = [Environment]::ExpandEnvironmentVariables([string]$vd.GetAttribute('physicalPath')) }
                $apps.Add($ao)
                if ($ao['path'] -eq '/' -and $ao['physical_path']) { $site['physical_path'] = $ao['physical_path'] }
            }
            if ($apps.Count -gt 40) { $site['apps_truncated'] = $apps.Count; $apps = $apps.GetRange(0, 40) }
            $site['apps'] = $apps.ToArray()
            $bl = New-List
            foreach ($b in $s.SelectNodes('bindings/binding')) {
                $bo = New-Map
                $proto = [string]$b.GetAttribute('protocol')
                $info = [string]$b.GetAttribute('bindingInformation')
                $bo['protocol'] = $proto
                $bo['info'] = $info
                if ($proto -eq 'http' -or $proto -eq 'https') {
                    $ipPart = ''; $port = ''; $hostH = ''
                    if ($info -match '^(\[[^\]]*\]|[^:]*):(\d+):(.*)$') {
                        $ipPart = $Matches[1]; $port = $Matches[2]; $hostH = $Matches[3]
                    }
                    $bo['ip'] = if ($ipPart -eq '') { '*' } else { $ipPart }
                    $bo['port'] = $port
                    $bo['host'] = $hostH
                    $scope = Get-IpScope $bo['ip']
                    $bo['ip_scope'] = $scope
                    $bindingCount++
                    if ($isStarted) {
                        if ($scope -eq 'public') { $publicBinding = $true }
                        if ($scope -eq 'wildcard') { $wildcardBinding = $true }
                        if ($hostH -and -not $hostHeaders.Contains($hostH)) { [void]$hostHeaders.Add($hostH) }
                    }
                    if ($proto -eq 'https') {
                        $httpsCount++
                        $bo['ssl_flags'] = [string]$b.GetAttribute('sslFlags')
                        $hash = [string]$b.GetAttribute('certificateHash')
                        $store = [string]$b.GetAttribute('certificateStoreName')
                        if (-not $hash) {
                            $ipKey = if ($bo['ip'] -eq '*') { '0.0.0.0' } else { $bo['ip'] }
                            $cands = New-Object System.Collections.Generic.List[string]
                            if ($hostH) { [void]$cands.Add($hostH + ':' + $port) }
                            [void]$cands.Add($ipKey + ':' + $port)
                            if ($bo['ip'] -eq '*') { [void]$cands.Add('[::]:' + $port) }
                            foreach ($k in $cands) {
                                if ($sslMap.ContainsKey($k) -and $sslMap[$k].Hash) { $hash = $sslMap[$k].Hash; $store = $sslMap[$k].Store; break }
                            }
                        }
                        $bo['cert'] = Get-CertInfo -Hash $hash -Store $store
                        if ($bo['cert']['found']) { $certSummary.Add($bo['cert']) }
                    }
                }
                $bl.Add($bo)
            }
            $site['bindings'] = $bl.ToArray()
            $lf = $s.SelectSingleNode('logFile')
            $ld = $logDirDefault
            if ($lf -and $lf.GetAttribute('directory')) { $ld = [string]$lf.GetAttribute('directory') }
            $site['log_dir'] = [Environment]::ExpandEnvironmentVariables($ld)
            $sites.Add($site)
        } catch { Add-Err ('site ' + [string]$s.GetAttribute('name')) $_.Exception.Message }
    }
}
$iis['site_count'] = $sites.Count
$iis['started_sites'] = $startedSites
$iis['binding_count'] = $bindingCount
$iis['https_bindings'] = $httpsCount
$payload['iis'] = $iis

# ---- IIS logs: public client IPs (bounded tail read, newest 3 files per site) ----
$logPublicTotal = New-Object 'System.Collections.Generic.HashSet[string]'
$logCutoff = (Get-Date).AddDays(-1 * [Math]::Max(1, $LogDays))
foreach ($site in $sites) {
    try {
        $site['log_public_clients'] = $null
        $dir = Join-Path $site['log_dir'] ('W3SVC' + $site['id'])
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $files = Get-ChildItem -LiteralPath $dir -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $logCutoff } | Sort-Object LastWriteTime -Descending | Select-Object -First 3
        $siteSet = New-Object 'System.Collections.Generic.HashSet[string]'
        $sampled = 0
        foreach ($f in $files) {
            $fs = $null
            try {
                $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                $head = New-Object byte[] ([int][Math]::Min(8192, $fs.Length))
                [void]$fs.Read($head, 0, $head.Length)
                $headText = [Text.Encoding]::ASCII.GetString($head)
                $cIdx = -1
                foreach ($hl in ($headText -split "\r?\n")) {
                    if ($hl -like '#Fields:*') {
                        $flds = $hl.Substring(8).Trim() -split ' '
                        for ($i = 0; $i -lt $flds.Count; $i++) { if ($flds[$i] -eq 'c-ip') { $cIdx = $i } }
                    }
                }
                if ($cIdx -lt 0) { continue }
                $tailLen = [long][Math]::Min(2097152, $fs.Length)
                [void]$fs.Seek(-1 * $tailLen, [IO.SeekOrigin]::End)
                $buf = New-Object byte[] ([int]$tailLen)
                [void]$fs.Read($buf, 0, $buf.Length)
                $sampled++
                foreach ($ln in ([Text.Encoding]::ASCII.GetString($buf) -split "\r?\n")) {
                    if ($ln.Length -eq 0 -or $ln[0] -eq '#') { continue }
                    $parts = $ln.Split(' ')
                    if ($parts.Count -le $cIdx) { continue }
                    $cip = $parts[$cIdx]
                    if ($siteSet.Count -lt 500 -and (Get-IpScope $cip) -eq 'public') { [void]$siteSet.Add($cip) }
                }
            } catch { Add-Err ('log ' + $f.Name) $_.Exception.Message } finally { if ($fs) { $fs.Close() } }
        }
        if ($sampled -gt 0) {
            $site['log_public_clients'] = $siteSet.Count
            foreach ($x in $siteSet) { if ($logPublicTotal.Count -lt 1000) { [void]$logPublicTotal.Add($x) } }
        }
    } catch { Add-Err 'logs' $_.Exception.Message }
}
$payload['sites'] = $sites.ToArray()
$payload['app_pools'] = $appPools.ToArray()

# ---- network ----
$net = New-Map
$localIps = New-List
$publicLocal = New-Object System.Collections.Generic.List[string]
try {
    foreach ($nic in (Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)) {
        foreach ($ipa in $nic.IPAddress) {
            $o = New-Map
            $o['ip'] = [string]$ipa
            $o['scope'] = Get-IpScope ([string]$ipa)
            $o['iface'] = [string]$nic.Description
            $localIps.Add($o)
            if ($o['scope'] -eq 'public' -and -not $publicLocal.Contains($o['ip'])) { [void]$publicLocal.Add($o['ip']) }
        }
    }
} catch { Add-Err 'nics' $_.Exception.Message }
$net['local_ips'] = $localIps.ToArray()
$net['public_local_ips'] = $publicLocal.ToArray()
$egress = ''
if (-not $NoEgress) {
    try {
        $req = [Net.HttpWebRequest]::Create('https://api.ipify.org')
        $req.Timeout = 5000
        $req.ReadWriteTimeout = 5000
        $req.UserAgent = 'IISInventory/' + $ScriptVersion
        $resp = $req.GetResponse()
        try {
            $sr = New-Object IO.StreamReader($resp.GetResponseStream())
            $txt = $sr.ReadToEnd().Trim()
            $sr.Close()
        } finally { $resp.Close() }
        $tmp = $null
        if ($txt.Length -le 45 -and [Net.IPAddress]::TryParse($txt, [ref]$tmp)) { $egress = $txt } else { $net['egress_error'] = 'unexpected response' }
    } catch { $net['egress_error'] = ([string]$_.Exception.Message) }
}
$net['egress_ip'] = $egress
$payload['network'] = $net

# ---- host header DNS (bounded: 15 names, 2 s each) ----
$hh = New-List
$hhPublic = $false
$hhCount = 0
foreach ($h in $hostHeaders) {
    if ($hhCount -ge 15) { break }
    $hhCount++
    $o = New-Map
    $o['host'] = $h
    $ips = New-Object System.Collections.Generic.List[string]
    if ($h -notmatch '\*') {
        try {
            $ar = [Net.Dns]::BeginGetHostAddresses($h, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne(2000)) {
                foreach ($ad in [Net.Dns]::EndGetHostAddresses($ar)) { [void]$ips.Add($ad.ToString()) }
            } else { $o['error'] = 'dns timeout' }
        } catch { $o['error'] = 'no dns' }
    }
    $o['ips'] = $ips.ToArray()
    $pub = $false
    foreach ($x in $ips) { if ((Get-IpScope $x) -eq 'public') { $pub = $true } }
    $o['resolves_public'] = $pub
    $o['resolves_to_egress'] = [bool]($egress -and $ips.Contains($egress))
    if ($pub) { $hhPublic = $true }
    $hh.Add($o)
}

# ---- firewall ----
$fwOut = New-Map
$fwRules = New-List
try {
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $prof = New-Map
    $prof['domain'] = [bool]$fw.FirewallEnabled(1)
    $prof['private'] = [bool]$fw.FirewallEnabled(2)
    $prof['public'] = [bool]$fw.FirewallEnabled(4)
    $fwOut['profiles'] = $prof
    $anyPort = 0
    foreach ($r in $fw.Rules) {
        try {
            if (-not $r.Enabled -or $r.Direction -ne 1 -or $r.Action -ne 1) { continue }
            if ($r.Protocol -ne 6 -and $r.Protocol -ne 256) { continue }
            $lp = [string]$r.LocalPorts
            $hit = $false
            if ($lp -eq '*' -or $lp -eq '') {
                if (-not $r.ApplicationName -and -not $r.ServiceName) { $anyPort++ }
                continue
            }
            foreach ($piece in $lp.Split(',')) {
                $pp = $piece.Trim()
                if ($pp -eq '80' -or $pp -eq '443') { $hit = $true }
                elseif ($pp -match '^(\d+)-(\d+)$') {
                    $lo = [int]$Matches[1]; $hi = [int]$Matches[2]
                    if ((80 -ge $lo -and 80 -le $hi) -or (443 -ge $lo -and 443 -le $hi)) { $hit = $true }
                }
            }
            if (-not $hit) { continue }
            $o = New-Map
            $o['name'] = [string]$r.Name
            $o['ports'] = $lp
            $o['remote'] = [string]$r.RemoteAddresses
            $pr = New-Object System.Collections.Generic.List[string]
            if ($r.Profiles -band 1) { [void]$pr.Add('Domain') }
            if ($r.Profiles -band 2) { [void]$pr.Add('Private') }
            if ($r.Profiles -band 4) { [void]$pr.Add('Public') }
            $o['profiles'] = ($pr.ToArray() -join ',')
            if ($fwRules.Count -lt 25) { $fwRules.Add($o) }
        } catch { }
    }
    $fwOut['any_port_allow_rules'] = $anyPort
} catch { Add-Err 'firewall' $_.Exception.Message }
$fwOut['rules_80_443'] = $fwRules.ToArray()
$payload['firewall'] = $fwOut

# ---- patch level ----
try {
    $qfe = Get-WmiObject -Class Win32_QuickFixEngineering -ErrorAction Stop
    $best = $null; $bestDate = [datetime]::MinValue
    foreach ($q in $qfe) {
        $d = [datetime]::MinValue
        $txt = [string]$q.InstalledOn
        if ($txt) {
            $ok = [datetime]::TryParse($txt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)
            if (-not $ok) { [void][datetime]::TryParse($txt, [ref]$d) }
        }
        if ($d -gt $bestDate) { $bestDate = $d; $best = $q }
    }
    if ($best) {
        $osInfo['last_hotfix'] = [string]$best.HotFixID
        $osInfo['last_hotfix_date'] = $bestDate.ToString('yyyy-MM-dd')
    }
    $osInfo['hotfix_count'] = ($qfe | Measure-Object).Count
} catch { Add-Err 'qfe' $_.Exception.Message }
$osInfo['reboot_pending'] = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
$nrLast = Join-Path $env:ProgramData 'NemesIIS-Repair\last-result.json'
$nrObj = $null
if (Test-Path -LiteralPath $nrLast) {
    try {
        $nrObj = (Get-Content -LiteralPath $nrLast -Raw) | ConvertFrom-Json
        $nr = New-Map
        $nr['timestamp'] = [string]$nrObj.Timestamp
        $nr['mode'] = [string]$nrObj.Mode
        $nr['oob'] = [string]$nrObj.Oob
        $nr['keys'] = [string]$nrObj.Keys
        $nr['version'] = [string]$nrObj.SuiteVersion
        $res = [string]$nrObj.Result
        if ($res.Length -gt 200) { $res = $res.Substring(0, 200) }
        $nr['result'] = $res
        $osInfo['nemesiis_last'] = $nr
    } catch { Add-Err 'nemesiis last-result' $_.Exception.Message }
}

# ---- ASP.NET keys (read-only; values are hashed, never printed) ----
$keys = New-Map
$autoGen = New-List
$autoRoots = New-Object System.Collections.Generic.List[string]
foreach ($r in (('HKLM:\SOFTWARE\Microsoft\ASP.NET', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET'))) {
    if (-not (Test-Path -LiteralPath $r)) { continue }
    foreach ($v in (Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
        $ag = Join-Path $v.PSPath 'AutoGenKeys'
        if (Test-Path -LiteralPath $ag) {
            foreach ($sk in (Get-ChildItem -LiteralPath $ag -ErrorAction SilentlyContinue)) { [void]$autoRoots.Add($sk.PSPath + '|HKLM|' + $v.PSChildName + '|' + $sk.PSChildName) }
        }
    }
}
try {
    foreach ($hk in (Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        $sid = Split-Path $hk.Name -Leaf
        if ($sid -match '_Classes$') { continue }
        foreach ($fwv in (('4.0.30319.0', '2.0.50727.0'))) {
            $p = 'Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\ASP.NET\' + $fwv + '\AutoGenKeys'
            if (Test-Path -LiteralPath $p) { [void]$autoRoots.Add($p + '|HKU|' + $fwv + '|' + $sid) }
        }
    }
} catch { Add-Err 'hku' $_.Exception.Message }
$newestAuto = $null; $oldestAuto = $null
foreach ($entry in $autoRoots) {
    try {
        $parts = $entry.Split('|')
        $o = New-Map
        $o['hive'] = $parts[1]
        $o['framework'] = $parts[2]
        $o['sid'] = $parts[3]
        $props = Get-ItemProperty -LiteralPath $parts[0] -ErrorAction SilentlyContinue
        $mat = New-Object System.Collections.Generic.List[string]
        $created = $null
        if ($props) {
            foreach ($pp in ($props.PSObject.Properties | Sort-Object Name)) {
                if ($pp.Name -like 'PS*') { continue }
                $val = $pp.Value
                if ($pp.Name -match '(?i)CreationTime') {
                    # REG_QWORD FILETIME (seen on 2016-2025); REG_BINARY 8 bytes also accepted
                    try {
                        $ft = $null
                        if ($val -is [byte[]] -and $val.Length -eq 8) { $ft = [BitConverter]::ToInt64($val, 0) }
                        elseif ($val -is [long] -or $val -is [int]) { $ft = [long]$val }
                        if ($null -ne $ft -and $ft -gt 0) {
                            $dt = [DateTime]::FromFileTimeUtc($ft)
                            if ($dt.Year -ge 2000 -and $dt.Year -le 2100) { if (-not $created -or $dt -gt $created) { $created = $dt } }
                        }
                    } catch { }
                    continue
                }
                if ($pp.Name -match '(?i)^AutoGenKey(V4)?$') { [void]$mat.Add((Get-ShortHash $val 64)) }
            }
        }
        $o['has_key'] = ($mat.Count -gt 0)
        $o['fp'] = if ($mat.Count -gt 0) { Get-ShortHash ($mat.ToArray() -join '|') 12 } else { '' }
        if ($created) {
            $o['created_utc'] = $created.ToString('yyyy-MM-ddTHH:mm:ssZ')
            if (-not $newestAuto -or $created -gt $newestAuto) { $newestAuto = $created }
            if (-not $oldestAuto -or $created -lt $oldestAuto) { $oldestAuto = $created }
        }
        if ($autoGen.Count -lt 40) { $autoGen.Add($o) }
    } catch { Add-Err 'autogen' $_.Exception.Message }
}
$keys['autogen'] = $autoGen.ToArray()
$withKey = 0
foreach ($a in $autoGen) { if ($a['has_key']) { $withKey++ } }
$keys['autogen_with_key'] = $withKey

# static machineKey in config files
$cfgFiles = New-Object System.Collections.Generic.List[string]
foreach ($fwd in (('Framework\v2.0.50727', 'Framework64\v2.0.50727', 'Framework\v4.0.30319', 'Framework64\v4.0.30319'))) {
    foreach ($leaf in (('machine.config', 'web.config'))) {
        $p = Join-Path $env:windir ('Microsoft.NET\' + $fwd + '\Config\' + $leaf)
        if (Test-Path -LiteralPath $p) { [void]$cfgFiles.Add($p) }
    }
}
foreach ($site in $sites) {
    foreach ($a in $site['apps']) {
        if ($cfgFiles.Count -ge 80) { break }
        if ($a['physical_path']) {
            $p = Join-Path $a['physical_path'] 'web.config'
            if ((Test-Path -LiteralPath $p) -and -not $cfgFiles.Contains($p)) { [void]$cfgFiles.Add($p) }
        }
    }
}
$static = New-List
$externalized = 0
$autoCfg = 0
foreach ($f in $cfgFiles) {
    try {
        $raw = [IO.File]::ReadAllText($f)
        if ($raw -notmatch '(?i)<\s*machineKey\b') { continue }
        foreach ($m in [regex]::Matches($raw, '(?is)<\s*machineKey\b([^>]*)/?>')) {
            $attrs = $m.Groups[1].Value
            $vk = ''; $dk = ''; $va = ''; $da = ''
            if ($attrs -match '(?i)\bvalidationKey\s*=\s*"([^"]*)"') { $vk = $Matches[1] }
            if ($attrs -match '(?i)\bdecryptionKey\s*=\s*"([^"]*)"') { $dk = $Matches[1] }
            if ($attrs -match '(?i)\bvalidation\s*=\s*"([^"]*)"') { $va = $Matches[1] }
            if ($attrs -match '(?i)\bdecryption\s*=\s*"([^"]*)"') { $da = $Matches[1] }
            if ($attrs -match '(?i)configSource\s*=' -or $raw -match '(?i)<\s*machineKey[^>]*>\s*<EncryptedData') { $externalized++; continue }
            $isStatic = (($vk -and $vk -notmatch '(?i)^AutoGenerate') -or ($dk -and $dk -notmatch '(?i)^AutoGenerate'))
            if (-not $isStatic) { $autoCfg++; continue }
            $o = New-Map
            $o['file'] = $f
            $o['fp'] = Get-ShortHash ($vk + '|' + $dk) 12
            $o['validation'] = $va
            $o['decryption'] = $da
            try { $o['file_mtime_utc'] = (Get-Item -LiteralPath $f).LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { }
            if ($static.Count -lt 20) { $static.Add($o) }
        }
    } catch { Add-Err ('config ' + $f) $_.Exception.Message }
}
$keys['static'] = $static.ToArray()
$keys['static_count'] = $static.Count
$keys['externalized_count'] = $externalized
$keys['autogenerate_config_count'] = $autoCfg

# NemesIIS rotation evidence: KeyBackups-<host>-yyyyMMdd-HHmmss folders, last-result.json, logs
$nrDir = Join-Path $env:ProgramData 'NemesIIS-Repair'
$nrRot = $null; $nrSrc = ''; $nrCount = $null
try {
    if (Test-Path -LiteralPath $nrDir) {
        foreach ($d in (Get-ChildItem -LiteralPath $nrDir -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -and $_.Name -like 'KeyBackups-*' })) {
            if ($d.Name -match '(\d{8}-\d{6})$') {
                $dt = [datetime]::MinValue
                if ([datetime]::TryParseExact($Matches[1], 'yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeLocal, [ref]$dt)) {
                    $n = 0
                    try { $n = (Get-ChildItem -LiteralPath $d.FullName -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Measure-Object).Count } catch { }
                    if ($n -gt 0 -and (-not $nrRot -or $dt -gt $nrRot)) { $nrRot = $dt; $nrSrc = 'nemesiis-keybackup' }
                }
            }
        }
        if ($nrObj -and ([string]$nrObj.Keys) -match '^rotated (\d+)') {
            $cnt = [int]$Matches[1]
            $dt = [datetime]::MinValue
            if ($cnt -gt 0 -and [datetime]::TryParse([string]$nrObj.Timestamp, [ref]$dt)) {
                if (-not $nrRot -or $dt -gt $nrRot) { $nrRot = $dt; $nrSrc = 'nemesiis-last-result' }
                $nrCount = $cnt
            }
        }
        $nrLogDir = Join-Path $nrDir 'Logs'
        if (Test-Path -LiteralPath $nrLogDir) {
            $nrLogs = Get-ChildItem -LiteralPath $nrLogDir -Filter 'NemesIIS-Repair-*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 30
            foreach ($lf in $nrLogs) {
                $hit = Select-String -LiteralPath $lf.FullName -Pattern 'AutoGenKeys values cleared', 'rotated [1-9][0-9]*; backup' -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($hit) {
                    $dt = $lf.LastWriteTime
                    if (-not $nrRot -or $dt -gt $nrRot) { $nrRot = $dt; $nrSrc = 'nemesiis-log' }
                    break
                }
            }
        }
    }
} catch { Add-Err 'nemesiis evidence' $_.Exception.Message }

$rot = New-Map
$lastRot = $null; $rotSrc = 'none'
if ($nrRot) {
    $rot['nemesiis_rotation_utc'] = $nrRot.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $rot['nemesiis_source'] = $nrSrc
    if ($null -ne $nrCount) { $rot['nemesiis_rotated_count'] = $nrCount }
    $lastRot = $nrRot.ToUniversalTime(); $rotSrc = $nrSrc
}
if ($newestAuto) {
    $rot['autogen_newest_utc'] = $newestAuto.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $rot['autogen_oldest_utc'] = $oldestAuto.ToString('yyyy-MM-ddTHH:mm:ssZ')
    if (-not $lastRot -or $newestAuto -gt $lastRot) { $lastRot = $newestAuto; $rotSrc = 'autogen-created' }
}
if (-not $lastRot -and $static.Count -gt 0) {
    $newestCfg = $null
    foreach ($o in $static) {
        $dt = [datetime]::MinValue
        if ($o['file_mtime_utc'] -and [datetime]::TryParse($o['file_mtime_utc'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$dt)) {
            if (-not $newestCfg -or $dt -gt $newestCfg) { $newestCfg = $dt }
        }
    }
    if ($newestCfg) { $rot['config_mtime_utc'] = $newestCfg.ToString('yyyy-MM-ddTHH:mm:ssZ'); $rotSrc = 'config-mtime' }
}
$hasKeys = ($withKey -gt 0 -or $static.Count -gt 0)
$rot['has_keys'] = $hasKeys
$rot['source'] = $rotSrc
if ($lastRot) {
    $rot['last_rotation_utc'] = $lastRot.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $rot['age_days'] = [int][Math]::Floor(((Get-Date).ToUniversalTime() - $lastRot).TotalDays)
}
$keys['rotation'] = $rot
$payload['keys'] = $keys

# ---- exposure verdict ----
$exp = New-Map
$exp['public_binding'] = $publicBinding
$exp['wildcard_binding'] = $wildcardBinding
$exp['public_local_ip'] = ($publicLocal.Count -gt 0)
$exp['log_public_clients'] = $logPublicTotal.Count
$exp['host_headers'] = $hh.ToArray()
$exp['host_header_public'] = $hhPublic
$verdict = 'unknown'; $reason = ''
# Shared config enabled but remote applicationHost.config not readable: never report a false 'no'.
if ($sharedConfigUnreadable) {
    $verdict = 'unknown'
    $reason = 'shared config unreadable'
} elseif ($iis['w3svc_state'] -ne 'Running') { $verdict = 'no'; $reason = 'W3SVC is ' + $iis['w3svc_state'] }
elseif ($startedSites -eq 0) { $verdict = 'no'; $reason = 'no started sites' }
elseif ($publicBinding) { $verdict = 'yes'; $reason = 'binding on a public IP' }
elseif ($wildcardBinding -and $publicLocal.Count -gt 0) { $verdict = 'yes'; $reason = 'all-unassigned binding on a host with a public IP' }
elseif ($logPublicTotal.Count -gt 0) { $verdict = 'yes'; $reason = ('{0} public client IPs in IIS logs ({1} d)' -f $logPublicTotal.Count, $LogDays) }
else {
    $verdict = 'unknown'
    $reason = 'private IP only; no public clients in logs'
    if ($hhPublic) { $reason = $reason + '; a host header resolves to a public IP' }
    if ($egress) { $reason = $reason + '; check NAT/port-forward on egress ' + $egress }
}
$exp['verdict'] = $verdict
$exp['reason'] = $reason
$payload['exposure'] = $exp
$payload['errors'] = $script:Errors.ToArray()

# ---- save + detail log ----
try {
    $jp = Join-Path $script:DataRoot 'last-inventory.json'
    [IO.File]::WriteAllText($jp, ($payload | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding $false))
    Write-Log ('Saved {0}' -f $jp)
} catch { }
foreach ($site in $sites) {
    $bs = New-Object System.Collections.Generic.List[string]
    foreach ($b in $site['bindings']) {
        if ($b['protocol'] -eq 'http' -or $b['protocol'] -eq 'https') { [void]$bs.Add(('{0} {1}:{2}{3}' -f $b['protocol'], $b['ip'], $b['port'], $(if ($b['host']) { ' ' + $b['host'] } else { '' }))) }
    }
    Write-Log ('Site [{0}] {1} state={2} path={3} bindings={4} public_clients={5}' -f $site['id'], $site['name'], $site['state'], $site['physical_path'], ($bs.ToArray() -join '; '), $site['log_public_clients'])
}
foreach ($p in $appPools) { Write-Log ('Pool {0} state={1} clr={2} pipeline={3} identity={4}' -f $p['name'], $p['state'], $p['clr'], $p['pipeline'], $p['identity']) }
foreach ($r in $fwRules) { Write-Log ('FW allow {0} ports={1} remote={2} profiles={3}' -f $r['name'], $r['ports'], $r['remote'], $r['profiles']) }
foreach ($a in $autoGen) { Write-Log ('AutoGen {0} {1} {2} created={3} fp={4}' -f $a['hive'], $a['framework'], $a['sid'], $a['created_utc'], $a['fp']) }
foreach ($s in $static) { Write-Log ('Static machineKey {0} fp={1} mtime={2}' -f $s['file'], $s['fp'], $s['file_mtime_utc']) }

$post = Send-Payload $payload 'full'

# ---- console summary (< 5000 chars) ----
$osLine = '{0} build {1}.{2}' -f $osInfo['caption'], $osInfo['build'], $osInfo['ubr']
if ($osInfo['last_hotfix']) { $osLine = $osLine + (' | last KB {0} {1}' -f $osInfo['last_hotfix'], $osInfo['last_hotfix_date']) }
if ($osInfo['reboot_pending']) { $osLine = $osLine + ' | REBOOT PENDING' }
Out-Line ('Client: {0} | OS: {1}' -f $clientName, $osLine)
Out-Line ('IIS {0}: W3SVC {1}/{2} | sites {3} ({4} started) | bindings {5} (https {6}) | pools {7}' -f $iis['version'], $iis['w3svc_state'], $iis['w3svc_start'], $sites.Count, $startedSites, $bindingCount, $httpsCount, $appPools.Count)
$shown = 0
foreach ($site in $sites) {
    if ($shown -ge 12) { Out-Line ('  ... {0} more sites (see log)' -f ($sites.Count - $shown)); break }
    $shown++
    $bs = New-Object System.Collections.Generic.List[string]
    foreach ($b in $site['bindings']) {
        if ($bs.Count -ge 4) { [void]$bs.Add('...'); break }
        if ($b['protocol'] -eq 'http' -or $b['protocol'] -eq 'https') { [void]$bs.Add(('{0} {1}:{2}{3}' -f $b['protocol'], $b['ip'], $b['port'], $(if ($b['host']) { ' ' + $b['host'] } else { '' }))) }
    }
    Out-Line ('  [{0}] {1} {2}: {3}' -f $site['id'], $site['name'], $site['state'], ($bs.ToArray() -join '; '))
}
$ipTxt = New-Object System.Collections.Generic.List[string]
foreach ($o in $localIps) { if ($o['scope'] -ne 'linklocal' -and $ipTxt.Count -lt 6) { [void]$ipTxt.Add(('{0} ({1})' -f $o['ip'], $o['scope'])) } }
$pubTxt = if ($publicLocal.Count) { $publicLocal.ToArray() -join ',' } else { 'none' }
$egTxt = if ($egress) { $egress } elseif ($NoEgress) { 'skipped' } else { 'unavailable' }
Out-Line ('Local IPs: {0} | public local: {1} | egress: {2}' -f ($ipTxt.ToArray() -join ', '), $pubTxt, $egTxt)
$fwProfTxt = ''
if ($fwOut['profiles']) { $fwProfTxt = ('dom={0} prv={1} pub={2}' -f $fwOut['profiles']['domain'], $fwOut['profiles']['private'], $fwOut['profiles']['public']) }
Out-Line ('Firewall {0} | inbound allow rules for 80/443: {1} | any-port allow: {2}' -f $fwProfTxt, $fwRules.Count, $fwOut['any_port_allow_rules'])
$cShown = 0
foreach ($c in $certSummary) {
    if ($cShown -ge 4) { break }
    $cShown++
    $subj = [string]$c['subject']
    if ($subj.Length -gt 60) { $subj = $subj.Substring(0, 60) }
    Out-Line ('  Cert {0} exp {1} ({2} d) fp {3}' -f $subj, $c['not_after_utc'], $c['days_left'], $c['thumb_fp'])
}
$ageTxt = if ($null -ne $rot['age_days']) { ('{0} ({1} d) via {2}' -f $rot['last_rotation_utc'], $rot['age_days'], $rotSrc) } elseif ($hasKeys) { 'never/unknown' } else { 'no ASP.NET keys found' }
Out-Line ('ASP.NET keys: autogen {0}, static {1}, externalized {2} | last rotation: {3}' -f $withKey, $static.Count, $externalized, $ageTxt)
Out-Line ('Exposure: {0} ({1})' -f $verdict, $reason)
Out-Line ('DepMap post: {0} | errors: {1}' -f $post, $script:Errors.Count)
$text = $script:Out.ToString()
if ($text.Length -gt 4500) { $text = $text.Substring(0, 4500) + $NL + '... (truncated, see log)' }
Write-Host $text
$keyAge = if ($null -ne $rot['age_days']) { [string]$rot['age_days'] } elseif ($hasKeys) { 'never' } else { 'n/a' }
$postTok = if ($post -eq 'ok') { 'ok' } elseif ($post -like 'skipped*') { 'skipped' } else { 'failed' }
$pbTok = if ($publicBinding) { 'yes' } else { 'no' }
$wcTok = if ($wildcardBinding) { 'yes' } else { 'no' }
$resultLine = ('RESULT: IIS exposure={0} sites={1} started={2} public_bindings={3} wildcard={4} https={5} key_age_days={6} post={7}' -f $verdict, $sites.Count, $startedSites, $pbTok, $wcTok, $httpsCount, $keyAge, $postTok)
Write-Host $resultLine
Write-Log $resultLine
$code = 0
if ($postTok -eq 'failed') { $code = 1 }
Complete-Run $code
