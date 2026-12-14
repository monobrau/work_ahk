#Requires -Version 5.1
# PatchReport best-effort check-in helper for ScreenConnect remediation scripts.
# Dot-source this file, then call Send-PatchCheckin. Strict 7-bit ASCII. PS 5.1. TLS 1.2.
# Config: -ReportUrl/-ReportToken, else PATCHREPORT_URL / PATCHREPORT_TOKEN env,
# else %ProgramData%\PatchReport\config.json. Unset => silent skip.
# Logs a token fingerprint only; never the raw token. Never throws to change exit codes
# when the caller wraps the call in try/catch (this function also swallows errors).

Set-StrictMode -Off

# script: scope so importers can dot-source from inside a function and still
# leave Send-PatchCheckin visible to the caller after the importer returns.
function script:Write-PatchReportLog {
    param([string]$Message, [string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    try {
        $dir = Split-Path -Parent $Path
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Add-Content -LiteralPath $Path -Value ("[{0}] {1}" -f $ts, $Message) -Encoding UTF8
    }
    catch { }
}

function script:Get-PatchReportTokenFingerprint {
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
    catch {
        return '(fingerprint-error)'
    }
}

function script:Resolve-PatchReportConfig {
    param([string]$Url, [string]$Token, [string]$ClientName)
    $cfgUrl = $Url
    $cfgToken = $Token
    $cfgClient = $ClientName

    if ([string]::IsNullOrWhiteSpace($cfgUrl)) {
        $cfgUrl = [Environment]::GetEnvironmentVariable('PATCHREPORT_URL')
    }
    if ([string]::IsNullOrWhiteSpace($cfgUrl)) {
        $cfgUrl = [Environment]::GetEnvironmentVariable('PATCHREPORT_REPORT_URL')
    }
    if ([string]::IsNullOrWhiteSpace($cfgToken)) {
        $cfgToken = [Environment]::GetEnvironmentVariable('PATCHREPORT_TOKEN')
    }
    if ([string]::IsNullOrWhiteSpace($cfgToken)) {
        $cfgToken = [Environment]::GetEnvironmentVariable('PATCHREPORT_REPORT_TOKEN')
    }
    if ([string]::IsNullOrWhiteSpace($cfgClient)) {
        $cfgClient = [Environment]::GetEnvironmentVariable('PATCHREPORT_CLIENT')
    }

    $jsonPath = Join-Path $env:ProgramData 'PatchReport\config.json'
    if (([string]::IsNullOrWhiteSpace($cfgUrl) -or [string]::IsNullOrWhiteSpace($cfgToken) -or [string]::IsNullOrWhiteSpace($cfgClient)) -and
        (Test-Path -LiteralPath $jsonPath)) {
        try {
            $raw = [IO.File]::ReadAllText($jsonPath)
            $obj = $raw | ConvertFrom-Json
            if ([string]::IsNullOrWhiteSpace($cfgUrl) -and $obj.ReportUrl) { $cfgUrl = [string]$obj.ReportUrl }
            if ([string]::IsNullOrWhiteSpace($cfgToken) -and $obj.ReportToken) { $cfgToken = [string]$obj.ReportToken }
            if ([string]::IsNullOrWhiteSpace($cfgClient) -and $obj.Client) { $cfgClient = [string]$obj.Client }
        }
        catch { }
    }

    return [pscustomobject]@{
        ReportUrl   = if ($null -eq $cfgUrl) { '' } else { $cfgUrl.Trim() }
        ReportToken = if ($null -eq $cfgToken) { '' } else { $cfgToken.Trim() }
        Client      = if ($null -eq $cfgClient) { '' } else { $cfgClient.Trim() }
    }
}

function script:Get-PatchReportHostFacts {
    $facts = [ordered]@{
        Hostname  = $env:COMPUTERNAME
        Domain    = $env:USERDOMAIN
        Serial    = ''
        OsCaption = ''
        OsBuild   = ''
    }
    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        if ($bios -and $bios.SerialNumber) { $facts.Serial = [string]$bios.SerialNumber }
    }
    catch {
        try {
            $bios = Get-WmiObject -Class Win32_BIOS -ErrorAction Stop
            if ($bios -and $bios.SerialNumber) { $facts.Serial = [string]$bios.SerialNumber }
        }
        catch { }
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os) {
            if ($os.Caption) { $facts.OsCaption = [string]$os.Caption }
            if ($os.BuildNumber) { $facts.OsBuild = [string]$os.BuildNumber }
            if ($os.CSName) { $facts.Hostname = [string]$os.CSName }
        }
    }
    catch {
        try {
            $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
            if ($os) {
                if ($os.Caption) { $facts.OsCaption = [string]$os.Caption }
                if ($os.BuildNumber) { $facts.OsBuild = [string]$os.BuildNumber }
                if ($os.CSName) { $facts.Hostname = [string]$os.CSName }
            }
        }
        catch { }
    }
    return [pscustomobject]$facts
}

function script:Send-PatchCheckin {
    [CmdletBinding()]
    param(
        [string]$ReportUrl,
        [string]$ReportToken,
        [string]$Client,
        [string]$Hostname,
        [string]$Domain,
        [string]$Serial,
        [string]$OsCaption,
        [string]$OsBuild,
        [string]$ScSession,
        [string]$ScriptName,
        [string]$ScriptVersion,
        [string]$ProductId,
        [string]$Mode,
        [string]$VersionBefore,
        [string]$VersionAfter,
        [string]$Status = 'clean',
        [Nullable[int]]$ExitCode,
        [string]$ResultLine,
        [string]$Summary,
        [string]$LogPath,
        [int]$TimeoutSec = 8
    )

    try {
        $cfg = Resolve-PatchReportConfig -Url $ReportUrl -Token $ReportToken -ClientName $Client
        if ([string]::IsNullOrWhiteSpace($cfg.ReportUrl) -or [string]::IsNullOrWhiteSpace($cfg.ReportToken)) {
            return
        }

        $fp = Get-PatchReportTokenFingerprint -Token $cfg.ReportToken
        Write-PatchReportLog -Path $LogPath -Message ("PatchReport check-in starting; tokenFingerprint={0}" -f $fp)

        try {
            [Net.ServicePointManager]::SecurityProtocol = (
                [Net.ServicePointManager]::SecurityProtocol -bor
                [Net.SecurityProtocolType]::Tls12
            )
        }
        catch {
            try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
        }

        $facts = Get-PatchReportHostFacts
        if (-not [string]::IsNullOrWhiteSpace($Hostname)) { $facts.Hostname = $Hostname }
        if (-not [string]::IsNullOrWhiteSpace($Domain)) { $facts.Domain = $Domain }
        if (-not [string]::IsNullOrWhiteSpace($Serial)) { $facts.Serial = $Serial }
        if (-not [string]::IsNullOrWhiteSpace($OsCaption)) { $facts.OsCaption = $OsCaption }
        if (-not [string]::IsNullOrWhiteSpace($OsBuild)) { $facts.OsBuild = $OsBuild }

        $sum = if ($null -eq $Summary) { '' } else { [string]$Summary }
        if ($sum.Length -gt 2048) { $sum = $sum.Substring(0, 2047) + '...' }

        $payload = [ordered]@{
            client_timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname         = [string]$facts.Hostname
            domain           = [string]$facts.Domain
            serial           = [string]$facts.Serial
            os_caption       = [string]$facts.OsCaption
            os_build         = [string]$facts.OsBuild
            client_name      = [string]$cfg.Client
            sc_session       = if ($ScSession) { [string]$ScSession } else { '' }
            script_name      = if ($ScriptName) { [string]$ScriptName } else { '' }
            script_version   = if ($ScriptVersion) { [string]$ScriptVersion } else { '' }
            product_id       = if ($ProductId) { [string]$ProductId } else { '' }
            mode             = if ($Mode) { [string]$Mode } else { '' }
            version_before   = if ($VersionBefore) { [string]$VersionBefore } else { '' }
            version_after    = if ($VersionAfter) { [string]$VersionAfter } else { '' }
            status           = [string]$Status
            result_line      = if ($ResultLine) { [string]$ResultLine } else { '' }
            summary          = $sum
        }
        if ($null -ne $ExitCode) { $payload.exit_code = [int]$ExitCode }

        $json = ($payload | ConvertTo-Json -Compress -Depth 4)
        $endpoint = $cfg.ReportUrl.TrimEnd('/')
        if ($endpoint -notmatch '/api/checkin$') {
            $endpoint = $endpoint + '/api/checkin'
        }

        $timeoutMs = [Math]::Max(2000, [int]$TimeoutSec * 1000)
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $req = [Net.HttpWebRequest]::Create($endpoint)
        $req.Method = 'POST'
        $req.ContentType = 'application/json; charset=utf-8'
        $req.Headers.Add('Authorization', ('Bearer {0}' -f $cfg.ReportToken))
        $req.Timeout = $timeoutMs
        $req.ReadWriteTimeout = $timeoutMs
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream()
        try {
            $stream.Write($bytes, 0, $bytes.Length)
        }
        finally {
            $stream.Close()
        }
        $resp = $null
        try {
            $resp = $req.GetResponse()
            $code = [int]$resp.StatusCode
            Write-PatchReportLog -Path $LogPath -Message ('PatchReport check-in ok; http={0}' -f $code)
        }
        finally {
            if ($resp) { $resp.Close() }
        }
    }
    catch {
        Write-PatchReportLog -Path $LogPath -Message ('PatchReport check-in failed: {0}' -f $_.Exception.Message)
    }
}
