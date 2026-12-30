#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install the NemesIIS fixes (CVE-2026-142748 and CVE-2026-105519) and optionally restart.

.DESCRIPTION
    Runs on any Windows PC or server, with or without IIS:
      1. Out-of-band Windows update of 2026-12-10 (CVE-2026-105519, IIS access-restriction
         bypass). Patched when the build's UBR is at the fixed level, the KB (or its Hotpatch
         KB) is installed, or a later month's cumulative update is installed. Installs from
         Windows Update, then from the Microsoft Update Catalog (wusa, with a 64-bit DISM
         /Add-Package fallback when wuauserv/wusa fails or stalls).
      2. .NET Framework security update of 2026-12-08 (CVE-2026-142748). Runs DotNetUpdate
         with -FrameworkOnly, so .NET 6+ and the IIS hosting bundle are left alone.
    The out-of-band update goes first: on Server 2016 / Windows 10 1607 it also carries the
    .NET Framework 4.6.2-4.7.2 fix.

    Both fixes take effect only after a restart. Without -Reboot the script never restarts.
    With -Reboot it restarts only a public-facing IIS machine (server or workstation) that
    needs a restart. Public-facing means an IIS log written in the last 7 days has a request
    from a public IP address. Behind a reverse proxy or load balancer the logs only show
    private addresses; use -PublicFacing there. The restart is scheduled 60 seconds out
    (shutdown /a cancels it).

    Windows Server 2012 / 2012 R2 and other builds that Microsoft did not patch are reported,
    not changed.

    Exit codes: 0 patched (restart scheduled, or none needed), 3 patched but a restart is
    still needed, 2 a fix is missing or not published for this Windows version, 1 error.

.PARAMETER Reboot
    Restart when a restart is needed, but only if IIS is installed and the machine is
    public-facing. See the description.

.PARAMETER PublicFacing
    Treat this server as public-facing without reading the IIS logs.

.PARAMETER Internal
    Treat this server as internal without reading the IIS logs.

.PARAMETER SaveEvidence
    Before changing anything, save a snapshot (processes, connections, sessions, services,
    tasks, DNS cache, local admins, IIS config, Security/System/Application/PowerShell event
    logs) and run Check-NemesIIS into %ProgramData%\NemesIIS-Repair\Evidence-<host>-<time>.
    Only Administrators and SYSTEM can read the folder. Adds several minutes on a busy server.

.PARAMETER CheckOnly
    Report only. Installs nothing and never restarts. When IIS is present, also runs a
    read-only ASP.NET machineKey / AutoGenKeys audit (never prints raw key material).

.PARAMETER AuditAspKeys
    Read-only ASP.NET machineKey / AutoGenKeys audit. Also runs automatically with
    -CheckOnly when IIS is installed.

.PARAMETER RotateAspKeys
    After both NemesIIS patches are confirmed installed, rotate AutoGenKeys (backup then
    clear AutoGen value names while keeping the ACL-protected subkey) and static machineKey
    values (regenerate). Off by default. Skipped on Exchange / SharePoint / RDS / Cluster
    hosts unless the matching -Ignore* switch is set.

.PARAMETER AspKeysOnly
    Skip Windows Update / .NET patching and reboot scheduling. Run only the ASP.NET key
    audit and/or rotation (combine with -AuditAspKeys and/or -RotateAspKeys). After
    rotation, IIS application pools are recycled so new keys take effect. Rotation still
    refuses when NemesIIS patches are Missing/PendingRestart, a reboot is pending
    (CBS/WU), or a stale w3wp holds the old System.Web.dll; audit-only remains read-only
    on unpatched hosts and reports patch/reboot status.

.PARAMETER AuditAspKeysOnly
    Convenience for -AspKeysOnly -AuditAspKeys. Works on unpatched servers (read-only).

.PARAMETER RotateAspKeysOnly
    Convenience for -AspKeysOnly -RotateAspKeys (implies a post-rotation app-pool recycle).
    Refuses to rotate until patches are Active and no reboot is pending; never installs
    patches or reboots.

.PARAMETER InterimMitigate
    Opt-in interim mitigation for CVE-2026-145705 (iis2bleed): sets EnableHttp2Tls,
    EnableHttp2Cleartext, and EnableHttp3 to 0 under HTTP\Parameters. Skipped when IIS
    (W3SVC) is not installed. Machine-wide; breaks gRPC; requires reboot or http.sys
    restart. Verify with curl --http2 negotiating HTTP/1.1.

.PARAMETER ConvertExplicitKeysToAutoGen
    Opt-in (single-server IIS only): convert explicit web.config machineKey entries to
    AutoGenerate,IsolateApps so secrets are not on disk. Refused on farms / Exchange /
    SharePoint. Signs users out and may make encrypted data unreadable.

.PARAMETER ForceRemediate
    Operator override: continue reboot and ASP.NET key rotation even when the compromise
    preflight reported high-confidence indicators. Use only after a human has triaged and
    cleared the alert. Alias: -IgnoreCompromiseGate.

.PARAMETER IgnoreCompromiseGate
    Same as -ForceRemediate.

.PARAMETER SkipForensics
    Skip the compromise check, IIS log hunting, and -SaveEvidence snapshot. Use for
    fast status scans and patch / ASP.NET key-rotation runs. Alias: -UpdateAndRotateOnly.

.PARAMETER UpdateAndRotateOnly
    Same as -SkipForensics.

.PARAMETER ProgressUrl
    Optional sc-batch live progress callback URL. Falls back to $env:SC_BATCH_PROGRESS_URL.
    Query parameters are stripped. Never logged.

.PARAMETER ProgressToken
    Optional sc-batch Bearer token for -ProgressUrl. Falls back to
    $env:SC_BATCH_PROGRESS_TOKEN. Never logged or printed.

.PARAMETER PauseDefenderDuringPatch
    Opt-in, Server 2016 (build 14393) patch installs only. Pause Microsoft Defender
    real-time monitoring for the install, then always re-enable it in a finally block.
    Off by default: pausing Defender on every unattended run would surprise SOC tooling,
    trip Tamper Protection, and is a no-op on SentinelOne or other EDR hosts. When set,
    Repair pauses Defender only if it is the active AV and Tamper Protection allows it.
    Failures never fail the patch.

.PARAMETER IgnoreSharePoint
    Allow automatic restart / key rotation even when SharePoint is detected.

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage). The result code is left in $LASTEXITCODE.

.PARAMETER Exit
    Always exit with the result code (ScreenConnect Commands / RMM).

.EXAMPLE
    .\Repair-NemesIIS.ps1 -CheckOnly

.EXAMPLE
    .\Repair-NemesIIS.ps1 -Reboot -SaveEvidence

.EXAMPLE
    .\Repair-NemesIIS.ps1 -AuditAspKeysOnly

.EXAMPLE
    .\Repair-NemesIIS.ps1 -RotateAspKeys

.EXAMPLE
    .\Repair-NemesIIS.ps1 -InterimMitigate -CheckOnly
#>
[CmdletBinding()]
param(
    [switch]$Reboot,
    [switch]$PublicFacing,
    [switch]$Internal,
    [string]$ConfirmHost,
    [switch]$IgnoreExchange,
    [switch]$IgnoreRds,
    [switch]$IgnoreCluster,
    [switch]$IgnoreSharePoint,
    [int]$RebootWindowMinutes = 15,
    [int]$ServicingWaitMinutes = 20,
    [string]$GitHubRef = 'main',
    [switch]$SaveEvidence,
    [switch]$CheckOnly,
    [switch]$AuditAspKeys,
    [switch]$RotateAspKeys,
    [switch]$AspKeysOnly,
    [switch]$AuditAspKeysOnly,
    [switch]$RotateAspKeysOnly,
    [switch]$InterimMitigate,
    [switch]$ConvertExplicitKeysToAutoGen,
    [switch]$ForceRemediate,
    [switch]$IgnoreCompromiseGate,
    [switch]$SkipForensics,
    [switch]$UpdateAndRotateOnly,
    [string]$ProgressUrl = '',
    [string]$ProgressToken = '',
    [switch]$PauseDefenderDuringPatch,
    [switch]$NoExit,
    [switch]$Exit,
    # Automate-friendly bag of extra switch tokens (e.g. "-Reboot -SaveEvidence").
    # Empty / leftover @Variable@ tokens are ignored so Automate substitution cannot break parsing.
    [string]$ExtraSwitches = ''
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'

# v1.3.14: Eventlog-only System 104 / Security 1102; Server 2016 High Performance power
# plan during patch installs; SSU then latest LCU (skip superseded LCU); opt-in Defender pause.
$ScriptVersion = '1.3.14'
$script:NrStrongCompromise = $false
$script:NrCompromiseSummary = 'not run'
$script:NrMutex = $null
$script:NrSingleInstanceName = 'Global\NemesIIS-Repair-1.3'
$script:NrLastResultLine = $null
$script:NrLogFile = $null
$script:NrLogWriter = $null
$script:NrPatchFastPath = $null
$script:NrHighPerformanceScheme = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'

function Resolve-NrAutomateText {
    # ConnectWise Automate substitutes @Var@; missing vars can leave the literal token.
    param([string]$Value, [string]$Default = '')
    if ($null -eq $Value) { return $Default }
    $t = [string]$Value
    if ([string]::IsNullOrWhiteSpace($t)) { return $Default }
    if ($t -match '^@[^@]+@$') { return $Default }
    return $t
}

function Get-NrAutomateArgTokens {
    # Split an Automate ExtraSwitches string into switch tokens; drop blanks and @Var@ leftovers.
    param([string]$Raw)
    $t = Resolve-NrAutomateText -Value $Raw -Default ''
    if (-not $t) { return @() }
    return @($t -split '\s+' | Where-Object { $_ -and $_ -notmatch '^@[^@]+@$' })
}

function Set-NrExtraSwitchFlags {
    # Apply tokens from -ExtraSwitches. Boolean switches flip flags; valued options
    # (e.g. -ConfirmHost SERVER, -GitHubRef sha) consume the next token.
    param([string]$Raw)
    $tokens = @(Get-NrAutomateArgTokens -Raw $Raw)
    $i = 0
    while ($i -lt $tokens.Count) {
        $tok = $tokens[$i]
        $name = $null
        $needsValue = $false
        switch -Regex ($tok) {
            '(?i)^-?CheckOnly$' { $name = 'CheckOnly' }
            '(?i)^-?Reboot$' { $name = 'Reboot' }
            '(?i)^-?SaveEvidence$' { $name = 'SaveEvidence' }
            '(?i)^-?PublicFacing$' { $name = 'PublicFacing' }
            '(?i)^-?Internal$' { $name = 'Internal' }
            '(?i)^-?Exit$' { $name = 'Exit' }
            '(?i)^-?NoExit$' { $name = 'NoExit' }
            '(?i)^-?AuditAspKeysOnly$' { $name = 'AuditAspKeysOnly' }
            '(?i)^-?RotateAspKeysOnly$' { $name = 'RotateAspKeysOnly' }
            '(?i)^-?AuditAspKeys$' { $name = 'AuditAspKeys' }
            '(?i)^-?RotateAspKeys$' { $name = 'RotateAspKeys' }
            '(?i)^-?AspKeysOnly$' { $name = 'AspKeysOnly' }
            '(?i)^-?InterimMitigate$' { $name = 'InterimMitigate' }
            '(?i)^-?ConvertExplicitKeysToAutoGen$' { $name = 'ConvertExplicitKeysToAutoGen' }
            '(?i)^-?ForceRemediate$' { $name = 'ForceRemediate' }
            '(?i)^-?IgnoreCompromiseGate$' { $name = 'IgnoreCompromiseGate' }
            '(?i)^-?SkipForensics$' { $name = 'SkipForensics' }
            '(?i)^-?UpdateAndRotateOnly$' { $name = 'UpdateAndRotateOnly' }
            '(?i)^-?PauseDefenderDuringPatch$' { $name = 'PauseDefenderDuringPatch' }
            '(?i)^-?IgnoreExchange$' { $name = 'IgnoreExchange' }
            '(?i)^-?IgnoreRds$' { $name = 'IgnoreRds' }
            '(?i)^-?IgnoreCluster$' { $name = 'IgnoreCluster' }
            '(?i)^-?IgnoreSharePoint$' { $name = 'IgnoreSharePoint' }
            '(?i)^-?ConfirmHost$' { $name = 'ConfirmHost'; $needsValue = $true }
            '(?i)^-?GitHubRef$' { $name = 'GitHubRef'; $needsValue = $true }
            '(?i)^-?RebootWindowMinutes$' { $name = 'RebootWindowMinutes'; $needsValue = $true }
            '(?i)^-?ServicingWaitMinutes$' { $name = 'ServicingWaitMinutes'; $needsValue = $true }
            default {
                Write-Host ("Ignoring unknown ExtraSwitches token: {0}" -f $tok)
            }
        }
        if ($name) {
            if ($needsValue) {
                if (($i + 1) -ge $tokens.Count -or $tokens[$i + 1] -match '^-') {
                    Write-Host ("ExtraSwitches {0} requires a value; ignoring." -f $tok)
                }
                else {
                    $val = $tokens[$i + 1]
                    if ($name -in @('RebootWindowMinutes', 'ServicingWaitMinutes')) {
                        $asInt = 0
                        if ([int]::TryParse($val, [ref]$asInt)) {
                            Set-Variable -Name $name -Value $asInt -Scope Script
                        }
                        else {
                            Write-Host ("ExtraSwitches {0} value '{1}' is not an integer; ignoring." -f $tok, $val)
                        }
                    }
                    else {
                        Set-Variable -Name $name -Value $val -Scope Script
                    }
                    $i++
                }
            }
            else {
                Set-Variable -Name $name -Value $true -Scope Script
            }
        }
        $i++
    }
}

# Apply Automate ExtraSwitches before convenience aliases so *Only aliases still work.
Set-NrExtraSwitchFlags -Raw $ExtraSwitches
$GitHubRef = Resolve-NrAutomateText -Value $GitHubRef -Default 'main'
$ConfirmHost = Resolve-NrAutomateText -Value $ConfirmHost -Default ''

# Convenience aliases for keys-only modes
if ($AuditAspKeysOnly) { $AspKeysOnly = $true; $AuditAspKeys = $true }
if ($RotateAspKeysOnly) { $AspKeysOnly = $true; $RotateAspKeys = $true }
if ($IgnoreCompromiseGate) { $ForceRemediate = $true }
if ($ForceRemediate) { $IgnoreCompromiseGate = $true }
if ($UpdateAndRotateOnly) { $SkipForensics = $true }
if ($SkipForensics) { $UpdateAndRotateOnly = $true }
if ([string]::IsNullOrWhiteSpace($ProgressUrl) -and $env:SC_BATCH_PROGRESS_URL) {
    $ProgressUrl = [string]$env:SC_BATCH_PROGRESS_URL
}
if ([string]::IsNullOrWhiteSpace($ProgressToken) -and $env:SC_BATCH_PROGRESS_TOKEN) {
    $ProgressToken = [string]$env:SC_BATCH_PROGRESS_TOKEN
}
$script:NrProgressUrl = [string]$ProgressUrl
$script:NrProgressToken = [string]$ProgressToken

function Write-NrLog {
    param(
        [string]$Message, 
        [string]$Level = 'INFO',
        [switch]$Console,
        [switch]$Verbose
    )
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts][$Level] $Message"
    
    # Write to log file if available
    if ($script:NrLogWriter) {
        try {
            $script:NrLogWriter.WriteLine($line)
            $script:NrLogWriter.Flush()
        }
        catch { }  # Never break the run on log write failure
    }
    
    # Write to console: always for errors/warnings and non-verbose messages, optionally for verbose
    $shouldWriteConsole = $Level -in 'ERROR', 'WARN' -or -not $Verbose -or $Console
    if ($shouldWriteConsole) {
        Write-Host $line
    }
}

function Test-NrProgressPhaseName {
    param([string]$Phase)
    return [bool]($Phase -match '^[A-Za-z][A-Za-z0-9._-]{0,39}$')
}

function ConvertTo-NrProgressMessage {
    param([string]$Message)
    $raw = [string]$Message
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $raw.ToCharArray()) {
        $code = [int][char]$ch
        if ($code -lt 32 -or $code -gt 126) { continue }
        if ($ch -eq [char]'<' -or $ch -eq [char]'>' -or $ch -eq [char]'&') { continue }
        [void]$sb.Append($ch)
    }
    $out = $sb.ToString()
    if ($out.Length -gt 240) { $out = $out.Substring(0, 240) }
    return $out
}

function Get-NrProgressCallbackUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return '' }
    try {
        $uri = [Uri]$Url
        return $uri.GetLeftPart([UriPartial]::Path)
    }
    catch { return '' }
}

function ConvertTo-NrJsonAsciiString {
    param([string]$Value)
    $s = [string]$Value
    $s = $s.Replace('\', '\\').Replace('"', '\"')
    return $s
}

function Send-NrScBatchProgress {
    # Best-effort sc-batch callback. Never throw; never log the token or URL.
    param(
        [string]$Phase,
        [string]$Message
    )
    $url = [string]$script:NrProgressUrl
    $token = [string]$script:NrProgressToken
    if ([string]::IsNullOrWhiteSpace($url) -or [string]::IsNullOrWhiteSpace($token)) { return }
    if (-not (Test-NrProgressPhaseName -Phase $Phase)) { return }
    $postUrl = Get-NrProgressCallbackUrl -Url $url
    if (-not $postUrl) { return }
    $safeMessage = ConvertTo-NrProgressMessage -Message $Message
    $json = '{{"phase":"{0}","message":"{1}"}}' -f (ConvertTo-NrJsonAsciiString -Value $Phase), (ConvertTo-NrJsonAsciiString -Value $safeMessage)
    $resp = $null
    $reqStream = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($postUrl)
        $req.Method = 'POST'
        $req.Timeout = 5000
        $req.ReadWriteTimeout = 5000
        $req.ContentType = 'application/json'
        $req.KeepAlive = $false
        try { $req.Headers.Add('Authorization', ('Bearer {0}' -f $token)) }
        catch { $req.Headers['Authorization'] = ('Bearer {0}' -f $token) }
        $bytes = [Text.Encoding]::ASCII.GetBytes($json)
        $req.ContentLength = $bytes.Length
        $reqStream = $req.GetRequestStream()
        $reqStream.Write($bytes, 0, $bytes.Length)
        $reqStream.Close()
        $reqStream = $null
        $resp = $req.GetResponse()
    }
    catch { }
    finally {
        if ($reqStream) { try { $reqStream.Close() } catch { } }
        if ($resp) { try { $resp.Close() } catch { } }
    }
}

function Write-NrPhase {
    # Machine-parseable progress for ScreenConnect / sc-batch during long installs.
    param(
        [Parameter(Mandatory)][string]$Phase,
        [string]$Detail = ''
    )
    $line = 'PHASE: {0} | {1}' -f $Phase, $Detail
    Write-NrLog $line
    try {
        if (Get-Command Send-NrScBatchProgress -ErrorAction SilentlyContinue) {
            Send-NrScBatchProgress -Phase $Phase -Message $Detail
        }
    }
    catch { }
}

function Initialize-NrLog {
    param([string]$LogFolder)
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) {
            New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
            # Lock to Administrators and SYSTEM only
            $acl = Get-Acl -LiteralPath $LogFolder
            $acl.SetAccessRuleProtection($true, $false)
            $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
            $adminRule = New-Object Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $systemRule = New-Object Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($adminRule)
            $acl.AddAccessRule($systemRule)
            Set-Acl -LiteralPath $LogFolder -AclObject $acl
        }
        
        # Create log file
        $logName = "NemesIIS-Repair-{0}-{1:yyyyMMdd-HHmmss}.log" -f $env:COMPUTERNAME, (Get-Date)
        $script:NrLogFile = Join-Path $LogFolder $logName
        $script:NrLogWriter = New-Object System.IO.StreamWriter($script:NrLogFile, $true, [System.Text.Encoding]::UTF8)
        $script:NrLogWriter.AutoFlush = $true
        
        # Clean old logs (keep last 30)
        $old = @(Get-ChildItem -LiteralPath $LogFolder -Filter 'NemesIIS-Repair-*.log' -File -ErrorAction SilentlyContinue | 
            Sort-Object LastWriteTime -Descending | 
            Select-Object -Skip 30)
        foreach ($f in $old) {
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } catch { }
        }
        
        return $script:NrLogFile
    }
    catch {
        $script:NrLogFile = $null
        $script:NrLogWriter = $null
        return $null
    }
}

function Close-NrLog {
    if ($script:NrLogWriter) {
        try {
            $script:NrLogWriter.Flush()
            $script:NrLogWriter.Close()
            $script:NrLogWriter.Dispose()
        }
        catch { }
        $script:NrLogWriter = $null
    }
}

function Write-NrLastResultJson {
    # Small machine-readable summary for ConnectWise Automate EDFs / monitors.
    # Full detail stays in Logs\; this file is overwritten each run.
    param(
        [System.Collections.IDictionary]$Data,
        [string]$Folder = $(Join-Path $env:ProgramData 'NemesIIS-Repair')
    )
    try {
        if (-not (Test-Path -LiteralPath $Folder)) {
            New-Item -ItemType Directory -Path $Folder -Force | Out-Null
        }
        $path = Join-Path $Folder 'last-result.json'
        $json = ($Data | ConvertTo-Json -Compress -Depth 6)
        [IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding $false))
        return $path
    }
    catch {
        return $null
    }
}

function Write-NrAutomateFooter {
    # Automate truncates %shellresult%; keep RESULT as the final stdout line.
    param(
        [string]$ResultLine,
        [System.Collections.IDictionary]$Summary,
        [string]$LogPath
    )
    $script:NrLastResultLine = $ResultLine
    if ($LogPath) { Write-Host ("Full log: {0}" -f $LogPath) }
    $jsonPath = Write-NrLastResultJson -Data $Summary
    if ($jsonPath) { Write-Host ("Result JSON: {0}" -f $jsonPath) }
    Write-Host $ResultLine
}

function Test-NrShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-NemesIISRepair {
    param([int]$Code)
    $global:LASTEXITCODE = $Code
    if (Test-NrShouldExitProcess) { exit $Code }
    Write-NrLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

if ($PublicFacing -and $Internal) {
    Write-NrLog 'Use -PublicFacing or -Internal, not both.' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# Guard -PublicFacing with -ConfirmHost (fix issue #4)
if ($PublicFacing -and [string]::IsNullOrWhiteSpace($ConfirmHost)) {
    Write-NrLog '-PublicFacing requires -ConfirmHost to be specified for safety.' 'ERROR'
    Write-NrLog 'Example: -PublicFacing -ConfirmHost "SERVERNAME"' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

if ($PublicFacing -and $ConfirmHost -ne $env:COMPUTERNAME) {
    Write-NrLog ("-ConfirmHost '{0}' does not match computer name '{1}'. Not running." -f $ConfirmHost, $env:COMPUTERNAME) 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# #Requires is not enforced when the script is downloaded and run as a script block.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-NrLog 'Run this from an elevated PowerShell (Run as administrator).' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# 32-bit PowerShell (common under ScreenConnect) sees SysWOW64 in place of System32, so DISM,
# wusa and the IIS configuration would be the wrong ones. Rerun the same script in 64-bit PowerShell.
# Stage under %ProgramData%\NemesIIS-Repair\Staging (not %TEMP%/Windows\Temp).
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps64)) {
        Write-NrLog 'Run this script from 64-bit PowerShell.' 'ERROR'
        Complete-NemesIISRepair 1
        return
    }
    $id = [guid]::NewGuid().ToString('N')
    $stageDir = Join-Path $env:ProgramData 'NemesIIS-Repair\Staging'
    if (-not (Test-Path -LiteralPath $stageDir)) {
        New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    }
    $self = $PSCommandPath
    $tmp = @()
    if (-not $self) {
        $self = Join-Path $stageDir "Repair-NemesIIS-$id.ps1"
        [IO.File]::WriteAllText($self, $MyInvocation.MyCommand.ScriptBlock.ToString(), (New-Object System.Text.UTF8Encoding $true))
        $tmp += $self
    }
    # Keep sc-batch callback secrets off the wrapper command line / process list.
    if (-not [string]::IsNullOrWhiteSpace($ProgressUrl)) { $env:SC_BATCH_PROGRESS_URL = [string]$ProgressUrl }
    if (-not [string]::IsNullOrWhiteSpace($ProgressToken)) { $env:SC_BATCH_PROGRESS_TOKEN = [string]$ProgressToken }
    $quote = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
    $cmd = '$global:LASTEXITCODE = 1; & ' + (& $quote $self)
    foreach ($k in @($PSBoundParameters.Keys)) {
        if ($k -in 'Exit', 'NoExit', 'ProgressUrl', 'ProgressToken') { continue }
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { $cmd += " -${k}:`$$([bool]$v)" }
        else { $cmd += " -$k " + (& $quote $v) }
    }
    $cmd += ' -Exit; exit $LASTEXITCODE'
    # -File, not -EncodedCommand: an encoded command writes Write-Host output a second time as CLIXML on stderr.
    $wrapper = Join-Path $stageDir "Repair-NemesIIS-run-$id.ps1"
    [IO.File]::WriteAllText($wrapper, $cmd, (New-Object System.Text.UTF8Encoding $true))
    $tmp += $wrapper
    try {
        & $ps64 -NoProfile -ExecutionPolicy Bypass -File $wrapper
        $code = $LASTEXITCODE
    } finally {
        foreach ($f in $tmp) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    Complete-NemesIISRepair $code
    return
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch { }

# --------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------
$WorkDir = Join-Path $env:ProgramData 'NemesIIS-Repair'
$CatalogBase = 'https://www.catalog.update.microsoft.com'
$GitHubRawBase = 'https://raw.githubusercontent.com/monobrau/work_ahk'
$PublicLogDays = 7

# CVE-2026-105519 out-of-band cumulative updates, 2026-12-10. Ubr: first patched UBR for the full
# update. Server: $true / $false when the same build number has separate server and client KBs.
# Hotpatch KBs install at a lower UBR, so they only count when the KB itself is installed.
# A cumulative update from a later month also satisfies a row.
# DirectX64Url: Microsoft's own download link, used only if the Catalog search returns nothing. The
# file's SHA1 must match the hash in its file name before it is installed.
$OobFixCve = 'CVE-2026-105519'
$OobFixMonth = '2026-12'
$OobFixTable = @(
    [pscustomobject]@{ Builds = @(28000); Server = $false; Kb = '5143578'; Ubr = 3782; HotpatchKb = $null; Product = 'Windows 11 26H1' }
    [pscustomobject]@{ Builds = @(26100, 26200, 26300); Server = $false; Kb = '5143579'; Ubr = 10251; HotpatchKb = '5143587'; Product = 'Windows 11 24H2/25H2/26H2' }
    [pscustomobject]@{ Builds = @(26100); Server = $true; Kb = '5143580'; Ubr = 34034; HotpatchKb = '5143588'; Product = 'Windows Server 2025' }
    [pscustomobject]@{ Builds = @(20348); Server = $true; Kb = '5143584'; Ubr = 6019; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143584-x64_435762a5ca9b4dacca31e05e72690ae41b3b19c0.msu'; Product = 'Windows Server 2022' }
    [pscustomobject]@{ Builds = @(19044, 19045); Server = $false; Kb = '5143583'; Ubr = 7943; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143583-x64_aa262933f1ea5287f2819bf875dfdf54c2647301.msu'; Product = 'Windows 10 21H2/22H2' }
    [pscustomobject]@{ Builds = @(17763); Server = $null; Kb = '5143582'; Ubr = 9625; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143582-x64_a3fdd1b89a3ac5080ad6cf1168696b93db34c5fc.msu'; Product = 'Windows Server 2019 / Windows 10 1809' }
    [pscustomobject]@{ Builds = @(14393); Server = $null; Kb = '5143581'; Ubr = 9784; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu'; Product = 'Windows Server 2016 / Windows 10 1607' }
)

# Server 2016 Dec 2026 SSU (KB5134638) direct x64 Catalog URL (verified from Microsoft Update Catalog DownloadDialog).
$Server2016SsuKb = '5134638'
$Server2016SsuDirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu'
# July 8, 2025 CU prerequisite for later Server 2016 standalone/WSUS LCU installs.
$Server2016July2025CuKb = '5062560'
$Server2016July2025CuUbr = 8246

# Server 2019 / Windows 10 1809 SSU prerequisite for Dec 2026 LCU KB5143582 on older builds
# (e.g. 17763.737 with CBS stack 10.0.17763.733 fails KB5143582 with 0x80240017 until SSU is current).
# KB5005112 (Aug 2021) ships stack 10.0.17763.2111; accept any CBS servicing stack >= 10.0.17763.2108
# so newer LCUs that bundle a newer SSU do not force a reinstall.
$Server2019SsuKb = '5005112'
$Server2019SsuMinRev = 2108
$Server2019SsuDirectX64Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2021/08/windows10.0-kb5005112-x64_81d09dc6978520e1a6d44b3b15567667f83eba2c.msu'

# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
function Get-NrHttpTimeoutSec {
    param([int]$TimeoutSec = 60)
    if ($TimeoutSec -lt 5) { return 5 }
    if ($TimeoutSec -gt 600) { return 600 }
    return $TimeoutSec
}

function Get-NrHttpString {
    # Bounded GET so a stalled GitHub/catalog fetch cannot hang the run.
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutSec = 60,
        [string]$UserAgent = ''
    )
    $TimeoutSec = Get-NrHttpTimeoutSec -TimeoutSec $TimeoutSec
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = 'GET'
    $req.Timeout = $TimeoutSec * 1000
    $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.AllowAutoRedirect = $true
    $req.KeepAlive = $false
    if ($UserAgent) { $req.UserAgent = $UserAgent }
    $resp = $null
    $stream = $null
    $reader = $null
    try {
        $resp = $req.GetResponse()
        $stream = $resp.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($stream, [Text.Encoding]::UTF8)
        return $reader.ReadToEnd()
    }
    finally {
        if ($reader) { $reader.Dispose() }
        elseif ($stream) { $stream.Dispose() }
        if ($resp) { $resp.Close() }
    }
}

function Save-NrHttpFile {
    # Bounded file download (catalog .msu). Timeout applies to connect and read.
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$OutFile,
        [int]$TimeoutSec = 180,
        [string]$UserAgent = ''
    )
    $TimeoutSec = Get-NrHttpTimeoutSec -TimeoutSec $TimeoutSec
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = 'GET'
    $req.Timeout = $TimeoutSec * 1000
    $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.AllowAutoRedirect = $true
    $req.KeepAlive = $false
    if ($UserAgent) { $req.UserAgent = $UserAgent }
    $resp = $null
    $stream = $null
    $fs = $null
    try {
        $resp = $req.GetResponse()
        $stream = $resp.GetResponseStream()
        $fs = [IO.File]::Create($OutFile)
        $buf = New-Object byte[] 81920
        while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
            $fs.Write($buf, 0, $n)
        }
    }
    finally {
        if ($fs) { $fs.Dispose() }
        if ($stream) { $stream.Dispose() }
        if ($resp) { $resp.Close() }
    }
}

function Get-NrRepoScript {
    param([string]$RelPath)
    $content = $null
    if ($PSScriptRoot) {
        $local = Join-Path (Split-Path $PSScriptRoot -Parent) $RelPath
        if (Test-Path -LiteralPath $local) { $content = [IO.File]::ReadAllText($local) }
    }
    if ($null -eq $content) {
        # Use raw.githubusercontent.com (no rate limit) instead of api.github.com (fix issue #8)
        $url = '{0}/{1}/{2}' -f $GitHubRawBase, $GitHubRef, $RelPath
        Write-NrLog ("Fetching from GitHub: {0}" -f $url)
        $null = Write-NrPhase -Phase 'download' -Detail $RelPath
        $content = Get-NrHttpString -Url $url -TimeoutSec 60 -UserAgent ("NemesIIS-Repair/{0}" -f $ScriptVersion)
        # Fail closed (fix issue #8)
        if ([string]::IsNullOrWhiteSpace($content)) {
            throw "Downloaded script is empty from $url"
        }
    }
    $content = [string]$content
    if ($content.Length -gt 0 -and $content[0] -eq [char]0xFEFF) {
        $content = $content.Substring(1)
    }
    return $content
}

function Get-NrNativeBinPath {
    # 64-bit System32 binary. Sysnative is required when a 32-bit host has not relaunched yet.
    param([Parameter(Mandatory)][string]$Leaf)
    $windir = $env:windir
    if (-not $windir) { $windir = $env:SystemRoot }
    if ($windir) {
        $sysnative = Join-Path $windir ('Sysnative\' + $Leaf)
        if (Test-Path -LiteralPath $sysnative) { return $sysnative }
        $system32 = Join-Path $windir ('System32\' + $Leaf)
        if (Test-Path -LiteralPath $system32) { return $system32 }
        return $system32
    }
    return $Leaf
}

function Get-NrCatalogSha1FromFileName {
    param([string]$Name)
    if ($Name -match '_([0-9a-fA-F]{40})\.msu$') { return $Matches[1].ToUpperInvariant() }
    return $null
}

function Test-NrMsuPackageFile {
    # Catalog cache / download validation: size, SHA1 from file name, Authenticode.
    param(
        [Parameter(Mandatory)][string]$Path,
        [int64]$MinBytes = 65536,
        [string]$ExpectedSha1 = '',
        [switch]$SkipAuthenticode,
        [switch]$RequireMicrosoftSignature
    )
    $result = [pscustomobject]@{
        Ok = $false
        Reason = ''
        Sha1 = ''
        Size = [int64]0
        SignatureStatus = ''
        Signer = ''
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        $result.Reason = 'file missing'
        return $result
    }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) {
        $result.Reason = 'file missing'
        return $result
    }
    $result.Size = [int64]$item.Length
    if ($result.Size -lt $MinBytes) {
        $result.Reason = ('undersize ({0} bytes; need >= {1})' -f $result.Size, $MinBytes)
        return $result
    }
    $want = $ExpectedSha1
    if (-not $want) { $want = Get-NrCatalogSha1FromFileName -Name $item.Name }
    try {
        $got = (Get-FileHash -LiteralPath $Path -Algorithm SHA1 -ErrorAction Stop).Hash
        $result.Sha1 = [string]$got
    }
    catch {
        $result.Reason = ('SHA1 hash failed: {0}' -f $_.Exception.Message)
        return $result
    }
    if ($want -and ($result.Sha1.ToUpperInvariant() -ne $want.ToUpperInvariant())) {
        $result.Reason = ('SHA1 mismatch (expected {0}, got {1})' -f $want, $result.Sha1)
        return $result
    }
    if (-not $SkipAuthenticode) {
        $sigCmd = Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue
        if (-not $sigCmd) {
            if ($RequireMicrosoftSignature) {
                $result.Reason = 'Authenticode check unavailable'
                return $result
            }
        }
        else {
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
                $result.SignatureStatus = [string]$sig.Status
                if ($sig.SignerCertificate) { $result.Signer = [string]$sig.SignerCertificate.Subject }
                if ($sig.Status -ne 'Valid') {
                    $result.Reason = ('Authenticode {0}' -f $sig.Status)
                    return $result
                }
                if ($RequireMicrosoftSignature -or $true) {
                    if ($result.Signer -notmatch '(?i)Microsoft') {
                        $result.Reason = ('Authenticode signer is not Microsoft ({0})' -f $result.Signer)
                        return $result
                    }
                }
            }
            catch {
                $result.Reason = ('Authenticode check failed: {0}' -f $_.Exception.Message)
                return $result
            }
        }
    }
    $result.Ok = $true
    $result.Reason = 'ok'
    return $result
}

function Test-NrInstallerShouldFallbackToDism {
    param(
        [int64]$ExitCode = 0,
        [bool]$TimedOut = $false,
        [bool]$StartFailed = $false,
        [string]$ErrorText = ''
    )
    if ($TimedOut -or $StartFailed) { return $true }
    $code = [int64]$ExitCode -band 0xFFFFFFFFL
    if ($code -eq 0 -or $code -eq 3010 -or $code -eq 0x00000BC2L -or $code -eq 0x80070BC2L -or $code -eq 0x00240006L) {
        return $false
    }
    if ($code -eq 0x80080005L) { return $true }
    if ($code -eq 0x8024001EL) { return $true }
    if ($code -eq 0x80240016L) { return $true }
    if ($ErrorText -match '(?i)0x80080005|CO_E_SERVER_EXEC_FAILURE|wuauserv|80080005') { return $true }
    # Any other wusa/WU failure: try standalone DISM rather than stopping.
    if ($code -ne 0) { return $true }
    return $false
}

function Select-NrExpandedCab {
    param([string[]]$FileNames = @())
    $cabs = @($FileNames | Where-Object { $_ -and ($_ -match '(?i)\.cab$') -and ($_ -notmatch '(?i)^WSUSSCAN\.cab$') })
    if ($cabs.Count -eq 0) { return $null }
    $kb = @($cabs | Where-Object { $_ -match '(?i)kb\d+' })
    if ($kb.Count -gt 0) { return [string]$kb[0] }
    return [string]$cabs[0]
}

function Test-NrPrivateOrInternalClient {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip) -or $Ip -eq '?' -or $Ip -eq '-') { return $false }
    if ($Ip -match '^(10\.|192\.168\.|127\.|169\.254\.)') { return $true }
    if ($Ip -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') { return $true }
    if ($Ip -eq '::1' -or $Ip -match '(?i)^fe80:' -or $Ip -match '(?i)^f[cd][0-9a-f]{2}:') { return $true }
    return $false
}

function Test-NrLogFindingIsInternalNoise {
    param([string]$Check, [string]$Detail)
    if ($Check -notmatch '(?i)long paths and no User-Agent') { return $false }
    if ($Detail -match '(?i)client\s+(\S+)') {
        return (Test-NrPrivateOrInternalClient -Ip $Matches[1])
    }
    return $false
}

function Test-NrMicrosoftSignedIisAddonModule {
    param(
        [string]$Name,
        [string]$Image,
        [string]$Signer = '',
        [string]$SignatureStatus = ''
    )
    $img = [string]$Image
    $nm = [string]$Name
    $arrPath = $img -match '(?i)\\Program Files( \(x86\))?\\IIS\\' -or $img -match '(?i)Application Request Routing\\requestRouter\.dll'
    $arrName = $nm -match '(?i)ApplicationRequestRouting|RequestRouter'
    if (-not ($arrPath -or $arrName)) { return $false }
    if ($SignatureStatus -and $SignatureStatus -ne 'Valid') { return $false }
    if ($Signer -and $Signer -notmatch '(?i)Microsoft') { return $false }
    return $true
}

function ConvertFrom-NrCbsCurrentState {
    param([int]$State)
    switch ($State) {
        0 { return 'Absent' }
        5 { return 'UninstallPending' }
        32 { return 'Superseded' }
        64 { return 'Staged' }
        80 { return 'Staging' }
        96 { return 'InstallPending' }
        112 { return 'Installed' }
        default { return ('State{0}' -f $State) }
    }
}

function Get-NrCbsRollupFixStateFromPackages {
    param(
        [object[]]$Packages = @(),
        [int]$Ubr = 0
    )
    $installed = $false
    $pending = $false
    $matched = @()
    foreach ($pkg in @($Packages)) {
        if (-not $pkg) { continue }
        $name = [string]$pkg.Name
        if ($name -notmatch 'Package_for_RollupFix') { continue }
        if ($Ubr -gt 0 -and $name -notmatch ('\.{0}\.' -f $Ubr) -and $name -notmatch ('~~10\.0\.\d+\.{0}' -f $Ubr)) {
            # Keep packages that do not embed UBR; still consider CurrentState.
        }
        $state = 0
        try { $state = [int]$pkg.CurrentState } catch { $state = 0 }
        $label = ConvertFrom-NrCbsCurrentState -State $state
        $matched += [pscustomobject]@{ Name = $name; CurrentState = $state; Label = $label }
        if ($state -eq 112) { $installed = $true }
        if ($state -eq 96) { $pending = $true }
    }
    return [pscustomobject]@{
        Installed = $installed
        Pending = $pending
        Packages = $matched
    }
}

function Test-NrRebootOccurredByUptime {
    param(
        [int64]$UptimeSecondsBefore,
        [int64]$UptimeSecondsAfter,
        [int]$MinDropSeconds = 30
    )
    if ($UptimeSecondsBefore -le 0) { return $false }
    return (($UptimeSecondsBefore - $UptimeSecondsAfter) -ge $MinDropSeconds)
}

function Test-NrSetupLogIndicatesInstalled {
    param(
        [string[]]$Lines = @(),
        [string]$Kb
    )
    $kbNum = ($Kb -replace '(?i)^KB', '')
    $kbToken = ('KB{0}' -f $kbNum)
    $sawKb = $false
    $failed = $false
    $installed = $false
    $lastEventId = $null
    foreach ($line in @($Lines)) {
        if (-not $line) { continue }
        $eventId = $null
        if ($line -match '(?i)Event ID\s*:?\s*(\d+)\b') {
            $eventId = [int]$Matches[1]
            $lastEventId = $eventId
        }
        if ($line -notmatch [regex]::Escape($kbToken) -and $line -notmatch [regex]::Escape($kbNum)) { continue }
        $sawKb = $true
        $id = $eventId
        if ($null -eq $id) { $id = $lastEventId }
        if ($id -eq 2 -or $line -match '(?i)\bfailed\b') { $failed = $true }
        if ($id -eq 4 -or $line -match '(?i)Installed successfully|successfully installed') { $installed = $true }
        if ($id -eq 1) { $sawKb = $true }
    }
    if ($failed -and -not $installed) { return $false }
    return [bool]($sawKb -and $installed)
}

function Get-NrRebootCommandLine {
    param(
        [int]$DelaySeconds = 10,
        [string]$Comment = 'NemesIIS repair'
    )
    if ($DelaySeconds -lt 0) { $DelaySeconds = 0 }
    $safe = ($Comment -replace '"', "'")
    return ('shutdown.exe /r /t {0} /f /d p:2:18 /c "{1}"' -f $DelaySeconds, $safe)
}

function Test-NrShouldPreserveWorkItem {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $true }
    if ($Name -in @('Logs', 'Staging', 'last-result.json', 'pending-reboot.json')) { return $true }
    if ($Name -like 'KeyBackups-*') { return $true }
    if ($Name -like 'KeyBackup-*') { return $true }
    if ($Name -like 'Evidence-*') { return $true }
    if ($Name -like '*.ps1') { return $true }
    if ($Name -like '*.log') { return $true }
    return $false
}

function Test-NrIsStagedPackageFolder {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if (Test-NrShouldPreserveWorkItem -Name $Name) { return $false }
    if ($Name -match '(?i)^KB\d{6,8}(-expand|-cab)?$') { return $true }
    if ($Name -match '(?i)\.(msu|cab)$') { return $true }
    return $false
}

function Get-NrOsState {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $nativeArch = $null
    try { $nativeArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    
    # Determine system role (Workstation, Server, or Domain Controller) - fix issue #3
    $role = 'Unknown'
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        $role = switch ($cs.DomainRole) {
            0 { 'Workstation' }              # Standalone Workstation
            1 { 'Workstation' }              # Member Workstation
            2 { 'Server' }                   # Standalone Server
            3 { 'Server' }                   # Member Server
            4 { 'Domain Controller' }        # Backup Domain Controller
            5 { 'Domain Controller' }        # Primary Domain Controller
            default { 'Unknown' }
        }
    } catch {
        # Fallback to ProductType
        $role = if ([int]$os.ProductType -eq 1) { 'Workstation' } else { 'Server' }
    }
    
    [pscustomobject]@{
        Caption  = [string]$os.Caption
        Build    = [int]$cv.CurrentBuildNumber
        CimBuild = [int]$os.BuildNumber
        Ubr      = [int]$cv.UBR
        Release  = $(if ($cv.DisplayVersion) { [string]$cv.DisplayVersion } elseif ($cv.ReleaseId) { [string]$cv.ReleaseId } else { '' })
        IsServer = ([int]$os.ProductType -ne 1)
        Arch     = switch -Regex ($nativeArch) { '^ARM64$' { 'arm64' } '^x86$' { 'x86' } default { 'x64' } }
        Role     = $role
    }
}

function Get-NrTickCountUptimeSeconds {
    # Tick-count uptime is immune to clock corrections that skew LastBootUpTime.
    try {
        $perf = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_System -ErrorAction Stop
        if ($perf -and $null -ne $perf.SystemUpTime) { return [int64]$perf.SystemUpTime }
    } catch { }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os -and $os.LastBootUpTime) {
            return [int64]((Get-Date) - [datetime]$os.LastBootUpTime).TotalSeconds
        }
    } catch { }
    try {
        return [int64]([Environment]::TickCount / 1000)
    } catch { return [int64]0 }
}

function Get-NrCbsPackageEntries {
    $list = @()
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    if (-not (Test-Path -LiteralPath $cbs)) { return $list }
    try {
        foreach ($pkg in @(Get-ChildItem -LiteralPath $cbs -ErrorAction SilentlyContinue)) {
            $state = 0
            try { $state = [int](Get-ItemProperty -LiteralPath $pkg.PSPath -Name CurrentState -ErrorAction Stop).CurrentState } catch { $state = 0 }
            $list += [pscustomobject]@{ Name = [string]$pkg.PSChildName; CurrentState = $state }
        }
    } catch { }
    return $list
}

function ConvertFrom-NrSetupEventText {
    # wevtutil /f:text puts Event ID and the KB on different lines. Collapse each event.
    param([string]$Text)
    $out = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $blocks = [regex]::Split($Text, '(?m)(?=^Event\[\d+\])')
    foreach ($block in @($blocks)) {
        if ([string]::IsNullOrWhiteSpace($block)) { continue }
        $id = ''
        if ($block -match '(?im)Event ID\s*:?\s*(\d+)') { $id = [string]$Matches[1] }
        $desc = (($block -replace '\s+', ' ').Trim())
        if ($id) { [void]$out.Add(('Event ID {0} {1}' -f $id, $desc)) }
        else { [void]$out.Add($desc) }
    }
    if ($out.Count -eq 0) {
        foreach ($row in @($Text -split '\r?\n')) { if ($row) { [void]$out.Add([string]$row) } }
    }
    return @($out)
}

function Get-NrSetupLogLines {
    param([int]$MaxEvents = 80)
    $lines = New-Object System.Collections.Generic.List[string]
    try {
        $ev = @(Get-WinEvent -LogName Setup -MaxEvents $MaxEvents -ErrorAction Stop)
        foreach ($e in $ev) {
            [void]$lines.Add(('Event ID {0} {1}' -f $e.Id, [string]$e.Message))
        }
        if ($lines.Count -gt 0) { return @($lines) }
    } catch { }
    try {
        $raw = & wevtutil.exe qe Setup /c:$MaxEvents /rd:true /f:text 2>$null
        $text = (@($raw) | ForEach-Object { [string]$_ }) -join "`n"
        foreach ($row in @(ConvertFrom-NrSetupEventText -Text $text)) { if ($row) { [void]$lines.Add([string]$row) } }
    } catch { }
    return @($lines)
}

function Get-NrUpdateRecord {
    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($h in @(Get-HotFix -ErrorAction Stop)) { [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', '')) } } catch { }
    $latestCuMonth = ''
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                $title = [string]$h.Title
                foreach ($m in [regex]::Matches($title, 'KB(\d{6,8})')) { [void]$kbs.Add($m.Groups[1].Value) }
                if ($title -match '^(\d{4}-\d{2}) Cumulative Update for ' -and $title -notmatch '\.NET|(?i)\bPreview\b' -and $Matches[1] -gt $latestCuMonth) {
                    $latestCuMonth = $Matches[1]
                }
            }
        }
    }
    catch {
        $msg = [string]$_.Exception.Message
        Write-NrLog ("Could not read Windows Update history: {0}" -f $msg) 'WARN'
        if ($msg -match '(?i)0x80080005|CO_E_SERVER_EXEC_FAILURE|80080005') {
            Write-NrLog 'Windows Update COM failed with 0x80080005 (CO_E_SERVER_EXEC_FAILURE). Continuing with CBS / Setup / Get-HotFix.' 'WARN'
        }
    }
    # CBS Package_for_RollupFix CurrentState is authoritative immediately after boot, when Get-HotFix lags.
    try {
        foreach ($pkg in @(Get-NrCbsPackageEntries)) {
            if ($pkg.Name -match 'KB(\d{6,8})' -and [int]$pkg.CurrentState -in 96, 112) {
                [void]$kbs.Add($Matches[1])
            }
        }
    } catch { }
    try {
        $setup = Get-NrSetupLogLines -MaxEvents 60
        foreach ($line in $setup) {
            foreach ($m in [regex]::Matches([string]$line, 'KB(\d{6,8})')) {
                if (Test-NrSetupLogIndicatesInstalled -Lines $setup -Kb $m.Groups[1].Value) {
                    [void]$kbs.Add($m.Groups[1].Value)
                }
            }
        }
    } catch { }
    [pscustomobject]@{ Kbs = $kbs; LatestCuMonth = $latestCuMonth }
}

function Test-NrOobInstalled {
    param($Row, $Os, $Record)
    if ($Os.Ubr -ge $Row.Ubr) { return 'Active' }
    try {
        $rollup = Get-NrCbsRollupFixStateFromPackages -Packages @(Get-NrCbsPackageEntries) -Ubr ([int]$Row.Ubr)
        if ($rollup.Installed -and $Os.Ubr -ge $Row.Ubr) { return 'Active' }
        if ($rollup.Pending) { return 'PendingRestart' }
        if ($rollup.Installed) { return 'PendingRestart' }
    } catch { }
    if ($Record.Kbs.Contains($Row.Kb) -or ($Record.LatestCuMonth -and $Record.LatestCuMonth -gt $OobFixMonth)) { return 'PendingRestart' }
    if ($Row.HotpatchKb -and $Record.Kbs.Contains($Row.HotpatchKb)) { return 'Active' }
    try {
        if (Test-NrSetupLogIndicatesInstalled -Lines @(Get-NrSetupLogLines) -Kb $Row.Kb) { return 'PendingRestart' }
    } catch { }
    return 'Missing'
}

function Test-NrRestartPending {
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Test-NrTiWorkerIdleWaitingForReboot {
    # Server 2019+ can leave TiWorker resident and nearly idle after packages are staged and
    # CBS/WU already report RebootPending. That must not block -Reboot for 20 minutes.
    param(
        [int]$SampleMilliseconds = 4000,
        [double]$MaxCpuDeltaSeconds = 0.25
    )
    if (-not (Test-NrRestartPending)) { return $false }

    foreach ($name in @('wusa', 'dism', 'msiexec', 'pkgmgr')) {
        if (Get-Process -Name $name -ErrorAction SilentlyContinue) { return $false }
    }

    $beforeProcs = @(Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue)
    if ($beforeProcs.Count -eq 0) { return $false }

    $beforeCpu = @{}
    foreach ($p in $beforeProcs) {
        try { $beforeCpu[[int]$p.Id] = [double]$p.TotalProcessorTime.TotalSeconds }
        catch { $beforeCpu[[int]$p.Id] = 0 }
    }

    if ($SampleMilliseconds -gt 0) {
        Start-Sleep -Milliseconds $SampleMilliseconds
    }

    $afterProcs = @(Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue)
    if ($afterProcs.Count -eq 0) { return $false }

    $maxDelta = 0.0
    foreach ($p in $afterProcs) {
        $id = [int]$p.Id
        if (-not $beforeCpu.ContainsKey($id)) { return $false }
        try { $now = [double]$p.TotalProcessorTime.TotalSeconds } catch { $now = 0 }
        $delta = $now - [double]$beforeCpu[$id]
        if ($delta -gt $maxDelta) { $maxDelta = $delta }
    }

    return ($maxDelta -le $MaxCpuDeltaSeconds)
}

function Test-NrWindowsUpdateBusy {
    # Wait for Windows Update/servicing to finish (fix requirement d, bug fix #2).
    # Idle TiWorker with a pending reboot is not treated as active servicing (v1.3.6).
    param([int]$WaitMinutes = 20)

    $criticalProcesses = @('wusa', 'dism', 'msiexec', 'pkgmgr')
    $servicingProcesses = @('TiWorker')
    $maxWaitSeconds = $WaitMinutes * 60
    $pollIntervalSeconds = 30
    $waited = 0

    # Check once first
    $critical = @()
    foreach ($proc in $criticalProcesses) {
        if (Get-Process -Name $proc -ErrorAction SilentlyContinue) { $critical += $proc }
    }
    $servicing = @()
    if (Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue) { $servicing += 'TiWorker' }
    $busy = @($critical + $servicing)
    if ($busy.Count -eq 0) {
        return $false
    }

    # Only TiWorker, reboot already pending, and CPU flat -> allow -Reboot to proceed.
    if ($critical.Count -eq 0 -and $servicing.Count -gt 0 -and (Test-NrTiWorkerIdleWaitingForReboot)) {
        Write-NrLog 'TiWorker is idle-waiting for reboot (CBS/WU RebootPending; no active wusa/dism/msiexec/pkgmgr; near-zero CPU delta). Not blocking -Reboot.' 'WARN'
        return $false
    }

    # If WaitMinutes is 0, return busy immediately
    if ($maxWaitSeconds -eq 0) {
        Write-NrLog ("Windows Update/servicing processes running: {0}. No wait configured." -f ($busy -join ', ')) 'ERROR'
        return $true
    }

    # Wait for processes to finish
    Write-NrLog ("Windows Update/servicing processes running: {0}. Waiting up to {1} minutes..." -f ($busy -join ', '), $WaitMinutes) 'WARN'

    while ($waited -lt $maxWaitSeconds) {
        Start-Sleep -Seconds $pollIntervalSeconds
        $waited += $pollIntervalSeconds

        $critical = @()
        foreach ($proc in $criticalProcesses) {
            if (Get-Process -Name $proc -ErrorAction SilentlyContinue) { $critical += $proc }
        }
        $servicing = @()
        if (Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue) { $servicing += 'TiWorker' }
        $busy = @($critical + $servicing)
        if ($busy.Count -eq 0) {
            Write-NrLog ("Waited {0} seconds for Windows Update/servicing to finish." -f $waited)
            return $false
        }
        if ($critical.Count -eq 0 -and $servicing.Count -gt 0 -and (Test-NrTiWorkerIdleWaitingForReboot)) {
            Write-NrLog ("TiWorker became idle-waiting for reboot after {0}s; proceeding with -Reboot." -f $waited) 'WARN'
            return $false
        }
    }

    # Still busy after max wait
    $stillBusy = @()
    foreach ($proc in ($criticalProcesses + $servicingProcesses)) {
        if (Get-Process -Name $proc -ErrorAction SilentlyContinue) { $stillBusy += $proc }
    }

    Write-NrLog ("Windows Update/servicing still running after {0} minutes: {1}" -f $WaitMinutes, ($stillBusy -join ', ')) 'ERROR'
    return $true
}

function Get-NrRebootDecision {
    # Clean decision function that takes all inputs and returns Decision, Reason, DelaySeconds (bug fix #1)
    param(
        [bool]$RestartNeeded,
        [bool]$CheckOnlyMode,
        [bool]$RebootRequested,
        [bool]$InstallTimedOut,
        [bool]$ThisRunInstalledWithReboot,
        [bool]$Failed,
        [bool]$OobKbInstalled,
        [bool]$DotnetKbInstalled,
        [string]$ExposureResult,
        [bool]$IgnoreExchange,
        [bool]$IgnoreRds,
        [bool]$IgnoreCluster,
        [bool]$IgnoreSharePoint = $false,
        [int]$RebootWindowMinutes,
        [int]$ServicingWaitMinutes,
        [string]$PartialFailureNote = '',
        [bool]$PriorScriptPendingReboot = $false
    )
    
    $decision = 'No'
    $reason = ''
    $delaySeconds = 0
    $rebootTimeLocal = $null
    
    # Gate 1: Restart needed?
    if (-not $RestartNeeded) {
        $reason = 'restart not needed'
    }
    # Gate 2: CheckOnly mode?
    elseif ($CheckOnlyMode) {
        $reason = 'CheckOnly mode'
    }
    # Gate 3: -Reboot specified?
    elseif (-not $RebootRequested) {
        $reason = '-Reboot not specified'
    }
    # Gate 4: Install timeout?
    elseif ($InstallTimedOut) {
        $reason = 'installer timed out or was killed; install did not complete'
    }
    # Gate 5: Fresh install from this run, or a prior Repair-NemesIIS run this boot left a marker?
    elseif (-not $ThisRunInstalledWithReboot -and -not $PriorScriptPendingReboot) {
        $reason = 'restart pending from before this run; not caused by this script'
    }
    # Gate 6: All installations failed?
    elseif ($Failed -and -not $OobKbInstalled -and -not $DotnetKbInstalled) {
        $reason = 'all installations failed; nothing to activate with a reboot'
    }
    # Gate 7: Public-facing? (check early to avoid expensive checks for internal servers)
    elseif ($ExposureResult -ne 'Public') {
        $reason = "not public-facing (exposure: $ExposureResult)"
    }
    # Gate 8: Excluded role?
    elseif (Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint) {
        $reason = 'excluded role (Exchange/SharePoint/RDS/Cluster) detected'
    }
    # Gate 9: Windows Update still busy? (with wait)
    elseif (Test-NrWindowsUpdateBusy -WaitMinutes $ServicingWaitMinutes) {
        $reason = "Windows Update or servicing still running after $ServicingWaitMinutes minute wait"
    }
    # All gates passed - YES!
    else {
        $decision = 'Yes'
        $delaySeconds = Get-Random -Minimum 0 -Maximum ($RebootWindowMinutes * 60 + 1)
        $rebootTimeLocal = (Get-Date).AddSeconds($delaySeconds)
        $tzName = (Get-TimeZone).StandardName
        
        $reasonParts = @("public-facing IIS", "KB installed by this run", "restart needed")
        if ($PartialFailureNote) { $reasonParts += $PartialFailureNote }
        $reasonParts += "delay={0}s" -f $delaySeconds
        $reasonParts += "ETA={0:yyyy-MM-dd HH:mm:ss} {1}" -f $rebootTimeLocal, $tzName
        $reason = $reasonParts -join '; '
    }
    
    return [pscustomobject]@{
        Decision = $decision
        Reason = $reason
        DelaySeconds = $delaySeconds
        RebootTimeLocal = $rebootTimeLocal
    }
}

function Get-NrSharePointExclusionReasons {
    $reasons = @()
    foreach ($name in @('SPTimerV4', 'SPTraceV4', 'OSearch15', 'OSearch16', 'SPSearch4')) {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
            $reasons += "SharePoint service detected ($name)"
            break
        }
    }
    foreach ($path in @(
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0',
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\15.0',
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\14.0',
            'HKLM:\SOFTWARE\Microsoft\Office Server\16.0',
            'HKLM:\SOFTWARE\Microsoft\Office Server\15.0'
        )) {
        if (Test-Path -LiteralPath $path) {
            $reasons += "SharePoint / Office Server registry present ($path)"
            break
        }
    }
    try {
        $uninstallRoots = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        foreach ($root in $uninstallRoots) {
            $hit = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -match 'SharePoint' } |
                Select-Object -First 1
            if ($hit) {
                $reasons += "SharePoint product installed ($($hit.DisplayName))"
                break
            }
        }
    } catch { }
    return $reasons
}

function Test-NrExcludedRole {
    # Roles that should not auto-reboot or rotate farm-shared ASP.NET keys
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint
    )
    $exclusions = @()
    
    # Check for Exchange
    if (-not $IgnoreExchange) {
        try {
            $exchSetup = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction Stop
            if ($exchSetup) {
                $exclusions += "Exchange Server detected (version $($exchSetup.MsiProductMajor).$($exchSetup.MsiProductMinor))"
            }
        } catch { }
        foreach ($ver in @('v14', 'v15', 'v16')) {
            if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\ExchangeServer\$ver") {
                if ($exclusions -notmatch 'Exchange Server') {
                    $exclusions += "Exchange Server detected ($ver)"
                }
                break
            }
        }
    }
    
    # Check for SharePoint (services, products, registry)
    if (-not $IgnoreSharePoint) {
        $exclusions += @(Get-NrSharePointExclusionReasons)
    }
    
    # Check for RDS Gateway / RD Web
    if (-not $IgnoreRds) {
        $rdsGateway = Get-Service -Name 'TSGateway' -ErrorAction SilentlyContinue
        if ($rdsGateway) {
            $exclusions += "RDS Gateway (TSGateway) service detected"
        }
        
        # Check for RD Web Access via registry (Get-WindowsFeature not available on all systems)
        try {
            $rdWeb = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Server\ServerRoles' -ErrorAction Stop
            if ($rdWeb.RDWebAccess -eq 1) {
                $exclusions += "RD Web Access role detected"
            }
        } catch { }
        $rdms = Get-Service -Name 'RDMS' -ErrorAction SilentlyContinue
        if ($rdms -and ($exclusions -notmatch 'RDS|RD Web')) {
            $exclusions += "RDS (RDMS) service detected"
        }
    }
    
    # Check for failover cluster
    if (-not $IgnoreCluster) {
        $clusterService = Get-Service -Name 'ClusSvc' -ErrorAction SilentlyContinue
        if ($clusterService -and $clusterService.Status -eq 'Running') {
            $exclusions += "Failover Cluster (ClusSvc) service running"
        }
    }
    
    return @($exclusions | Select-Object -Unique)
}

function Test-NrPublicAddress {
    param([string]$Text, [string[]]$LocalIPv6Prefixes = @())
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Text, [ref]$ip)) { return $false }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        # RFC1918 private addresses
        if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }  # CGNAT RFC6598
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }  # Link-local
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }  # RFC1918
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }  # RFC1918
        # Additional reserved ranges (fix issue #1)
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 0) { return $false }  # IETF Protocol Assignments
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 2) { return $false }  # TEST-NET-1
        if ($b[0] -eq 198 -and $b[1] -ge 18 -and $b[1] -le 19) { return $false }  # Benchmarking
        if ($b[0] -eq 198 -and $b[1] -eq 51 -and $b[2] -eq 100) { return $false }  # TEST-NET-2
        if ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113) { return $false }  # TEST-NET-3
        return $true
    }
    # IPv6: Check against reserved ranges and local prefixes (fix issue #1)
    # Loopback, link-local, ULA, documentation, multicast
    if ($b[0] -eq 0 -and $b[1] -eq 0 -and $b[2] -eq 0 -and $b[3] -eq 0 -and
        $b[4] -eq 0 -and $b[5] -eq 0 -and $b[6] -eq 0 -and $b[7] -eq 0 -and
        $b[8] -eq 0 -and $b[9] -eq 0 -and $b[10] -eq 0 -and $b[11] -eq 0 -and
        $b[12] -eq 0 -and $b[13] -eq 0 -and $b[14] -eq 0 -and $b[15] -eq 1) { return $false }  # ::1 loopback
    if (($b[0] -band 0xFE) -eq 0xFC) { return $false }  # fc00::/7 ULA
    if ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) { return $false }  # fe80::/10 link-local
    if ($b[0] -eq 0xFF) { return $false }  # ff00::/8 multicast
    if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0D -and $b[3] -eq 0xB8) { return $false }  # 2001:db8::/32 documentation
    
    # Check if in global unicast range (2000::/3)
    if (($b[0] -band 0xE0) -ne 0x20) { return $false }
    
    # Check against local IPv6 prefixes (ISP LAN delegation exclusion)
    if ($LocalIPv6Prefixes.Count -gt 0) {
        foreach ($prefix in $LocalIPv6Prefixes) {
            $parts = $prefix -split '/'
            if ($parts.Count -ne 2) { continue }
            $prefixAddr = $null
            if (-not [Net.IPAddress]::TryParse($parts[0], [ref]$prefixAddr)) { continue }
            $prefixLen = [int]$parts[1]
            $prefixBytes = $prefixAddr.GetAddressBytes()
            
            # Compare prefix bits
            $match = $true
            $bitsToCheck = $prefixLen
            for ($i = 0; $i -lt 16 -and $bitsToCheck -gt 0; $i++) {
                $bitsInByte = [Math]::Min(8, $bitsToCheck)
                $mask = [byte](0xFF -shl (8 - $bitsInByte))
                if (($b[$i] -band $mask) -ne ($prefixBytes[$i] -band $mask)) {
                    $match = $false
                    break
                }
                $bitsToCheck -= $bitsInByte
            }
            if ($match) { return $false }  # In local prefix, not public
        }
    }
    
    return $true
}

function Get-NrIisState {
    $svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    $state = [pscustomobject]@{ Installed = [bool]$svc; Running = [bool]($svc -and $svc.Status -eq 'Running'); AspNet = $false; LogDirs = @() }
    $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $cfgPath)) { return $state }
    try { [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw -ErrorAction Stop }
    catch { Write-NrLog ("Could not read applicationHost.config: {0}" -f $_.Exception.Message) 'WARN'; return $state }
    $state.AspNet = [bool]$cfg.SelectSingleNode("//handlers/add[starts-with(@type,'System.Web.')]")
    $logDirs = @()
    $def = $cfg.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($def -and $def.GetAttribute('directory')) { $logDirs += $def.GetAttribute('directory') }
    else { $logDirs += '%SystemDrive%\inetpub\logs\LogFiles' }
    foreach ($lf in $cfg.SelectNodes('//sites/site/logFile')) {
        if ($lf.GetAttribute('directory')) { $logDirs += $lf.GetAttribute('directory') }
    }
    $state.LogDirs = @($logDirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique)
    $state
}

function Get-NrLocalIPv6Prefixes {
    # Get /64 IPv6 prefixes from local NICs to exclude ISP LAN delegations (fix issue #1)
    $prefixes = @()
    try {
        $adapters = Get-NetIPAddress -AddressFamily IPv6 -AddressState Preferred -ErrorAction Stop | Where-Object {
            $_.IPAddress -ne '::1' -and -not $_.IPAddress.StartsWith('fe80:')
        }
        foreach ($a in $adapters) {
            try {
                $ip = [ipaddress]$a.IPAddress
                $bytes = $ip.GetAddressBytes()
                # Zero out last 8 bytes to get /64 prefix
                for ($i = 8; $i -lt 16; $i++) { $bytes[$i] = 0 }
                $prefixAddr = [ipaddress]::new($bytes)
                $prefix = "$($prefixAddr.ToString())/64"
                if ($prefixes -notcontains $prefix) { $prefixes += $prefix }
            } catch { }
        }
    } catch { }
    $prefixes
}

# Public when any W3C log line from the last $PublicLogDays days has a public client IP (c-ip).
function Find-NrPublicClient {
    param([string[]]$LogDirs)
    $cutoff = (Get-Date).AddDays(-$PublicLogDays)
    $cutoffDate = $cutoff.ToUniversalTime().ToString('yyyy-MM-dd')
    $files = @(foreach ($d in $LogDirs) {
            if (Test-Path -LiteralPath $d) {
                Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cutoff }
            }
        }) | Sort-Object LastWriteTime -Descending
    if (-not $files.Count) {
        return [pscustomobject]@{ Result = 'Unknown'; Detail = "No IIS log written in the last $PublicLogDays days in: $($LogDirs -join ', ')" }
    }
    # Get local IPv6 prefixes to exclude ISP LAN delegations (fix issue #1)
    $localIPv6Prefixes = @(Get-NrLocalIPv6Prefixes)
    if ($localIPv6Prefixes.Count -gt 0) {
        Write-NrLog ("Local IPv6 prefixes (ISP LAN exclusion): {0}" -f ($localIPv6Prefixes -join ', '))
    }
    
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $lines = 0
    foreach ($f in $files) {
        $ipIdx = -1
        $dateIdx = -1
        $reader = $null
        try {
            # IIS keeps today's log open for writing.
            $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $reader = New-Object IO.StreamReader($fs)
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $names = $line.Substring(8).Trim() -split '\s+'
                        $ipIdx = [array]::IndexOf($names, 'c-ip')
                        $dateIdx = [array]::IndexOf($names, 'date')
                    }
                    continue
                }
                if ($ipIdx -lt 0) { continue }
                $p = $line.Split(' ')
                if ($p.Length -le $ipIdx) { continue }
                if ($dateIdx -ge 0 -and $p[$dateIdx] -lt $cutoffDate) { continue }
                $lines++
                if (-not $seen.Add($p[$ipIdx])) { continue }
                if (Test-NrPublicAddress -Text $p[$ipIdx] -LocalIPv6Prefixes $localIPv6Prefixes) {
                    return [pscustomobject]@{ Result = 'Public'; Detail = "Request from public address $($p[$ipIdx]) in $($f.FullName)" }
                }
            }
        }
        catch { Write-NrLog ("Could not read {0}: {1}" -f $f.FullName, $_.Exception.Message) 'WARN' }
        finally { if ($reader) { $reader.Dispose() } }
    }
    if ($lines -eq 0) {
        return [pscustomobject]@{ Result = 'Unknown'; Detail = "IIS logs from the last $PublicLogDays days have no W3C client IP (c-ip) entries." }
    }
    [pscustomobject]@{ Result = 'Internal'; Detail = "$lines requests in the last $PublicLogDays days, all from $($seen.Count) private address(es)." }
}

function Test-NrWuOfferIsFeatureOrUpgrade {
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

function Test-NrWuOfferLooksLikeCumulativeOrKb {
    # Accept only titles that look like a cumulative/security update or name the target KB.
    param(
        [string]$Title,
        [string[]]$Kbs = @()
    )
    if ($Title -match '(?i)cumulative update') { return $true }
    if ($Title -match '(?i)security update') { return $true }
    foreach ($kb in @($Kbs)) {
        if (-not $kb) { continue }
        if ($Title -match ("(?i)\bKB{0}\b" -f [regex]::Escape([string]$kb))) { return $true }
    }
    return $false
}

function Test-NrWuOfferIsSsu {
    param([string]$Title)
    return ([string]$Title -match '(?i)Servicing Stack')
}

function Get-NrWuOfferMonth {
    param([string]$Title)
    if ([string]$Title -match '^(\d{4}-\d{2})\b') { return $Matches[1] }
    if ([string]$Title -match '(\d{4}-\d{2}) Cumulative Update') { return $Matches[1] }
    return ''
}

function Get-NrWuOfferKb {
    param($Update)
    try {
        $ids = @($Update.KBArticleIDs | ForEach-Object { [string]$_ } | Where-Object { $_ })
        if ($ids.Count -gt 0) { return [string]$ids[0] }
    } catch { }
    $title = ''
    try { $title = [string]$Update.Title } catch { $title = [string]$Update }
    if ($title -match 'KB(\d{6,8})') { return $Matches[1] }
    return ''
}

function Select-NrWuOobInstallSet {
    # SSU-first: keep servicing-stack offers, then only the newest LCU/CU. Never keep an
    # older/superseded LCU after a newer LCU is already in the set (Server 2016 example:
    # KB5134786 must not be queued after KB5143581).
    param(
        [object[]]$Updates,
        [string[]]$TargetKbs = @()
    )
    $ssu = New-Object System.Collections.Generic.List[object]
    $lcu = New-Object System.Collections.Generic.List[object]
    foreach ($u in @($Updates)) {
        if (-not $u) { continue }
        $title = [string]$u.Title
        if (Test-NrWuOfferIsSsu -Title $title) { [void]$ssu.Add($u) }
        else { [void]$lcu.Add($u) }
    }
    $keepLcu = @()
    if ($lcu.Count -gt 0) {
        $best = $null
        $bestMonth = ''
        $bestKb = 0
        $bestIsTarget = $false
        foreach ($u in $lcu) {
            $title = [string]$u.Title
            $month = Get-NrWuOfferMonth -Title $title
            $kbText = Get-NrWuOfferKb -Update $u
            $kbNum = 0
            [void][int]::TryParse($kbText, [ref]$kbNum)
            $isTarget = $false
            foreach ($t in @($TargetKbs)) {
                if ($t -and ($kbText -eq [string]$t)) { $isTarget = $true; break }
            }
            $take = $false
            if (-not $best) { $take = $true }
            elseif ($month -and $bestMonth -and ($month -gt $bestMonth)) { $take = $true }
            elseif ($month -eq $bestMonth -or (-not $month -and -not $bestMonth)) {
                if ($isTarget -and -not $bestIsTarget) { $take = $true }
                elseif ($isTarget -eq $bestIsTarget -and $kbNum -gt $bestKb) { $take = $true }
            }
            elseif (-not $bestMonth -and $month) { $take = $true }
            if ($take) {
                $best = $u
                $bestMonth = $month
                $bestKb = $kbNum
                $bestIsTarget = $isTarget
            }
        }
        if ($best) { $keepLcu = @($best) }
        foreach ($u in $lcu) {
            if ($best -and ([object]::ReferenceEquals($u, $best) -or ([string]$u.Title -eq [string]$best.Title))) { continue }
            Write-NrLog ("Skipping superseded LCU/CU '{0}' because a newer LCU is already selected." -f $u.Title) 'WARN'
        }
    }
    $ordered = New-Object System.Collections.Generic.List[object]
    foreach ($u in $ssu) { [void]$ordered.Add($u) }
    foreach ($u in $keepLcu) { [void]$ordered.Add($u) }
    return $ordered.ToArray()
}

function Test-NrWuOobOfferAcceptable {
    # Whether a WU Software update is an acceptable OOB/later-CU candidate (not a feature upgrade).
    param(
        [string]$Title,
        [string[]]$CategoryNames = @(),
        [string[]]$KbArticleIds = @(),
        [string[]]$TargetKbs,
        [string]$FixMonth
    )
    $ids = @($KbArticleIds | ForEach-Object { [string]$_ })
    $isFix = @($ids | Where-Object { $TargetKbs -contains $_ }).Count -gt 0
    $isLaterCu = ($Title -match '^(\d{4}-\d{2}) Cumulative Update for ') -and ($Matches[1] -gt $FixMonth) -and ($Title -notmatch '\.NET|(?i)\bPreview\b')
    if (-not ($isFix -or $isLaterCu)) {
        return [pscustomobject]@{ Accept = $false; SkipLog = $null }
    }
    if (Test-NrWuOfferIsFeatureOrUpgrade -Title $Title -CategoryNames $CategoryNames) {
        return [pscustomobject]@{ Accept = $false; SkipLog = ("Skipping feature update offered by Windows Update: {0}" -f $Title) }
    }
    if (-not (Test-NrWuOfferLooksLikeCumulativeOrKb -Title $Title -Kbs $TargetKbs)) {
        return [pscustomobject]@{ Accept = $false; SkipLog = ("Skipping feature update offered by Windows Update: {0}" -f $Title) }
    }
    return [pscustomobject]@{ Accept = $true; SkipLog = $null }
}

function Wait-NrWuAsyncResult {
    # Bound WUA COM async calls so Server 2016 Express stalls cannot hang the run.
    param(
        $AsyncResult,
        [int]$TimeoutSeconds = 480,
        [string]$What = 'Windows Update'
    )
    $deadline = (Get-Date).AddSeconds([Math]::Max(1, $TimeoutSeconds))
    while ($AsyncResult -and -not [bool]$AsyncResult.IsCompleted) {
        if ((Get-Date) -ge $deadline) {
            Write-NrLog ("{0} timed out after {1}s (WU Express stall)." -f $What, $TimeoutSeconds) 'WARN'
            return $false
        }
        Start-Sleep -Seconds 2
    }
    return $true
}

function Invoke-NrWuSearchWithTimeout {
    # Probe WU COM in a job so a Server 2016 Express stall / 0x80080005 cannot hang the run.
    param([int]$TimeoutSec = 480)
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            try {
                $session = New-Object -ComObject Microsoft.Update.Session
                $session.ClientApplicationID = 'NemesIIS-Repair-probe'
                $null = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
                return @{ Ok = $true; Error = '' }
            }
            catch {
                return @{ Ok = $false; Error = [string]$_.Exception.Message }
            }
        }
        if (-not (Wait-Job -Job $job -Timeout $TimeoutSec)) {
            Write-NrLog ("Windows Update search probe timed out after {0}s (WU Express stall). Falling back to Catalog/DISM." -f $TimeoutSec) 'WARN'
            try { Stop-Job -Job $job -Force } catch { }
            return [pscustomobject]@{ Ok = $false; TimedOut = $true; Error = 'WuSearchTimeout' }
        }
        $out = Receive-Job -Job $job
        if ($out -and $out.Ok) { return [pscustomobject]@{ Ok = $true; TimedOut = $false; Error = '' } }
        $err = ''
        if ($out) { $err = [string]$out.Error }
        return [pscustomobject]@{ Ok = $false; TimedOut = $false; Error = $err }
    }
    catch {
        return [pscustomobject]@{ Ok = $false; TimedOut = $false; Error = [string]$_.Exception.Message }
    }
    finally {
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}

function Find-NrOobWuUpdates {
    param([string[]]$Kbs)
    $disableAccess = $null
    try { $disableAccess = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop).DisableWindowsUpdateAccess } catch { }
    if ($disableAccess -eq 1) {
        Write-NrLog 'Windows Update: DisableWindowsUpdateAccess=1. Skipping the Windows Update search.' 'WARN'
        return $null
    }
    try {
        $wuSvc = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
        if ($wuSvc -and $wuSvc.Status -ne 'Running' -and $wuSvc.StartType -ne 'Disabled') {
            Write-NrLog 'Windows Update: starting wuauserv...' 'WARN'
            try { Start-Service -Name 'wuauserv' -ErrorAction Stop } catch {
                Write-NrLog ("Windows Update: could not start wuauserv: {0}" -f $_.Exception.Message) 'WARN'
            }
        }
    } catch { }
    $probe = Invoke-NrWuSearchWithTimeout -TimeoutSec 480
    if (-not $probe.Ok) {
        $err = [string]$probe.Error
        Write-NrLog ("Windows Update search skipped: {0}" -f $err) 'WARN'
        if ($err -match '(?i)0x80080005|CO_E_SERVER_EXEC_FAILURE|80080005|WuSearchTimeout') {
            Write-NrLog 'Windows Update COM 0x80080005 / stall. Falling back to Catalog and DISM.' 'WARN'
        }
        return $null
    }
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'NemesIIS-Repair'
        Write-NrLog 'Windows Update: searching for the out-of-band update...'
        $searcher = $session.CreateUpdateSearcher()
        $query = "IsInstalled=0 and IsHidden=0 and Type='Software'"
        $result = $null
        try {
            $asyncSearch = $searcher.BeginSearch($query, $null, $null)
            if (-not (Wait-NrWuAsyncResult -AsyncResult $asyncSearch -TimeoutSeconds 480 -What 'Windows Update search')) {
                try { $null = $searcher.EndSearch($asyncSearch) } catch { }
                Write-NrLog 'Windows Update search stalled. Falling back to Catalog and DISM.' 'WARN'
                return $null
            }
            $result = $searcher.EndSearch($asyncSearch)
        }
        catch {
            Write-NrLog ("Windows Update BeginSearch unavailable ({0}); using a timed job." -f $_.Exception.Message) 'WARN'
            $job = Start-Job -ScriptBlock {
                param($Q)
                $s = New-Object -ComObject Microsoft.Update.Session
                return $s.CreateUpdateSearcher().Search($Q)
            } -ArgumentList $query
            if (-not (Wait-Job -Job $job -Timeout 480)) {
                try { Stop-Job -Job $job -Force } catch { }
                Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
                Write-NrLog 'Windows Update search job timed out. Falling back to Catalog and DISM.' 'WARN'
                return $null
            }
            $result = Receive-Job -Job $job
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
        if (-not $result) {
            Write-NrLog 'Windows Update search returned no result. Falling back to Catalog and DISM.' 'WARN'
            return $null
        }
        $picked = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $result.Updates.Count; $i++) {
            $u = $result.Updates.Item($i)
            $title = [string]$u.Title
            $ids = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
            $catNames = @()
            try { $catNames = @($u.Categories | ForEach-Object { [string]$_.Name }) } catch { }
            $decision = Test-NrWuOobOfferAcceptable -Title $title -CategoryNames $catNames -KbArticleIds $ids -TargetKbs $Kbs -FixMonth $OobFixMonth
            if ($decision.SkipLog) { Write-NrLog $decision.SkipLog 'WARN' }
            if ($decision.Accept) { $picked.Add($u) | Out-Null }
        }
        $selected = @(Select-NrWuOobInstallSet -Updates $picked.ToArray() -TargetKbs $Kbs)
        return [pscustomobject]@{ Session = $session; Updates = $selected }
    }
    catch {
        $msg = [string]$_.Exception.Message
        Write-NrLog ("Windows Update search failed: {0}" -f $msg) 'WARN'
        if ($msg -match '(?i)0x80080005|CO_E_SERVER_EXEC_FAILURE|80080005') {
            Write-NrLog 'Windows Update COM failed with 0x80080005 (CO_E_SERVER_EXEC_FAILURE). Falling back to Catalog/DISM.' 'WARN'
        }
        return $null
    }
}

function Install-NrWuUpdates {
    param($Session, [object[]]$Updates, [int]$TimeoutSeconds = 3000)
    try {
        $coll = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $Updates) {
            try { if (-not $u.EulaAccepted) { $u.AcceptEula() } } catch { }
            [void]$coll.Add($u)
        }
        Write-NrPhase -Phase 'download' -Detail ("Windows Update {0} package(s)" -f $coll.Count)
        Write-NrLog ("Windows Update: downloading {0} update(s)..." -f $coll.Count) -Verbose
        $downloader = $Session.CreateUpdateDownloader()
        $downloader.Updates = $coll
        $dlAsync = $downloader.BeginDownload($null, $null)
        if (-not (Wait-NrWuAsyncResult -AsyncResult $dlAsync -TimeoutSeconds $TimeoutSeconds -What 'Windows Update download')) {
            try { $null = $downloader.EndDownload($dlAsync) } catch { }
            return [pscustomobject]@{ Failed = $true; Succeeded = $false; RebootRequired = $false; Completed = $false }
        }
        $dl = $downloader.EndDownload($dlAsync)
        Write-NrLog ("Windows Update: download ResultCode={0} (2=Succeeded 3=SucceededWithErrors 4=Failed)" -f $dl.ResultCode) -Verbose
        $ready = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $coll) {
            if ($u.IsDownloaded) { [void]$ready.Add($u) } else { Write-NrLog ("Not downloaded: {0}" -f $u.Title) 'WARN' }
        }
        if ($ready.Count -eq 0) { return [pscustomobject]@{ Failed = $true; Succeeded = $false; RebootRequired = $false; Completed = $true } }
        Write-NrPhase -Phase 'stage' -Detail 'Windows Update install'
        Write-NrLog 'Windows Update: installing (a cumulative update can take 30 minutes or more)...'
        $installer = $Session.CreateUpdateInstaller()
        $installer.Updates = $ready
        $instAsync = $installer.BeginInstall($null, $null)
        if (-not (Wait-NrWuAsyncResult -AsyncResult $instAsync -TimeoutSeconds $TimeoutSeconds -What 'Windows Update install')) {
            try { $null = $installer.EndInstall($instAsync) } catch { }
            return [pscustomobject]@{ Failed = $true; Succeeded = $false; RebootRequired = $false; Completed = $false }
        }
        $inst = $installer.EndInstall($instAsync)
        $failed = $false
        $succeeded = $false
        for ($i = 0; $i -lt $ready.Count; $i++) {
            $one = $inst.GetUpdateResult($i)
            $ok = $one.ResultCode -in 2, 3
            $hr = ([int64]$one.HResult -band 0xFFFFFFFFL)
            if ($ok) { $succeeded = $true } else { $failed = $true }
            Write-NrLog ("{0}: ResultCode={1} HResult=0x{2:X8}" -f $ready.Item($i).Title, $one.ResultCode, $hr) $(if ($ok) { 'INFO' } else { 'ERROR' })
            if ($hr -eq 0x80080005L) {
                Write-NrLog 'Windows Update install COM 0x80080005 (CO_E_SERVER_EXEC_FAILURE). Catalog/DISM fallback will run.' 'WARN'
            }
        }
        return [pscustomobject]@{ Failed = $failed; Succeeded = $succeeded; RebootRequired = [bool]$inst.RebootRequired; Completed = $true }
    }
    catch {
        $msg = [string]$_.Exception.Message
        Write-NrLog ("Windows Update install failed: {0}" -f $msg) 'ERROR'
        if ($msg -match '(?i)0x80080005|CO_E_SERVER_EXEC_FAILURE|80080005') {
            Write-NrLog 'Windows Update COM 0x80080005 during install. Falling back to Catalog/DISM.' 'WARN'
        }
        return [pscustomobject]@{ Failed = $true; Succeeded = $false; RebootRequired = $false; Completed = $true }
    }
}

function ConvertFrom-NrCatalogSearch {
    # Reads the result rows out of a Catalog search page. Accepts single or double quotes.
    param([string]$Html)
    @(foreach ($m in [regex]::Matches($Html, '(?is)id=[''"]([0-9a-fA-F-]{36})_link[''"][^>]*>\s*([^<]+?)\s*<')) {
            [pscustomobject]@{ Id = $m.Groups[1].Value; Title = ([System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)).Trim() }
        })
}

function Select-NrCatalogItems {
    # Keeps the Catalog rows that fit this machine: architecture, build, then server or client.
    param($Items, $Os)
    $keep = @($Items | Where-Object { $_.Title -notmatch '(?i)hotpatch|dynamic' })
    $keep = @($keep | Where-Object { $_.Title -match ('(?i)\b{0}-based' -f $Os.Arch) })
    # Same KB can cover several versions (24H2/25H2/26H2) or server and client editions.
    $exact = @($keep | Where-Object { $_.Title -match ('\({0}\.\d+\)' -f $Os.Build) })
    if ($exact.Count) { $keep = $exact }
    $edition = @($keep | Where-Object { ($_.Title -match '(?i)server') -eq $Os.IsServer })
    if ($edition.Count) { $keep = $edition }
    $keep
}

function Select-NrCatalogFiles {
    # Picks the .msu links for this architecture out of a download dialog page.
    param([string]$Html, $Os)
    $all = @{}
    foreach ($m in [regex]::Matches($Html, 'https?://[^''"\s]+\.msu')) {
        $name = ($m.Value -split '/')[-1]
        if (-not $all.ContainsKey($name)) { $all[$name] = $m.Value }
    }
    $urls = @{}
    $pattern = '(?i)-{0}[-_]' -f [regex]::Escape($Os.Arch)
    foreach ($name in $all.Keys) { if ($name -match $pattern) { $urls[$name] = $all[$name] } }
    if ($urls.Count -eq 0) {
        # Name carries no architecture at all: keep it unless it names a different one.
        foreach ($name in $all.Keys) { if ($name -notmatch '(?i)-(x86|x64|arm64|arm)[-_]') { $urls[$name] = $all[$name] } }
    }
    $urls
}

function Get-NrCatalogUrls {
    param([string]$Kb, $Os)
    $script:NrCatalogNotes = New-Object 'System.Collections.Generic.List[string]'
    $ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NemesIIS-Repair/$ScriptVersion"
    $hdr = @{ 'Accept-Language' = 'en-US,en;q=0.9' }
    $queries = @("KB$Kb", "$Kb", ("KB$Kb {0}" -f $Os.Arch))
    $items = @()
    for ($attempt = 1; $attempt -le 3 -and $items.Count -eq 0; $attempt++) {
        $parsedAny = $false
        $script:NrCatalogNotes.Clear()
        foreach ($q in $queries) {
            $uri = '{0}/Search.aspx?q={1}' -f $CatalogBase, [uri]::EscapeDataString($q)
            try { $search = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 60 -UserAgent $ua -Headers $hdr }
            catch { $script:NrCatalogNotes.Add(("search '{0}' failed: {1}" -f $q, $_.Exception.Message)); continue }
            $found = @(ConvertFrom-NrCatalogSearch -Html ([string]$search.Content))
            if ($found.Count) { $parsedAny = $true }
            $items = @(Select-NrCatalogItems -Items $found -Os $Os)
            $script:NrCatalogNotes.Add(("search '{0}': {1} result(s), {2} fit {3} / build {4}" -f $q, $found.Count, $items.Count, $Os.Arch, $Os.Build))
            if (-not $items.Count) { foreach ($f in ($found | Select-Object -First 5)) { $script:NrCatalogNotes.Add(("  saw: {0}" -f $f.Title)) } }
            if ($items.Count) { break }
        }
        # Nothing parsed at all means the Catalog returned an empty or error page: wait and ask again.
        if (-not $items.Count -and -not $parsedAny -and $attempt -lt 3) {
            Write-NrLog ("Catalog returned no results for KB{0}. Retrying in {1} seconds." -f $Kb, (10 * $attempt)) 'WARN'
            Start-Sleep -Seconds (10 * $attempt)
        }
        elseif (-not $items.Count) { break }
    }

    $urls = @{}
    foreach ($it in $items) {
        Write-NrLog ("Catalog: {0}" -f $it.Title) -Verbose
        $body = @{ updateIDs = ('[{{"size":0,"languages":"","uidInfo":"{0}","updateID":"{0}"}}]' -f $it.Id) }
        $dialog = $null
        for ($try = 1; $try -le 3 -and -not $dialog; $try++) {
            try { $dialog = Invoke-WebRequest -Uri ("{0}/DownloadDialog.aspx" -f $CatalogBase) -Method Post -Body $body -UseBasicParsing -TimeoutSec 60 -UserAgent $ua -Headers $hdr }
            catch { $script:NrCatalogNotes.Add(("download page for '{0}' failed: {1}" -f $it.Title, $_.Exception.Message)); Start-Sleep -Seconds 5 }
        }
        if (-not $dialog) { continue }
        $files = Select-NrCatalogFiles -Html ([string]$dialog.Content) -Os $Os
        if (-not $files.Count) { $script:NrCatalogNotes.Add(("download page for '{0}' had no {1} .msu link" -f $it.Title, $Os.Arch)) }
        foreach ($name in $files.Keys) { if (-not $urls.ContainsKey($name)) { $urls[$name] = $files[$name] } }
    }
    $urls
}

function Wait-NrServicingSettle {
    # Brief bounded wait for TiWorker / wusa before launching another wusa install.
    param([int]$MaxSeconds = 120)
    $deadline = (Get-Date).AddSeconds([Math]::Max(0, $MaxSeconds))
    $waited = 0
    while ($true) {
        $busy = @(Get-Process -Name wusa, TiWorker -ErrorAction SilentlyContinue)
        if ($busy.Count -eq 0) {
            if ($waited -gt 0) { Write-NrLog ("Servicing settled after {0}s (no TiWorker/wusa)." -f $waited) }
            return $true
        }
        if ((Get-Date) -ge $deadline) {
            Write-NrLog ("TiWorker/wusa still running after {0}s wait." -f $MaxSeconds) 'WARN'
            return $false
        }
        if ($waited -eq 0) {
            Write-NrLog ("Waiting up to {0}s for TiWorker/wusa to settle before wusa..." -f $MaxSeconds) 'WARN'
        }
        Start-Sleep -Seconds 5
        $waited += 5
    }
}

function Write-NrCbsProgressFromLog {
    param(
        [string]$LogPath,
        [ref]$LastLength
    )
    if (-not $LogPath -or -not (Test-Path -LiteralPath $LogPath)) { return }
    try {
        $fs = [IO.File]::Open($LogPath, 'Open', 'Read', 'ReadWrite')
        try {
            if ($LastLength.Value -gt $fs.Length) { $LastLength.Value = 0 }
            if ($fs.Length -le $LastLength.Value) { return }
            $null = $fs.Seek($LastLength.Value, 'Begin')
            $sr = New-Object IO.StreamReader($fs)
            $chunk = $sr.ReadToEnd()
            $LastLength.Value = $fs.Length
            $sr.Dispose()
        }
        finally { $fs.Dispose() }
        foreach ($line in @($chunk -split '\r?\n')) {
            if (-not $line) { continue }
            if ($line -match '(?i)Plan:|Planning') { Write-NrPhase -Phase 'cbs-plan' -Detail (Get-NrShortLogLine $line); continue }
            if ($line -match '(?i)applicab') { Write-NrPhase -Phase 'cbs-plan' -Detail (Get-NrShortLogLine $line); continue }
            if ($line -match '(?i)DPX|delta') { Write-NrPhase -Phase 'dpx' -Detail (Get-NrShortLogLine $line); continue }
            if ($line -match '(?i)stag(e|ing)') { Write-NrPhase -Phase 'stage' -Detail (Get-NrShortLogLine $line); continue }
            if ($line -match '(?i)Exec:|commit|poqexec') { Write-NrPhase -Phase 'commit' -Detail (Get-NrShortLogLine $line); continue }
        }
    } catch { }
}

function Get-NrShortLogLine {
    param([string]$Text, [int]$Len = 140)
    if (-not $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Len) { return $t.Substring(0, $Len) }
    return $t
}

function Start-NrProcessWithTimeout {
    # Install with timeout to prevent hangs (fix issue #9, requirement b).
    # PS 5.1: -NoNewWindow and -WindowStyle are mutually exclusive parameter sets;
    # combining them makes Start-Process fail and return $null.
    param(
        [string]$FilePath,
        [string[]]$ArgumentList,
        [int]$TimeoutSeconds = 3600,
        [switch]$WatchCbsLog
    )

    $p = $null
    try {
        $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -WindowStyle Hidden
    } catch {
        Write-NrLog ("Start-Process failed for {0}: {1}" -f $FilePath, $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $false; Completed = $false; StartFailed = $true }
    }
    if ($null -eq $p) {
        Write-NrLog ("Start-Process returned null for {0}" -f $FilePath) 'ERROR'
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $false; Completed = $false; StartFailed = $true }
    }
    # PS 5.1: cache Handle immediately so ExitCode is populated after WaitForExit
    # (otherwise ExitCode can stay $null and coerce to 0).
    $null = $p.Handle
    $completed = $false
    if ($WatchCbsLog) {
        $cbsLog = Join-Path $env:windir 'Logs\CBS\CBS.log'
        $lastLen = [int64]0
        if (Test-Path -LiteralPath $cbsLog) {
            try { $lastLen = [int64](Get-Item -LiteralPath $cbsLog).Length } catch { $lastLen = [int64]0 }
        }
        $deadline = (Get-Date).AddSeconds([Math]::Max(1, $TimeoutSeconds))
        while ((Get-Date) -lt $deadline) {
            if ($p.HasExited) { $completed = $true; break }
            Write-NrCbsProgressFromLog -LogPath $cbsLog -LastLength ([ref]$lastLen)
            Start-Sleep -Seconds 8
        }
        if (-not $completed -and $p.HasExited) { $completed = $true }
    }
    else {
        $completed = $p.WaitForExit($TimeoutSeconds * 1000)
    }

    if (-not $completed) {
        Write-NrLog ("Process timed out after {0} seconds. Terminating." -f $TimeoutSeconds) 'ERROR'
        try {
            $p.Kill()
            $null = $p.WaitForExit(5000)
        } catch { }
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $true; Completed = $false }
    }
    if ($null -eq $p.ExitCode) {
        Write-NrLog ("Process ExitCode was null after WaitForExit ({0})." -f $FilePath) 'ERROR'
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $false; Completed = $true; ExitCodeNull = $true }
    }

    return [pscustomobject]@{ ExitCode = $p.ExitCode; TimedOut = $false; Completed = $true }
}

function Write-NrServer2016LcuPrerequisiteHint {
    param($Os, [string]$Kb, [int64]$Code)
    if (-not $Os -or [int]$Os.Build -ne 14393) { return }
    if ($Code -notin @(0x80240017L, 0x80073701L, 0x800F0831L)) { return }
    $ubr = 0
    try { $ubr = [int]$Os.Ubr } catch { }
    $msg = ("KB{0} failed (0x{1:X8}). Microsoft requires the July 8, 2025 cumulative update (KB{2}, build 14393.{3}+) and SSU KB{4} as prerequisites for standalone/WSUS installs of Dec 2026 Server 2016 LCUs." -f `
            $Kb, $Code, $Server2016July2025CuKb, $Server2016July2025CuUbr, $Server2016SsuKb)
    if ($ubr -gt 0 -and $ubr -lt $Server2016July2025CuUbr) {
        $msg = ("{0} Current UBR is {1} (< {2})." -f $msg, $ubr, $Server2016July2025CuUbr)
    }
    Write-NrLog $msg 'WARN'
}

function Save-NrCatalogMsu {
    param(
        [string]$Url,
        [string]$DestPath,
        [string]$Name
    )
    Write-NrPhase -Phase 'download' -Detail $Name
    Save-NrHttpFile -Url $Url -OutFile $DestPath -TimeoutSec 180 -UserAgent ("NemesIIS-Repair/{0}" -f $ScriptVersion)
    Write-NrPhase -Phase 'hash' -Detail $Name
    $check = Test-NrMsuPackageFile -Path $DestPath -RequireMicrosoftSignature
    if (-not $check.Ok) {
        Write-NrLog ("Catalog: {0} failed validation ({1})." -f $Name, $check.Reason) 'ERROR'
        try { Remove-Item -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue } catch { }
        return $check
    }
    Write-NrLog ("Catalog: {0} SHA1/Authenticode OK ({1} bytes)." -f $Name, $check.Size)
    return $check
}

function Get-NrValidatedCatalogMsu {
    # Reuse a cached .msu only when size, SHA1, and Authenticode all pass; otherwise re-download.
    param(
        [string]$Dir,
        [string]$Name,
        [string]$Url
    )
    $dest = Join-Path $Dir $Name
    if (Test-Path -LiteralPath $dest) {
        Write-NrPhase -Phase 'hash' -Detail ("cached {0}" -f $Name)
        $cached = Test-NrMsuPackageFile -Path $dest -RequireMicrosoftSignature
        if ($cached.Ok) {
            Write-NrLog ("Catalog: reusing validated cached {0}." -f $Name)
            return $dest
        }
        Write-NrLog ("Removing invalid cached MSU {0} ({1}); re-downloading." -f $Name, $cached.Reason) 'WARN'
        try { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue } catch { }
    }
    $null = Save-NrCatalogMsu -Url $Url -DestPath $dest -Name $Name
    if (-not (Test-Path -LiteralPath $dest)) { return $null }
    $again = Test-NrMsuPackageFile -Path $dest -RequireMicrosoftSignature
    if (-not $again.Ok) { return $null }
    return $dest
}

function Expand-NrMsuToCab {
    param(
        [string]$MsuPath,
        [string]$Kb
    )
    $expandDir = Join-Path $WorkDir ("KB{0}-expand" -f $Kb)
    if (Test-Path -LiteralPath $expandDir) {
        Remove-Item -LiteralPath $expandDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Path $expandDir -Force | Out-Null
    Write-NrPhase -Phase 'expand' -Detail ("KB{0} expand.exe" -f $Kb)
    $expand = Get-NrNativeBinPath -Leaf 'expand.exe'
    $result = Start-NrProcessWithTimeout -FilePath $expand `
        -ArgumentList '-F:*', ('"{0}"' -f $MsuPath), ('"{0}"' -f $expandDir) `
        -TimeoutSeconds 600
    if ($result.TimedOut -or -not $result.Completed -or ([int]$result.ExitCode -ne 0)) {
        Write-NrLog ("expand.exe failed for KB{0} (exit {1})." -f $Kb, $result.ExitCode) 'ERROR'
        return $null
    }
    $names = @(Get-ChildItem -LiteralPath $expandDir -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $cabName = Select-NrExpandedCab -FileNames $names
    if (-not $cabName) {
        Write-NrLog ("No payload CAB found after expanding KB{0}." -f $Kb) 'ERROR'
        return $null
    }
    Write-NrPhase -Phase 'dpx' -Detail $cabName
    return (Join-Path $expandDir $cabName)
}

function Convert-NrInstallerSuccess {
    param([int64]$Code)
    $code = [int64]$Code -band 0xFFFFFFFFL
    if ($code -eq 0) { return [pscustomobject]@{ Success = $true; RebootRequired = $false } }
    if ($code -eq 3010 -or $code -eq 0x00000BC2L -or $code -eq 0x80070BC2L) {
        # ERROR_SUCCESS_REBOOT_REQUIRED as HRESULT (-2147021886); same as 3010
        return [pscustomobject]@{ Success = $true; RebootRequired = $true }
    }
    if ($code -eq 0x00240006L) { return [pscustomobject]@{ Success = $true; RebootRequired = $false } }
    return [pscustomobject]@{ Success = $false; RebootRequired = $false }
}

function Install-NrDismPackage {
    param(
        [string]$Kb,
        [string]$MsuPath,
        $Os
    )
    Write-NrLog ("Installing KB{0} with 64-bit DISM /Online /Add-Package (wuauserv/wusa fallback)..." -f $Kb)
    Write-NrPhase -Phase 'stage' -Detail ("DISM KB{0}" -f $Kb)
    $pkg = $MsuPath
    $cab = Expand-NrMsuToCab -MsuPath $MsuPath -Kb $Kb
    if ($cab) { $pkg = $cab }
    else { Write-NrLog ("KB{0}: expand to CAB failed; trying DISM against the .msu directly." -f $Kb) 'WARN' }
    $dism = Get-NrNativeBinPath -Leaf 'dism.exe'
    $result = Start-NrProcessWithTimeout -FilePath $dism `
        -ArgumentList '/Online', '/Add-Package', ('/PackagePath:"{0}"' -f $pkg), '/Quiet', '/NoRestart' `
        -TimeoutSeconds 3600 -WatchCbsLog
    if ($result.TimedOut -or -not $result.Completed) {
        Write-NrLog ("DISM timed out or was killed for KB{0}." -f $Kb) 'ERROR'
        return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true; Completed = $false }
    }
    $code = [int64]$result.ExitCode -band 0xFFFFFFFFL
    Write-NrLog ("DISM exit code: 0x{0:X8}" -f $code)
    Write-NrPhase -Phase 'commit' -Detail ("DISM KB{0} exit 0x{1:X8}" -f $Kb, $code)
    $ok = Convert-NrInstallerSuccess -Code $code
    if (-not $ok.Success) {
        if ($code -eq 0x80240017L -and (Test-NrIsSsuPrerequisiteKb -Kb $Kb)) {
            Write-NrLog ("SSU KB{0} DISM returned WU_E_NOT_APPLICABLE; treating as already installed or superseded." -f $Kb) 'WARN'
            return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false; Completed = $true; NotApplicable = $true }
        }
        Write-NrServer2016LcuPrerequisiteHint -Os $Os -Kb $Kb -Code $code
        Write-NrLog ("DISM install of KB{0} failed. See %windir%\Logs\CBS\CBS.log and %windir%\Logs\DISM\dism.log." -f $Kb) 'ERROR'
        return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true; Completed = $true }
    }
    if ($Os -and [int]$Os.Build -eq 14393) {
        Wait-NrPoqexecSettle -MaxSeconds 600
        Write-NrLog 'Server 2016: DISM may need a 5-10 minute poqexec servicing delay and 1-2 follow-up TrustedInstaller upgrade reboots before Setup logs the KB as Installed.' 'WARN'
    }
    # Online DISM package installs need a reboot before the LCU/SSU is active.
    return [pscustomobject]@{ Installed = $true; RebootRequired = $true; Failed = $false; Completed = $true }
}

function Wait-NrPoqexecSettle {
    param([int]$MaxSeconds = 600)
    $deadline = (Get-Date).AddSeconds([Math]::Max(0, $MaxSeconds))
    $seen = $false
    $waited = 0
    while ((Get-Date) -lt $deadline) {
        $p = @(Get-Process -Name 'poqexec' -ErrorAction SilentlyContinue)
        if ($p.Count -gt 0) {
            $seen = $true
            if ($waited -eq 0) {
                Write-NrPhase -Phase 'commit' -Detail 'poqexec servicing'
                Write-NrLog 'Waiting for poqexec.exe servicing to finish (Server 2016 can take 5-10 minutes before reboot).' 'WARN'
            }
        }
        elseif ($seen) {
            Write-NrLog ("poqexec settled after {0}s." -f $waited)
            return $true
        }
        elseif ($waited -ge 30) {
            return $true
        }
        Start-Sleep -Seconds 5
        $waited += 5
    }
    Write-NrLog ("poqexec still present or did not appear within {0}s; continuing." -f $MaxSeconds) 'WARN'
    return $false
}

function Clear-NrStagedPackageFolders {
    # After a successful install, drop staged .msu / expanded CAB folders. Keep logs, scripts, KeyBackups.
    if (-not $WorkDir -or -not (Test-Path -LiteralPath $WorkDir)) { return }
    foreach ($item in @(Get-ChildItem -LiteralPath $WorkDir -Force -ErrorAction SilentlyContinue)) {
        if (Test-NrShouldPreserveWorkItem -Name $item.Name) { continue }
        if (-not (Test-NrIsStagedPackageFolder -Name $item.Name)) { continue }
        try {
            Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction Stop
            Write-NrLog ("Cleaned staged package path: {0}" -f $item.Name)
        }
        catch {
            Write-NrLog ("Could not clean staged path {0}: {1}" -f $item.Name, $_.Exception.Message) 'WARN'
        }
    }
}

function Get-NrActivePowerSchemeGuid {
    try {
        $exe = Join-Path $env:windir 'System32\powercfg.exe'
        if (-not (Test-Path -LiteralPath $exe)) { return $null }
        $out = & $exe /getactivescheme 2>&1 | Out-String
        if ($out -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
            return $Matches[1].ToLowerInvariant()
        }
    } catch { }
    return $null
}

function Start-NrServer2016PatchFastPath {
    # Best-effort Server 2016 patch window helpers. Never throw; never fail the patch.
    param($Os, [switch]$PauseDefender)
    $state = [pscustomobject]@{
        Applied             = $false
        OriginalScheme      = $null
        PowerChanged        = $false
        DefenderPaused      = $false
        DefenderWasDisabled = $false
    }
    if (-not $Os -or [int]$Os.Build -ne 14393) { return $state }
    $state.Applied = $true
    try {
        $orig = Get-NrActivePowerSchemeGuid
        $state.OriginalScheme = $orig
        $hp = [string]$script:NrHighPerformanceScheme
        if ($orig -and ($orig -eq $hp)) {
            Write-NrLog 'Server 2016 patch fast-path: High Performance power scheme already active.'
        }
        elseif ($orig) {
            $exe = Join-Path $env:windir 'System32\powercfg.exe'
            & $exe /setactive $hp | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $state.PowerChanged = $true
                Write-NrLog ("Server 2016 patch fast-path: switched power scheme to High Performance (was {0})." -f $orig)
            }
            else {
                Write-NrLog 'Server 2016 patch fast-path: powercfg could not switch to High Performance; continuing with the current scheme.' 'WARN'
            }
        }
        else {
            Write-NrLog 'Server 2016 patch fast-path: could not read the active power scheme; leaving powercfg unchanged.' 'WARN'
        }
    }
    catch {
        Write-NrLog ("Server 2016 patch fast-path: powercfg skipped ({0})." -f $_.Exception.Message) 'WARN'
    }
    if ($PauseDefender) {
        try {
            if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
                Write-NrLog 'PauseDefenderDuringPatch: Defender cmdlets are not available (another AV/EDR is likely active). Skipping.' 'WARN'
            }
            else {
                $st = Get-MpComputerStatus -ErrorAction Stop
                $tamper = $false
                try { $tamper = [bool]$st.IsTamperProtected } catch { }
                $amOn = $false
                try { $amOn = [bool]$st.AMServiceEnabled } catch { }
                $mode = ''
                try { $mode = [string]$st.AMRunningMode } catch { }
                if (-not $amOn -or ($mode -and ($mode -notmatch '(?i)^Normal$'))) {
                    Write-NrLog ("PauseDefenderDuringPatch: Defender is not the active AV (AMServiceEnabled={0} AMRunningMode={1}). Skipping." -f $amOn, $mode) 'WARN'
                }
                elseif ($tamper) {
                    Write-NrLog 'PauseDefenderDuringPatch: Tamper Protection is on; leaving Defender real-time monitoring unchanged.' 'WARN'
                }
                else {
                    $pref = Get-MpPreference -ErrorAction Stop
                    $state.DefenderWasDisabled = [bool]$pref.DisableRealtimeMonitoring
                    if ($state.DefenderWasDisabled) {
                        Write-NrLog 'PauseDefenderDuringPatch: Defender real-time monitoring was already disabled.'
                    }
                    else {
                        Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
                        $state.DefenderPaused = $true
                        Write-NrLog 'PauseDefenderDuringPatch: paused Defender real-time monitoring for the Server 2016 patch install.'
                    }
                }
            }
        }
        catch {
            Write-NrLog ("PauseDefenderDuringPatch: could not pause Defender ({0}). Continuing patch." -f $_.Exception.Message) 'WARN'
        }
    }
    return $state
}

function Stop-NrServer2016PatchFastPath {
    param($State)
    if (-not $State -or -not $State.Applied) { return }
    if ($State.DefenderPaused) {
        try {
            Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
            Write-NrLog 'PauseDefenderDuringPatch: re-enabled Defender real-time monitoring.'
        }
        catch {
            Write-NrLog ("PauseDefenderDuringPatch: failed to re-enable Defender real-time monitoring ({0})." -f $_.Exception.Message) 'WARN'
        }
    }
    if ($State.PowerChanged -and $State.OriginalScheme) {
        try {
            $exe = Join-Path $env:windir 'System32\powercfg.exe'
            & $exe /setactive $State.OriginalScheme | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-NrLog ("Server 2016 patch fast-path: restored power scheme {0}." -f $State.OriginalScheme)
            }
            else {
                Write-NrLog ("Server 2016 patch fast-path: could not restore power scheme {0}." -f $State.OriginalScheme) 'WARN'
            }
        }
        catch {
            Write-NrLog ("Server 2016 patch fast-path: power scheme restore skipped ({0})." -f $_.Exception.Message) 'WARN'
        }
    }
}

function Install-NrCatalogFix {
    param([string]$Kb, $Os, [string]$FallbackUrl)
    $fail = [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true; Completed = $true }
    $urls = Get-NrCatalogUrls -Kb $Kb -Os $Os
    if ($urls.Count -eq 0) {
        Write-NrLog ("Catalog: no {0} .msu found for KB{1} on {2} (build {3})." -f $Os.Arch, $Kb, $Os.Caption, $Os.Build) 'ERROR'
        foreach ($n in @($script:NrCatalogNotes)) { Write-NrLog ("Catalog: {0}" -f $n) 'WARN' -Verbose }
        if ($FallbackUrl -and $Os.Arch -eq 'x64') {
            Write-NrLog 'Trying Microsoft''s direct download link for this update instead.' 'WARN'
            $urls = @{ (($FallbackUrl -split '/')[-1]) = $FallbackUrl }
        }
        else {
            Write-NrLog ("Install KB{0} by hand: on a PC with internet open {1}/Search.aspx?q=KB{0} , download the {2} .msu that matches this OS, copy it here, run: dism.exe /Online /Add-Package /PackagePath:<cab> /Quiet /NoRestart , then run this script again." -f $Kb, $CatalogBase, $Os.Arch) 'ERROR'
            return $fail
        }
    }
    $wu = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
    $wuDisabled = ($wu -and $wu.StartType -eq 'Disabled')
    if ($wuDisabled) {
        Write-NrLog 'wuauserv is disabled. Skipping wusa and using 64-bit DISM /Add-Package.' 'WARN'
    }
    $dir = Join-Path $WorkDir "KB$Kb"
    try {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        foreach ($name in $urls.Keys) {
            $got = Get-NrValidatedCatalogMsu -Dir $dir -Name $name -Url $urls[$name]
            if (-not $got) {
                Write-NrLog ("Catalog: {0} is missing or failed SHA1/Authenticode validation." -f $name) 'ERROR'
                return $fail
            }
        }
        $target = @(Get-ChildItem -LiteralPath $dir -Filter '*.msu' | Where-Object { $_.Name -match "(?i)-kb$Kb-" })[0]
        if (-not $target) {
            Write-NrLog ("Catalog: the download has no KB{0} package." -f $Kb) 'ERROR'
            return $fail
        }

        $null = Wait-NrServicingSettle -MaxSeconds 120

        $useDismFirst = $wuDisabled -or ($urls.Count -gt 1)
        $result = $null
        $installer = 'wusa'
        if ($useDismFirst) {
            $installer = 'dism'
            $dismRes = Install-NrDismPackage -Kb $Kb -MsuPath $target.FullName -Os $Os
            if ($dismRes.Installed -or $dismRes.NotApplicable) {
                if ($dismRes.Installed) { Clear-NrStagedPackageFolders }
                return $dismRes
            }
            if (-not $dismRes.Completed) { return $dismRes }
            Write-NrLog ("DISM did not install KB{0}; trying wusa as a secondary path." -f $Kb) 'WARN'
        }

        if (-not $wuDisabled) {
            Write-NrLog ("Installing KB{0} with wusa /quiet /norestart..." -f $Kb)
            Write-NrPhase -Phase 'stage' -Detail ("wusa KB{0}" -f $Kb)
            $result = Start-NrProcessWithTimeout -FilePath (Get-NrNativeBinPath -Leaf 'wusa.exe') `
                -ArgumentList ('"{0}"' -f $target.FullName), '/quiet', '/norestart' `
                -TimeoutSeconds 3600
        }
        else {
            $result = [pscustomobject]@{ ExitCode = 0x80080005; TimedOut = $false; Completed = $true; StartFailed = $true }
        }

        $needDism = $false
        $errText = ''
        if (-not $result -or $result.TimedOut -or -not $result.Completed -or $result.StartFailed) {
            $needDism = $true
            $errText = 'wusa timeout or start failure'
        }
        else {
            $code = [int64]$result.ExitCode -band 0xFFFFFFFFL
            $codeNote = ''
            if ($code -eq 3010 -or $code -eq 0x00000BC2L) { $codeNote = ' (3010, reboot required)' }
            elseif ($code -eq 0x80070BC2L) { $codeNote = ' (0x80070BC2, reboot required)' }
            Write-NrLog ("Exit code: 0x{0:X8}{1}" -f $code, $codeNote)
            $ok = Convert-NrInstallerSuccess -Code $code
            if ($ok.Success) {
                $hotfix = Get-HotFix -Id "KB$Kb" -ErrorAction SilentlyContinue
                if ($hotfix) { Write-NrLog ("Verified KB{0} present in Get-HotFix." -f $Kb) }
                else { Write-NrLog ("Installer returned success but KB{0} not in Get-HotFix yet (CBS/Setup may lag until reboot). Trusting installer." -f $Kb) 'WARN' }
                Clear-NrStagedPackageFolders
                return [pscustomobject]@{ Installed = $true; RebootRequired = [bool]$ok.RebootRequired; Failed = $false; Completed = $true }
            }
            if ($code -eq 0x80240017L -and (Test-NrIsSsuPrerequisiteKb -Kb $Kb)) {
                Write-NrLog ("SSU KB{0} returned WU_E_NOT_APPLICABLE (0x80240017); treating as already installed or superseded by a newer SSU." -f $Kb) 'WARN'
                return [pscustomobject]@{ Installed = $true; RebootRequired = $false; Failed = $false; Completed = $true; NotApplicable = $true }
            }
            if ($code -eq 0x80240016L) {
                Write-NrLog ("KB{0}: Windows Update busy (0x80240016). Waiting, then DISM fallback." -f $Kb) 'WARN'
                $null = Wait-NrServicingSettle -MaxSeconds 120
            }
            if (Test-NrInstallerShouldFallbackToDism -ExitCode $code -TimedOut $false -ErrorText $errText) {
                $needDism = $true
            }
            else {
                Write-NrServer2016LcuPrerequisiteHint -Os $Os -Kb $Kb -Code $code
                Write-NrLog ("Install of KB{0} failed. See CBS/DISM logs." -f $Kb) 'ERROR'
                return $fail
            }
        }

        if ($needDism -and $installer -ne 'dism') {
            Write-NrLog ("KB{0}: wusa/wuauserv failed or stalled. Falling back to 64-bit DISM /Online /Add-Package." -f $Kb) 'WARN'
            $dismRes = Install-NrDismPackage -Kb $Kb -MsuPath $target.FullName -Os $Os
            if ($dismRes.Installed) { Clear-NrStagedPackageFolders }
            return $dismRes
        }
        return $fail
    }
    catch {
        Write-NrLog $_.Exception.Message 'ERROR'
        if ([string]$_.Exception.Message -match '(?i)0x80080005|CO_E_SERVER_EXEC_FAILURE') {
            Write-NrLog ("KB{0}: COM 0x80080005 during catalog install. Trying DISM fallback." -f $Kb) 'WARN'
            try {
                $target = @(Get-ChildItem -LiteralPath $dir -Filter '*.msu' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "(?i)-kb$Kb-" })[0]
                if ($target) {
                    $dismRes = Install-NrDismPackage -Kb $Kb -MsuPath $target.FullName -Os $Os
                    if ($dismRes.Installed) { Clear-NrStagedPackageFolders }
                    return $dismRes
                }
            } catch { }
        }
    }
    $fail
}

# --------------------------------------------------------------------------------------
# ASP.NET machineKey / AutoGenKeys audit and rotation
# --------------------------------------------------------------------------------------

function Get-NrSha256Fingerprint {
    param([Parameter(Mandatory)]$Material, [int]$HexChars = 16)
    $bytes = $null
    if ($Material -is [byte[]]) { $bytes = $Material }
    elseif ($Material -is [string]) { $bytes = [Text.Encoding]::UTF8.GetBytes($Material) }
    else { $bytes = [Text.Encoding]::UTF8.GetBytes([string]$Material) }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        $hex = -join ($hash | ForEach-Object { $_.ToString('x2') })
        if ($HexChars -gt 0 -and $HexChars -lt $hex.Length) { return $hex.Substring(0, $HexChars) }
        return $hex
    }
    finally { $sha.Dispose() }
}

function Get-NrRandomHex {
    param([int]$ByteLength)
    if ($ByteLength -lt 1) { throw 'ByteLength must be >= 1' }
    $buf = New-Object byte[] $ByteLength
    try {
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($buf) }
        finally { $rng.Dispose() }
    }
    catch {
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($buf) }
        finally { $rng.Dispose() }
    }
    return -join ($buf | ForEach-Object { $_.ToString('X2') })
}

function Get-NrStaticKeyHex {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    if ($Value -match '(?i)AutoGenerate') { return $null }
    $part = (($Value -split ',')[0]).Trim()
    if ($part -match '^[0-9A-Fa-f]{16,}$') { return $part }
    return $null
}

function Get-NrMachineKeyByteLengths {
    param(
        [string]$Validation = 'HMACSHA256',
        [string]$Decryption = 'AES'
    )
    $val = if ([string]::IsNullOrWhiteSpace($Validation)) { 'HMACSHA256' } else { $Validation }
    $dec = if ([string]::IsNullOrWhiteSpace($Decryption)) { 'AES' } else { $Decryption }
    $validationBytes = 64
    if ($val -match '(?i)SHA1|MD5|3DES|TripleDES') { $validationBytes = 64 }
    $decryptionBytes = 32
    if ($dec -match '(?i)TripleDES|3DES') { $decryptionBytes = 24 }
    elseif ($dec -match '(?i)^DES$') { $decryptionBytes = 8 }
    return [pscustomobject]@{
        Validation = $val
        Decryption = $dec
        ValidationBytes = $validationBytes
        DecryptionBytes = $decryptionBytes
    }
}

function Format-NrAspKeyFinding {
    # Safe for console/logs: path, type, algorithms, short fingerprint -- never raw key material.
    param($Finding)
    $fp = if ($Finding.Fingerprint) { $Finding.Fingerprint } else { '-' }
    $val = if ($Finding.Validation) { $Finding.Validation } else { '-' }
    $dec = if ($Finding.Decryption) { $Finding.Decryption } else { '-' }
    $action = if ($Finding.Action) { $Finding.Action } else { 'found' }
    return ("ASP.NET key {0}: type={1} validation={2} decryption={3} fp={4} path={5}" -f `
        $action, $Finding.Type, $val, $dec, $fp, $Finding.Path)
}

function New-NrAclLockedFolder {
    param([string]$Folder)
    if (-not (Test-Path -LiteralPath $Folder)) {
        New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    }
    & icacls.exe $Folder /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    return $Folder
}

function New-NrAspKeyBackupFolder {
    $folder = Join-Path $WorkDir ("KeyBackups-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    return (New-NrAclLockedFolder -Folder $folder)
}

function Get-NrDotNetConfigPaths {
    $roots = @(
        (Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\Config'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Config'),
        (Join-Path $env:windir 'Microsoft.NET\Framework\v2.0.50727\CONFIG'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v2.0.50727\CONFIG')
    )
    $files = @()
    foreach ($root in $roots) {
        foreach ($name in @('machine.config', 'web.config')) {
            $p = Join-Path $root $name
            if (Test-Path -LiteralPath $p) { $files += $p }
        }
    }
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) { $files += $appHost }
    return $files
}

function Get-NrIisSiteWebConfigPaths {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) {
        try {
            [xml]$xml = Get-Content -LiteralPath $appHost -Raw
            foreach ($node in $xml.SelectNodes('//@physicalPath')) {
                $expanded = [Environment]::ExpandEnvironmentVariables([string]$node.Value)
                if ([string]::IsNullOrWhiteSpace($expanded)) { continue }
                $wc = Join-Path $expanded 'web.config'
                if (Test-Path -LiteralPath $wc) { [void]$set.Add($wc) }
            }
        } catch { }
    }
    $www = Join-Path $env:SystemDrive 'inetpub\wwwroot\web.config'
    if (Test-Path -LiteralPath $www) { [void]$set.Add($www) }
    return @($set)
}

function Get-NrAppPoolIdentityMap {
    # Map IIS app pools from applicationHost.config to virtual account SIDs (S-1-5-82-*) or custom identities.
    $map = @()
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $appHost)) { return $map }
    try {
        [xml]$xml = Get-Content -LiteralPath $appHost -Raw -ErrorAction Stop
        foreach ($pool in @($xml.SelectNodes('//applicationPools/add'))) {
            $name = [string]$pool.GetAttribute('name')
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            $identityType = 'ApplicationPoolIdentity'
            $userName = ''
            $proc = $pool.SelectSingleNode('processModel')
            if ($proc) {
                if ($proc.GetAttribute('identityType')) { $identityType = [string]$proc.GetAttribute('identityType') }
                if ($proc.GetAttribute('userName')) { $userName = [string]$proc.GetAttribute('userName') }
            }
            $sid = $null
            if ($identityType -eq 'ApplicationPoolIdentity' -or [string]::IsNullOrWhiteSpace($identityType)) {
                try {
                    $nt = New-Object System.Security.Principal.NTAccount("IIS APPPOOL\$name")
                    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
                } catch { }
            }
            elseif ($identityType -eq 'SpecificUser' -and $userName) {
                try {
                    $nt = New-Object System.Security.Principal.NTAccount($userName)
                    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
                } catch { }
            }
            elseif ($identityType -eq 'LocalSystem') { $sid = 'S-1-5-18' }
            elseif ($identityType -eq 'LocalService') { $sid = 'S-1-5-19' }
            elseif ($identityType -eq 'NetworkService') { $sid = 'S-1-5-20' }
            $map += [pscustomobject]@{
                PoolName = $name
                IdentityType = $identityType
                UserName = $userName
                Sid = $sid
            }
        }
    } catch { }
    return $map
}

function Get-NrProfileNtuserPath {
    param([string]$Sid)
    if ([string]::IsNullOrWhiteSpace($Sid)) { return $null }
    try {
        $prof = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" -ErrorAction Stop
        $path = [Environment]::ExpandEnvironmentVariables([string]$prof.ProfileImagePath)
        if ($path) {
            $ntuser = Join-Path $path 'NTUSER.DAT'
            if (Test-Path -LiteralPath $ntuser) { return $ntuser }
        }
    } catch { }
    return $null
}

function Invoke-NrWithLoadedUserHive {
    param(
        [string]$Sid,
        [string]$NtuserPath,
        [scriptblock]$Script
    )
    $loadedHere = $false
    $hiveName = "NrAsp_$($Sid -replace '[^A-Za-z0-9]', '_')"
    try {
        if (-not (Test-Path -LiteralPath "Registry::HKEY_USERS\$Sid")) {
            $null = & reg.exe load "HKU\$hiveName" $NtuserPath 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-NrLog ("Could not load NTUSER.DAT for {0}: reg exit {1}" -f $Sid, $LASTEXITCODE) 'WARN'
                return @()
            }
            $loadedHere = $true
            # Alias under real SID path via temporary junction is not available; use hiveName key.
            $result = & $Script $hiveName
            return $result
        }
        else {
            return (& $Script $Sid)
        }
    }
    finally {
        if ($loadedHere) {
            try {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                Start-Sleep -Milliseconds 200
                $null = & reg.exe unload "HKU\$hiveName" 2>&1
                if ($LASTEXITCODE -ne 0) {
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    Start-Sleep -Milliseconds 500
                    $null = & reg.exe unload "HKU\$hiveName" 2>&1
                }
                if ($LASTEXITCODE -ne 0) {
                    Write-NrLog ("WARNING: failed to unload temporary hive HKU\{0}; hive may stay locked until reboot." -f $hiveName) 'ERROR'
                }
            } catch {
                Write-NrLog ("WARNING: unload error for HKU\{0}: {1}" -f $hiveName, $_.Exception.Message) 'ERROR'
            }
        }
    }
}

function Get-NrAutoGenKeyPaths {
    # Full AutoGen coverage: loaded HKU SIDs (interactive, SYSTEM, LocalService, NetworkService,
    # IIS APPPOOL S-1-5-82-*, .DEFAULT), HKLM AutoGenKeys\<SID> (native + WOW6432Node), and
    # unloaded profile NTUSER.DAT hives for app-pool identities (load/unload with try/finally).
    $paths = New-Object System.Collections.Generic.List[object]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $suffixes = @(
        'Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'Software\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
    )
    $fwOf = { param($s) if ($s -match '4\.0') { '4.0.30319.0' } else { '2.0.50727.0' } }

    $addPath = {
        param($RegPath, $PsPath, $Sid, $Framework, [bool]$TemporaryHive = $false)
        if (-not $PsPath -or -not (Test-Path -LiteralPath $PsPath)) { return }
        if (-not $seen.Add($RegPath)) { return }
        [void]$paths.Add([pscustomobject]@{
                Path = $PsPath
                RegPath = $RegPath
                Sid = $Sid
                Framework = $Framework
                TemporaryHive = $TemporaryHive
            })
    }

    $sidAllowed = {
        param([string]$Sid)
        if ($Sid -eq '.DEFAULT') { return $true }
        if ($Sid -match '^S-1-5-21-') { return $true }
        if ($Sid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) { return $true }
        if ($Sid -match '^S-1-5-82-') { return $true }
        return $false
    }

    # Loaded HKU hives
    try {
        foreach ($sidKey in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
            $sid = Split-Path $sidKey.Name -Leaf
            if ($sid -match '_Classes$') { continue }
            if (-not (& $sidAllowed $sid)) { continue }
            foreach ($suffix in $suffixes) {
                $full = "Registry::HKEY_USERS\$sid\$suffix"
                & $addPath "HKEY_USERS\$sid\$suffix" $full $sid (& $fwOf $suffix) $false
            }
        }
    } catch { }

    # HKLM AutoGenKeys\<SID> (used when no profile is loaded) -- native and WOW6432Node
    foreach ($root in @(
            'HKLM:\SOFTWARE\Microsoft\ASP.NET',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET'
        )) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        try {
            foreach ($verKey in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $auto = Join-Path $verKey.PSPath 'AutoGenKeys'
                if (-not (Test-Path -LiteralPath $auto)) { continue }
                $fw = $verKey.PSChildName
                foreach ($sidKey in @(Get-ChildItem -LiteralPath $auto -ErrorAction SilentlyContinue)) {
                    $sid = $sidKey.PSChildName
                    $regPath = (($sidKey.Name -replace '^HKEY_LOCAL_MACHINE', 'HKEY_LOCAL_MACHINE'))
                    & $addPath $regPath $sidKey.PSPath $sid $fw $false
                }
            }
        } catch { }
    }

    # PS 5.1 / 7: @($List[object]) throws ArgumentException ("Argument types do not match").
    # ToArray() yields a plain Object[] that both editions accept.
    return @($paths.ToArray())
}

function Get-NrUnloadedAutoGenCandidates {
    # App-pool / custom identities whose NTUSER.DAT is not currently loaded under HKU.
    $cands = @()
    $loaded = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($sidKey in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
            [void]$loaded.Add((Split-Path $sidKey.Name -Leaf))
        }
    } catch { }
    foreach ($pool in @(Get-NrAppPoolIdentityMap)) {
        if (-not $pool.Sid) { continue }
        if ($loaded.Contains($pool.Sid)) { continue }
        $ntuser = Get-NrProfileNtuserPath -Sid $pool.Sid
        if (-not $ntuser) { continue }
        $cands += [pscustomobject]@{
            Sid = $pool.Sid
            PoolName = $pool.PoolName
            NtuserPath = $ntuser
        }
    }
    return $cands
}

function Get-NrAutoGenMaterialFingerprint {
    # Fingerprint actual AutoGen value bytes/strings (short SHA-256). Never logs raw material.
    param([string]$PsPath)
    $materialParts = New-Object System.Collections.Generic.List[string]
    try {
        $props = Get-ItemProperty -LiteralPath $PsPath -ErrorAction SilentlyContinue
        if ($props) {
            foreach ($p in @($props.PSObject.Properties | Sort-Object Name)) {
                if ($p.Name -in 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') { continue }
                $val = $p.Value
                if ($val -is [byte[]]) { [void]$materialParts.Add((Get-NrSha256Fingerprint -Material $val -HexChars 64)) }
                elseif ($null -ne $val) { [void]$materialParts.Add((Get-NrSha256Fingerprint -Material ([string]$val) -HexChars 64)) }
            }
        }
    } catch { }
    if ($materialParts.Count -eq 0) { return '-' }
    return (Get-NrSha256Fingerprint -Material ($materialParts -join '|'))
}

function Clear-NrAutoGenKeyValues {
    # Delete AutoGen value names only (AutoGenKeyV4 / AutoGenKey / CreationTime / Format / ...).
    # Keep the subkey and its ACL so ASP.NET / WAS can persist regenerated keys after recycle.
    # Removing the whole key leaves keys only in memory until iisreset/reboot recreates the ACL'd key.
    param([string]$PsPath)
    $removed = New-Object System.Collections.Generic.List[string]
    $props = Get-ItemProperty -LiteralPath $PsPath -ErrorAction Stop
    foreach ($p in @($props.PSObject.Properties)) {
        if ($p.Name -in 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') { continue }
        Remove-ItemProperty -LiteralPath $PsPath -Name $p.Name -Force -ErrorAction Stop
        [void]$removed.Add([string]$p.Name)
    }
    return @($removed.ToArray())
}

function Get-NrAutoGenFindingFromItem {
    param($Item)
    # Fingerprint AutoGen value material when present; empty keys use a labeled path id (not raw secrets).
    $fp = Get-NrAutoGenMaterialFingerprint -PsPath $Item.Path
    if ($fp -eq '-') { $fp = ('pathid:{0}' -f (Get-NrSha256Fingerprint -Material $Item.RegPath)) }
    return [pscustomobject]@{
        Type = 'AutoGenKeys'
        Path = $Item.RegPath
        RegistryPath = $Item.Path
        Validation = 'AutoGen'
        Decryption = 'AutoGen'
        Fingerprint = $fp
        Action = 'audited'
        Framework = $Item.Framework
        Sid = $Item.Sid
    }
}

function Get-NrAutoGenKeyFindings {
    $findings = @()
    foreach ($item in @(Get-NrAutoGenKeyPaths)) {
        $findings += (Get-NrAutoGenFindingFromItem -Item $item)
    }
    $suffixes = @(
        'Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'Software\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
    )
    foreach ($cand in @(Get-NrUnloadedAutoGenCandidates)) {
        $captured = Invoke-NrWithLoadedUserHive -Sid $cand.Sid -NtuserPath $cand.NtuserPath -Script {
            param($HiveKey)
            $local = @()
            foreach ($suffix in $suffixes) {
                $full = "Registry::HKEY_USERS\$HiveKey\$suffix"
                if (-not (Test-Path -LiteralPath $full)) { continue }
                $item = [pscustomobject]@{
                    Path = $full
                    RegPath = "HKEY_USERS\$($cand.Sid)\$suffix (via NTUSER.DAT)"
                    Sid = $cand.Sid
                    Framework = $(if ($suffix -match '4\.0') { '4.0.30319.0' } else { '2.0.50727.0' })
                }
                $local += (Get-NrAutoGenFindingFromItem -Item $item)
            }
            return $local
        }
        foreach ($f in @($captured)) { if ($f) { $findings += $f } }
    }
    return $findings
}

function Get-NrMachineKeyFindingsFromFile {
    param([string]$FilePath)
    $findings = @()
    if (-not (Test-Path -LiteralPath $FilePath)) { return $findings }
    $mkExternal = {
        param([string]$Attrs, [string]$PathHint)
        $reasons = @()
        if ($Attrs -match '(?i)\bconfigSource\s*=') { $reasons += 'configSource' }
        if ($Attrs -match '(?i)\bfile\s*=') { $reasons += 'file=' }
        if ($Attrs -match '(?i)\bconfigProtectionProvider\s*=') { $reasons += 'configProtectionProvider' }
        if (-not $reasons.Count) { return $null }
        return [pscustomobject]@{
            Type = 'ExternalizedMachineKey'
            Path = $PathHint
            Validation = '-'
            Decryption = '-'
            Fingerprint = (Get-NrSha256Fingerprint -Material ($PathHint + '|' + ($reasons -join ',')))
            Action = 'skipped-externalized'
            HasStaticKeys = $false
            ValidationKeyHex = $null
            DecryptionKeyHex = $null
            ExternalReason = ($reasons -join ', ')
        }
    }
    try {
        $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction Stop
        if ($raw -notmatch '(?i)<\s*machineKey\b') { return $findings }
        [xml]$xml = $raw
    } catch {
        # Fall back to regex for malformed / non-XML fragments
        $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction SilentlyContinue
        if (-not $raw) { return $findings }
        foreach ($m in [regex]::Matches($raw, '(?is)<\s*machineKey\b([^>]*)/?>')) {
            $attrs = $m.Groups[1].Value
            $ext = & $mkExternal $attrs $FilePath
            if ($ext) { $findings += $ext; continue }
            $vk = $null; $dk = $null; $val = $null; $dec = $null
            if ($attrs -match '(?i)validationKey\s*=\s*"([^"]*)"') { $vk = $Matches[1] }
            if ($attrs -match '(?i)decryptionKey\s*=\s*"([^"]*)"') { $dk = $Matches[1] }
            if ($attrs -match '(?i)\bvalidation\s*=\s*"([^"]*)"') { $val = $Matches[1] }
            if ($attrs -match '(?i)\bdecryption\s*=\s*"([^"]*)"') { $dec = $Matches[1] }
            $staticVk = Get-NrStaticKeyHex $vk
            $staticDk = Get-NrStaticKeyHex $dk
            $kind = if ($staticVk -or $staticDk) { 'StaticMachineKey' } else { 'AutoGenerateMachineKey' }
            $fpMaterial = @($staticVk, $staticDk, $FilePath) -join '|'
            $findings += [pscustomobject]@{
                Type = $kind
                Path = $FilePath
                Validation = $(if ($val) { $val } else { '-' })
                Decryption = $(if ($dec) { $dec } else { '-' })
                Fingerprint = (Get-NrSha256Fingerprint -Material $fpMaterial)
                Action = 'audited'
                HasStaticKeys = [bool]($staticVk -or $staticDk)
                ValidationKeyHex = $staticVk
                DecryptionKeyHex = $staticDk
            }
        }
        return $findings
    }

    $nodes = @($xml.SelectNodes('//machineKey'))
    foreach ($node in $nodes) {
        $attrBag = ''
        try { $attrBag = $node.OuterXml } catch { $attrBag = [string]$node.GetAttribute('configSource') + [string]$node.GetAttribute('file') + [string]$node.GetAttribute('configProtectionProvider') }
        $ext = & $mkExternal $attrBag $FilePath
        if ($ext) {
            # Also detect encrypted section via parent
            $findings += $ext
            continue
        }
        # Section encryption often lives on the parent <system.web> / location
        try {
            $parent = $node.ParentNode
            if ($parent -and $parent.HasAttribute('configProtectionProvider')) {
                $findings += [pscustomobject]@{
                    Type = 'ExternalizedMachineKey'
                    Path = $FilePath
                    Validation = '-'; Decryption = '-'
                    Fingerprint = (Get-NrSha256Fingerprint -Material ($FilePath + '|parent-configProtectionProvider'))
                    Action = 'skipped-externalized'
                    HasStaticKeys = $false
                    ValidationKeyHex = $null; DecryptionKeyHex = $null
                    ExternalReason = 'parent configProtectionProvider'
                }
                continue
            }
        } catch { }
        $vk = [string]$node.GetAttribute('validationKey')
        $dk = [string]$node.GetAttribute('decryptionKey')
        $val = [string]$node.GetAttribute('validation')
        $dec = [string]$node.GetAttribute('decryption')
        $staticVk = Get-NrStaticKeyHex $vk
        $staticDk = Get-NrStaticKeyHex $dk
        $kind = if ($staticVk -or $staticDk) { 'StaticMachineKey' } else { 'AutoGenerateMachineKey' }
        $fpMaterial = @($staticVk, $staticDk, $FilePath) -join '|'
        $findings += [pscustomobject]@{
            Type = $kind
            Path = $FilePath
            Validation = $(if ($val) { $val } else { '-' })
            Decryption = $(if ($dec) { $dec } else { '-' })
            Fingerprint = (Get-NrSha256Fingerprint -Material $fpMaterial)
            Action = 'audited'
            HasStaticKeys = [bool]($staticVk -or $staticDk)
            ValidationKeyHex = $staticVk
            DecryptionKeyHex = $staticDk
        }
    }
    return $findings
}

function Get-NrAspKeyInventory {
    $all = @()
    $all += @(Get-NrAutoGenKeyFindings)
    foreach ($file in @(Get-NrDotNetConfigPaths) + @(Get-NrIisSiteWebConfigPaths)) {
        $all += @(Get-NrMachineKeyFindingsFromFile -FilePath $file)
    }
    return $all
}

function Test-NrAspKeyRotationAllowed {
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint
    )
    $reasons = @(Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint)
    return [pscustomobject]@{
        Allowed = ($reasons.Count -eq 0)
        Reasons = $reasons
    }
}

function Get-NrStaleW3wpBeforeSystemWeb {
    # Any w3wp.exe started before System.Web.dll LastWriteTime still has vulnerable code loaded.
    $stale = @()
    $dllTimes = @()
    foreach ($leaf in @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64')) {
        $root = Join-Path $env:windir $leaf
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'v*' } |
            ForEach-Object {
                $dll = Join-Path $_.FullName 'System.Web.dll'
                if (Test-Path -LiteralPath $dll) {
                    try { $dllTimes += (Get-Item -LiteralPath $dll).LastWriteTime } catch { }
                }
            }
    }
    if (-not $dllTimes.Count) { return @() }
    $newestDll = ($dllTimes | Measure-Object -Maximum).Maximum
    try {
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name = 'w3wp.exe'" -ErrorAction SilentlyContinue)) {
            $start = $null
            try { $start = [Management.ManagementDateTimeConverter]::ToDateTime($p.CreationDate) } catch { }
            if ($start -and $start -lt $newestDll) {
                $stale += [pscustomobject]@{ ProcessId = $p.ProcessId; StartTime = $start; DllWrite = $newestDll }
            }
        }
    } catch { }
    return $stale
}

function Test-NrPatchesReadyForAspKeyRotation {
    param(
        [string]$OobStatus,
        [object]$DotnetCode,
        [bool]$AspKeysOnlyMode
    )
    # Refuse when either patch is PendingRestart -- rotating while vulnerable code is still
    # loaded in memory leaves the server exploitable. Reboot first, then -RotateAspKeysOnly.
    # AspKeysOnlyMode no longer skips KB/UBR confirm: -RotateAspKeysOnly must refuse Missing
    # the same way combined mode does (parameter kept for existing call sites).
    if ($OobStatus -eq 'PendingRestart') {
        return [pscustomobject]@{
            Ready = $false
            Reason = 'OOB patch is PendingRestart -- reboot first so System.Web / http.sys code is replaced, then run -RotateAspKeysOnly. Rotating keys while vulnerable code is still loaded leaves the server exploitable.'
        }
    }
    $stale = @(Get-NrStaleW3wpBeforeSystemWeb)
    if ($stale.Count -gt 0) {
        $ids = ($stale | ForEach-Object { $_.ProcessId }) -join ', '
        return [pscustomobject]@{
            Ready = $false
            Reason = ("stale w3wp.exe still running (PID {0}) started before System.Web.dll LastWriteTime -- recycle/reboot first so patched ASP.NET is loaded, then run -RotateAspKeysOnly. Rotating keys while vulnerable code is still loaded leaves the server exploitable." -f $ids)
        }
    }
    $null = $AspKeysOnlyMode  # retained for callers; KB confirm is always applied
    $oobOk = ($OobStatus -eq 'Active')
    $dotnetOk = ([string]$DotnetCode -eq '0')
    if ($oobOk -and $dotnetOk) {
        return [pscustomobject]@{ Ready = $true; Reason = 'both NemesIIS patches confirmed installed and active' }
    }
    $parts = @()
    if (-not $oobOk) { $parts += "OOB status=$OobStatus" }
    if (-not $dotnetOk) { $parts += "dotnetCode=$DotnetCode" }
    return [pscustomobject]@{ Ready = $false; Reason = ('patches not confirmed ({0})' -f ($parts -join '; ')) }
}

function Resolve-NrAspKeysOnlyDotnetCode {
    # Map System.Web inventory + KB/WU to DotNetUpdate-style codes for AspKeysOnly.
    # When the v4 floor is unpinned (.NET 4.6.x), file versions are not authoritative --
    # require KB/WU confirmation (or OOB Active, which carries the Framework fix on Server 2016).
    param(
        $Sw,
        [string]$OobStatus,
        [bool]$RebootPending,
        $Record
    )
    if ($Sw.NeedsReview) {
        if ($RebootPending -or $OobStatus -eq 'PendingRestart') { return 3 }
        return 2
    }
    if ($Sw.V4FloorUnpinned) {
        $dotnetConfirmed = ($OobStatus -eq 'Active')
        if (-not $dotnetConfirmed -and $Record) {
            foreach ($kb in @('5134786', '5143581', '5137286', '5137287', '5137284', '5137282', '5143580', '5143582', '5143583', '5143584', '5143578', '5143579')) {
                if ($Record.Kbs.Contains($kb)) { $dotnetConfirmed = $true; break }
            }
            if ($Record.LatestCuMonth -and $Record.LatestCuMonth -ge '2026-12') { $dotnetConfirmed = $true }
        }
        if (-not $dotnetConfirmed) { return 2 }
        if ($RebootPending -or $OobStatus -eq 'PendingRestart') { return 3 }
        return 0
    }
    return 0
}

function Get-NrAspKeysOnlyPatchStatus {
    # Read-only OOB (KB/UBR) + .NET/System.Web posture for AspKeysOnly. Never installs or reboots.
    param($Os)
    $record = Get-NrUpdateRecord
    $oobRow = $OobFixTable | Where-Object { $_.Builds -contains $Os.Build -and ($null -eq $_.Server -or $_.Server -eq $Os.IsServer) } | Select-Object -First 1
    $oobStatus = 'NoFix'
    if ($oobRow) {
        $oobStatus = Test-NrOobInstalled -Row $oobRow -Os $Os -Record $record
    }
    $rebootPending = [bool](Test-NrRestartPending)
    $sw = Test-NrSystemWebDllFloors -Os $Os
    $dotnetCode = Resolve-NrAspKeysOnlyDotnetCode -Sw $sw -OobStatus $oobStatus -RebootPending $rebootPending -Record $record
    $swSummary = if ($sw.NeedsReview) {
        if ($dotnetCode -eq 3) { ('PendingRestart ({0} copy(ies) below floor until reboot)' -f @($sw.BelowFloor).Count) }
        else { ('below floor ({0} copy(ies))' -f @($sw.BelowFloor).Count) }
    }
    elseif ($sw.V4FloorUnpinned) {
        if ($dotnetCode -eq 2) { 'floor unpinned; .NET KB/WU not confirmed' }
        elseif ($dotnetCode -eq 3) { 'floor unpinned; .NET KB staged (PendingRestart)' }
        else { ('{0} copy(ies) found (floor unpinned; KB/UBR confirmed)' -f $sw.Found) }
    }
    elseif ($sw.Checked -gt 0) { ('OK ({0} copy(ies) checked)' -f $sw.Checked) }
    elseif ($sw.Found -gt 0) { ('{0} copy(ies) found' -f $sw.Found) }
    else { 'no System.Web.dll copies found' }
    return [pscustomobject]@{
        OobStatus            = $oobStatus
        DotnetCode           = [int]$dotnetCode
        RebootPending        = $rebootPending
        SystemWebNeedsReview = [bool]$sw.NeedsReview
        SystemWebSummary     = $swSummary
    }
}

function Resolve-NrAspKeysOnlyRotationGate {
    # Keys-only rotate gate: real OOB/.NET status + Test-NrRestartPending + stale-w3wp (via patch gate).
    # Never installs patches or reboots. Exit 2 = missing/no fix; 3 = pending restart / reboot pending.
    param(
        [string]$OobStatus,
        [object]$DotnetCode,
        [bool]$RebootPending,
        [string]$CompromiseSummary = 'not run'
    )
    $dn = 0
    try { $dn = [int]$DotnetCode } catch { $dn = 1 }
    $restartNeeded = $RebootPending -or ($OobStatus -eq 'PendingRestart') -or ($dn -eq 3)
    $restartToken = if ($restartNeeded) { 'NEEDED' } else { 'NO' }
    $patchGate = Test-NrPatchesReadyForAspKeyRotation -OobStatus $OobStatus -DotnetCode $dn -AspKeysOnlyMode:$false
    if (-not $patchGate.Ready) {
        $exitCode = Get-NrRepairExitCode `
            -Failed $false `
            -AspKeysFailed $false `
            -StrongCompromise $false `
            -DotnetNeedsReview $false `
            -OobStatus $OobStatus `
            -DotnetCode $dn `
            -RestartNeeded $restartNeeded `
            -DoReboot $false
        $keysSummary = ('rotation deferred ({0})' -f $patchGate.Reason)
        return [pscustomobject]@{
            Ready          = $false
            Reason         = $patchGate.Reason
            ExitCode       = [int]$exitCode
            RestartNeeded  = $restartNeeded
            RestartToken   = $restartToken
            KeysSummary    = $keysSummary
            ResultLine     = ('RESULT: AspKeysOnly exit={0} oob={1} dotnet={2} restart={3} keys={4} compromise={5}' -f `
                $exitCode, $OobStatus, $dn, $restartToken, $keysSummary, $CompromiseSummary)
        }
    }
    if ($RebootPending) {
        $reason = 'reboot pending (CBS RebootPending or WU RebootRequired) -- reboot first so staged updates are active, then run -RotateAspKeysOnly. Rotating keys while a reboot is pending leaves the server exploitable.'
        $keysSummary = ('rotation deferred ({0})' -f $reason)
        return [pscustomobject]@{
            Ready          = $false
            Reason         = $reason
            ExitCode       = 3
            RestartNeeded  = $true
            RestartToken   = 'NEEDED'
            KeysSummary    = $keysSummary
            ResultLine     = ('RESULT: AspKeysOnly exit=3 oob={0} dotnet={1} restart=NEEDED keys={2} compromise={3}' -f `
                $OobStatus, $dn, $keysSummary, $CompromiseSummary)
        }
    }
    return [pscustomobject]@{
        Ready          = $true
        Reason         = $patchGate.Reason
        ExitCode       = 0
        RestartNeeded  = $false
        RestartToken   = 'NO'
        KeysSummary    = 'ready'
        ResultLine     = ('RESULT: AspKeysOnly exit=0 oob={0} dotnet={1} restart=NO keys=ready compromise={2}' -f `
            $OobStatus, $dn, $CompromiseSummary)
    }
}

function Save-NrRegistryKeyBackup {
    param([string]$RegPath, [string]$BackupFolder, [string]$FileName)
    $out = Join-Path $BackupFolder $FileName
    $null = & reg.exe export $RegPath $out /y 2>&1
    return (Test-Path -LiteralPath $out)
}

function Invoke-NrRotateOneAutoGenItem {
    param($Item, [string]$BackupFolder)
    $safeSid = if ($Item.Sid) { ($Item.Sid -replace '[^A-Za-z0-9\-]', '_') } else { 'unknown' }
    $safeName = ('AutoGenKeys-{0}-{1}.reg' -f $safeSid, ($Item.Framework -replace '\.', '_'))
    $exportPath = $Item.RegPath -replace ' \(via NTUSER\.DAT\)$', ''
    if ($exportPath -notmatch '^HKEY_') { $exportPath = $Item.RegPath }
    # Prefer the live PS path's registry location for reg export
    $regExport = $Item.RegPath
    if ($Item.Path -match 'Registry::(HKEY_USERS\\.+)$') { $regExport = $Matches[1] }
    elseif ($Item.Path -match 'Registry::(HKEY_LOCAL_MACHINE\\.+)$') { $regExport = $Matches[1] }
    elseif ($Item.Path -match '^HKLM:(.+)$') { $regExport = 'HKEY_LOCAL_MACHINE' + $Matches[1] }
    $backed = Save-NrRegistryKeyBackup -RegPath $regExport -BackupFolder $BackupFolder -FileName $safeName
    if (-not $backed) {
        Write-NrLog ("ASP.NET key skip: could not backup {0}" -f $Item.RegPath) 'WARN'
        return [pscustomobject]@{
            Type = 'AutoGenKeys'; Path = $Item.RegPath; Action = 'skip-backup-failed'
            Validation = 'AutoGen'; Decryption = 'AutoGen'; Fingerprint = '-'
        }
    }
    try {
        $fpBefore = Get-NrAutoGenMaterialFingerprint -PsPath $Item.Path
        $aclBefore = $null
        try { $aclBefore = (Get-Acl -LiteralPath $Item.Path).Sddl } catch { }
        $removed = @(Clear-NrAutoGenKeyValues -PsPath $Item.Path)
        if (-not (Test-Path -LiteralPath $Item.Path)) {
            throw 'AutoGenKeys subkey missing after value clear -- ASP.NET needs the ACL-protected key to persist new AutoGen values'
        }
        $aclAfter = $null
        try { $aclAfter = (Get-Acl -LiteralPath $Item.Path).Sddl } catch { }
        if ($aclBefore -and $aclAfter -and ($aclBefore -ne $aclAfter)) {
            Write-NrLog ("ASP.NET AutoGenKeys ACL changed after value clear at {0}" -f $Item.RegPath) 'WARN'
        }
        $finding = [pscustomobject]@{
            Type = 'AutoGenKeys'; Path = $Item.RegPath; Action = 'rotated'
            Validation = 'AutoGen'; Decryption = 'AutoGen'
            Fingerprint = $fpBefore
            RemovedValues = ($removed -join ',')
        }
        Write-NrLog (Format-NrAspKeyFinding $finding)
        if ($removed.Count -gt 0) {
            Write-NrLog ("ASP.NET AutoGenKeys values cleared (subkey kept): {0}" -f ($removed -join ', '))
            Write-NrLog ("ASP.NET AutoGenKeys at {0}: keys regenerate on the next ASP.NET request for that pool (fp before={1})." -f $Item.RegPath, $fpBefore)
        }
        Write-NrPhase -Phase 'keys' -Detail ("rotated AutoGenKeys {0} fp={1}" -f $Item.RegPath, $fpBefore)
        return $finding
    }
    catch {
        Write-NrLog ("ASP.NET key error clearing AutoGen values at {0}: {1}" -f $Item.RegPath, $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{
            Type = 'AutoGenKeys'; Path = $Item.RegPath; Action = 'error'
            Validation = 'AutoGen'; Decryption = 'AutoGen'; Fingerprint = '-'
        }
    }
}

function Invoke-NrAutoGenKeyRotation {
    param([string]$BackupFolder)
    $results = @()
    foreach ($item in @(Get-NrAutoGenKeyPaths)) {
        $results += (Invoke-NrRotateOneAutoGenItem -Item $item -BackupFolder $BackupFolder)
    }
    $suffixes = @(
        'Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'Software\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
    )
    foreach ($cand in @(Get-NrUnloadedAutoGenCandidates)) {
        $captured = Invoke-NrWithLoadedUserHive -Sid $cand.Sid -NtuserPath $cand.NtuserPath -Script {
            param($HiveKey)
            $local = @()
            foreach ($suffix in $suffixes) {
                $full = "Registry::HKEY_USERS\$HiveKey\$suffix"
                if (-not (Test-Path -LiteralPath $full)) { continue }
                $item = [pscustomobject]@{
                    Path = $full
                    RegPath = "HKEY_USERS\$HiveKey\$suffix"
                    Sid = $cand.Sid
                    Framework = $(if ($suffix -match '4\.0') { '4.0.30319.0' } else { '2.0.50727.0' })
                }
                $local += (Invoke-NrRotateOneAutoGenItem -Item $item -BackupFolder $BackupFolder)
            }
            return $local
        }
        foreach ($r in @($captured)) { if ($r) { $results += $r } }
    }
    return $results
}

function Update-NrMachineKeyXmlFile {
    param(
        [string]$FilePath,
        [string]$BackupFolder,
        [switch]$ConvertToAutoGen
    )
    $results = @()
    $findings = @(Get-NrMachineKeyFindingsFromFile -FilePath $FilePath)
    foreach ($f in @($findings | Where-Object { $_.Type -eq 'ExternalizedMachineKey' -or $_.Action -eq 'skipped-externalized' })) {
        $skip = $f | Select-Object *
        if (-not $skip.Action) { $skip.Action = 'skipped-externalized' }
        $results += $skip
        Write-NrLog (Format-NrAspKeyFinding $skip)
        Write-NrLog ("ASP.NET key skip: externalized/encrypted machineKey ({0}) in {1} -- will not modify." -f $(if ($f.ExternalReason) { $f.ExternalReason } else { 'external' }), $FilePath) 'WARN'
    }
    $static = @($findings | Where-Object { $_.HasStaticKeys })
    if ($static.Count -eq 0) {
        foreach ($f in @($findings | Where-Object { $_.Type -ne 'ExternalizedMachineKey' })) {
            $skip = $f | Select-Object *; $skip.Action = 'skipped-autogenerate'
            $results += $skip
            Write-NrLog (Format-NrAspKeyFinding $skip)
        }
        return $results
    }
    if ($ConvertToAutoGen) {
        return @(Convert-NrMachineKeyFileToAutoGen -FilePath $FilePath -BackupFolder $BackupFolder -Findings $static)
    }

    $leaf = [IO.Path]::GetFileName($FilePath)
    $stamp = Get-NrSha256Fingerprint -Material $FilePath -HexChars 8
    $backupPath = Join-Path $BackupFolder ("{0}.{1}.bak" -f $leaf, $stamp)
    try {
        Copy-Item -LiteralPath $FilePath -Destination $backupPath -Force
    }
    catch {
        Write-NrLog ("ASP.NET key skip: backup failed for {0}: {1}" -f $FilePath, $_.Exception.Message) 'WARN'
        foreach ($f in $static) {
            $skip = $f | Select-Object *; $skip.Action = 'skip-backup-failed'
            $results += $skip
        }
        return $results
    }

    $original = $null
    try {
        $original = [IO.File]::ReadAllText($FilePath)
        $updated = $original
        $changed = $false
        foreach ($f in $static) {
            $valAttr = if ($f.Validation -and $f.Validation -ne '-') { $f.Validation } else { '' }
            $decAttr = if ($f.Decryption -and $f.Decryption -ne '-') { $f.Decryption } else { '' }
            $lengths = Get-NrMachineKeyByteLengths -Validation $valAttr -Decryption $decAttr
            if (-not $valAttr) { $valAttr = $lengths.Validation }
            if (-not $decAttr) { $decAttr = $lengths.Decryption }
            $newVk = Get-NrRandomHex -ByteLength $lengths.ValidationBytes
            $newDk = Get-NrRandomHex -ByteLength $lengths.DecryptionBytes

            if ($f.ValidationKeyHex) {
                $escaped = [regex]::Escape($f.ValidationKeyHex)
                $next = [regex]::Replace($updated, "(?i)(validationKey\s*=\s*`")$escaped(`")", "`${1}$newVk`${2}", 1)
                if ($next -eq $updated) { throw "validationKey replace failed in $FilePath" }
                $updated = $next
            }
            if ($f.DecryptionKeyHex) {
                $escaped = [regex]::Escape($f.DecryptionKeyHex)
                $next = [regex]::Replace($updated, "(?i)(decryptionKey\s*=\s*`")$escaped(`")", "`${1}$newDk`${2}", 1)
                if ($next -eq $updated) { throw "decryptionKey replace failed in $FilePath" }
                $updated = $next
            }
            # Ensure algorithm attributes exist when missing (insert onto the machineKey tag that holds the new key)
            if ($f.Validation -eq '-' -or [string]::IsNullOrWhiteSpace($f.Validation)) {
                if ($updated -notmatch '(?i)<\s*machineKey\b[^>]*\bvalidation\s*=') {
                    $updated = [regex]::Replace($updated, '(?i)(<\s*machineKey\b)', "`$1 validation=`"$valAttr`"", 1)
                }
            }
            if ($f.Decryption -eq '-' -or [string]::IsNullOrWhiteSpace($f.Decryption)) {
                if ($updated -notmatch '(?i)<\s*machineKey\b[^>]*\bdecryption\s*=') {
                    $updated = [regex]::Replace($updated, '(?i)(<\s*machineKey\b)', "`$1 decryption=`"$decAttr`"", 1)
                }
            }

            $changed = $true
            $fp = Get-NrSha256Fingerprint -Material (@($newVk, $newDk) -join '|')
            $finding = [pscustomobject]@{
                Type = 'StaticMachineKey'; Path = $FilePath; Action = 'rotated'
                Validation = $valAttr; Decryption = $decAttr; Fingerprint = $fp
                HasStaticKeys = $true
            }
            $results += $finding
            Write-NrLog (Format-NrAspKeyFinding $finding)
        }
        if ($changed) {
            # Validate XML before committing; roll back if the file no longer parses
            try { [xml]$null = $updated } catch { throw "updated XML failed to parse: $($_.Exception.Message)" }
            [IO.File]::WriteAllText($FilePath, $updated)
        }
    }
    catch {
        Write-NrLog ("ASP.NET key XML write failed for {0}: {1}. Rolling back." -f $FilePath, $_.Exception.Message) 'ERROR'
        if ($null -ne $original) {
            try { [IO.File]::WriteAllText($FilePath, $original) } catch {
                try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
            }
        }
        else {
            try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
        }
        $results += [pscustomobject]@{
            Type = 'StaticMachineKey'; Path = $FilePath; Action = 'error-rolled-back'
            Validation = '-'; Decryption = '-'; Fingerprint = '-'
        }
    }
    return $results
}

function Convert-NrMachineKeyFileToAutoGen {
    param([string]$FilePath, [string]$BackupFolder, $Findings)
    $results = @()
    $leaf = [IO.Path]::GetFileName($FilePath)
    $stamp = Get-NrSha256Fingerprint -Material $FilePath -HexChars 8
    $backupPath = Join-Path $BackupFolder ("{0}.{1}.autogen.bak" -f $leaf, $stamp)
    try { Copy-Item -LiteralPath $FilePath -Destination $backupPath -Force }
    catch {
        Write-NrLog ("ASP.NET key skip: backup failed for {0}: {1}" -f $FilePath, $_.Exception.Message) 'WARN'
        foreach ($f in $Findings) {
            $skip = $f | Select-Object *; $skip.Action = 'skip-backup-failed'
            $results += $skip
        }
        return $results
    }
    $original = [IO.File]::ReadAllText($FilePath)
    try {
        $updated = [regex]::Replace($original, '(?is)<\s*machineKey\b[^>]*/?>', {
                param($m)
                if ($m.Value -match '(?i)configSource=|\bfile\s*=|configProtectionProvider=') { return $m.Value }
                return '<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />'
            })
        [xml]$null = $updated
        [IO.File]::WriteAllText($FilePath, $updated)
        foreach ($f in $Findings) {
            $finding = [pscustomobject]@{
                Type = 'StaticMachineKey'; Path = $FilePath; Action = 'converted-to-autogen'
                Validation = 'HMACSHA256'; Decryption = 'AES'
                Fingerprint = (Get-NrSha256Fingerprint -Material ($FilePath + '|AutoGenerate,IsolateApps'))
                HasStaticKeys = $false
            }
            $results += $finding
            Write-NrLog (Format-NrAspKeyFinding $finding)
        }
    }
    catch {
        Write-NrLog ("ASP.NET ConvertToAutoGen failed for {0}: {1}. Rolling back." -f $FilePath, $_.Exception.Message) 'ERROR'
        try { [IO.File]::WriteAllText($FilePath, $original) } catch {
            try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
        }
        $results += [pscustomobject]@{
            Type = 'StaticMachineKey'; Path = $FilePath; Action = 'error-rolled-back'
            Validation = '-'; Decryption = '-'; Fingerprint = '-'
        }
    }
    return $results
}

function Invoke-NrStaticMachineKeyRotation {
    param([string]$BackupFolder, [switch]$ConvertToAutoGen)
    $results = @()
    $files = @($(Get-NrDotNetConfigPaths) + $(Get-NrIisSiteWebConfigPaths) | Select-Object -Unique)
    foreach ($file in $files) {
        $results += @(Update-NrMachineKeyXmlFile -FilePath $file -BackupFolder $BackupFolder -ConvertToAutoGen:$ConvertToAutoGen)
    }
    return $results
}

function Get-NrAspKeyRoleGuidance {
    param([string[]]$Reasons)
    $lines = @()
    foreach ($r in @($Reasons)) {
        if ($r -match 'SharePoint') {
            $lines += 'SharePoint: do not use this script to rotate farm keys. On each farm node run Set-SPMachineKey then Update-SPMachineKey -WebApplication <site>, then iisreset on all farm nodes. Compare short SHA-256 fingerprints across nodes.'
        }
        elseif ($r -match 'Exchange') {
            $lines += 'Exchange SE CU15: key rotation via this script only covers the ECP pool at best. Install CU1 (KB5086984) for full coverage, then coordinate machineKey/AutoGen rotation with Exchange guidance.'
        }
        elseif ($r -match 'Cluster|NLB|ARR|Shared Configuration|failover') {
            $lines += 'Multi-node farm (NLB / ARR / IIS Shared Configuration / cluster): do not rotate per node. Coordinate a shared key rotation across all nodes and compare short SHA-256 fingerprints before recycling.'
        }
        elseif ($r -match 'RDS|RD Web|RDMS|TSGateway') {
            $lines += 'RD Web Access: single-server RD Web rotation is safe with -IgnoreRds (signs active users out only). Multi-node RDS farms must coordinate shared keys like any other farm -- do not rotate one node alone.'
        }
        else {
            $lines += ("Next step required before automatic rotation: {0}" -f $r)
        }
    }
    if (-not $lines.Count) {
        $lines += 'Standalone single-server IIS: rotation is supported. Single-server RD Web Access is safe with -IgnoreRds (signs users out).'
    }
    return $lines
}

function Test-NrIisFarmTopology {
    # Detect multi-node farms: NLB, ARR, IIS Shared Configuration.
    $hits = @()
    try {
        if (Get-Service -Name 'WLBS' -ErrorAction SilentlyContinue) { $hits += 'NLB (WLBS) service detected' }
    } catch { }
    try {
        $arr = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\IIS Extensions\Application Request Routing' -ErrorAction SilentlyContinue
        if ($arr) { $hits += 'IIS Application Request Routing (ARR) detected' }
    } catch { }
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) {
        try {
            $raw = Get-Content -LiteralPath $appHost -Raw -ErrorAction Stop
            if ($raw -match '(?i)sharedConfig|enableSharedConfig\s*=\s*"true"') {
                $hits += 'IIS Shared Configuration enabled'
            }
        } catch { }
    }
    try {
        $sc = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp\ConfigurationRedirect' -ErrorAction SilentlyContinue
        if ($sc) { $hits += 'IIS configuration redirect / shared config registry present' }
    } catch { }
    return $hits
}

function Invoke-NrIisAppPoolRecycle {
    $recycled = 0
    $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
    if (-not (Test-Path -LiteralPath $appcmd)) {
        Write-NrLog 'ASP.NET keys: appcmd.exe not found; skip app-pool recycle.' 'WARN'
        return 0
    }
    try {
        $list = & $appcmd list apppool /text:name 2>$null
        foreach ($name in @($list | Where-Object { $_ -and $_.Trim() })) {
            $n = $name.Trim()
            & $appcmd recycle apppool /apppool.name:"$n" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $recycled++
                Write-NrLog ("ASP.NET keys: recycled app pool '{0}'" -f $n)
            }
            else {
                Write-NrLog ("ASP.NET keys: recycle failed for app pool '{0}' (exit {1})" -f $n, $LASTEXITCODE) 'WARN'
            }
        }
    }
    catch {
        Write-NrLog ("ASP.NET keys: app-pool recycle error: {0}" -f $_.Exception.Message) 'WARN'
    }
    return $recycled
}

function Invoke-NrAspKeyAudit {
    $inventory = @(Get-NrAspKeyInventory)
    foreach ($item in $inventory) {
        # Strip any hex key fields before logging
        $safe = [pscustomobject]@{
            Type = $item.Type; Path = $item.Path; Action = $(if ($item.Action) { $item.Action } else { 'audited' })
            Validation = $item.Validation; Decryption = $item.Decryption; Fingerprint = $item.Fingerprint
        }
        Write-NrLog (Format-NrAspKeyFinding $safe)
    }
    if ($inventory.Count -eq 0) {
        Write-NrLog 'ASP.NET keys: no AutoGenKeys registry entries or machineKey elements found.'
    }
    return [pscustomobject]@{
        Count = $inventory.Count
        Findings = $inventory
        Summary = ("audited {0}" -f $inventory.Count)
    }
}

function Invoke-NrAspKeyRotation {
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint,
        [switch]$RecycleAppPools,
        [switch]$ConvertToAutoGen
    )
    if ($script:NrStrongCompromise) {
        Write-NrLog 'ASP.NET key rotation BLOCKED: strong compromise indicators were found. Patching does not invalidate stolen keys; key rotation does not remove webshells or persistence. ISOLATE AND REBUILD.' 'ERROR'
        return [pscustomobject]@{
            Rotated = 0; Skipped = $true; Reasons = @('strong compromise indicators')
            Summary = 'blocked (ISOLATE AND REBUILD -- strong IOCs)'
            Results = @(); BackupFolder = $null; RecycledPools = 0
        }
    }
    $reasons = @(Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint)
    $farmHits = @(Test-NrIisFarmTopology)
    if ($farmHits.Count -and -not $IgnoreCluster) {
        foreach ($h in $farmHits) { $reasons += $h }
    }
    $reasons = @($reasons | Select-Object -Unique)
    if ($reasons.Count -gt 0) {
        foreach ($r in $reasons) {
            Write-NrLog ("ASP.NET key rotation skipped: {0}" -f $r) 'WARN'
        }
        foreach ($g in @(Get-NrAspKeyRoleGuidance -Reasons $reasons)) {
            Write-NrLog ("ASP.NET key next steps: {0}" -f $g) 'WARN'
        }
        return [pscustomobject]@{
            Rotated = 0; Skipped = $true; Reasons = $reasons
            Summary = ('skipped ({0})' -f ($reasons -join '; '))
            Results = @()
            BackupFolder = $null
            RecycledPools = 0
            Guidance = @(Get-NrAspKeyRoleGuidance -Reasons $reasons)
        }
    }

    if ($ConvertToAutoGen) {
        Write-NrLog 'WARNING: -ConvertExplicitKeysToAutoGen replaces explicit machineKey secrets with AutoGenerate,IsolateApps (takes secrets off disk against iis2bleed). Users will be signed out; forms-auth tickets / ViewState / encrypted data using the old keys become unreadable.' 'WARN'
    }

    Write-NrPhase -Phase 'keys' -Detail 'rotation start (fingerprints only; raw keys never logged)'
    $backup = New-NrAspKeyBackupFolder
    Write-NrLog ("ASP.NET key backups: {0}" -f $backup)
    $results = @()
    $results += @(Invoke-NrAutoGenKeyRotation -BackupFolder $backup)
    $results += @(Invoke-NrStaticMachineKeyRotation -BackupFolder $backup -ConvertToAutoGen:$ConvertToAutoGen)
    $rotated = @($results | Where-Object { $_.Action -in @('rotated', 'converted-to-autogen') }).Count
    # Always recycle app pools after rotation in both AspKeysOnly and combined modes so old keys
    # do not stay live in w3wp.exe.
    $recycled = 0
    if ($rotated -gt 0) {
        $recycled = Invoke-NrIisAppPoolRecycle
    }
    elseif ($RecycleAppPools) {
        $recycled = Invoke-NrIisAppPoolRecycle
    }
    return [pscustomobject]@{
        Rotated = $rotated
        Skipped = $false
        Reasons = @()
        Summary = ("rotated {0}; backup {1}" -f $rotated, $backup)
        Results = $results
        BackupFolder = $backup
        RecycledPools = $recycled
        Guidance = @()
    }
}

function Test-NrEnterSingleInstance {
    # Mutex so ScreenConnect timeouts/re-runs do not spawn concurrent installs.
    try {
        $created = $false
        $m = New-Object System.Threading.Mutex($true, $script:NrSingleInstanceName, [ref]$created)
        if (-not $created) {
            try { $m.Dispose() } catch { }
            return [pscustomobject]@{ Acquired = $false; Status = 'ALREADY_RUNNING' }
        }
        $script:NrMutex = $m
        return [pscustomobject]@{ Acquired = $true; Status = 'OK' }
    }
    catch {
        Write-NrLog ("Single-instance mutex warning: {0}" -f $_.Exception.Message) 'WARN'
        return [pscustomobject]@{ Acquired = $true; Status = 'MUTEX_ERROR_CONTINUE' }
    }
}

function Release-NrSingleInstance {
    if ($script:NrMutex) {
        try { $script:NrMutex.ReleaseMutex() } catch { }
        try { $script:NrMutex.Dispose() } catch { }
        $script:NrMutex = $null
    }
}

function Test-NrFreeDiskSpaceForCu {
    # ~6 GB Server 2016/2019, 5 GB 2022, 10 GB 2025 before downloading/installing CUs.
    param($Os)
    $needGb = 6.0
    if ($Os.Build -ge 26100 -and $Os.IsServer) { $needGb = 10.0 }
    elseif ($Os.Build -eq 20348) { $needGb = 5.0 }
    elseif ($Os.Build -in 17763, 14393) { $needGb = 6.0 }
    else { $needGb = 6.0 }
    $needBytes = [int64]($needGb * 1GB)
    try {
        $drive = (Get-Item -LiteralPath $env:SystemDrive).PSDrive
        if (-not $drive) {
            $letter = $env:SystemDrive.TrimEnd('\', ':')
            $drive = Get-PSDrive -Name $letter -ErrorAction Stop
        }
        $free = [int64]$drive.Free
        if ($free -lt $needBytes) {
            $freeGb = [math]::Round($free / 1GB, 2)
            return [pscustomobject]@{
                Ok = $false
                NeedGb = $needGb
                FreeGb = $freeGb
                Message = ("Insufficient free space on {0}: {1} GB free, need ~{2} GB for cumulative updates." -f $env:SystemDrive, $freeGb, $needGb)
            }
        }
        return [pscustomobject]@{ Ok = $true; NeedGb = $needGb; FreeGb = [math]::Round($free / 1GB, 2); Message = 'ok' }
    }
    catch {
        Write-NrLog ("Disk-space preflight warning: {0}" -f $_.Exception.Message) 'WARN'
        return [pscustomobject]@{ Ok = $true; NeedGb = $needGb; FreeGb = -1; Message = 'could not measure; continuing' }
    }
}

function Test-NrServer2016Ssu {
    # Server 2016 servicing stack KB5134638 before KB5143581 / Dec 2026 LCU when missing.
    param($Os, $Record)
    if ([int]$Os.Build -ne 14393) {
        return [pscustomobject]@{ Needed = $false; Installed = $true; Kb = $Server2016SsuKb; Source = 'n/a' }
    }
    $kb = $Server2016SsuKb
    $installed = $false
    $source = 'missing'
    if ($Record -and $Record.Kbs -and $Record.Kbs.Contains($kb)) {
        $installed = $true
        $source = 'Get-HotFix/WU-history'
    }
    if (-not $installed) {
        # CBS package registry: SSUs often omit Get-HotFix but leave Package_for_KB* entries.
        # Also accept Package_for_ServicingStack* with version >= KB5134638's stack revision when
        # a newer SSU superseded the KB id out of Get-HotFix.
        $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
        if (Test-Path -LiteralPath $cbs) {
            try {
                $pkgs = @(Get-ChildItem -LiteralPath $cbs -ErrorAction SilentlyContinue |
                    Where-Object { $_.PSChildName -match ("KB{0}|Package_for_ServicingStack" -f $kb) })
                foreach ($pkg in $pkgs) {
                    if ($pkg.PSChildName -match ("KB{0}" -f $kb)) {
                        $installed = $true
                        $source = 'CBS-Packages'
                        break
                    }
                    # Servicing stack package identity: ...~~10.0.14393.<rev>
                    if ($pkg.PSChildName -match 'Package_for_ServicingStack.*?~~10\.0\.14393\.(\d+)') {
                        $rev = [int]$Matches[1]
                        # KB5134638 is the Dec 2026 SSU; revisions at/above the July 2025 CU floor
                        # indicate a current-enough stack for Dec 2026 LCU prerequisites.
                        if ($rev -ge $Server2016July2025CuUbr) {
                            $installed = $true
                            $source = ('CBS-ServicingStack-rev{0}' -f $rev)
                            break
                        }
                    }
                }
            } catch { }
        }
    }
    return [pscustomobject]@{ Needed = (-not $installed); Installed = $installed; Kb = $kb; Source = $source }
}

function Test-NrServer2019Ssu {
    # Server 2019 / Win10 1809 servicing stack KB5005112 (or CBS stack >= 10.0.17763.2108)
    # before KB5143582 / Dec 2026 LCU when missing. Older stacks (e.g. 10.0.17763.733) return
    # 0x80240017 WU_E_NOT_APPLICABLE for standalone Catalog installs of KB5143582.
    param($Os, $Record)
    if ([int]$Os.Build -ne 17763) {
        return [pscustomobject]@{ Needed = $false; Installed = $true; Kb = $Server2019SsuKb; Source = 'n/a' }
    }
    $kb = $Server2019SsuKb
    $installed = $false
    $source = 'missing'
    if ($Record -and $Record.Kbs -and $Record.Kbs.Contains($kb)) {
        $installed = $true
        $source = 'Get-HotFix/WU-history'
    }
    if (-not $installed) {
        $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
        if (Test-Path -LiteralPath $cbs) {
            try {
                $pkgs = @(Get-ChildItem -LiteralPath $cbs -ErrorAction SilentlyContinue |
                    Where-Object { $_.PSChildName -match ("KB{0}|Package_for_ServicingStack" -f $kb) })
                foreach ($pkg in $pkgs) {
                    if ($pkg.PSChildName -match ("KB{0}" -f $kb)) {
                        $installed = $true
                        $source = 'CBS-Packages'
                        break
                    }
                    # Servicing stack package identity: ...~~10.0.17763.<rev>
                    if ($pkg.PSChildName -match 'Package_for_ServicingStack.*?~~10\.0\.17763\.(\d+)') {
                        $rev = [int]$Matches[1]
                        if ($rev -ge $Server2019SsuMinRev) {
                            $installed = $true
                            $source = ('CBS-ServicingStack-rev{0}' -f $rev)
                            break
                        }
                    }
                }
            } catch { }
        }
    }
    return [pscustomobject]@{ Needed = (-not $installed); Installed = $installed; Kb = $kb; Source = $source }
}

function Test-NrIsSsuPrerequisiteKb {
    param([string]$Kb)
    return ($Kb -eq $Server2016SsuKb -or $Kb -eq $Server2019SsuKb)
}

function Get-NrLastBootTime {
    try {
        return [datetime](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    }
    catch {
        try { return [datetime](Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { return $null }
    }
}

function Test-NrRebootEvent1074 {
    param([datetime]$Since)
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1074; StartTime = $Since } -ErrorAction Stop)
        return ($ev.Count -gt 0)
    }
    catch {
        try {
            $raw = & wevtutil.exe qe System /q:"*[System[(EventID=1074)]]" /c:5 /rd:true /f:text 2>$null
            return ([string]$raw -match '1074')
        } catch { return $false }
    }
}

function Invoke-NrReboot {
    # ScreenConnect backstage can swallow Start-Process shutdown. Prefer CIM Win32_Process.Create.
    param(
        [int]$DelaySeconds = 10,
        [string]$Comment = 'NemesIIS repair'
    )
    Write-NrPhase -Phase 'reboot' -Detail ("shutdown /r /t {0} /f" -f $DelaySeconds)
    $cmd = Get-NrRebootCommandLine -DelaySeconds $DelaySeconds -Comment $Comment
    $started = $false
    $since = Get-Date
    try {
        $cim = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd } -ErrorAction Stop
        if ($cim -and [int]$cim.ReturnValue -eq 0) {
            Write-NrLog ("Reboot initiated via Win32_Process.Create pid={0}." -f $cim.ProcessId)
            $started = $true
        }
        else {
            Write-NrLog ("Win32_Process.Create returned {0}; trying fallback." -f $(if ($cim) { $cim.ReturnValue } else { 'null' })) 'WARN'
        }
    }
    catch {
        Write-NrLog ("Win32_Process.Create reboot failed: {0}" -f $_.Exception.Message) 'WARN'
    }
    if (-not $started) {
        try {
            $shutdown = Get-NrNativeBinPath -Leaf 'shutdown.exe'
            $p = Start-Process -FilePath $shutdown -ArgumentList @('/r', "/t", "$DelaySeconds", '/f', '/d', 'p:2:18', '/c', $Comment) -PassThru -WindowStyle Hidden
            if ($p) { $started = $true; Write-NrLog 'Reboot initiated via Start-Process shutdown.exe fallback.' }
        }
        catch {
            Write-NrLog ("Start-Process shutdown fallback failed: {0}" -f $_.Exception.Message) 'WARN'
        }
    }
    if (-not $started) {
        try {
            & shutdown.exe /r /t $DelaySeconds /f /d p:2:18 /c $Comment
            if ($LASTEXITCODE -eq 0) { $started = $true }
        } catch { }
    }
    Start-Sleep -Seconds 3
    $logged = Test-NrRebootEvent1074 -Since $since.AddMinutes(-1)
    if ($logged) { Write-NrLog 'Verified System Event ID 1074 (restart initiated).' }
    else { Write-NrLog 'System Event ID 1074 not seen yet after reboot request.' 'WARN' }
    return [pscustomobject]@{ Started = $started; Event1074 = $logged }
}

function Set-NrPendingRebootMarker {
    param([string[]]$Kbs = @())
    try {
        if (-not (Test-Path -LiteralPath $WorkDir)) {
            New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
        }
        $boot = Get-NrLastBootTime
        $uptime = [int64]0
        try { $uptime = Get-NrTickCountUptimeSeconds } catch { $uptime = [int64]0 }
        $path = Join-Path $WorkDir 'pending-reboot.json'
        $payload = [ordered]@{
            Version        = [string]$ScriptVersion
            LastBootUpTime = $(if ($boot) { $boot.ToUniversalTime().ToString('o') } else { '' })
            UptimeSeconds  = [int64]$uptime
            WrittenAt      = (Get-Date).ToUniversalTime().ToString('o')
            ComputerName   = [string]$env:COMPUTERNAME
            Kbs            = @($Kbs | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
        ($payload | ConvertTo-Json -Compress) | Set-Content -LiteralPath $path -Encoding Ascii -Force
        Write-NrLog ("Wrote pending-reboot marker ({0})." -f $path)
    }
    catch {
        Write-NrLog ("Could not write pending-reboot marker: {0}" -f $_.Exception.Message) 'WARN'
    }
}

function Clear-NrPendingRebootMarker {
    # Never throw -- CheckOnly / post-reboot cleanup must stay non-fatal.
    try {
        $path = Join-Path $WorkDir 'pending-reboot.json'
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
        }
    }
    catch {
        try { Write-NrLog ("Could not clear pending-reboot marker: {0}" -f $_.Exception.Message) 'WARN' } catch { }
    }
}

function Clear-NrStalePendingRebootMarker {
    # Drop pending-reboot.json when its recorded LastBootUpTime is older than the current OS boot.
    # Safe for -CheckOnly; deletion failures never fail the run.
    $path = Join-Path $WorkDir 'pending-reboot.json'
    if (-not (Test-Path -LiteralPath $path)) { return }
    try {
        $raw = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) {
            Clear-NrPendingRebootMarker
            return
        }
        $j = $raw | ConvertFrom-Json
        $uptimeNow = [int64]0
        try { $uptimeNow = Get-NrTickCountUptimeSeconds } catch { $uptimeNow = [int64]0 }
        $markerUptime = [int64]0
        try { if ($null -ne $j.UptimeSeconds) { $markerUptime = [int64]$j.UptimeSeconds } } catch { }
        if ($markerUptime -gt 0 -and (Get-Command Test-NrRebootOccurredByUptime -ErrorAction SilentlyContinue) -and (Test-NrRebootOccurredByUptime -UptimeSecondsBefore $markerUptime -UptimeSecondsAfter $uptimeNow)) {
            Write-NrLog ("Clearing stale pending-reboot marker (tick uptime {0}s -> {1}s; reboot detected)." -f $markerUptime, $uptimeNow)
            Clear-NrPendingRebootMarker
            return
        }
        $boot = Get-NrLastBootTime
        if (-not $boot -or -not $j.LastBootUpTime) {
            Clear-NrPendingRebootMarker
            return
        }
        $markerBoot = [datetime]::Parse([string]$j.LastBootUpTime, $null, [Globalization.DateTimeStyles]::RoundtripKind)
        $bootUtc = $boot.ToUniversalTime()
        $markerUtc = $markerBoot.ToUniversalTime()
        if (($bootUtc - $markerUtc).TotalSeconds -gt 2) {
            Write-NrLog ("Clearing stale pending-reboot marker (marker boot {0:u} older than OS boot {1:u})." -f $markerUtc, $bootUtc)
            Clear-NrPendingRebootMarker
        }
    }
    catch {
        try { Write-NrLog ("Could not evaluate pending-reboot marker for stale cleanup: {0}" -f $_.Exception.Message) 'WARN' } catch { }
    }
}

function Test-NrPendingRebootMarker {
    # True when a prior Repair-NemesIIS run this boot staged a reboot-requiring patch.
    Clear-NrStalePendingRebootMarker
    $path = Join-Path $WorkDir 'pending-reboot.json'
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    try {
        $raw = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return $false }
        $j = $raw | ConvertFrom-Json
        $uptimeNow = [int64]0
        try { $uptimeNow = Get-NrTickCountUptimeSeconds } catch { $uptimeNow = [int64]0 }
        $markerUptime = [int64]0
        try { if ($null -ne $j.UptimeSeconds) { $markerUptime = [int64]$j.UptimeSeconds } } catch { }
        if ($markerUptime -gt 0 -and (Get-Command Test-NrRebootOccurredByUptime -ErrorAction SilentlyContinue) -and (Test-NrRebootOccurredByUptime -UptimeSecondsBefore $markerUptime -UptimeSecondsAfter $uptimeNow)) {
            return $false
        }
        $boot = Get-NrLastBootTime
        if (-not $boot -or -not $j.LastBootUpTime) { return $false }
        $markerBoot = [datetime]::Parse([string]$j.LastBootUpTime, $null, [Globalization.DateTimeStyles]::RoundtripKind)
        $bootUtc = $boot.ToUniversalTime()
        $markerUtc = $markerBoot.ToUniversalTime()
        if ([math]::Abs(($bootUtc - $markerUtc).TotalSeconds) -lt 2) { return $true }
        # Clock-skew fallback: same boot if tick uptime did not drop and marker is present.
        if ($markerUptime -gt 0 -and $uptimeNow -ge $markerUptime) { return $true }
        return $false
    }
    catch {
        return $false
    }
}

function Install-NrCatalogKbSimple {
    param([string]$Kb, $Os)
    Write-NrLog ("Installing prerequisite KB{0} from Microsoft Update Catalog..." -f $Kb)
    try {
        $fallback = $null
        if ($Kb -eq $Server2016SsuKb -and $Os.Arch -eq 'x64') { $fallback = $Server2016SsuDirectX64Url }
        elseif ($Kb -eq $Server2019SsuKb -and $Os.Arch -eq 'x64') { $fallback = $Server2019SsuDirectX64Url }
        $res = Install-NrCatalogFix -Kb $Kb -Os $Os -FallbackUrl $fallback
        return $res
    }
    catch {
        Write-NrLog ("SSU/catalog install of KB{0} failed: {1}" -f $Kb, $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{ Completed = $false; Failed = $true; Installed = $false; RebootRequired = $false }
    }
}

function Get-NrTempAspNetRoots {
    $roots = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($leaf in @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64')) {
        $fx = Join-Path $env:windir $leaf
        if (-not (Test-Path -LiteralPath $fx)) { continue }
        Get-ChildItem -LiteralPath $fx -Directory -Filter 'v*' -ErrorAction SilentlyContinue | ForEach-Object {
            $t = Join-Path $_.FullName 'Temporary ASP.NET Files'
            if (Test-Path -LiteralPath $t) { [void]$roots.Add($t) }
        }
    }
    # Honor custom compilation/@tempDirectory from site/app web.config and root configs
    foreach ($cfg in @($(Get-NrDotNetConfigPaths) + $(Get-NrIisSiteWebConfigPaths) | Select-Object -Unique)) {
        try {
            $raw = Get-Content -LiteralPath $cfg -Raw -ErrorAction Stop
            foreach ($m in [regex]::Matches($raw, '(?i)tempDirectory\s*=\s*"([^"]+)"')) {
                $expanded = [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value)
                if ($expanded -and (Test-Path -LiteralPath $expanded)) { [void]$roots.Add($expanded) }
            }
        } catch { }
    }
    return @($roots)
}

function Test-NrCompiledAspNetMarkers {
    param([string]$Path)
    try {
        # Binary-ish files: read as bytes and scan ASCII/UTF8 string windows
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -gt 8MB) { $bytes = $bytes[0..([Math]::Min($bytes.Length, 8MB) - 1)] }
        $text = [Text.Encoding]::UTF8.GetString($bytes)
    } catch { return @() }
    $hits = @()
    if ($text -match '#ExternalSource') { $hits += '#ExternalSource' }
    if ($text.Contains([char]0x2028) -or $text.Contains([char]0x2029)) { $hits += 'U+2028/U+2029' }
    if ($text -match '(?i)Shared\s+Sub\s+New' -and $text -match '(?i)HttpContext\.Current\.Response') {
        $hits += 'Shared Sub New + HttpContext.Current.Response'
    }
    return $hits
}

function Save-NrForensicArtifacts {
    param([string]$Folder)
    $copied = 0
    $markerHits = 0
    $aspDir = Join-Path $Folder 'TemporaryAspNet'
    $logDir = Join-Path $Folder 'IisLogs'
    $httpErrDir = Join-Path $Folder 'HttpErr'
    New-Item -ItemType Directory -Path $aspDir -Force | Out-Null
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    New-Item -ItemType Directory -Path $httpErrDir -Force | Out-Null

    foreach ($root in @(Get-NrTempAspNetRoots)) {
        try {
            $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -eq '.compiled' -or $_.Name -like 'App_Web_*.dll' })
            foreach ($f in $files) {
                $markers = @(Test-NrCompiledAspNetMarkers -Path $f.FullName)
                if ($markers.Count -eq 0 -and $f.Extension -ne '.compiled') { continue }
                $rel = $f.FullName.Substring($root.Length).TrimStart('\')
                $dest = Join-Path $aspDir $rel
                $destParent = Split-Path $dest -Parent
                if (-not (Test-Path -LiteralPath $destParent)) { New-Item -ItemType Directory -Path $destParent -Force | Out-Null }
                try {
                    Copy-Item -LiteralPath $f.FullName -Destination $dest -Force -ErrorAction Stop
                    $copied++
                    if ($markers.Count) {
                        $markerHits++
                        Write-NrLog ("Evidence marker in {0}: {1}" -f $f.FullName, ($markers -join ', ')) 'WARN'
                    }
                } catch { }
            }
        } catch { }
    }

    $iis = Get-NrIisState
    foreach ($dir in @($iis.LogDirs)) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $recent = @(Get-ChildItem -LiteralPath $dir -Recurse -Filter '*.log' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } | Select-Object -First 30)
        foreach ($f in $recent) {
            try {
                $dest = Join-Path $logDir ($f.Directory.Name + '_' + $f.Name)
                Copy-Item -LiteralPath $f.FullName -Destination $dest -Force
                $copied++
            } catch { }
        }
    }
    $httpErr = Join-Path $env:windir 'System32\LogFiles\HTTPERR'
    if (Test-Path -LiteralPath $httpErr) {
        foreach ($f in @(Get-ChildItem -LiteralPath $httpErr -Filter '*.log' -File -ErrorAction SilentlyContinue | Select-Object -First 20)) {
            try {
                Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $httpErrDir $f.Name) -Force
                $copied++
            } catch { }
        }
    }
    return [pscustomobject]@{ Copied = $copied; MarkerHits = $markerHits }
}

function Test-NrStrongCompromiseIndicators {
    # High-confidence NemesIIS compromise signals only. Generic Check REVIEW leads (new service,
    # MSI in Windows\Temp, non-svc_iis password reset, etc.) must NOT return Strong=$true.
    param(
        [object[]]$Rows = @(),
        [int]$MarkerHits = 0
    )
    $reasons = New-Object System.Collections.Generic.List[string]
    if ($MarkerHits -gt 0) {
        [void]$reasons.Add(('markerHits={0}' -f $MarkerHits))
    }

    # Check-name prefixes (CSV Check column) that are high-confidence when Type=Finding.
    # Accounts check requires svc_iis in the detail (not generic password resets).
    $rules = @(
        @{ CheckMatch = '(?i)^Compiled ASP\.NET markers'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^Suspicious processes under w3wp\.exe'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^NemesIIS file IOCs under site roots'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^NemesIIS persistence'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^IIS/HTTPERR log patterns'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^IIS requests with long paths and no User-Agent'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^Unexpected IIS native modules'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^Event logs not cleared'; DetailMatch = $null },
        @{ CheckMatch = '(?i)^New local accounts \(svc_iis'; DetailMatch = '(?i)svc_iis' }
    )

    foreach ($row in @($Rows)) {
        if (-not $row) { continue }
        if ([string]$row.Status -ne 'REVIEW') { continue }
        if ([string]$row.Type -and [string]$row.Type -ne 'Finding') { continue }
        $check = [string]$row.Check
        $detail = [string]$row.Detail
        # HIJUMP: Microsoft-signed IIS ARR (requestRouter.dll) is not a webshell/module IOC.
        if ($check -match '(?i)^Unexpected IIS native modules') {
            if ($detail -match '(?i)Application Request Routing|requestRouter\.dll|ApplicationRequestRouting') { continue }
            if (Test-NrMicrosoftSignedIisAddonModule -Name '' -Image $detail) { continue }
        }
        # ERPWEB: RFC1918 / internal scanner long-path noise is REVIEW, not STRONG_IOC.
        if (Test-NrLogFindingIsInternalNoise -Check $check -Detail $detail) { continue }
        foreach ($rule in $rules) {
            if ($check -notmatch $rule.CheckMatch) { continue }
            if ($rule.DetailMatch -and ($detail -notmatch $rule.DetailMatch)) { continue }
            [void]$reasons.Add($check)
            break
        }
    }

    $uniq = @($reasons | Select-Object -Unique)
    return [pscustomobject]@{
        Strong = ($uniq.Count -gt 0)
        Reasons = $uniq
    }
}

function Invoke-NrCompromisePreflight {
    # On IIS hosts: run compromise check before patching/rebooting. Preserve forensic artifacts
    # when indicators hit (and always when -SaveEvidence). Strong IOCs block reboot + key rotation.
    param([switch]$ForceEvidence, [string]$ExistingFolder)
    $result = [pscustomobject]@{
        Ran = $false
        ExitCode = $null
        StrongIndicators = $false
        EvidenceFolder = $null
        Summary = 'not run'
    }
    $folder = $ExistingFolder
    if (-not $folder) {
        $folder = Join-Path $WorkDir ("Evidence-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        New-NrAclLockedFolder -Folder $folder | Out-Null
    }
    $result.EvidenceFolder = $folder
    Write-NrLog ("Compromise preflight: running Check-NemesIIS into {0}" -f $folder)
    $code = 0
    try {
        $text = Get-NrRepoScript 'NemesIIS/Check-NemesIIS.ps1'
        $null = & ([scriptblock]::Create($text)) -ReportFolder $folder -NoPause -NoExit -CalledFromRepair
        $code = [int]$LASTEXITCODE
    }
    catch {
        Write-NrLog ("Compromise preflight failed: {0}" -f $_.Exception.Message) 'WARN'
        $result.Summary = 'check failed'
        return $result
    }
    $result.Ran = $true
    $result.ExitCode = $code

    # Never treat a generic Check REVIEW / exit 1 as strong compromise.
    $rows = @()
    try {
        $csv = Get-ChildItem -LiteralPath $folder -Filter 'NemesIIS-*.csv' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($csv) {
            $rows = @(Import-Csv -LiteralPath $csv.FullName -ErrorAction SilentlyContinue)
        }
    } catch { }

    $gate = Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0
    $strong = [bool]$gate.Strong

    if ($ForceEvidence -or $strong -or $code -eq 1) {
        Write-NrLog 'Preserving high-signal forensic artifacts (Temporary ASP.NET Files, IIS/HTTPERR logs)...'
        $art = Save-NrForensicArtifacts -Folder $folder
        Write-NrLog ("Forensic artifacts copied={0} markerHits={1}" -f $art.Copied, $art.MarkerHits)
        if ($art.MarkerHits -gt 0) {
            $gate = Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits ([int]$art.MarkerHits)
            $strong = [bool]$gate.Strong
        }
    }

    $result.StrongIndicators = [bool]$strong
    if ($strong) {
        Write-Host ''
        Write-Host '********************************************************************************' -ForegroundColor Red
        Write-Host ' ISOLATE AND REBUILD' -ForegroundColor Red
        Write-Host ' Strong NemesIIS compromise indicators were found.' -ForegroundColor Red
        Write-Host ' Patching does NOT invalidate stolen machine keys.' -ForegroundColor Red
        Write-Host ' Key rotation does NOT remove webshells or persistence.' -ForegroundColor Red
        Write-Host ' Automatic reboot and key rotation are BLOCKED for this run.' -ForegroundColor Red
        Write-Host '********************************************************************************' -ForegroundColor Red
        Write-Host ''
        Write-NrLog 'ISOLATE AND REBUILD -- strong compromise indicators; auto-reboot and key rotation skipped.' 'ERROR'
        $result.Summary = 'STRONG_IOC (ISOLATE AND REBUILD)'
        if ($ForceRemediate -or $IgnoreCompromiseGate) {
            Write-NrLog 'Operator override -ForceRemediate / -IgnoreCompromiseGate: continuing reboot and key rotation after triage.' 'WARN'
            $script:NrStrongCompromise = $false
            $result.StrongIndicators = $false
            $result.Summary = 'STRONG_IOC overridden (-ForceRemediate)'
        }
        else {
            $script:NrStrongCompromise = $true
        }
    }
    elseif ($code -eq 2) { $result.Summary = 'INCOMPLETE' }
    elseif ($code -eq 0) { $result.Summary = 'NO_EVIDENCE_FOUND' }
    elseif ($code -eq 1) {
        Write-NrLog ("Compromise check returned REVIEW leads without high-confidence NemesIIS IOCs. Review the CSV under {0}; auto-reboot and key rotation are NOT blocked." -f $folder) 'WARN'
        $result.Summary = "REVIEW (exit $code; no strong IOC)"
    }
    else { $result.Summary = "REVIEW (exit $code)" }
    $script:NrCompromiseSummary = $result.Summary
    return $result
}

function Save-NrEvidence {
    $folder = Join-Path $WorkDir ("Evidence-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-NrAclLockedFolder -Folder $folder | Out-Null
    Write-NrLog "Saving evidence to $folder"
    $items = [ordered]@{
        'processes.csv'          = { param($f) Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath, CommandLine | Export-Csv -LiteralPath $f -NoTypeInformation }
        'netstat.txt'            = { param($f) & netstat.exe -ano | Out-File -LiteralPath $f -Encoding utf8 }
        'sessions.txt'           = { param($f) & quser.exe 2>&1 | Out-File -LiteralPath $f -Encoding utf8 }
        'services.csv'           = { param($f) Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName | Export-Csv -LiteralPath $f -NoTypeInformation }
        'tasks.csv'              = { param($f) & schtasks.exe /query /fo csv /v | Out-File -LiteralPath $f -Encoding utf8 }
        'dnscache.txt'           = { param($f) & ipconfig.exe /displaydns | Out-File -LiteralPath $f -Encoding utf8 }
        'local-admins.txt'       = { param($f) & net.exe localgroup administrators | Out-File -LiteralPath $f -Encoding utf8 }
        'applicationHost.config' = { param($f) $src = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'; if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $f } }
        'Security.evtx'          = { param($f) & wevtutil.exe epl Security $f }
        'System.evtx'            = { param($f) & wevtutil.exe epl System $f }
        'Application.evtx'       = { param($f) & wevtutil.exe epl Application $f }
        'PowerShell.evtx'        = { param($f) & wevtutil.exe epl 'Microsoft-Windows-PowerShell/Operational' $f }
    }
    foreach ($name in $items.Keys) {
        try { & $items[$name] (Join-Path $folder $name) }
        catch { Write-NrLog ("Evidence: could not save {0}: {1}" -f $name, $_.Exception.Message) 'WARN' -Verbose }
    }
    $null = Invoke-NrCompromisePreflight -ForceEvidence -ExistingFolder $folder
    Write-NrLog "Evidence saved to $folder"
    return $folder
}

function Get-NrHttp2MitigateState {
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $state = [ordered]@{ EnableHttp2Tls = $null; EnableHttp2Cleartext = $null; EnableHttp3 = $null }
    try {
        $p = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        foreach ($k in @($state.Keys)) {
            try { $state[$k] = $p.$k } catch { }
        }
    } catch { }
    return [pscustomobject]$state
}

function Invoke-NrInterimMitigate {
    # Opt-in CVE-2026-145705 (iis2bleed) interim mitigation.
    if ($CheckOnly) {
        $cur = Get-NrHttp2MitigateState
        Write-NrLog ("InterimMitigate CheckOnly: EnableHttp2Tls={0} EnableHttp2Cleartext={1} EnableHttp3={2}" -f $cur.EnableHttp2Tls, $cur.EnableHttp2Cleartext, $cur.EnableHttp3)
        Write-NrLog 'Would set EnableHttp2Tls=0, EnableHttp2Cleartext=0, EnableHttp3=0 (not applied in CheckOnly).'
        return [pscustomobject]@{ Applied = $false; Summary = 'CheckOnly (not applied)' }
    }
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    try {
        if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
        New-ItemProperty -LiteralPath $path -Name 'EnableHttp2Tls' -PropertyType DWord -Value 0 -Force | Out-Null
        New-ItemProperty -LiteralPath $path -Name 'EnableHttp2Cleartext' -PropertyType DWord -Value 0 -Force | Out-Null
        New-ItemProperty -LiteralPath $path -Name 'EnableHttp3' -PropertyType DWord -Value 0 -Force | Out-Null
    }
    catch {
        Write-NrLog ("InterimMitigate failed: {0}" -f $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{ Applied = $false; Summary = 'failed' }
    }
    Write-NrLog 'InterimMitigate applied: EnableHttp2Tls=0, EnableHttp2Cleartext=0, EnableHttp3=0' 'WARN'
    Write-NrLog 'CAVEATS: machine-wide; breaks gRPC over HTTP/2; requires reboot or http.sys restart to take effect. Verify with: curl --http2 -I https://<host>/  (should negotiate HTTP/1.1).' 'WARN'
    return [pscustomobject]@{ Applied = $true; Summary = 'HTTP/2+3 disabled (reboot/http.sys restart needed)' }
}

function Get-NrExposureTriage {
    # Read-only exposure triage -- never auto-modify.
    $notes = @()
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $appHost)) {
        return [pscustomobject]@{ Notes = @('IIS not present'); HasIis = $false }
    }
    try {
        [xml]$xml = Get-Content -LiteralPath $appHost -Raw
        $apps = @($xml.SelectNodes('//sites/site/application'))
        if ($apps.Count -eq 0) {
            $notes += 'IIS installed with no site applications -- W3SVC can be stopped if unused.'
        }
        foreach ($pool in @($xml.SelectNodes('//applicationPools/add'))) {
            $pm = $pool.SelectSingleNode('processModel')
            if ($pm -and [string]$pm.GetAttribute('identityType') -eq 'LocalSystem') {
                $notes += ("App pool '{0}' runs as LocalSystem (review)." -f $pool.GetAttribute('name'))
            }
        }
    } catch { }

    foreach ($wc in @(Get-NrIisSiteWebConfigPaths)) {
        try {
            $raw = Get-Content -LiteralPath $wc -Raw -ErrorAction Stop
            if ($raw -match '(?i)targetFramework\s*=\s*"([0-9.]+)"') {
                $tf = $Matches[1]
                try {
                    if ([version]$tf -lt [version]'4.6.2') {
                        $notes += ("httpRuntime/@targetFramework={0} below 4.6.2 in {1}" -f $tf, $wc)
                    }
                } catch { }
            }
            if ($raw -match '(?i)maxUrlLength\s*=\s*"(\d+)"') {
                $mul = [int]$Matches[1]
                if ($mul -gt 4096) {
                    $notes += ("Raised maxUrlLength={0} in {1}" -f $mul, $wc)
                }
            }
        } catch { }
    }
    return [pscustomobject]@{ Notes = $notes; HasIis = $true }
}

function Get-NrIis2BleedSummary {
    param($Os, [string]$OobStatus = '')
    if ([int]$Os.Build -eq 14393) {
        return 'CVE-2026-145705 (iis2bleed): Server 2016 not affected'
    }
    $http = Get-NrHttp2MitigateState
    $httpNote = ("EnableHttp2Tls={0};EnableHttp2Cleartext={1};EnableHttp3={2}" -f $http.EnableHttp2Tls, $http.EnableHttp2Cleartext, $http.EnableHttp3)
    if ($OobStatus -eq 'PendingRestart') {
        return ("CVE-2026-145705 (iis2bleed): Dec 8/10 cumulative update staged (PendingRestart) ({0})" -f $httpNote)
    }
    $record = Get-NrUpdateRecord
    $covered = $false
    if ($record.LatestCuMonth -and $record.LatestCuMonth -ge '2026-12') { $covered = $true }
    foreach ($kb in @('5143580', '5143584', '5143582', '5143579', '5143578', '5143583', '5137282', '5137287', '5137284')) {
        if ($record.Kbs.Contains($kb)) { $covered = $true; break }
    }
    if ($covered -or $OobStatus -eq 'Active') {
        return ("CVE-2026-145705 (iis2bleed): covered by Dec 2026 CU ({0})" -f $httpNote)
    }
    return ("CVE-2026-145705 (iis2bleed): NOT confirmed patched -- install Dec 8/10 cumulative update ({0})" -f $httpNote)
}

function Test-NrSystemWebDllFloors {
    # Mirror DotNetUpdate floors for summary / NEEDS_REVIEW when WU and file versions disagree.
    param($Os)
    $release = 0
    try { $release = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
    $net35 = $false
    try { $net35 = ([int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop).Install -eq 1) } catch { }
    $fw = if ($release -ge 533320) { '481' } elseif ($release -ge 528040) { '48' } elseif ($release -ge 461808) { '472' } elseif ($release -gt 0) { 'older' } else { $null }
    $minV4 = $null
    $v4FloorUnpinned = $false
    if ($fw -eq '481') {
        $minV4 = if ([int]$Os.Build -eq 26300) { [version]'4.8.10011.0' } else { [version]'4.8.9366.0' }
    }
    elseif ($fw -eq '48') { $minV4 = [version]'4.8.4813.0' }
    elseif ($fw -eq '472') { $minV4 = [version]'4.7.4152.0' }
    elseif ($fw -eq 'older') {
        # .NET 4.6.x / 4.7.0 / 4.7.1 (release < 461808). Server 2016 ships Release 394802
        # (4.6.2); after KB5143581, System.Web.dll may report 4.7.4152.0 while Release stays
        # 394802. Do not NEEDS_REVIEW against a pinned 4.7.4152.0 floor for this release band.
        $minV4 = $null
        $v4FloorUnpinned = $true
        Write-NrLog ("System.Web.dll is on .NET Framework Release {0} (4.6.2-4.7.1); release < 461808 leaves the 4.7.4152.0 floor unpinned. After KB5143581/Dec 2026 LCU, System.Web.dll may report 4.7.4152.0 while Release stays {0}. KB/UBR verification is authoritative." -f $release)
    }
    $minV2 = $null
    if ($net35) {
        if ([int]$Os.Build -eq 14393) { $minV2 = [version]'2.0.50727.8990' }
        elseif ([int]$Os.Build -eq 17763) { $minV2 = [version]'2.0.50727.9077' }
        else { $minV2 = [version]'2.0.50727.9192' }
    }
    $below = @()
    $checked = 0
    $found = 0
    foreach ($leaf in @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64')) {
        $root = Join-Path $env:windir $leaf
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'v*' } | ForEach-Object {
            $dll = Join-Path $_.FullName 'System.Web.dll'
            if (-not (Test-Path -LiteralPath $dll)) { return }
            try {
                $fvi = [Diagnostics.FileVersionInfo]::GetVersionInfo($dll)
                $ver = [version]('{0}.{1}.{2}.{3}' -f $fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                $found++
                $isV2 = ($_.Name -like 'v2.*' -or $ver.Major -eq 2)
                $min = if ($isV2) { $minV2 } else { $minV4 }
                if (-not $min) {
                    Write-NrLog ("System.Web.dll found (floor unpinned): {0} file={1}" -f $dll, $ver)
                    return
                }
                $checked++
                if ($ver -lt $min) {
                    $below += [pscustomobject]@{ Path = $dll; FileVersion = $ver.ToString(); Minimum = $min.ToString() }
                    Write-NrLog ("System.Web.dll BELOW floor: {0} file={1} min={2}" -f $dll, $ver, $min) 'WARN'
                }
                else {
                    Write-NrLog ("System.Web.dll OK: {0} file={1} min={2}" -f $dll, $ver, $min)
                }
            } catch { }
        }
    }
    # GAC copies
    foreach ($gacLeaf in @('Microsoft.NET\assembly', 'assembly')) {
        $gacRoot = Join-Path $env:windir $gacLeaf
        if (-not (Test-Path -LiteralPath $gacRoot)) { continue }
        Get-ChildItem -LiteralPath $gacRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'GAC*' } | ForEach-Object {
            $sw = Join-Path $_.FullName 'System.Web'
            if (-not (Test-Path -LiteralPath $sw)) { return }
            Get-ChildItem -LiteralPath $sw -Recurse -Filter 'System.Web.dll' -File -ErrorAction SilentlyContinue | ForEach-Object {
                try {
                    $fvi = [Diagnostics.FileVersionInfo]::GetVersionInfo($_.FullName)
                    $ver = [version]('{0}.{1}.{2}.{3}' -f $fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                    $found++
                    $isV2 = ($ver.Major -eq 2)
                    $min = if ($isV2) { $minV2 } else { $minV4 }
                    if (-not $min) { return }
                    $checked++
                    if ($ver -lt $min) {
                        $below += [pscustomobject]@{ Path = $_.FullName; FileVersion = $ver.ToString(); Minimum = $min.ToString() }
                    }
                } catch { }
            }
        }
    }
    $staleW3 = @(Get-NrStaleW3wpBeforeSystemWeb)
    foreach ($s in $staleW3) {
        Write-NrLog ("w3wp.exe PID {0} started {1:o} before System.Web.dll write -- restart/recycle needed." -f $s.ProcessId, $s.StartTime) 'WARN'
    }
    return [pscustomobject]@{
        Checked = $checked
        Found = $found
        BelowFloor = $below
        StaleW3wp = $staleW3
        NeedsReview = ($below.Count -gt 0)
        V4FloorUnpinned = [bool]$v4FloorUnpinned
    }
}

function Resolve-NrSystemWebReviewForSummary {
    # Pre-reboot: DotNetUpdate ResultCode=3 / staged CU with reboot pending must not become NEEDS_REVIEW
    # just because System.Web.dll is still the on-disk pre-reboot copy.
    param(
        [bool]$DllNeedsReview,
        [int]$BelowFloorCount = 0,
        [int]$DotnetCode = 0,
        [bool]$RestartNeeded = $false,
        [bool]$RebootPending = $false
    )
    if (-not $DllNeedsReview) {
        return [pscustomobject]@{
            DotnetNeedsReview = $false
            SystemWebSummary  = $null
            ResultSystemWeb   = 'OK'
            ResultDotnet      = [string]$DotnetCode
            LogPendingRestart = $false
        }
    }
    if ($DotnetCode -eq 3 -or ($RestartNeeded -and $RebootPending)) {
        return [pscustomobject]@{
            DotnetNeedsReview = $false
            SystemWebSummary  = ("PendingRestart ({0} copy(ies) below floor until reboot)" -f $BelowFloorCount)
            ResultSystemWeb   = 'PendingRestart'
            ResultDotnet      = $(if ($DotnetCode -eq 3) { '3' } else { [string]$DotnetCode })
            LogPendingRestart = $true
        }
    }
    return [pscustomobject]@{
        DotnetNeedsReview = $true
        SystemWebSummary  = ("NEEDS_REVIEW ({0} copy(ies) below floor)" -f $BelowFloorCount)
        ResultSystemWeb   = 'NEEDS_REVIEW'
        ResultDotnet      = 'NEEDS_REVIEW'
        LogPendingRestart = $false
    }
}

function Get-NrRepairExitCode {
    # Shared exit-code policy for repair / -CheckOnly (0 patched, 2 patches needed, 3 reboot needed, 1 error).
    param(
        [bool]$Failed,
        [bool]$AspKeysFailed,
        [bool]$StrongCompromise,
        [bool]$DotnetNeedsReview,
        [string]$OobStatus,
        [int]$DotnetCode,
        [bool]$RestartNeeded,
        [bool]$DoReboot
    )
    if ($Failed -or $AspKeysFailed -or $StrongCompromise) { return 1 }
    if ($DotnetNeedsReview) { return 2 }
    if ($OobStatus -in @('Missing', 'NoFix') -or $DotnetCode -eq 2) { return 2 }
    if ($RestartNeeded -and -not $DoReboot) { return 3 }
    return 0
}

# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
# Initialize logging
$logFolder = Join-Path $env:ProgramData 'NemesIIS-Repair\Logs'
$logPath = Initialize-NrLog -LogFolder $logFolder
if ($logPath) {
    Write-Host "Full log: $logPath"
} else {
    Write-Host "Warning: Could not create log file. Continuing without file logging."
}

$lock = Test-NrEnterSingleInstance
if (-not $lock.Acquired) {
    Write-NrLog 'RESULT: ALREADY_RUNNING - another NemesIIS repair instance holds the lock.' 'ERROR'
    $alreadyLine = 'RESULT: ALREADY_RUNNING'
    Write-NrAutomateFooter -ResultLine $alreadyLine -LogPath $logPath -Summary ([ordered]@{
            Timestamp    = (Get-Date).ToString('o')
            Computer     = $env:COMPUTERNAME
            Script       = 'Repair-NemesIIS'
            SuiteVersion = $ScriptVersion
            Result       = 'ALREADY_RUNNING'
            ExitCode     = 1
            LogPath      = $logPath
        })
    Close-NrLog
    Complete-NemesIISRepair 1
    return
}
try {

$os = Get-NrOsState
Write-NrLog ("Repair-NemesIIS {0} on {1}" -f $ScriptVersion, $env:COMPUTERNAME)
Write-NrLog ("Computer: {0} | Role: {1} | Build: {2}.{3} | {4}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr, $os.Arch)
Write-NrLog ("{0} | CheckOnly={1} Reboot={2} SaveEvidence={3} AuditAspKeys={4} RotateAspKeys={5} AspKeysOnly={6} InterimMitigate={7} ConvertExplicitKeysToAutoGen={8} ForceRemediate={9} SkipForensics={10}" -f `
    $os.Caption, $CheckOnly, $Reboot, $SaveEvidence, $AuditAspKeys, $RotateAspKeys, $AspKeysOnly, $InterimMitigate, $ConvertExplicitKeysToAutoGen, $ForceRemediate, $SkipForensics)
if (-not (Test-Path -LiteralPath $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }

$iis = Get-NrIisState
Write-NrLog ("IIS installed={0} running={1} ASP.NET={2}" -f $iis.Installed, $iis.Running, $iis.AspNet)

# Read-only exposure triage (never auto-modify)
$triage = Get-NrExposureTriage
foreach ($n in @($triage.Notes)) { Write-NrLog ("Exposure triage: {0}" -f $n) 'WARN' }

$iis2bleedSummary = Get-NrIis2BleedSummary -Os $os -OobStatus ''
Write-NrLog $iis2bleedSummary

# -CheckOnly with IIS present always includes a read-only ASP.NET key audit
if ($CheckOnly -and $iis.Installed) { $AuditAspKeys = $true }

if ($AspKeysOnly -and -not ($AuditAspKeys -or $RotateAspKeys -or $ConvertExplicitKeysToAutoGen)) {
    Write-NrLog '-AspKeysOnly requires -AuditAspKeys and/or -RotateAspKeys (or the *Only convenience switches) or -ConvertExplicitKeysToAutoGen.' 'ERROR'
    Close-NrLog
    Release-NrSingleInstance
    Complete-NemesIISRepair 1
    return
}
if ($ConvertExplicitKeysToAutoGen) { $RotateAspKeys = $true }

# Use role-appropriate wording for NoIIS case (fix issue #3)
$noIisDetail = if ($os.Role -eq 'Workstation') { 'workstation, IIS is not installed' } else { 'IIS is not installed' }
$exposure = [pscustomobject]@{ Result = 'NoIIS'; Detail = $noIisDetail }
if ($iis.Installed) {
    if ($PublicFacing) { $exposure = [pscustomobject]@{ Result = 'Public'; Detail = 'Set by -PublicFacing.' } }
    elseif ($Internal) { $exposure = [pscustomobject]@{ Result = 'Internal'; Detail = 'Set by -Internal.' } }
    elseif ($Reboot -and -not $AspKeysOnly) {
        Write-NrLog "Reading IIS logs from the last $PublicLogDays days for public client addresses..."
        $exposure = Find-NrPublicClient -LogDirs $iis.LogDirs
    }
    else { $exposure = [pscustomobject]@{ Result = 'NotChecked'; Detail = $(if ($AspKeysOnly) { 'AspKeysOnly mode.' } else { 'Only checked with -Reboot.' }) } }
    Write-NrLog ("Public-facing: {0}. {1}" -f $exposure.Result, $exposure.Detail)
}

$aspKeysSummary = 'not run'
$aspKeysFailed = $false
$interimSummary = 'not run'
$dotnetNeedsReview = $false
$systemWebSummary = 'not checked'
$diskSkip = $false

if ($InterimMitigate) {
    Write-Host ''
    Write-NrLog 'Interim mitigate (CVE-2026-145705 / iis2bleed)'
    if (-not $iis.Installed) {
        Write-NrLog 'InterimMitigate skipped: IIS not present'
        $interimSummary = 'skipped (IIS not present)'
    }
    else {
        $im = Invoke-NrInterimMitigate
        $interimSummary = $im.Summary
    }
}

# ---- Keys-only mode: skip WU / .NET patching and reboot scheduling ----
if ($AspKeysOnly) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog 'ASP.NET keys-only mode: skipping Windows Update / .NET patching and reboot scheduling.'
    Write-Host '================================================================================'
    if ($SkipForensics) {
        Write-NrLog 'Skipping forensics / compromise log hunting (-SkipForensics / -UpdateAndRotateOnly).'
        $script:NrCompromiseSummary = 'skipped (-SkipForensics)'
        $script:NrStrongCompromise = $false
    }
    elseif ($iis.Installed) {
        Write-NrLog 'Step: Compromise preflight / evidence (before key changes).'
        if ($SaveEvidence) { Save-NrEvidence }
        else { $null = Invoke-NrCompromisePreflight }
    }
    elseif ($SaveEvidence) {
        Save-NrEvidence
    }

    # Read-only OOB/KB/UBR + .NET/System.Web + reboot-pending posture (never install/reboot here).
    $keysPatch = Get-NrAspKeysOnlyPatchStatus -Os $os
    Write-NrLog ("AspKeysOnly patch status: oob={0} dotnet={1} rebootPending={2} systemweb={3}" -f `
        $keysPatch.OobStatus, $keysPatch.DotnetCode, $keysPatch.RebootPending, $keysPatch.SystemWebSummary)
    $iis2bleedSummary = Get-NrIis2BleedSummary -Os $os -OobStatus $keysPatch.OobStatus

    $rotationRefused = $false
    $keysOnlyExitHint = 0
    $keysRestartToken = if ($keysPatch.RebootPending -or $keysPatch.OobStatus -eq 'PendingRestart' -or $keysPatch.DotnetCode -eq 3) { 'NEEDED' } else { 'NO' }
    if (($AuditAspKeys -or $RotateAspKeys) -and -not $iis.Installed) {
        Write-NrLog 'ASP.NET keys: not applicable (IIS not present)'
        $aspKeysSummary = 'not applicable (IIS not present)'
    }
    elseif ($AuditAspKeys -or $RotateAspKeys) {
        if ($AuditAspKeys) {
            Write-Host ''
            Write-NrLog 'ASP.NET keys: read-only audit'
            $audit = Invoke-NrAspKeyAudit
            $aspKeysSummary = $audit.Summary
        }

        if ($RotateAspKeys) {
            Write-Host ''
            Write-NrLog 'ASP.NET keys: rotation'
            $gate = Resolve-NrAspKeysOnlyRotationGate `
                -OobStatus $keysPatch.OobStatus `
                -DotnetCode $keysPatch.DotnetCode `
                -RebootPending ([bool]$keysPatch.RebootPending) `
                -CompromiseSummary $script:NrCompromiseSummary
            $keysRestartToken = $gate.RestartToken
            if (-not $gate.Ready) {
                Write-NrLog ("ASP.NET key rotation deferred: {0}" -f $gate.Reason) 'WARN'
                $aspKeysSummary = $gate.KeysSummary
                $rotationRefused = $true
                $keysOnlyExitHint = [int]$gate.ExitCode
            }
            else {
                Write-NrLog ("ASP.NET key rotation: {0}" -f $gate.Reason)
                $rot = Invoke-NrAspKeyRotation -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds `
                    -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint -RecycleAppPools `
                    -ConvertToAutoGen:$ConvertExplicitKeysToAutoGen
                if ($rot.Skipped) {
                    $aspKeysSummary = $rot.Summary
                }
                else {
                    $aspKeysSummary = $rot.Summary
                    if ($rot.RecycledPools -gt 0) {
                        $aspKeysSummary = "{0}; recycled {1} app pool(s)" -f $aspKeysSummary, $rot.RecycledPools
                    }
                    if (@($rot.Results | Where-Object { $_.Action -match 'error' }).Count -gt 0) { $aspKeysFailed = $true }
                }
            }
        }
    }

    if ($aspKeysFailed -or $script:NrStrongCompromise) { $finalCode = 1 }
    elseif ($RotateAspKeys -and $rotationRefused) { $finalCode = $keysOnlyExitHint }
    else { $finalCode = 0 }

    $statusText = switch ($finalCode) {
        0 { 'ok' }
        1 { 'error' }
        2 { 'not fully patched / needs review' }
        3 { 'patched, restart needed' }
        default { 'error' }
    }
    Write-Host ''
    Write-Host '================================================================================'
    Write-Host 'SUMMARY'
    Write-Host '================================================================================'
    Write-Host ("{0} | {1} | Build {2}.{3}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr)
    Write-Host ("Windows Update: skipped install (AspKeysOnly); status={0}" -f $keysPatch.OobStatus)
    Write-Host ("CVE-2026-142748: skipped install (AspKeysOnly); status={0}" -f $keysPatch.DotnetCode)
    Write-Host ("System.Web.dll: {0}" -f $keysPatch.SystemWebSummary)
    Write-Host ("{0}" -f $iis2bleedSummary)
    Write-Host ("Restart: skipped install/reboot (AspKeysOnly); rebootPending={0}" -f $keysPatch.RebootPending)
    Write-Host ("Compromise: {0}" -f $script:NrCompromiseSummary)
    Write-Host ("ASP.NET Keys: {0}" -f $aspKeysSummary)
    Write-Host ("InterimMitigate: {0}" -f $interimSummary)
    Write-Host ("Exit code: {0} ({1})" -f $finalCode, $statusText)
    $keysResultToken = if ($aspKeysSummary -eq 'not applicable (IIS not present)') { 'n/a' } else { $aspKeysSummary }
    $resultLine = ("RESULT: AspKeysOnly exit={0} oob={1} dotnet={2} restart={3} keys={4} compromise={5}" -f `
        $finalCode, $keysPatch.OobStatus, $keysPatch.DotnetCode, $keysRestartToken, $keysResultToken, $script:NrCompromiseSummary)
    Write-Host '================================================================================'
    Write-NrAutomateFooter -ResultLine $resultLine -LogPath $logPath -Summary ([ordered]@{
            Timestamp    = (Get-Date).ToString('o')
            Computer     = $env:COMPUTERNAME
            Script       = 'Repair-NemesIIS'
            SuiteVersion = $ScriptVersion
            Mode         = 'AspKeysOnly'
            Result       = $resultLine
            ExitCode     = $finalCode
            Oob          = $keysPatch.OobStatus
            Dotnet       = [string]$keysPatch.DotnetCode
            Restart      = $keysRestartToken
            Keys         = $aspKeysSummary
            Compromise   = $script:NrCompromiseSummary
            LogPath      = $logPath
        })
    Write-Host ''
    Close-NrLog
    Release-NrSingleInstance
    Complete-NemesIISRepair $finalCode
    return
}

# Compromise check BEFORE patching/rebooting on IIS hosts (always); full snapshot when -SaveEvidence
if ($SkipForensics) {
    Write-NrLog 'Skipping forensics / compromise log hunting (-SkipForensics / -UpdateAndRotateOnly).'
    $script:NrCompromiseSummary = 'skipped (-SkipForensics)'
    $script:NrStrongCompromise = $false
}
elseif ($iis.Installed -or $SaveEvidence) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog $(if ($SaveEvidence) {
        'Step 1/4: Saving evidence + compromise check (before patching). Missing patches shown here get installed next.'
    } else {
        'Step: Compromise preflight before patching (IIS present).'
    })
    Write-Host '================================================================================'
    if ($SaveEvidence) { Save-NrEvidence }
    else { $null = Invoke-NrCompromisePreflight }
}

$restartNeeded = $false
$priorRestartPending = Test-NrRestartPending
$failed = $false
$thisRunInstalledWithReboot = $false  # Track if THIS RUN installed something needing reboot (fix issue #2)
$oobKbInstalled = $false
$dotnetKbInstalled = $false
$installTimedOut = $false

# Compute step numbers (fix: (if ...) is invalid syntax, needs plain assignment)
$didPreflight = ((-not $SkipForensics) -and ($iis.Installed -or $SaveEvidence))
$stepTotal = if ($didPreflight) { 4 } else { 3 }
$stepOob = if ($didPreflight) { 2 } else { 1 }
$stepDotnet = if ($didPreflight) { 3 } else { 2 }
$stepRestart = if ($didPreflight) { 4 } else { 3 }

# Disk-space + OS-scoped SSU preflights before downloading/installing
$record = Get-NrUpdateRecord
if (-not $CheckOnly) {
    $disk = Test-NrFreeDiskSpaceForCu -Os $os
    if (-not $disk.Ok) {
        Write-NrLog $disk.Message 'ERROR'
        $diskSkip = $true
        $failed = $true
    }
    else {
        Write-NrLog ("Disk-space preflight OK: ~{0} GB free (need ~{1} GB)." -f $disk.FreeGb, $disk.NeedGb)
    }
    if (-not $AspKeysOnly -and -not $diskSkip -and [int]$os.Build -eq 14393) {
        $script:NrPatchFastPath = Start-NrServer2016PatchFastPath -Os $os -PauseDefender:$PauseDefenderDuringPatch
    }
    # Only log/install SSU prerequisites on the OS they apply to (no n/a spam on other builds).
    if ([int]$os.Build -eq 14393) {
        $ssu = Test-NrServer2016Ssu -Os $os -Record $record
        if ($ssu.Installed) {
            Write-NrLog ("Server 2016 SSU KB{0} already present ({1})." -f $ssu.Kb, $ssu.Source)
        }
        elseif ($ssu.Needed) {
            Write-NrLog ("Server 2016 servicing stack KB{0} is missing; installing before KB5143581 / Dec 2026 LCU work." -f $ssu.Kb) 'WARN'
            $ssuRes = Install-NrCatalogKbSimple -Kb $ssu.Kb -Os $os
            if ($ssuRes.Installed -or $ssuRes.RebootRequired -or $ssuRes.NotApplicable) {
                if ($ssuRes.RebootRequired) {
                    $restartNeeded = $true
                    $thisRunInstalledWithReboot = $true
                }
                $record = Get-NrUpdateRecord
            }
            elseif (-not $ssuRes.Completed -or $ssuRes.Failed) {
                Write-NrLog ("SSU KB{0} install failed; KB5143581 / Dec 2026 LCU may not apply cleanly." -f $ssu.Kb) 'ERROR'
                $failed = $true
            }
        }
    }
    if ([int]$os.Build -eq 17763) {
        $ssu19 = Test-NrServer2019Ssu -Os $os -Record $record
        if ($ssu19.Installed) {
            Write-NrLog ("Server 2019 SSU KB{0} already present ({1})." -f $ssu19.Kb, $ssu19.Source)
        }
        elseif ($ssu19.Needed) {
            Write-NrLog ("Server 2019 servicing stack KB{0} is missing (need CBS stack >= 10.0.17763.{1}); installing before KB5143582 / Dec 2026 LCU work." -f $ssu19.Kb, $Server2019SsuMinRev) 'WARN'
            $ssuRes = Install-NrCatalogKbSimple -Kb $ssu19.Kb -Os $os
            if ($ssuRes.Installed -or $ssuRes.RebootRequired -or $ssuRes.NotApplicable) {
                if ($ssuRes.RebootRequired) {
                    $restartNeeded = $true
                    $thisRunInstalledWithReboot = $true
                }
                $record = Get-NrUpdateRecord
            }
            elseif (-not $ssuRes.Completed -or $ssuRes.Failed) {
                Write-NrLog ("SSU KB{0} install failed; KB5143582 / Dec 2026 LCU may return 0x80240017 until the servicing stack is current." -f $ssu19.Kb) 'ERROR'
                $failed = $true
            }
        }
    }
}

# ---- 1. Out-of-band Windows update ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: Windows update ({2})' -f $stepOob, $stepTotal, $OobFixCve)
Write-Host '================================================================================'
$relText = $(if ($os.Release) { ' ' + $os.Release } else { '' })
Write-NrLog ("Detected: {0}{1}, build {2}.{3}, {4}" -f $os.Caption, $relText, $os.Build, $os.Ubr, $os.Arch)
if ($os.CimBuild -and $os.CimBuild -ne $os.Build) { Write-NrLog ("Registry build {0} and WMI build {1} disagree. Using the registry value." -f $os.Build, $os.CimBuild) 'WARN' }
if ([int]$os.Build -eq 22631) {
    Write-NrLog 'Windows 11 23H2 (build 22631): out-of-band / KB5137286 catalog coverage may be incomplete -- verify patches manually if status looks wrong.' 'WARN'
}
$oobRow = $OobFixTable | Where-Object { $_.Builds -contains $os.Build -and ($null -eq $_.Server -or $_.Server -eq $os.IsServer) } | Select-Object -First 1
$oobStatus = 'NoFix'
$oobDetail = ''
if (-not $oobRow) {
    $oobDetail = if ($os.Build -in 9200, 9600) {
        'Windows Server 2012 / 2012 R2: Microsoft published no fix. Only third-party micropatches (0patch) exist. Plan an upgrade.'
    }
    else { "Build $($os.Build) has no out-of-band update. Upgrade Windows to a supported version." }
    Write-NrLog $oobDetail 'WARN'
}
elseif ($diskSkip) {
    Write-NrLog 'Skipping OOB install due to insufficient disk space.' 'ERROR'
    $oobStatus = 'Missing'
}
else {
    $record = Get-NrUpdateRecord
    $oobStatus = Test-NrOobInstalled -Row $oobRow -Os $os -Record $record
    Write-NrLog ("Matched {0}: needs KB{1} (build {2}.{3} or later): {4}" -f $oobRow.Product, $oobRow.Kb, $os.Build, $oobRow.Ubr, $oobStatus)
    if ($oobStatus -eq 'Missing' -and -not $CheckOnly) {
        if ($priorRestartPending) { Write-NrLog 'A restart is already pending from an earlier update. The install may fail until the server restarts.' 'WARN' }
        $kbs = @($oobRow.Kb, $oobRow.HotpatchKb | Where-Object { $_ })
        $wu = Find-NrOobWuUpdates -Kbs $kbs
        if ($wu -and $wu.Updates.Count) {
            foreach ($u in $wu.Updates) { Write-NrLog ("Windows Update offers: {0}" -f $u.Title) }
            try {
                $ssuWu = @($wu.Updates | Where-Object { Test-NrWuOfferIsSsu -Title ([string]$_.Title) })
                $lcuWu = @($wu.Updates | Where-Object { -not (Test-NrWuOfferIsSsu -Title ([string]$_.Title)) })
                if ($ssuWu.Count -gt 0) {
                    Write-NrLog ("Windows Update: installing {0} servicing-stack update(s) before the LCU." -f $ssuWu.Count)
                    $res = Install-NrWuUpdates -Session $wu.Session -Updates $ssuWu
                    if ($res.Failed -and -not $res.Succeeded) { $failed = $true }
                    if ($res.Succeeded -and $res.RebootRequired) {
                        $restartNeeded = $true
                        $thisRunInstalledWithReboot = $true
                    }
                }
                if ($lcuWu.Count -gt 0) {
                    $res = Install-NrWuUpdates -Session $wu.Session -Updates $lcuWu
                    if ($res.Failed -and -not $res.Succeeded) { $failed = $true }
                    if ($res.Succeeded -and $res.RebootRequired) {
                        $restartNeeded = $true
                        $thisRunInstalledWithReboot = $true
                        $oobKbInstalled = $true
                    }
                }
            }
            catch { Write-NrLog ("Windows Update install failed: {0}" -f $_.Exception.Message) 'ERROR'; $failed = $true }
            $oobStatus = Test-NrOobInstalled -Row $oobRow -Os $os -Record (Get-NrUpdateRecord)
        }
        if ($oobStatus -eq 'Missing') {
            Write-NrLog ("KB{0} is still missing. Trying the Microsoft Update Catalog." -f $oobRow.Kb)
            try {
                $res = Install-NrCatalogFix -Kb $oobRow.Kb -Os $os -FallbackUrl $oobRow.DirectX64Url
                # Requirement b: timeout = not installed
                if (-not $res.Completed) {
                    $installTimedOut = $true
                    $failed = $true
                    Write-NrLog ("KB{0} install timed out or did not complete." -f $oobRow.Kb) 'ERROR'
                }
                elseif ($res.Failed) { 
                    $failed = $true
                }
                elseif ($res.Installed) {
                    # Catalog fallback succeeded after Windows Update failure: clear false failure.
                    $failed = $false
                    if ($res.RebootRequired) {
                        $restartNeeded = $true
                        $thisRunInstalledWithReboot = $true
                        $oobKbInstalled = $true
                    }
                    else {
                        # Even without explicit reboot bit, OOB LCU typically needs restart to activate.
                        $oobKbInstalled = $true
                        $restartNeeded = $true
                        $thisRunInstalledWithReboot = $true
                    }
                    $oobStatus = 'PendingRestart'
                }
            }
            catch { Write-NrLog ("Catalog install of KB{0} failed: {1}" -f $oobRow.Kb, $_.Exception.Message) 'ERROR'; $failed = $true }
        }
        if ($oobStatus -eq 'Missing') { $oobStatus = 'Failed'; $failed = $true }
        Write-NrLog ("KB{0}: {1}" -f $oobRow.Kb, $oobStatus)
    }
    if ($oobStatus -eq 'PendingRestart') { $restartNeeded = $true }
}

# ---- 2. .NET Framework (DotNetUpdate -FrameworkOnly) ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: .NET Framework update (CVE-2026-142748)' -f $stepDotnet, $stepTotal)
Write-Host '================================================================================'
$global:DotNetUpdateResultCode = $null
$global:DotNetUpdateNeedsReview = $false

# Bug fix #3: Capture pending state immediately before .NET install
$dotnetPreRestartPending = Test-NrRestartPending

if ($diskSkip) {
    Write-NrLog 'Skipping .NET Framework install due to insufficient disk space.' 'ERROR'
    $dotnetCode = 1
    $failed = $true
}
else {
    try {
        $text = Get-NrRepoScript 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        # Pass Step 2 staged OOB LCU so Step 3 does not re-run wusa for KB5134786 over KB5143581.
        $stagedWindowsKbs = @()
        if ($oobRow -and ($oobKbInstalled -or $oobStatus -eq 'PendingRestart' -or $oobStatus -eq 'Active')) {
            $stagedWindowsKbs += ('KB{0}' -f $oobRow.Kb)
        }
        $dnParams = @{
            FrameworkOnly = $true
            NoExit = $true
            CheckOnly = [bool]$CheckOnly
        }
        if ($stagedWindowsKbs.Count -gt 0) {
            $dnParams['InstalledWindowsKbs'] = $stagedWindowsKbs
            Write-NrLog ("Passing InstalledWindowsKbs={0} to DotNetUpdate (PendingWindowsReboot={1})." -f ($stagedWindowsKbs -join ','), [bool]$restartNeeded)
        }
        if ($restartNeeded) { $dnParams['PendingWindowsReboot'] = $true }
        $null = & ([scriptblock]::Create($text)) @dnParams
    }
    catch { Write-NrLog ("DotNetUpdate failed: {0}" -f $_.Exception.Message) 'ERROR'; $failed = $true }
    $dotnetCode = $global:DotNetUpdateResultCode
    if ($null -eq $dotnetCode) { $dotnetCode = 1 }
    if ($dotnetCode -eq 1) { $failed = $true }
    if ($dotnetCode -eq 3) {
        $restartNeeded = $true
        Write-NrLog '.NET Framework update reports reboot required (result code 3).'
    }
    if ($global:DotNetUpdateNeedsReview) { $dotnetNeedsReview = $true }
}

# Requirement c: Check if .NET actually installed something this run (bug fix #3)
# Capture state immediately after to avoid OOB false positives
if (($dotnetCode -eq 0 -or $dotnetCode -eq 3) -and -not $CheckOnly) {
    $dotnetPostRestartPending = Test-NrRestartPending
    # If restart is now pending but wasn't before .NET ran, .NET installed something
    if ($dotnetPostRestartPending -and -not $dotnetPreRestartPending) {
        $dotnetKbInstalled = $true
        $thisRunInstalledWithReboot = $true
        $restartNeeded = $true
        Write-NrLog '.NET Framework update installed and requires restart.'
    }
    elseif ($dotnetCode -eq 3) {
        $restartNeeded = $true
        if (-not $oobKbInstalled) { $dotnetKbInstalled = $true; $thisRunInstalledWithReboot = $true }
        Write-NrLog '.NET Framework reports reboot needed (caller-staged Also KB and/or PENDING_REBOOT).'
    }
    elseif ($dotnetPostRestartPending) {
        Write-NrLog '.NET Framework reports success; restart was already pending before .NET ran.'
    }
}

# Verify System.Web.dll file versions (Framework / Framework64 / GAC); NEEDS_REVIEW on disagreement
# unless DotNetUpdate already reported PendingRestart (ResultCode=3) / reboot is pending for staged updates.
$swCheck = Test-NrSystemWebDllFloors -Os $os
$systemWebResultToken = 'OK'
$swReview = Resolve-NrSystemWebReviewForSummary `
    -DllNeedsReview ([bool]$swCheck.NeedsReview) `
    -BelowFloorCount @($swCheck.BelowFloor).Count `
    -DotnetCode ([int]$dotnetCode) `
    -RestartNeeded ([bool]$restartNeeded) `
    -RebootPending (Test-NrRestartPending)
if ($swCheck.NeedsReview) {
    if ($swReview.LogPendingRestart) {
        $systemWebSummary = $swReview.SystemWebSummary
        $systemWebResultToken = $swReview.ResultSystemWeb
        Write-NrLog 'System.Web.dll below floor with reboot pending -- PendingRestart (not NEEDS_REVIEW).' 'WARN'
    }
    else {
        $dotnetNeedsReview = $true
        $systemWebSummary = $swReview.SystemWebSummary
        $systemWebResultToken = $swReview.ResultSystemWeb
        Write-NrLog 'System.Web.dll file version and KB/WU status disagree or are below floor -- NEEDS_REVIEW.' 'WARN'
    }
}
elseif ($swCheck.Checked -gt 0) {
    $systemWebSummary = ("OK ({0} copy(ies) checked)" -f $swCheck.Checked)
}
elseif ($swCheck.Found -gt 0) {
    # Unpinned .NET 4.6.x floor: still report inventory so summary matches DotNetUpdate.
    $systemWebSummary = ("{0} copy(ies) found (floor unpinned; KB/UBR authoritative)" -f $swCheck.Found)
}
else {
    $systemWebSummary = 'no System.Web.dll copies found'
}
if ($swCheck.StaleW3wp.Count -gt 0) {
    $restartNeeded = $true
    $systemWebSummary = "$systemWebSummary; stale w3wp needs recycle/reboot"
}
$dotnetText = switch ($dotnetCode) {
    0 { 'installed' }
    3 { 'installed (restart needed)' }
    2 { 'missing, or no fix for this Windows version (see above)' }
    default { 'error (see above)' }
}

# ---- ASP.NET keys (audit always with CheckOnly+IIS; rotation only after patches confirmed) ----
if (($AuditAspKeys -or $RotateAspKeys) -and -not $iis.Installed) {
    Write-NrLog 'ASP.NET keys: not applicable (IIS not present)'
    $aspKeysSummary = 'not applicable (IIS not present)'
}
elseif ($AuditAspKeys -or $RotateAspKeys) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog 'ASP.NET machineKey / AutoGenKeys'
    Write-Host '================================================================================'
    if ($AuditAspKeys) {
        try {
            $audit = Invoke-NrAspKeyAudit
            $aspKeysSummary = $audit.Summary
        }
        catch {
            Write-NrLog ("ASP.NET key audit failed: {0}" -f $_.Exception.Message) 'ERROR'
            $aspKeysSummary = 'audit error'
            $aspKeysFailed = $true
        }
    }
    if ($RotateAspKeys) {
        $patchGate = Test-NrPatchesReadyForAspKeyRotation -OobStatus $oobStatus -DotnetCode $dotnetCode -AspKeysOnlyMode:$false
        if (-not $patchGate.Ready) {
            Write-NrLog ("ASP.NET key rotation deferred: {0}" -f $patchGate.Reason) 'WARN'
            $aspKeysSummary = "rotation deferred ({0})" -f $patchGate.Reason
        }
        else {
            Write-NrLog ("ASP.NET key rotation: {0}" -f $patchGate.Reason)
            # Recycle app pools in combined mode too so old keys do not stay live in w3wp.exe.
            $rot = Invoke-NrAspKeyRotation -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds `
                -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint -RecycleAppPools `
                -ConvertToAutoGen:$ConvertExplicitKeysToAutoGen
            $aspKeysSummary = $rot.Summary
            if ($rot.RecycledPools -gt 0) {
                $aspKeysSummary = "{0}; recycled {1} app pool(s)" -f $aspKeysSummary, $rot.RecycledPools
            }
            if (@($rot.Results | Where-Object { $_.Action -match 'error' }).Count -gt 0) { $aspKeysFailed = $true }
        }
    }
}

# ---- 3. Restart ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: Restart decision' -f $stepRestart, $stepTotal)
Write-Host '================================================================================'
if (Test-NrRestartPending) { $restartNeeded = $true }

# Log interactive sessions but do NOT block reboot (fix issue #3)
try {
    $sessions = @(quser 2>$null | Select-Object -Skip 1)
    if ($sessions.Count -gt 0) {
        $users = @($sessions | ForEach-Object {
            $parts = $_ -split '\s+', 5
            if ($parts.Count -ge 2) { $parts[1] }
        }) | Where-Object { $_ }
        if ($users.Count -gt 0) {
            Write-NrLog ("Interactive sessions logged in: {0}" -f ($users -join ', ')) 'INFO'
        }
    }
} catch { }

# Build partial failure note for decision function
$partialFailureNote = ''
if ($failed) {
    $installedKbs = @()
    if ($oobKbInstalled) { $installedKbs += "KB$($oobRow.Kb)" }
    if ($dotnetKbInstalled) { $installedKbs += '.NET Framework' }
    if ($installedKbs.Count -gt 0) {
        $partialFailureNote = "one install failed; restarting to activate $($installedKbs -join ', ')"
    }
}

# Always drop stale pending-reboot.json after a reboot (including -CheckOnly). Never fails the run.
Clear-NrStalePendingRebootMarker

# Record / honor lightweight pending-reboot marker so a follow-up -Reboot run this boot
# can schedule the restart that an earlier Repair-NemesIIS run (without -Reboot) staged.
$priorScriptPendingReboot = $false
if (-not $CheckOnly) {
    if ($thisRunInstalledWithReboot) {
        $markerKbs = @()
        if ($oobRow -and ($oobKbInstalled -or $oobStatus -eq 'PendingRestart')) { $markerKbs += $oobRow.Kb }
        if ($dotnetKbInstalled) { $markerKbs += 'dotnet' }
        Set-NrPendingRebootMarker -Kbs $markerKbs
    }
    elseif (Test-NrPendingRebootMarker) {
        $priorScriptPendingReboot = $true
        Write-NrLog 'Pending-reboot marker from an earlier Repair-NemesIIS run this boot is present; -Reboot may schedule the restart.'
        if ($restartNeeded -eq $false -and (Test-NrRestartPending)) { $restartNeeded = $true }
    }
}

# Refresh iis2bleed summary with final OOB status (PendingRestart vs missing).
$iis2bleedSummary = Get-NrIis2BleedSummary -Os $os -OobStatus $oobStatus

# Call the decision function (bug fix #1: clean if/elseif chain)
if ($script:NrStrongCompromise) {
    $rebootResult = [pscustomobject]@{
        Decision = 'No'
        Reason = 'ISOLATE AND REBUILD -- strong compromise indicators; automatic reboot blocked (patching does not invalidate stolen keys; rotation does not remove webshells/persistence)'
        DelaySeconds = 0
        RebootTimeLocal = $null
    }
}
else {
    $rebootResult = Get-NrRebootDecision `
        -RestartNeeded $restartNeeded `
        -CheckOnlyMode $CheckOnly `
        -RebootRequested $Reboot `
        -InstallTimedOut $installTimedOut `
        -ThisRunInstalledWithReboot $thisRunInstalledWithReboot `
        -PriorScriptPendingReboot $priorScriptPendingReboot `
        -Failed $failed `
        -OobKbInstalled $oobKbInstalled `
        -DotnetKbInstalled $dotnetKbInstalled `
        -ExposureResult $exposure.Result `
        -IgnoreExchange:$IgnoreExchange `
        -IgnoreRds:$IgnoreRds `
        -IgnoreCluster:$IgnoreCluster `
        -IgnoreSharePoint:$IgnoreSharePoint `
        -RebootWindowMinutes $RebootWindowMinutes `
        -ServicingWaitMinutes $ServicingWaitMinutes `
        -PartialFailureNote $partialFailureNote
}

$rebootDecision = $rebootResult.Decision
$rebootReason = $rebootResult.Reason
$rebootDelaySeconds = $rebootResult.DelaySeconds
$rebootTimeLocal = $rebootResult.RebootTimeLocal
$doReboot = ($rebootDecision -eq 'Yes')

# Set reboot text based on decision
if ($restartNeeded) {
    $rebootText = 'NEEDED - the fixes are not active until the server restarts'
    if ($rebootDecision -eq 'No') {
        $rebootText = "NEEDED but BLOCKED - $rebootReason"
    }
}
else {
    $rebootText = 'not needed'
}

# Explicit decision logging (fix issue #6)
Write-NrLog ("REBOOT DECISION: {0} - {1}" -f $rebootDecision, $rebootReason)

if ($doReboot) {
    $msg = "NemesIIS repair: restarting to finish $OobFixCve and CVE-2026-142748 updates."
    if ($os -and [int]$os.Build -eq 14393) {
        Write-NrLog 'Server 2016: expect a 5-10 minute poqexec delay before reboot, then 1-2 TrustedInstaller follow-up reboots before Setup logs the KB as Installed.' 'WARN'
        Wait-NrPoqexecSettle -MaxSeconds 600
    }
    $rb = Invoke-NrReboot -DelaySeconds $rebootDelaySeconds -Comment $msg
    if ($rb.Started) {
        $tzName = (Get-TimeZone).StandardName
        $rebootText = "SCHEDULED in {0} seconds (ETA {1:yyyy-MM-dd HH:mm:ss} {2}) - shutdown /a cancels it" -f $rebootDelaySeconds, $rebootTimeLocal, $tzName
        if (-not $rb.Event1074) {
            Write-NrLog 'Reboot command started but Event ID 1074 was not confirmed yet.' 'WARN'
        }
    }
    else {
        $rebootText = "NEEDED - shutdown.exe failed to start"
        $doReboot = $false
    }
}

if (-not $CheckOnly -and -not $failed) {
    Clear-NrStagedPackageFolders
}

# Crisp final summary (-CheckOnly uses the same codes: 2 when patches are still needed)
$finalCode = Get-NrRepairExitCode `
    -Failed $failed `
    -AspKeysFailed $aspKeysFailed `
    -StrongCompromise ([bool]$script:NrStrongCompromise) `
    -DotnetNeedsReview $dotnetNeedsReview `
    -OobStatus $oobStatus `
    -DotnetCode ([int]$dotnetCode) `
    -RestartNeeded $restartNeeded `
    -DoReboot $doReboot

Write-Host ''
Write-Host '================================================================================'
Write-Host 'SUMMARY'
Write-Host '================================================================================'
Write-Host ("{0} | {1} | Build {2}.{3}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr)

# Windows update status
$oobLine = switch ($oobStatus) {
    'Active' { 'Installed' }
    'PendingRestart' { 'Installed (PendingRestart)' }
    'Missing' { if ($CheckOnly) { 'Missing' } else { 'Failed' } }
    'Failed' { 'Failed' }
    'NoFix' { "No fix for this Windows" }
}
Write-Host ("{0}: {1}" -f $OobFixCve, $oobLine)

# .NET update status (PendingRestart from DotNetUpdate must not flip to NEEDS_REVIEW pre-reboot)
$dotnetLine = if ($dotnetNeedsReview) { 'NEEDS_REVIEW (KB/WU vs System.Web.dll disagree or below floor)' }
elseif ($dotnetCode -eq 3) { 'Installed (PendingRestart)' }
elseif ($dotnetCode -eq 0) { 'Installed' }
elseif ($dotnetCode -eq 2) {
    if ($oobStatus -eq 'NoFix') { 'No fix for this Windows' }
    else { 'Missing' }
}
else { 'Failed' }
Write-Host ("CVE-2026-142748: {0}" -f $dotnetLine)
Write-Host ("System.Web.dll: {0}" -f $systemWebSummary)
Write-Host ("{0}" -f $iis2bleedSummary)

# Restart line
if ($doReboot) {
    $tzAbbr = (Get-TimeZone).StandardName -replace '\s*(Standard|Daylight)\s*Time', ''
    Write-Host ("Restart: Yes at {0:h:mm tt} {1} (random within {2} min)" -f $rebootTimeLocal, $tzAbbr, $RebootWindowMinutes)
} elseif ($restartNeeded) {
    Write-Host ("Restart: No - {0}" -f $rebootReason)
} else {
    Write-Host "Restart: Not needed"
}

Write-Host ("Compromise: {0}" -f $script:NrCompromiseSummary)
Write-Host ("ASP.NET Keys: {0}" -f $aspKeysSummary)
Write-Host ("InterimMitigate: {0}" -f $interimSummary)
foreach ($n in @($triage.Notes | Select-Object -First 5)) {
    Write-Host ("Exposure: {0}" -f $n)
}

# Exit code
$statusText = switch ($finalCode) {
    0 { 'patched' }
    1 { 'error' }
    2 { 'not fully patched / needs review' }
    3 { 'patched, restart needed' }
}
Write-Host ("Exit code: {0} ({1})" -f $finalCode, $statusText)
# Machine-readable summary line for ScreenConnect / Automate / RMM parsing
$resultDotnetToken = if ($dotnetNeedsReview) { 'NEEDS_REVIEW' } else { [string]$dotnetCode }
$resultSystemWebToken = if ($dotnetNeedsReview) { 'NEEDS_REVIEW' } elseif ($systemWebResultToken -eq 'PendingRestart') { 'PendingRestart' } else { 'OK' }
$restartToken = if ($doReboot) { 'SCHEDULED' } elseif ($restartNeeded) { 'NEEDED' } else { 'NO' }
$iis2Token = if ($iis2bleedSummary -match 'not affected|covered|PendingRestart|staged') { 'OK' } else { 'CHECK' }
$keysResultToken = if ($aspKeysSummary -eq 'not applicable (IIS not present)') { 'n/a' } else { $aspKeysSummary }
$resultLine = ('RESULT: exit={0} oob={1} dotnet={2} systemweb={3} restart={4} keys={5} compromise={6} iis2bleed={7}' -f `
    $finalCode, $oobStatus, $resultDotnetToken, $resultSystemWebToken, `
    $restartToken, $keysResultToken, $script:NrCompromiseSummary, $iis2Token)
Write-Host '================================================================================'
Write-NrAutomateFooter -ResultLine $resultLine -LogPath $logPath -Summary ([ordered]@{
        Timestamp    = (Get-Date).ToString('o')
        Computer     = $env:COMPUTERNAME
        Script       = 'Repair-NemesIIS'
        SuiteVersion = $ScriptVersion
        Result       = $resultLine
        ExitCode     = $finalCode
        Oob          = $oobStatus
        Dotnet       = $resultDotnetToken
        SystemWeb    = $resultSystemWebToken
        Restart      = $restartToken
        Keys         = $aspKeysSummary
        Compromise   = $script:NrCompromiseSummary
        Iis2Bleed    = $iis2Token
        StrongIoc    = [bool]$script:NrStrongCompromise
        CheckOnly    = [bool]$CheckOnly
        LogPath      = $logPath
    })
Write-Host ''

Close-NrLog
Release-NrSingleInstance
Complete-NemesIISRepair $finalCode
return

} finally {
    try { Stop-NrServer2016PatchFastPath -State $script:NrPatchFastPath } catch { }
    Release-NrSingleInstance
}
