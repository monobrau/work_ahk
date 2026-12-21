<#
.SYNOPSIS
    Pull AD computer names and check Webroot leftovers via C$ admin shares.

.DESCRIPTION
    Run from a DC or RSAT box as Domain Admin. Imports computer objects from
    Active Directory (or a name list), then probes each host's administrative
    share for WRSA.exe, ProgramData\WRData, and the GPO uninstall log.
    WRSVC status is queried via the Service Control Manager (same admin
    rights as C$), not from the share itself. File presence is not "running."
    LastLogon is AD lastLogonTimestamp (replicated; can lag 9-14 days).
    Do not disable computer accounts from a no-ping row alone.

    Unreachable or admin$-blocked hosts are reported; that is not proof Webroot
    is gone. Do not commit live client names or site keys.

.PARAMETER Domain
    AD DNS name. Defaults to the current domain.

.PARAMETER ComputerName
    Check only these names (skips the AD query).

.PARAMETER InputFile
    Text file of computer names, one per line.

.PARAMETER IncludeServers
    Include OS names that contain Server. Default is workstations only
    (plus computers with a blank OperatingSystem).

.PARAMETER SkipPing
    Do not ICMP-ping first. Use when ICMP is blocked but C$ works.

.PARAMETER ThrottleLimit
    Parallel host checks. Default: 20.

.PARAMETER PingMs
    ICMP timeout in milliseconds. Default: 400. Test-Connection is not used
    (it is slow on offline hosts).

.PARAMETER OutputPath
    CSV path. Default: C:\Windows\Temp\Webroot-Fleet-Status.csv

.PARAMETER Exit
    Accepted for ScToolLauncher Commands pastes. Ignored.

.PARAMETER NoExit
    Accepted for ScToolLauncher PowerShell pastes. Ignored.

.EXAMPLE
    .\Get-WebrootFleetStatus.ps1
    .\Get-WebrootFleetStatus.ps1 -Domain contoso.com
    .\Get-WebrootFleetStatus.ps1 -ComputerName PC01,PC02
#>

[CmdletBinding()]
param(
    [string]$Domain,

    [string[]]$ComputerName,

    [string]$InputFile,

    [switch]$IncludeServers,

    [switch]$SkipPing,

    [int]$ThrottleLimit = 20,

    [int]$PingMs = 400,

    [string]$OutputPath = 'C:\Windows\Temp\Webroot-Fleet-Status.csv',

    [switch]$Exit,

    [switch]$NoExit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'WebrootUninstallGpo'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'OK'; 1 = 'ERROR' }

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



Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$null = $Exit
$null = $NoExit

$names = New-Object System.Collections.Generic.List[string]
$osByName = @{}
$logonByName = @{}

function Convert-AdFileTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        if ($Value -is [datetime]) {
            if ($Value.Year -lt 1990) { return $null }
            return $Value
        }
        $n = 0L
        if ($Value -is [int] -or $Value -is [long] -or $Value -is [int64] -or $Value -is [uint64]) {
            $n = [int64]$Value
        }
        elseif (-not [int64]::TryParse(([string]$Value).Trim(), [ref]$n)) {
            $dt = [datetime]$Value
            if ($dt.Year -lt 1990) { return $null }
            return $dt
        }
        if ($n -le 0) { return $null }
        $dt = [datetime]::FromFileTime($n)
        if ($dt.Year -lt 1990) { return $null }
        return $dt
    }
    catch {
        return $null
    }
}

function Get-AdPropertyValue {
    param($Object, [string[]]$Names)
    foreach ($name in $Names) {
        $prop = $Object.PSObject.Properties[$name]
        if ($prop -and $null -ne $prop.Value) { return $prop.Value }
    }
    return $null
}

function Format-AdLastLogon {
    param($Timestamp, $ThisDcLogon)
    $a = Convert-AdFileTime $Timestamp
    $b = Convert-AdFileTime $ThisDcLogon
    $best = $a
    if ($b -and (-not $best -or $b -gt $best)) { $best = $b }
    if (-not $best) { return '' }
    return $best.ToString('yyyy-MM-dd HH:mm')
}

if ($ComputerName) {
    foreach ($n in $ComputerName) {
        $t = ([string]$n).Trim()
        if ($t) { [void]$names.Add($t) }
    }
}

if ($InputFile) {
    if (-not (Test-Path -LiteralPath $InputFile)) {
        throw "Input file not found: $InputFile"
    }
    Get-Content -LiteralPath $InputFile | ForEach-Object {
        $t = $_.Trim()
        if ($t -and $t -notmatch '^\s*#') { [void]$names.Add($t) }
    }
}

if ($names.Count -eq 0) {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "ActiveDirectory module is missing. Install RSAT, or pass -ComputerName / -InputFile."
    }
    Import-Module ActiveDirectory -ErrorAction Stop
    if (-not $Domain) {
        $Domain = ([System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()).Name
    }
    Write-ScHost ("Loading computers from AD domain $Domain ...")
    $comps = @(Get-ADComputer -Server $Domain -Filter { Enabled -eq $true } -Properties DNSHostName, OperatingSystem, lastLogonTimestamp, lastLogon)
    foreach ($c in $comps) {
        $os = [string]$c.OperatingSystem
        if (-not $IncludeServers -and $os -and $os -match 'Server') { continue }
        $n = [string]$c.DNSHostName
        if (-not $n) { $n = [string]$c.Name }
        if (-not $n) { continue }
        [void]$names.Add($n)
        $osByName[$n] = $os
        $ts = Get-AdPropertyValue -Object $c -Names @('lastLogonTimestamp', 'LastLogonTimestamp')
        $ll = Get-AdPropertyValue -Object $c -Names @('lastLogon', 'LastLogon')
        $logonByName[$n] = Format-AdLastLogon $ts $ll
    }
}

$unique = @($names | Select-Object -Unique)
$total = $unique.Count
if ($ThrottleLimit -lt 1) { $ThrottleLimit = 1 }
Write-ScHost ("Checking $total host(s) via C`$ (parallel $ThrottleLimit, ping ${PingMs}ms) ...")

$work = {
    param($HostName, $OperatingSystem, $LastLogon, $SkipPing, $PingMs)

    function Test-FastPing {
        param([string]$Name, [int]$TimeoutMs)
        try {
            $ping = New-Object System.Net.NetworkInformation.Ping
            $reply = $ping.Send($Name, $TimeoutMs)
            return ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
        }
        catch {
            return $false
        }
    }
    function Test-SharePath {
        param([string]$Unc)
        try {
            return [bool](Test-Path -LiteralPath $Unc -ErrorAction Stop)
        }
        catch {
            return $false
        }
    }
    function Get-WrsvcStatus {
        param([string]$Name)
        try {
            $c = New-Object System.ServiceProcess.ServiceController('WRSVC', $Name)
            try {
                return [string]$c.Status
            }
            finally {
                $c.Dispose()
            }
        }
        catch {
            $m = [string]$_.Exception.Message
            if ($m -match '(?i)cannot find|does not exist|not found') { return 'none' }
            return 'query failed'
        }
    }

    if (-not $SkipPing) {
        $reachable = Test-FastPing -Name $HostName -TimeoutMs $PingMs
        if (-not $reachable) {
            return [pscustomobject]@{
                Computer        = $HostName
                OperatingSystem = $OperatingSystem
                LastLogon       = $LastLogon
                Reachable       = $false
                AdminShare      = $false
                WrsvcStatus     = ''
                WrsaPresent     = $false
                WrDataPresent   = $false
                GpoLog          = $false
                Note            = 'no ping'
            }
        }
    }

    $wrsvc = Get-WrsvcStatus -Name $HostName
    $cRoot = "\\$HostName\C$"
    $share = Test-SharePath -Unc "$cRoot\Windows"
    if (-not $share) {
        return [pscustomobject]@{
            Computer        = $HostName
            OperatingSystem = $OperatingSystem
            LastLogon       = $LastLogon
            Reachable       = $true
            AdminShare      = $false
            WrsvcStatus     = $wrsvc
            WrsaPresent     = $false
            WrDataPresent   = $false
            GpoLog          = $false
            Note            = 'admin share failed'
        }
    }

    $wrsa = (Test-SharePath -Unc "$cRoot\Program Files (x86)\Webroot\WRSA.exe") -or
    (Test-SharePath -Unc "$cRoot\Program Files\Webroot\WRSA.exe")
    $wrdata = Test-SharePath -Unc "$cRoot\ProgramData\WRData"
    $gpoLog = Test-SharePath -Unc "$cRoot\Windows\Temp\Webroot-GPO-Uninstall.log"

    return [pscustomobject]@{
        Computer        = $HostName
        OperatingSystem = $OperatingSystem
        LastLogon       = $LastLogon
        Reachable       = $true
        AdminShare      = $true
        WrsvcStatus     = $wrsvc
        WrsaPresent     = $wrsa
        WrDataPresent   = $wrdata
        GpoLog          = $gpoLog
        Note            = ''
    }
}

$pool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit)
$pool.Open()
$jobs = New-Object System.Collections.Generic.List[object]
foreach ($hostName in $unique) {
    $os = ''
    $ll = ''
    if ($osByName.ContainsKey($hostName)) { $os = $osByName[$hostName] }
    if ($logonByName.ContainsKey($hostName)) { $ll = $logonByName[$hostName] }
    $ps = [powershell]::Create().AddScript($work).AddArgument($hostName).AddArgument($os).AddArgument($ll).AddArgument([bool]$SkipPing).AddArgument($PingMs)
    $ps.RunspacePool = $pool
    $jobs.Add([pscustomobject]@{ Pipe = $ps; Handle = $ps.BeginInvoke() })
}

$rows = New-Object System.Collections.Generic.List[object]
$done = 0
while ($jobs.Count -gt 0) {
    $left = New-Object System.Collections.Generic.List[object]
    foreach ($j in $jobs) {
        if ($j.Handle.IsCompleted) {
            try {
                $result = $j.Pipe.EndInvoke($j.Handle)
                if ($null -ne $result) {
                    foreach ($r in $result) {
                        if ($null -ne $r) { [void]$rows.Add($r) }
                    }
                }
            }
            catch {
                $rows.Add([pscustomobject]@{
                        Computer        = '?'
                        OperatingSystem = ''
                        LastLogon       = ''
                        Reachable       = $false
                        AdminShare      = $false
                        WrsvcStatus     = ''
                        WrsaPresent     = $false
                        WrDataPresent   = $false
                        GpoLog          = $false
                        Note            = $_.Exception.Message
                    })
            }
            finally {
                $j.Pipe.Dispose()
            }
            $done++
            Write-Progress -Activity 'Webroot fleet check' -Status "$done / $total" -PercentComplete (($done / [math]::Max($total, 1)) * 100)
        }
        else {
            $left.Add($j)
        }
    }
    $jobs = $left
    if ($jobs.Count -gt 0) { Start-Sleep -Milliseconds 50 }
}

$pool.Close()
$pool.Dispose()
Write-Progress -Activity 'Webroot fleet check' -Completed

# PS 5.1: @($List[object] of PSCustomObject) throws "Argument types do not match"
if ($rows.Count -gt 0) {
    $out = $rows.ToArray()
}
else {
    $out = @()
}
$present = @($out | Where-Object { $_.WrsaPresent -or $_.WrDataPresent }).Count
$clear = @($out | Where-Object { $_.AdminShare -and -not $_.WrsaPresent -and -not $_.WrDataPresent }).Count
$down = @($out | Where-Object { -not $_.AdminShare }).Count
$running = @($out | Where-Object { $_.WrsvcStatus -eq 'Running' }).Count
$stopped = @($out | Where-Object { $_.WrsvcStatus -eq 'Stopped' }).Count
$cutoff = (Get-Date).AddDays(-90)
$stale = @($out | Where-Object {
        $_.LastLogon -and ([datetime]$_.LastLogon -lt $cutoff)
    }).Count

Write-ScHost ''
Write-ScHost "=== Webroot fleet status ==="
Write-ScHost ("Hosts: $total  WRSVC running: $running  stopped: $stopped  Files leftover: $present  Clear (share OK): $clear  Unreachable/no share: $down  LastLogon >90d: $stale")
if ($out.Count -gt 0) {
    $shown = 0
    foreach ($row in @($out | Sort-Object WrsvcStatus, WrsaPresent, AdminShare, Computer -Descending)) {
        Write-ScToolLog ("{0} wrsvc={1} wrsa={2} share={3} wrdata={4}" -f $row.Computer, $row.WrsvcStatus, $row.WrsaPresent, $row.AdminShare, $row.WrDataPresent)
        if ($shown -lt 12) {
            Write-ScHost ("{0} wrsvc={1} wrsa={2}" -f $row.Computer, $row.WrsvcStatus, $row.WrsaPresent)
            $shown++
        }
    }
    if ($out.Count -gt $shown) {
        Write-ScHost ("... {0} more host(s) in the log/CSV" -f ($out.Count - $shown))
    }
}
try {
    $dir = Split-Path -Parent $OutputPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    if ($out.Count -gt 0) {
        $out | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
        Write-ScHost ("CSV: $OutputPath")
    }
    else {
        Write-Warning 'No host results to export.'
    }
}
catch {
    Write-Warning ("CSV not written: $($_.Exception.Message)")
}
