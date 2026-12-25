#Requires -Version 5.1
<#
.SYNOPSIS
    Report unquoted service paths and the next step for each one.

.DESCRIPTION
    A service whose binary path contains a space and is not wrapped in quotes
    can be started from an earlier folder in that path. This check lists those
    services. Windows Defender and Sense are called out and left alone.

    When Users, Everyone, or Authenticated Users can write one of the split
    folders, the line includes an elevated sc.exe command that quotes the
    binary. The script does not change the service.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands).

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage).
#>
[CmdletBinding()]
param(
    [switch]$Exit,
    [switch]$NoExit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'UnquotedServicePath'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'UNQUOTED_PATHS' }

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
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$write = [Security.AccessControl.FileSystemRights]'Write,Modify,FullControl,Delete,CreateFiles,AppendData,CreateDirectories,WriteData'
$rows = New-Object System.Collections.Generic.List[object]

function Complete-UnquotedRun {
    param([int]$Code)
    Write-ScResult -Code $Code
    
    Write-ScResult -Code $Code
if ($Exit) { Write-ScResult -Code $Code; exit $Code }
    if ($NoExit) { return }
    if ($PSCommandPath) { Write-ScResult -Code $Code; exit $Code }
}

Get-CimInstance Win32_Service | ForEach-Object {
    $name = $_.Name
    $p = [string]$_.PathName
    if (-not $p -or $p.StartsWith('"')) { return }
    if ($p -notmatch '(?i)^(.*\.exe)\b') { return }
    $exe = $Matches[1]
    $rest = $p.Substring($Matches[0].Length).Trim()
    if ($exe -notmatch ' ') { return }

    $platform = ($name -match '^(Sense|DefenderUpdateSvc|WinDefend|MDCoreSvc|WdNisSvc)$') -or ($exe -match '(?i)\\Microsoft\\Windows Defender|Windows Defender Advanced Threat Protection\\')
    if ($platform) {
        $rows.Add([pscustomobject]@{
            Name   = $name
            Status = 'leave it - Windows platform'
            Exe    = $exe
            Next   = 'Do not quote this one. Windows ships it unquoted, and a quote can break Defender or Sense.'
            Bad    = $false
        }) | Out-Null
        return
    }

    $bits = $exe.Split(' ')
    $built = ''
    $dirs = @()
    foreach ($bit in $bits[0..($bits.Length - 2)]) {
        $built = if ($built) { "$built $bit" } else { $bit }
        $folder = Split-Path -Parent "$built.exe"
        if ($folder -and $dirs -notcontains $folder) { $dirs += $folder }
    }

    $writers = @()
    $unreadable = @()
    foreach ($folder in $dirs) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        try {
            $acl = Get-Acl -LiteralPath $folder
        } catch {
            $unreadable += $folder
            continue
        }
        foreach ($ace in @($acl.Access)) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $id = [string]$ace.IdentityReference
            if ($id -notmatch '(^|\\)(Everyone|Users|Authenticated Users)$') { continue }
            if (($ace.FileSystemRights -band $write) -ne 0) { $writers += "$id can write $folder" }
        }
    }
    $writers = @($writers | Select-Object -Unique)

    $image = '"' + $exe + '"'
    if ($rest) { $image = $image + ' ' + $rest }
    $quote = '& "$env:SystemRoot\System32\sc.exe" config ''' + ($name -replace "'", "''") + ''' binPath= ''' + ($image -replace "'", "''") + ''''

    if ($writers) {
        $rows.Add([pscustomobject]@{
            Name   = $name
            Status = ($writers -join '; ')
            Exe    = $exe
            Next   = "Quote the binary, then restart the service if it was running. Review this first. It is not applied by the check.`n  $quote"
            Bad    = $true
        }) | Out-Null
    } elseif ($unreadable) {
        $rows.Add([pscustomobject]@{
            Name   = $name
            Status = ('could not read ACL on ' + ($unreadable -join ' | '))
            Exe    = $exe
            Next   = "Re-run elevated, then quote the binary if a user can write a split folder.`n  $quote"
            Bad    = $true
        }) | Out-Null
    } else {
        $checked = if ($dirs) { $dirs -join ' | ' } else { 'no folder' }
        $rows.Add([pscustomobject]@{
            Name   = $name
            Status = "no user write on $checked"
            Exe    = $exe
            Next   = 'No change. The path is unquoted, but Users, Everyone, and Authenticated Users cannot write those folders.'
            Bad    = $false
        }) | Out-Null
    }
}

if ($rows.Count -eq 0) {
    Write-ScHost 'Safe'
    Write-ScHost 'No service needs a quote.'
    Complete-UnquotedRun -Code 0
    return
}

$bad = @($rows | Where-Object { $_.Bad })
if ($bad.Count -gt 0) {
    Write-ScHost 'Action needed'
} else {
    Write-ScHost 'Safe'
}
foreach ($row in $rows) {
    Write-ScHost ("$($row.Name) - $($row.Status) - $($row.Exe)")
    Write-ScHost ("  Next: $($row.Next)")
}
if ($bad.Count -gt 0) {
    Complete-UnquotedRun -Code 1
} else {
    Complete-UnquotedRun -Code 0
}
