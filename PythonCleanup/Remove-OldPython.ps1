#Requires -Version 5.1
<#
.SYNOPSIS
    Report or uninstall end-of-life and vulnerable official Python installs.

.DESCRIPTION
    Finds Python Software Foundation installs in the uninstall registry and
    the Microsoft Store. End-of-life branches (3.10 and older, including
    Python 2) and supported branches older than the newest python.org
    release are removed only with -Remove. If python.org cannot be read,
    the fallback floors from 2026-10-25 are used. The Python Launcher and component entries
    (pip, Tcl/Tk, documentation) are left for the product uninstaller.
    Anaconda, Miniconda, and copies bundled inside other programs are not
    touched. Does not install a replacement.

.PARAMETER Remove
    Uninstall every install classified as end of life or vulnerable.

.PARAMETER CheckOnly
    Report only. This is also the default.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands).
#>
[CmdletBinding()]
param(
    [switch]$Remove,
    [switch]$CheckOnly,
    [switch]$Exit
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'PythonCleanup'
$script:ScConsoleBudget = 3200
$script:ScConsoleUsed = 0
$script:ScMaxStdoutLine = 100
$script:ScLogKeep = 30
$script:ScLogDir = $null
$script:ScLogPath = $null
$script:ScResultPrinted = $false
$script:ScHeadlines = @{ 0 = 'CLEAN'; 1 = 'ERROR'; 2 = 'REMNANTS_PRESENT' }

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



$ErrorActionPreference = 'Continue'

# Fallback when python.org cannot be read. Published 2026-10-25.
# https://devguide.python.org/versions/
$script:SecureFloor = @{
    '3.11' = [version]'3.11.18'
    '3.12' = [version]'3.12.16'
    '3.13' = [version]'3.13.18'
    '3.14' = [version]'3.14.10'
    '3.15' = [version]'3.15.2'
}
$script:FloorDate = 'fallback 2026-10-25'

function Update-PythonSecurityFloors {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    }
    catch { }
    try {
        $wc = New-Object Net.WebClient
        $wc.Headers.Add('User-Agent', 'PythonCleanup')
        $raw = $wc.DownloadString('https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false')
        $parsed = @($raw | ConvertFrom-Json)
        # Windows PowerShell 5.1 can leave the JSON array as one nested array.
        if ($parsed.Count -eq 1 -and $parsed[0] -is [System.Array]) { $parsed = $parsed[0] }
        $releases = $parsed
    }
    catch {
        Write-PyLine ("python.org release list was not read. Using floors from {0}." -f $script:FloorDate)
        return
    }
    $best = @{}
    foreach ($rel in $releases) {
        $name = [string]$rel.name
        if ($name -notmatch '^Python (\d+)\.(\d+)\.(\d+)$') { continue }
        $ver = [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
        if ($ver.Major -ne 3 -or $ver.Minor -le 10) { continue }
        $branch = '{0}.{1}' -f $ver.Major, $ver.Minor
        if (-not $best.ContainsKey($branch) -or $ver -gt $best[$branch]) {
            $best[$branch] = $ver
        }
    }
    if ($best.Count -eq 0) {
        Write-PyLine ("python.org release list had no supported branches. Using floors from {0}." -f $script:FloorDate)
        return
    }
    $script:SecureFloor = $best
    $script:FloorDate = 'python.org'
}

function Write-PyLine {
    param([string]$Message)
    Write-ScHost $Message
}

function Test-IsAdmin {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-PythonCoreName {
    param([string]$Name, [string]$Publisher)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if ($Name -notmatch '^Python\s+\d+\.\d+(?:\.\d+)?(?:\s+\((?:64|32)-bit\))?$') { return $false }
    if ($Publisher -and $Publisher -notmatch 'Python Software Foundation') { return $false }
    return $true
}

function ConvertTo-PythonVersion {
    param([string]$Text)
    if ($Text -match '(\d+)\.(\d+)\.(\d+)') {
        return [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
    }
    if ($Text -match '(\d+)\.(\d+)') {
        return [version]('{0}.{1}.0' -f $Matches[1], $Matches[2])
    }
    return $null
}

function Get-FileVersion {
    param([string]$Path)
    try {
        $info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    }
    catch {
        Write-Debug $_.Exception.Message
        return $null
    }
    foreach ($text in @($info.ProductVersion, $info.FileVersion)) {
        $parsed = ConvertTo-PythonVersion $text
        # Installer build numbers such as 3.12.4150.0 are not the CPython patch.
        if ($parsed -and $parsed.Build -ge 0 -and $parsed.Build -lt 100) { return $parsed }
    }
    return $null
}

function Get-PythonExeVersion {
    param([string]$InstallLocation)
    if ([string]::IsNullOrWhiteSpace($InstallLocation)) { return $null }
    $exe = Join-Path $InstallLocation.TrimEnd('\') 'python.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    $fromFile = Get-FileVersion -Path $exe
    if ($fromFile) { return $fromFile }
    try {
        $output = & $exe -V 2>&1 | Out-String
    }
    catch {
        Write-Debug $_.Exception.Message
        return $null
    }
    return ConvertTo-PythonVersion $output
}

function Get-UninstallRoots {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    try {
        Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object {
            $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$'
        } | ForEach-Object {
            $roots += (Join-Path $_.PSPath 'Software\Microsoft\Windows\CurrentVersion\Uninstall')
        }
    }
    catch {
        Write-Debug $_.Exception.Message
    }
    return $roots
}

function Get-RegistryPython {
    $found = @()
    foreach ($root in @(Get-UninstallRoots)) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $props = $null
            try { $props = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop }
            catch { Write-Debug $_.Exception.Message; continue }
            $name = [string]$props.DisplayName
            $publisher = [string]$props.Publisher
            if (-not (Test-PythonCoreName -Name $name -Publisher $publisher)) { continue }
            $location = [string]$props.InstallLocation
            $version = Get-PythonExeVersion -InstallLocation $location
            if (-not $version) { $version = ConvertTo-PythonVersion $name }
            if (-not $version) { $version = ConvertTo-PythonVersion ([string]$props.DisplayVersion) }
            $found += [pscustomobject]@{
                Name                 = $name
                Version              = $version
                InstallLocation      = $location
                UninstallString      = [string]$props.UninstallString
                QuietUninstallString = [string]$props.QuietUninstallString
                Source               = 'Registry'
                PackageFullName      = ''
            }
        }
    }
    return $found
}

function Get-StorePython {
    $found = @()
    $packages = @()
    try {
        if (Test-IsAdmin) {
            $packages = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -like 'PythonSoftwareFoundation.Python.*'
            })
        }
        else {
            $packages = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -like 'PythonSoftwareFoundation.Python.*'
            })
        }
    }
    catch {
        Write-Debug $_.Exception.Message
        return $found
    }
    foreach ($package in $packages) {
        $location = [string]$package.InstallLocation
        $version = Get-PythonExeVersion -InstallLocation $location
        $label = [string]$package.Name
        if ($version) { $label = 'Python {0} (Store)' -f $version }
        $found += [pscustomobject]@{
            Name                 = $label
            Version              = $version
            InstallLocation      = $location
            UninstallString      = ''
            QuietUninstallString = ''
            Source               = 'Store'
            PackageFullName      = [string]$package.PackageFullName
        }
    }
    return $found
}

function Get-PythonVerdict {
    param($Version)
    if (-not $Version) {
        return [pscustomobject]@{ Action = 'Keep'; Reason = 'version unknown' }
    }
    $branch = '{0}.{1}' -f $Version.Major, $Version.Minor
    if ($Version.Major -lt 3 -or ($Version.Major -eq 3 -and $Version.Minor -le 10)) {
        return [pscustomobject]@{ Action = 'Remove'; Reason = 'end of life (3.10 and older)' }
    }
    if ($script:SecureFloor.ContainsKey($branch)) {
        $floor = $script:SecureFloor[$branch]
        if ($Version -lt $floor) {
            return [pscustomobject]@{ Action = 'Remove'; Reason = ('below {0}' -f $floor) }
        }
        return [pscustomobject]@{ Action = 'Keep'; Reason = 'current' }
    }
    if ($Version.Major -gt 3 -or ($Version.Major -eq 3 -and $Version.Minor -gt 15)) {
        return [pscustomobject]@{ Action = 'Keep'; Reason = 'newer than this catalog' }
    }
    return [pscustomobject]@{ Action = 'Keep'; Reason = 'version unknown' }
}

function Stop-PythonAt {
    param([string]$InstallLocation)
    if ([string]::IsNullOrWhiteSpace($InstallLocation)) { return }
    $prefix = $InstallLocation.TrimEnd('\')
    if (-not $prefix) { return }
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '^(?i)python(w)?\.exe$' -and $_.ExecutablePath -and $_.ExecutablePath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
    })
    foreach ($proc in $procs) {
        Write-PyLine ('Stopping {0} pid {1}' -f $proc.ExecutablePath, $proc.ProcessId)
        try { Stop-Process -Id $proc.ProcessId -Force -ErrorAction Stop }
        catch { Write-PyLine ('WARN: could not stop pid {0}: {1}' -f $proc.ProcessId, $_.Exception.Message) }
    }
}

function Invoke-QuietCommand {
    param([string]$Command)
    $command = $Command.Trim()
    $exe = $null
    $argText = ''
    if ($command -match '^"([^"]+)"\s*(.*)$') {
        $exe = $Matches[1]
        $argText = $Matches[2]
    }
    elseif ($command -match '^(\S+\.exe)\s*(.*)$') {
        $exe = $Matches[1]
        $argText = $Matches[2]
    }
    else {
        return -1
    }
    if ($exe -match '(?i)^msiexec(\.exe)?$') {
        $exe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    }
    if (-not (Test-Path -LiteralPath $exe)) { return -1 }
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $exe
    $start.Arguments = $argText
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($start)
    $null = $proc.WaitForExit()
    return [int]$proc.ExitCode
}

function Uninstall-PythonProduct {
    param($Entry)
    if ($Entry.Source -eq 'Store') {
        if (-not $Entry.PackageFullName) { return -1 }
        try {
            if (Test-IsAdmin) {
                Remove-AppxPackage -Package $Entry.PackageFullName -AllUsers -ErrorAction Stop
            }
            else {
                Remove-AppxPackage -Package $Entry.PackageFullName -ErrorAction Stop
            }
            return 0
        }
        catch {
            Write-PyLine ('WARN: Store removal failed for {0}: {1}' -f $Entry.Name, $_.Exception.Message)
            return 1
        }
    }

    $quiet = [string]$Entry.QuietUninstallString
    if ($quiet) { return Invoke-QuietCommand -Command $quiet }

    $plain = [string]$Entry.UninstallString
    if ($plain -match '(?i)msiexec' -and $plain -match '(\{[0-9A-Fa-f-]{36}\})') {
        $proc = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/X', $Matches[1], '/qn', '/norestart') -Wait -PassThru -WindowStyle Hidden
        return [int]$proc.ExitCode
    }
    $exe = $null
    if ($plain -match '^"([^"]+)"') { $exe = $Matches[1] }
    elseif ($plain -match '^(\S+\.exe)') { $exe = $Matches[1] }
    if ($exe -and (Test-Path -LiteralPath $exe)) {
        $proc = Start-Process -FilePath $exe -ArgumentList @('/uninstall', '/quiet') -Wait -PassThru -WindowStyle Hidden
        return [int]$proc.ExitCode
    }
    return -1
}

function Test-UninstallSucceeded {
    param([int]$Code)
    return $Code -in 0, 3010, 1641, 1605
}

$doRemove = $Remove.IsPresent -and -not $CheckOnly.IsPresent
$mode = if ($doRemove) { 'remove' } else { 'dry-run' }
Update-PythonSecurityFloors
$floorText = @(
    $script:SecureFloor.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Key, $_.Value }
) -join ', '
Write-PyLine ('Python cleanup ({0}). Security floors ({1}): {2}' -f $mode, $script:FloorDate, $floorText)
if ($doRemove -and -not (Test-IsAdmin)) {
    Write-PyLine 'WARN: not elevated. Machine-wide installs may fail to uninstall.'
}

$products = @()
$products += @(Get-RegistryPython)
$products += @(Get-StorePython)
$products = @($products | Sort-Object Name, Source -Unique)

$removeCount = 0
if ($products.Count -eq 0) {
    Write-PyLine 'No official Python install was found.'
}

foreach ($product in $products) {
    $verdict = Get-PythonVerdict -Version $product.Version
    $versionText = if ($product.Version) { [string]$product.Version } else { 'unknown' }
    $tag = if ($verdict.Action -eq 'Remove') { 'REMOVE' } else { 'KEEP' }
    Write-PyLine ('{0}  {1}  {2}  {3}' -f $tag, $product.Name, $versionText, $verdict.Reason)
    if ($verdict.Action -ne 'Remove') { continue }
    $removeCount++
    if (-not $doRemove) { continue }

    Stop-PythonAt -InstallLocation $product.InstallLocation
    $code = Uninstall-PythonProduct -Entry $product
    if (Test-UninstallSucceeded -Code $code) {
        $note = ''
        if ($code -in 3010, 1641) { $note = ' Reboot may be required.' }
        Write-PyLine ('Uninstalled {0} (exit {1}).{2}' -f $product.Name, $code, $note)
    }
    else {
        Write-PyLine ('FAILED {0} (exit {1}).' -f $product.Name, $code)
    }
}

$exitCode = 0
if ($doRemove) {
    $left = 0
    foreach ($product in @(@(Get-RegistryPython) + @(Get-StorePython))) {
        $again = Get-PythonVerdict -Version $product.Version
        if ($again.Action -eq 'Remove') { $left++ }
    }
    if ($left -gt 0) {
        Write-PyLine ('Result: {0} install(s) still need removal.' -f $left)
        $exitCode = 2
    }
    else {
        Write-PyLine 'Result: older and vulnerable Python installs are gone.'
        $exitCode = 0
    }
}
elseif ($removeCount -gt 0) {
    Write-PyLine ('Result: {0} install(s) would be removed. Run again with -Remove.' -f $removeCount)
    $exitCode = 2
}
else {
    Write-PyLine 'Result: nothing to remove.'
    $exitCode = 0
}

if ($Exit) { Write-ScResult -Code $exitCode; exit $exitCode }
$global:LASTEXITCODE = $exitCode
