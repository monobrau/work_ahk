#Requires -Version 5.1
<#
.SYNOPSIS
    Download Pale Moon Portable into C:\ProgramData\PaleMoonPortable and launch it.

.DESCRIPTION
    For an admin PC. Paste the one-liner into ScreenConnect Backstage or a
    local PowerShell window. It does not target a remote session.

    The package is the official 64-bit portable self-extractor. The script
    reads the SHA256 from the Pale Moon download page and checks the file
    before unpacking. The folder is always C:\ProgramData\PaleMoonPortable
    so Start-PaleMoonPortable.ps1 can launch the same copy. A later run with
    a newer published build replaces the program files and copies the existing
    User folder onto the new copy.
#>
[CmdletBinding()]
param(
    [switch]$NoExit,
    [switch]$Exit,
    [switch]$NoLaunch,
    [string]$Destination
)

# ScreenConnect / sc-batch: keep stdout compact. Full details go to the log.
# Last 40 stdout lines plus a wrapper RESULT must stay under 5000 characters.
$script:ScToolName = 'PaleMoonPortable'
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



Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Complete-PaleMoon {
    param([Parameter(Mandatory = $true)][int]$Code)
    Write-ScResult -Code $Code
    $global:LASTEXITCODE = $Code
    if ($Exit) { Write-ScResult -Code $Code; exit $Code }
    if ($NoExit) { return }
    if ($PSCommandPath) { Write-ScResult -Code $Code; exit $Code }
}

function Enable-PaleMoonTls {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    } catch {
        Write-Verbose $_.Exception.Message
    }
}

function Get-PaleMoonPublished {
    $page = Invoke-WebRequest -Uri 'https://www.palemoon.org/download.shtml' -UseBasicParsing
    $flat = [regex]::Replace($page.Content, '\s+', ' ')
    $match = [regex]::Match($flat, 'Palemoon-Portable-(\d+(?:\.\d+)+)\.win64\.exe\s+([a-fA-F0-9]{64})')
    if (-not $match.Success) {
        throw 'Pale Moon download page did not list a win64 portable build and SHA256.'
    }
    return [pscustomobject]@{
        Version = $match.Groups[1].Value
        Sha256  = $match.Groups[2].Value.ToUpperInvariant()
    }
}

function Get-PaleMoonInstalledVersion {
    param([Parameter(Mandatory = $true)][string]$Root)
    $browser = Join-Path $Root 'Bin\Palemoon\palemoon.exe'
    $launcher = Join-Path $Root 'Palemoon-Portable.exe'
    if (-not (Test-Path -LiteralPath $browser) -or -not (Test-Path -LiteralPath $launcher)) {
        return $null
    }
    return (Get-Item -LiteralPath $browser).VersionInfo.ProductVersion
}

function Test-PaleMoonRunning {
    param([Parameter(Mandatory = $true)][string]$Root)
    $prefix = $Root.TrimEnd('\') + '\'
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.ExecutablePath -and $_.ExecutablePath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
        })
    return ($procs.Count -gt 0)
}

function Save-PaleMoonPackage {
    param(
        [Parameter(Mandatory = $true)][string]$Version,
        [Parameter(Mandatory = $true)][string]$Sha256,
        [Parameter(Mandatory = $true)][string]$OutFile
    )
    $mirrors = @(
        'https://www.palemoon.org/download.php?mirror=us&bits=64&type=portable',
        'https://www.palemoon.org/download.php?mirror=eu&bits=64&type=portable'
    )
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (-not (Test-Path -LiteralPath $curl)) {
        throw 'curl.exe was not found in System32.'
    }
    $lastError = $null
    foreach ($mirror in $mirrors) {
        if (Test-Path -LiteralPath $OutFile) {
            Remove-Item -LiteralPath $OutFile -Force
        }
        Write-ScHost ("Downloading Pale Moon Portable {0}" -f $Version)
        $lines = @(& $curl -fsSL -o $OutFile -w '%{url_effective}' $mirror)
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutFile)) {
            $lastError = "Download failed from $mirror (curl $LASTEXITCODE)."
            continue
        }
        $effective = [string]$lines[-1]
        $uri = $null
        try { $uri = [Uri]$effective } catch { $uri = $null }
        $nameOk = $uri -and ($uri.AbsolutePath -match [regex]::Escape("/Palemoon-Portable-$Version.win64.exe"))
        $hostOk = $uri -and ($uri.Host -match '(?i)(^|\.)palemoon\.org$')
        if (-not $nameOk -or -not $hostOk) {
            $lastError = "Mirror did not return Palemoon-Portable-$Version.win64.exe ($effective)."
            continue
        }
        $actual = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash
        if ($actual -ne $Sha256) {
            $lastError = "SHA256 mismatch. Expected $Sha256 got $actual."
            continue
        }
        Write-ScHost ("SHA256 matches the Pale Moon download page ({0})" -f $Sha256)
        return
    }
    throw $lastError
}

function Expand-PaleMoonPackage {
    param(
        [Parameter(Mandatory = $true)][string]$Package,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    if (Test-Path -LiteralPath $Destination) {
        Remove-Item -LiteralPath $Destination -Recurse -Force
    }
    New-Item -ItemType Directory -Path $Destination | Out-Null
    # Official portable build is a 7-Zip self-extractor. -o sets the folder, -y skips the prompt.
    $proc = Start-Process -FilePath $Package -ArgumentList @("-o$Destination", '-y') -Wait -PassThru -WindowStyle Hidden
    $launcher = Join-Path $Destination 'Palemoon-Portable.exe'
    if ($proc.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $launcher)) {
        throw ("Pale Moon portable extract failed (exit {0})." -f $proc.ExitCode)
    }
}

function Copy-PaleMoonUserFolder {
    param(
        [Parameter(Mandatory = $true)][string]$SourceRoot,
        [Parameter(Mandatory = $true)][string]$DestRoot
    )
    $source = Join-Path $SourceRoot 'User'
    $dest = Join-Path $DestRoot 'User'
    if (-not (Test-Path -LiteralPath $source)) { return }
    Write-ScHost 'Copying the existing Pale Moon User folder onto the new build.'
    Copy-Item -Path (Join-Path $source '*') -Destination $dest -Recurse -Force
}

try {
    Enable-PaleMoonTls
    if (-not $Destination) {
        $Destination = Join-Path $env:ProgramData 'PaleMoonPortable'
    }
    $published = Get-PaleMoonPublished
    $installed = Get-PaleMoonInstalledVersion -Root $Destination
    $running = $false
    if (Test-Path -LiteralPath $Destination) {
        $running = Test-PaleMoonRunning -Root $Destination
    }

    if ($installed -eq $published.Version) {
        Write-ScHost ("Pale Moon Portable {0} is already in {1}" -f $installed, $Destination)
    } elseif ($running) {
        Write-ScHost ("Pale Moon is running from {0}. Close it, then run this again to install {1}." -f $Destination, $published.Version)
    } else {
        $sfx = Join-Path $env:TEMP ("Palemoon-Portable-{0}.win64.exe" -f $published.Version)
        $stage = Join-Path $env:TEMP ("PaleMoonPortable-{0}" -f [guid]::NewGuid().ToString('n'))
        try {
            Save-PaleMoonPackage -Version $published.Version -Sha256 $published.Sha256 -OutFile $sfx
            Expand-PaleMoonPackage -Package $sfx -Destination $stage
            if ($installed) {
                Copy-PaleMoonUserFolder -SourceRoot $Destination -DestRoot $stage
            }
            if (Test-Path -LiteralPath $Destination) {
                $backup = "$Destination.bak"
                if (Test-Path -LiteralPath $backup) {
                    Remove-Item -LiteralPath $backup -Recurse -Force
                }
                Move-Item -LiteralPath $Destination -Destination $backup
                try {
                    Move-Item -LiteralPath $stage -Destination $Destination
                    $stage = $null
                } catch {
                    if ((Test-Path -LiteralPath $backup) -and -not (Test-Path -LiteralPath $Destination)) {
                        Move-Item -LiteralPath $backup -Destination $Destination
                    }
                    throw
                }
                Remove-Item -LiteralPath $backup -Recurse -Force
            } else {
                $parent = Split-Path -Parent $Destination
                if (-not (Test-Path -LiteralPath $parent)) {
                    New-Item -ItemType Directory -Path $parent | Out-Null
                }
                Move-Item -LiteralPath $stage -Destination $Destination
                $stage = $null
            }
            Write-ScHost ("Installed Pale Moon Portable {0} in {1}" -f $published.Version, $Destination)
        } finally {
            if ($stage -and (Test-Path -LiteralPath $stage)) {
                Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $sfx) {
                Remove-Item -LiteralPath $sfx -Force -ErrorAction SilentlyContinue
            }
        }
    }

    $launcher = Join-Path $Destination 'Palemoon-Portable.exe'
    if (-not (Test-Path -LiteralPath $launcher)) {
        throw "Palemoon-Portable.exe was not found in $Destination"
    }

    if ($NoLaunch) {
        Write-ScHost 'Launch skipped.'
    } elseif (Test-PaleMoonRunning -Root $Destination) {
        Write-ScHost 'Pale Moon is already running.'
    } else {
        Start-Process -FilePath $launcher -WorkingDirectory $Destination | Out-Null
        Write-ScHost 'Started Palemoon-Portable.exe'
    }
    Complete-PaleMoon -Code 0
} catch {
    Write-ScHost ("Pale Moon portable setup failed: {0}" -f $_.Exception.Message)
    Complete-PaleMoon -Code 1
}
