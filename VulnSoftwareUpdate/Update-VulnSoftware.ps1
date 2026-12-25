#Requires -Version 5.1
<#
.SYNOPSIS
    Detect and silently update common vulnerability-scan software findings.

.DESCRIPTION
    ScreenConnect-oriented orchestrator for ConnectSecure-style
    "Vulnerability Remediation - <Product> - Update Required" tickets.

    Reuses handlers in this repo where they exist (M365 Click-to-Run, HP Support Assistant)
    and uses winget / vendor silent installers for other common products.

    Default: check/update installed catalog products except browsers.
    -CheckOnly: verdicts only.
    -Product Id1,Id2: limit to specific catalog IDs (see -List).
    -IncludeBrowsers: also process Chrome / Edge / Firefox (session-disruptive).
    -List: print catalog and exit.

.PARAMETER CheckOnly
    Do not change the system; print per-product status only.

.PARAMETER Product
    One or more catalog IDs (e.g. M365Apps, ShareX, Git). Default: all non-browser products.
    Explicit browser Ids (Chrome, Edge, Firefox) are allowed without -IncludeBrowsers.

.PARAMETER IncludeBrowsers
    Opt-in: include Chrome, Edge, and Firefox in the default catalog run.
    Browser upgrades may close open browser sessions.

.PARAMETER List
    Show catalog IDs and exit.

.PARAMETER Force
    Attempt update even when the host already looks current (where supported).

.PARAMETER ForceAppShutdown
    Passed through to M365 Apps C2R update (closes Office apps). Default off.

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage).

.PARAMETER Exit
    Always exit with a result code (Commands tab).
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [string[]]$Product,
    [switch]$IncludeBrowsers,
    [switch]$List,
    [switch]$Force,
    [switch]$ForceAppShutdown,
    [switch]$NoExit,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ScriptVersion = '1.4.19'
# Bump whenever the catalog changes (new Id, floor, URL, or Method). Launchers read this.
$CatalogUpdated = '2026-12-14'
$MyToolsRepo = 'monobrau/work_ahk'
$MyToolsRef = 'main'

try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor
        [Net.SecurityProtocolType]::Tls12
    )
}
catch {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
}

# Status: UP_TO_DATE | UPDATE_AVAILABLE | UPDATED | SKIPPED_NOT_INSTALLED | MANUAL | ERROR | UNKNOWN
$script:Results = New-Object System.Collections.Generic.List[object]

function Write-VulnLog {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts][$Level] $Message"
    if ($script:VulnLogWriter) {
        try {
            $script:VulnLogWriter.WriteLine($line)
            $script:VulnLogWriter.Flush()
        }
        catch { }
    }
    # Full timestamped line stays in the log. Stdout is the compact summary + RESULT.
}

function Initialize-VulnLog {
    param([string]$LogFolder)
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) {
            New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
        }
        $name = "VulnSoftwareUpdate-{0}-{1:yyyyMMdd-HHmmss}.log" -f $env:COMPUTERNAME, (Get-Date)
        $script:VulnLogFile = Join-Path $LogFolder $name
        $script:VulnLogWriter = New-Object System.IO.StreamWriter($script:VulnLogFile, $true, [System.Text.Encoding]::ASCII)
        $script:VulnLogWriter.AutoFlush = $true
        try {
            $old = @(Get-ChildItem -LiteralPath $LogFolder -Filter 'VulnSoftwareUpdate-*.log' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending)
            if ($old.Count -gt 30) {
                $old | Select-Object -Skip 30 | ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                }
            }
        }
        catch { }
        return $script:VulnLogFile
    }
    catch {
        $script:VulnLogFile = $null
        $script:VulnLogWriter = $null
        return $null
    }
}

function Close-VulnLog {
    if ($script:VulnLogWriter) {
        try {
            $script:VulnLogWriter.Flush()
            $script:VulnLogWriter.Dispose()
        }
        catch { }
        $script:VulnLogWriter = $null
    }
}

function Format-VulnResultLine {
    param(
        [Parameter(Mandatory)][int]$ExitCode,
        [int]$Updated = 0,
        [int]$Needs = 0,
        [int]$Manual = 0,
        [int]$Errors = 0,
        [string]$TeamViewer = 'none'
    )
    $headline = if ($ExitCode -eq 0) { 'CLEAN' } elseif ($ExitCode -eq 2) { 'ATTENTION' } else { 'ERROR' }
    return ("RESULT: {0} exit={1} updated={2} needs={3} manual={4} errors={5} teamviewer={6}" -f `
            $headline, $ExitCode, $Updated, $Needs, $Manual, $Errors, $TeamViewer)
}

function Format-VulnRunSummary {
    param(
        [string[]]$Lines,
        [Parameter(Mandatory)][string]$ResultLine,
        [int]$MaxChars = 3200
    )
    $result = $ResultLine.Trim()
    if ($result -notmatch '^RESULT:') { $result = "RESULT: $result" }
    $header = '======== VULN SOFTWARE UPDATE SUMMARY ========'
    $footer = '=============================================='
    $kept = New-Object System.Collections.Generic.List[string]
    foreach ($line in @($Lines)) {
        if (-not [string]::IsNullOrWhiteSpace($line)) { [void]$kept.Add($line.Trim()) }
    }
    $original = $kept.Count
    function Join-VulnSummaryText {
        param($Items, [int]$OriginalCount, [string]$ResultText)
        $prefix = ''
        if ($Items.Count -lt $OriginalCount) { $prefix = "(summary truncated)`n" }
        $body = ''
        if ($Items.Count -gt 0) { $body = ($Items -join "`n") + "`n" }
        return ($header + "`n" + $prefix + $body + $ResultText + "`n" + $footer)
    }
    $text = Join-VulnSummaryText -Items @($kept) -OriginalCount $original -ResultText $result
    while ($kept.Count -gt 0 -and $text.Length -ge $MaxChars) {
        $kept.RemoveAt(0)
        $text = Join-VulnSummaryText -Items @($kept) -OriginalCount $original -ResultText $result
    }
    if ($text.Length -ge $MaxChars) {
        $text = $header + "`n" + $result + "`n" + $footer
    }
    if ($text.Length -ge $MaxChars) {
        $text = $result.Substring(0, [Math]::Min($result.Length, ($MaxChars - 1)))
    }
    return $text
}

function Write-VulnVerdict {
    param([string]$ProductName, [string]$Status, [string]$Detail)
    $line = ("{0}: {1}" -f $ProductName, $Status)
    if ($Detail) { $line = $line + ' ' + $Detail }
    Write-VulnLog $line
}

function Test-VulnShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-Vuln {
    param([Parameter(Mandatory)][int]$Code)
    $global:LASTEXITCODE = $Code
    try { $global:VulnSoftwareUpdateResultCode = $Code } catch { }
    if (Test-VulnShouldExitProcess) { exit $Code }
    Write-VulnLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

function ConvertTo-VulnVersion {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = ($Text -replace '[^\d\.].*$', '')
    if ([string]::IsNullOrWhiteSpace($clean)) { return $null }
    $parsed = $null
    try { $parsed = [version]$clean } catch {
        $parts = @(($clean -split '\.') | Select-Object -First 4)
        while ($parts.Count -lt 2) { $parts += '0' }
        try { $parsed = [version](($parts -join '.')) } catch { return $null }
    }
    if (-not $parsed) { return $null }
    # Always four parts. Windows PowerShell 5.1 LanguagePrimitives throws
    # "Argument types do not match" when -lt/-ge compare Version values that
    # differ in defined field count (e.g. FileVersion 15.76.5.0 vs floor 15.84.7).
    $build = if ($parsed.Build -lt 0) { 0 } else { $parsed.Build }
    $rev = if ($parsed.Revision -lt 0) { 0 } else { $parsed.Revision }
    return (New-Object System.Version $parsed.Major, $parsed.Minor, $build, $rev)
}

function ConvertTo-VulnVersionObject {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [version]) {
        $build = if ($Value.Build -lt 0) { 0 } else { $Value.Build }
        $rev = if ($Value.Revision -lt 0) { 0 } else { $Value.Revision }
        return (New-Object System.Version $Value.Major, $Value.Minor, $build, $rev)
    }
    return ConvertTo-VulnVersion ([string]$Value)
}

function Compare-VulnVersion {
    param($Left, $Right)
    $a = ConvertTo-VulnVersionObject $Left
    $b = ConvertTo-VulnVersionObject $Right
    if ($null -eq $a -and $null -eq $b) { return 0 }
    if ($null -eq $a) { return -1 }
    if ($null -eq $b) { return 1 }
    # Use .NET CompareTo only. Never PowerShell -lt/-ge or Sort-Object on [version]:
    # Windows PowerShell 5.1 LanguagePrimitives / Sort-Object throw
    # "Argument types do not match" for Version keys (even when both are four-part).
    return $a.CompareTo($b)
}

function Test-VulnVersionOlder {
    param($Left, $Right)
    return ((Compare-VulnVersion -Left $Left -Right $Right) -lt 0)
}

function Get-VulnVersionSortKey {
    param($Value)
    $v = ConvertTo-VulnVersionObject $Value
    if (-not $v) { $v = New-Object System.Version 0, 0, 0, 0 }
    # Fixed-width decimal string: safe for Sort-Object on PS 5.1 (strings only).
    return ('{0:D10}.{1:D10}.{2:D10}.{3:D10}' -f $v.Major, $v.Minor, $v.Build, $v.Revision)
}

function Select-VulnNewestItem {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items,
        [Parameter(Mandatory)][scriptblock]$VersionScript
    )
    $best = $null
    $bestVer = $null
    foreach ($item in @($Items)) {
        if ($null -eq $item) { continue }
        $raw = & $VersionScript $item
        $ver = ConvertTo-VulnVersionObject $raw
        if (-not $ver) { $ver = New-Object System.Version 0, 0, 0, 0 }
        if ($null -eq $best -or $ver.CompareTo($bestVer) -gt 0) {
            $best = $item
            $bestVer = $ver
        }
    }
    return $best
}

function Format-VulnErrorDetail {
    param($ErrorRecord)
    if (-not $ErrorRecord) {
        return [pscustomobject]@{
            Brief            = 'Unknown error'
            TypeName         = ''
            Message          = ''
            Line             = ''
            ScriptStackTrace = ''
            PositionMessage  = ''
        }
    }
    $ex = $ErrorRecord.Exception
    $typeName = if ($ex) { $ex.GetType().FullName } else { 'Exception' }
    $msg = if ($ex) { [string]$ex.Message } else { [string]$ErrorRecord }
    $line = ''
    $position = ''
    if ($ErrorRecord.InvocationInfo) {
        if ($ErrorRecord.InvocationInfo.ScriptLineNumber) {
            $line = [string]$ErrorRecord.InvocationInfo.ScriptLineNumber
        }
        $position = [string]$ErrorRecord.InvocationInfo.PositionMessage
    }
    $brief = ("{0}: {1}" -f $typeName, $msg)
    if ($line) { $brief = ("{0} (line {1})" -f $brief, $line) }
    if ($brief.Length -gt 400) { $brief = $brief.Substring(0, 397) + '...' }
    return [pscustomobject]@{
        Brief            = $brief
        TypeName         = $typeName
        Message          = $msg
        Line             = $line
        ScriptStackTrace = [string]$ErrorRecord.ScriptStackTrace
        PositionMessage  = $position
    }
}

function Write-VulnErrorRecord {
    param($ErrorRecord, [string]$Context = '')
    $info = Format-VulnErrorDetail -ErrorRecord $ErrorRecord
    $prefix = if ($Context) { "$Context " } else { '' }
    Write-VulnLog ("{0}{1}" -f $prefix, $info.Brief) 'ERROR'
    if ($info.ScriptStackTrace) {
        Write-VulnLog ("ScriptStackTrace: {0}" -f $info.ScriptStackTrace) 'ERROR'
    }
    if ($info.PositionMessage) {
        $pos = ($info.PositionMessage -replace '\s+', ' ').Trim()
        if ($pos.Length -gt 500) { $pos = $pos.Substring(0, 497) + '...' }
        Write-VulnLog ("InvocationInfo: {0}" -f $pos) 'ERROR'
    }
    return $info.Brief
}

function Get-VulnCatalog {
    @(
        [pscustomobject]@{
            Id = 'M365Apps'; Name = 'Microsoft 365 Apps (Click-to-Run)'
            Method = 'M365C2R'; Notes = 'business + enterprise C2R; not winget'
        }
        [pscustomobject]@{
            Id = 'HpSupportAssistant'; Name = 'HP Support Assistant'
            Method = 'Delegate'
            DelegatePath = 'HpSupportAssistantUpdate/Update-HpSupportAssistant.ps1'
            ResultVariable = 'HpsaResultCode'
            Match = @('HP Support Assistant')
            # Win10: HPSA SoftPaqs stay below patched builds (EOL/vulnerable) -> default uninstall.
            # Win11: default update to patched SoftPaq. Pass -CheckOnly to assess only.
            Notes = 'Win10 uninstall by default (EOL/vulnerable); Win11 update. Use -CheckOnly to skip changes.'
        }
        [pscustomobject]@{
            Id = 'DellSupportAssist'; Name = 'Dell SupportAssist'
            Method = 'Delegate'
            DelegatePath = 'DellSupportAssistUpdate/Update-DellSupportAssist.ps1'
            ResultVariable = 'DellSupportAssistUpdateResultCode'
            Match = @('^Dell SupportAssist$', '^SupportAssist$')
            Notes = 'Updates an installed Home PCs copy via Dell''s bootstrapper. Skips OS Recovery, Remediation, and TechHub. Does not install when absent.'
        }
        [pscustomobject]@{
            Id = 'DotNet'; Name = '.NET Framework / ASP.NET and .NET 6+ Runtime / Desktop / ASP.NET Core / SDK'
            Method = 'Delegate'
            DelegatePath = 'DotNetUpdate/Update-DotNetRuntimes.ps1'
            ResultVariable = 'DotNetUpdateResultCode'
            AlwaysRun = $true
            Notes = '.NET Framework security updates (no reboot); .NET 6+ same-major security patches only, never jumps majors'
        }
        [pscustomobject]@{
            Id = 'VcRedistLegacy'; Name = 'Visual C++ 2005-2013 Redistributable'
            Method = 'Delegate'
            DelegatePath = 'VisualCppUpdate/Update-VisualCppRedistributables.ps1'
            ResultVariable = 'VisualCppUpdateResultCode'
            Match = @(
                'Microsoft Visual C\+\+ 200[5-9].*Redistributable'
                'Microsoft Visual C\+\+ 201[0-3].*Redistributable'
            )
            Notes = 'Final security builds only; does not install missing years. 2015+ stays on VcRedistX64/X86 winget'
        }
        [pscustomobject]@{
            Id = 'ShareX'; Name = 'ShareX'; Method = 'Winget'; WingetId = 'ShareX.ShareX'
            Match = @('ShareX')
        }
        [pscustomobject]@{
            Id = 'AdobeAcrobat'; Name = 'Adobe Acrobat / Reader (64-bit)'
            Method = 'Adobe'; Notes = 'Reader -> Adobe.Acrobat.Reader.64-bit; Pro -> Adobe.Acrobat.Pro'
            Match = @('Adobe Acrobat', 'Adobe Acrobat Reader', 'Adobe Acrobat DC')
        }
        [pscustomobject]@{
            Id = 'VSCode'; Name = 'Microsoft Visual Studio Code'
            Method = 'Winget'; WingetId = 'Microsoft.VisualStudioCode'
            Match = @('Microsoft Visual Studio Code', 'Visual Studio Code')
            Notes = 'User-scope installs may need an interactive user session'
        }
        [pscustomobject]@{
            Id = 'Git'; Name = 'Git'; Method = 'Winget'; WingetId = 'Git.Git'
            Match = @('^Git$', 'Git version')
        }
        [pscustomobject]@{
            Id = 'GIMP'; Name = 'GIMP'; Method = 'Winget'; WingetId = 'GIMP.GIMP.2'
            Match = @('^GIMP', 'GIMP ')
            Notes = 'Pinned to GIMP.GIMP.2 (avoids silent 2.x -> 3.x major jump via GIMP.GIMP)'
        }
        [pscustomobject]@{
            Id = 'Winamp'; Name = 'Winamp'; Method = 'Winget'; WingetId = 'Winamp.Winamp'
            Match = @('Winamp')
        }
        [pscustomobject]@{
            Id = 'Greenshot'; Name = 'Greenshot'; Method = 'Winget'; WingetId = 'Greenshot.Greenshot'
            Match = @('Greenshot')
        }
        [pscustomobject]@{
            Id = 'TeamsNetworkAssessment'; Name = 'Microsoft Teams Network Assessment Tool'
            Method = 'Manual'
            Match = @('Teams Network Assessment', 'Microsoft Teams Network Assessment')
            Notes = 'No reliable winget package; update from Microsoft Download Center'
        }
        [pscustomobject]@{
            Id = 'WinRAR'; Name = 'WinRAR'; Method = 'Winget'; WingetId = 'RARLab.WinRAR'
            Match = @('WinRAR')
        }
        [pscustomobject]@{
            Id = 'FoxitReader'; Name = 'Foxit PDF Reader'; Method = 'Winget'; WingetId = 'Foxit.FoxitReader'
            Match = @('Foxit PDF Reader', 'Foxit Reader')
        }
        # Phase 1 - high-volume / completely safe winget targets
        [pscustomobject]@{
            Id = 'SevenZip'; Name = '7-Zip'; Method = 'Winget'; WingetId = '7zip.7zip'
            Match = @('^7-Zip(\s+\d|\s*\(|$)')
            Notes = 'Lists every 7-Zip copy, updates 7zip.7zip, then removes all but the latest (x64 preferred)'
        }
        [pscustomobject]@{
            Id = 'NotepadPlusPlus'; Name = 'Notepad++'; Method = 'Winget'; WingetId = 'Notepad++.Notepad++'
            Match = @('Notepad\+\+')
        }
        [pscustomobject]@{
            Id = 'VcRedistX64'; Name = 'Visual C++ Redistributable (x64)'
            Method = 'Winget'; WingetId = 'Microsoft.VCRedist.2015+.x64'
            Match = @('Visual C\+\+.*Redistributable \(x64\)')
        }
        [pscustomobject]@{
            Id = 'VcRedistX86'; Name = 'Visual C++ Redistributable (x86)'
            Method = 'Winget'; WingetId = 'Microsoft.VCRedist.2015+.x86'
            Match = @('Visual C\+\+.*Redistributable \(x86\)')
        }
        [pscustomobject]@{
            Id = 'PuTTY'; Name = 'PuTTY'; Method = 'Winget'; WingetId = 'PuTTY.PuTTY'
            Match = @('^PuTTY', 'PuTTY release')
        }
        [pscustomobject]@{
            Id = 'WinSCP'; Name = 'WinSCP'; Method = 'Winget'; WingetId = 'WinSCP.WinSCP'
            Match = @('^WinSCP')
        }
        [pscustomobject]@{
            Id = 'VLC'; Name = 'VLC media player'; Method = 'Winget'; WingetId = 'VideoLAN.VLC'
            Match = @('VLC media player')
        }
        [pscustomobject]@{
            Id = 'WebView2'; Name = 'Microsoft Edge WebView2 Runtime'
            Method = 'Winget'; WingetId = 'Microsoft.EdgeWebView2Runtime'
            Match = @('WebView2 Runtime', 'Microsoft Edge WebView2')
        }
        [pscustomobject]@{
            Id = 'PowerShell7'; Name = 'PowerShell 7'; Method = 'Winget'; WingetId = 'Microsoft.PowerShell'
            Match = @('^PowerShell 7', 'PowerShell 7-')
            Notes = 'Does not replace Windows PowerShell 5.1'
        }
        [pscustomobject]@{
            Id = 'FileZilla'; Name = 'FileZilla'; Method = 'Manual'
            Match = @('^FileZilla')
            Notes = 'No winget package. FileZilla does not allow winget to redistribute the installer.'
        }
        # Phase 2 - safe mid-volume (password managers / PDF / admin CLIs)
        [pscustomobject]@{
            Id = 'KeePass'; Name = 'KeePass'; Method = 'Winget'; WingetId = 'DominikReichl.KeePass'
            Match = @('^KeePass$', '^KeePass 2')
        }
        [pscustomobject]@{
            Id = 'KeePassXC'; Name = 'KeePassXC'; Method = 'Winget'; WingetId = 'KeePassXCTeam.KeePassXC'
            Match = @('^KeePassXC')
        }
        [pscustomobject]@{
            Id = 'SumatraPDF'; Name = 'SumatraPDF'; Method = 'Winget'; WingetId = 'SumatraPDF.SumatraPDF'
            Match = @('^SumatraPDF')
        }
        [pscustomobject]@{
            Id = 'AzureCLI'; Name = 'Microsoft Azure CLI'; Method = 'Winget'; WingetId = 'Microsoft.AzureCLI'
            Match = @('Microsoft Azure CLI', '^Azure CLI')
        }
        [pscustomobject]@{
            Id = 'GitHubCli'; Name = 'GitHub CLI'; Method = 'Winget'; WingetId = 'GitHub.cli'
            Match = @('^GitHub CLI', '^gh$')
        }
        # Phase 3 - more safe workstation / IT tooling
        [pscustomobject]@{
            Id = 'TreeSizeFree'; Name = 'TreeSize Free'; Method = 'Winget'; WingetId = 'JAMSoftware.TreeSize.Free'
            Match = @('TreeSize Free')
        }
        [pscustomobject]@{
            Id = 'PowerToys'; Name = 'PowerToys'; Method = 'Winget'; WingetId = 'Microsoft.PowerToys'
            Match = @('^PowerToys', 'Microsoft PowerToys')
        }
        [pscustomobject]@{
            Id = 'WindowsTerminal'; Name = 'Windows Terminal'; Method = 'Winget'; WingetId = 'Microsoft.WindowsTerminal'
            Match = @('^Windows Terminal$', 'Windows Terminal ')
            Notes = 'Stable channel only (not Preview)'
        }
        [pscustomobject]@{
            Id = 'AwsCli'; Name = 'AWS Command Line Interface'; Method = 'Winget'; WingetId = 'Amazon.AWSCLI'
            Match = @('AWS Command Line Interface', '^AWS CLI')
        }
        [pscustomobject]@{
            Id = 'SysinternalsSuite'; Name = 'Sysinternals Suite'; Method = 'Winget'; WingetId = 'Microsoft.Sysinternals.Suite'
            Match = @('Sysinternals Suite')
        }
        [pscustomobject]@{
            Id = 'UltraVNC'; Name = 'UltraVNC'; Method = 'Winget'; WingetId = 'uvncbvba.UltraVNC'
            Match = @('^UltraVNC', '^UltraVnc')
            Notes = 'In-place winget upgrade. Does not change the VNC password.'
        }
        [pscustomobject]@{
            Id = 'Python311'; Name = 'Python 3.11'; Method = 'Winget'; WingetId = 'Python.Python.3.11'
            Match = @('Python 3\.11(\.| |$)')
            Notes = 'Stays on 3.11. Winget installs the newest Windows build of 3.11. Later source-only releases are not installed. Does not jump to 3.12.'
        }
        [pscustomobject]@{
            Id = 'Python312'; Name = 'Python 3.12'; Method = 'Winget'; WingetId = 'Python.Python.3.12'
            Match = @('Python 3\.12(\.| |$)')
            Notes = 'Stays on 3.12. Winget installs the newest Windows build of 3.12. Later source-only releases are not installed. Does not jump to 3.13.'
        }
        [pscustomobject]@{
            Id = 'Python313'; Name = 'Python 3.13'; Method = 'Winget'; WingetId = 'Python.Python.3.13'
            Match = @('Python 3\.13(\.| |$)')
            Notes = 'Stays on 3.13. Winget installs the newest Windows build of 3.13. Later source-only releases are not installed. Does not jump to 3.14.'
        }
        [pscustomobject]@{
            Id = 'Python314'; Name = 'Python 3.14'; Method = 'Winget'; WingetId = 'Python.Python.3.14'
            Match = @('Python 3\.14(\.| |$)')
            Notes = 'Stays on 3.14. Winget installs the newest Windows build of 3.14. Does not install 3.15.'
        }
        [pscustomobject]@{
            Id = 'Zoom'; Name = 'Zoom Workplace'
            Method = 'Winget'; WingetId = 'Zoom.Zoom'
            Match = @('^Zoom( Workplace| Meetings)?(\s*\((64-bit|64bit|x64)\))?$')
            Notes = 'Zoom Workplace via winget Zoom.Zoom. Does not touch Zoom Rooms, VDI, or the Outlook/Skype plugins. An upgrade can close an open meeting.'
        }
        [pscustomobject]@{
            Id = 'TeamViewer'
            Name = 'TeamViewer (Full / Host)'
            Method = 'TeamViewer'
            Match = @('^TeamViewer( Host)?(\s*\(.*\))?$')
            Notes = 'CVE-2026-125690 / TV-2026-1017. Updates installed Full or Host only; never installs when absent. Compares to fixed branch versions (not latest). In-place /S keeps assignment and config. May drop active TeamViewer sessions.'
        }
        # Browsers - opt-in only (-IncludeBrowsers or explicit -Product); may close sessions
        [pscustomobject]@{
            Id = 'Chrome'; Name = 'Google Chrome'; Method = 'Winget'; WingetId = 'Google.Chrome'
            Match = @('^Google Chrome$')
            OptionalGroup = 'Browsers'
            Notes = 'Opt-in (-IncludeBrowsers). May close Chrome tabs/windows during upgrade'
        }
        [pscustomobject]@{
            Id = 'Edge'; Name = 'Microsoft Edge'; Method = 'Winget'; WingetId = 'Microsoft.Edge'
            Match = @('^Microsoft Edge$')
            OptionalGroup = 'Browsers'
            Notes = 'Opt-in (-IncludeBrowsers). Stable only; may close Edge sessions'
        }
        [pscustomobject]@{
            Id = 'Firefox'; Name = 'Mozilla Firefox'; Method = 'Winget'; WingetId = 'Mozilla.Firefox'
            Match = @('^Mozilla Firefox($| \d| \()', '^Firefox$')
            OptionalGroup = 'Browsers'
            Notes = 'Opt-in (-IncludeBrowsers). Stable only (skips ESR/Beta/Dev by name). Uses winget, or the Mozilla installer when winget is missing. May close sessions'
        }
    )
}

function Get-InstalledApps {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    # Per-user (common for VS Code User)
    try {
        $sidRoot = 'Registry::HKEY_USERS'
        Get-ChildItem $sidRoot -ErrorAction SilentlyContinue | Where-Object {
            $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$'
        } | ForEach-Object {
            $paths += (Join-Path $_.PSPath 'Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
        }
    }
    catch { }

    $apps = foreach ($p in $paths) {
        Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_.DisplayName)
        } | ForEach-Object {
            [pscustomobject]@{
                DisplayName    = [string]$_.DisplayName
                DisplayVersion = [string]$_.DisplayVersion
                Publisher      = [string]$_.Publisher
                InstallLocation = [string]$_.InstallLocation
                PSPath         = [string]$_.PSPath
            }
        }
    }
    $apps | Sort-Object DisplayName -Unique
}

function Test-NameMatch {
    param([string]$DisplayName, [string[]]$Patterns)
    foreach ($pat in @($Patterns)) {
        if ([string]::IsNullOrWhiteSpace($pat)) { continue }
        if ($DisplayName -match $pat) { return $true }
    }
    return $false
}

function Find-InstalledMatches {
    param($CatalogItem, $InstalledApps)
    @($InstalledApps | Where-Object { Test-NameMatch -DisplayName $_.DisplayName -Patterns $CatalogItem.Match })
}

function Test-StableFirefoxName {
    param([string]$Name)
    if ($Name -match 'ESR|Beta|Developer|Nightly|Aurora') { return $false }
    return ($Name -match '^Mozilla Firefox($| \d| \()' -or $Name -match '^Firefox$')
}

function Get-FirefoxInstalls {
    param($InstalledApps)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($app in @($InstalledApps)) {
        if ($app -and (Test-StableFirefoxName $app.DisplayName)) { [void]$rows.Add($app) }
    }
    if ($rows.Count -gt 0) { return @(Select-UniqueFirefoxInstall $rows) }

    $keys = @(
        'HKLM:\SOFTWARE\Mozilla\Mozilla Firefox'
        'HKLM:\SOFTWARE\WOW6432Node\Mozilla\Mozilla Firefox'
    )
    try {
        Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object {
            $_.PSChildName -match '^S-1-5-21-'
        } | ForEach-Object {
            $keys += (Join-Path $_.PSPath 'Software\Mozilla\Mozilla Firefox')
        }
    }
    catch { }

    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $current = ''
        try { $current = [string](Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).CurrentVersion } catch { }
        if (-not $current -or $current -match 'ESR|Beta|Developer|Nightly|Aurora') { continue }
        $dir = ''
        try {
            $main = Join-Path $key ($current + '\Main')
            $props = Get-ItemProperty -LiteralPath $main -ErrorAction SilentlyContinue
            if ($props) { $dir = [string]$props.'Install Directory' }
        }
        catch { }
        $ver = ''
        if ($current -match '^(\d+(?:\.\d+){1,3})') { $ver = $Matches[1] }
        [void]$rows.Add([pscustomobject]@{
                DisplayName     = ('Mozilla Firefox ({0})' -f $current)
                DisplayVersion  = $ver
                Publisher       = 'Mozilla'
                InstallLocation = $dir
                PSPath          = $key
            })
    }
    if ($rows.Count -gt 0) { return @(Select-UniqueFirefoxInstall $rows) }

    foreach ($exe in @(
            (Join-Path $env:ProgramFiles 'Mozilla Firefox\firefox.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Mozilla Firefox\firefox.exe')
        )) {
        if (-not $exe -or -not (Test-Path -LiteralPath $exe)) { continue }
        $channelFile = Join-Path (Split-Path -Parent $exe) 'defaults\pref\channel-prefs.js'
        if (Test-Path -LiteralPath $channelFile) {
            $channel = Get-Content -LiteralPath $channelFile -Raw -ErrorAction SilentlyContinue
            if ($channel -match 'esr|beta|aurora|nightly') { continue }
        }
        $ver = ''
        try {
            $product = [string]([Diagnostics.FileVersionInfo]::GetVersionInfo($exe).ProductVersion)
            if ($product -match '^(\d+(?:\.\d+){1,3})') { $ver = $Matches[1] }
        }
        catch { }
        [void]$rows.Add([pscustomobject]@{
                DisplayName     = 'Mozilla Firefox'
                DisplayVersion  = $ver
                Publisher       = 'Mozilla'
                InstallLocation = (Split-Path -Parent $exe)
                PSPath          = $exe
            })
    }
    return @(Select-UniqueFirefoxInstall $rows)
}

function Select-UniqueFirefoxInstall {
    param([object[]]$Rows)
    $seen = @{}
    $unique = New-Object System.Collections.Generic.List[object]
    foreach ($row in $Rows) {
        if (-not $row) { continue }
        $key = [string]$row.InstallLocation
        if (-not $key) { $key = [string]$row.DisplayVersion }
        $key = $key.ToLower()
        if ($key.EndsWith('\')) { $key = $key.Substring(0, $key.Length - 1) }
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        [void]$unique.Add($row)
    }
    return @($unique.ToArray())
}

function Resolve-RealExecutable {
    param([string]$Path)
    if (-not $Path) { return $null }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    # App execution aliases are 0-byte reparse points and do not run as SYSTEM.
    if ($item -and -not $item.PSIsContainer -and $item.Length -gt 0) { return $item.FullName }
    return $null
}

function Get-WingetPath {
    $cmd = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }

    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
    foreach ($root in $roots) {
        $base = Join-Path $root 'WindowsApps'
        if (-not (Test-Path -LiteralPath $base)) { continue }
        $dirs = @(Get-ChildItem -LiteralPath $base -Directory -Filter 'Microsoft.DesktopAppInstaller_*' -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending)
        foreach ($dir in $dirs) {
            $exe = Resolve-RealExecutable (Join-Path $dir.FullName 'winget.exe')
            if ($exe) { return $exe }
        }
    }

    $packages = @()
    try {
        $packages = @(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' -AllUsers -ErrorAction SilentlyContinue)
    }
    catch { }
    if ($packages.Count -eq 0) {
        try {
            Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.PSChildName -notmatch '^S-1-5-21-') { return }
                try {
                    $packages += @(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' -User $_.PSChildName -ErrorAction SilentlyContinue)
                }
                catch { }
            }
        }
        catch { }
    }
    foreach ($pkg in ($packages | Sort-Object { Get-VulnVersionSortKey $_.Version } -Descending)) {
        if (-not $pkg.InstallLocation) { continue }
        $exe = Resolve-RealExecutable (Join-Path $pkg.InstallLocation 'winget.exe')
        if ($exe) { return $exe }
    }
    return $null
}

function Invoke-Winget {
    param(
        [Parameter(Mandatory)][string]$WingetPath,
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [int]$TimeoutSec = 900,
        [switch]$QuietOutput
    )
    try { $env:WINGET_DISABLE_INTERACTIVITY = '1' } catch { }
    # Quote args that need it (e.g. Notepad++.Notepad++)
    $argLine = (
        $ArgumentList | ForEach-Object {
            if ($_ -match '[\s\+]') { '"{0}"' -f $_ } else { $_ }
        }
    ) -join ' '
    Write-VulnLog ("winget {0}" -f $argLine)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $WingetPath
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $wingetDir = Split-Path -Parent $WingetPath
    if ($wingetDir) {
        $psi.WorkingDirectory = $wingetDir
        try {
            $oldPath = [string]$psi.EnvironmentVariables['Path']
            if ($oldPath -notlike ($wingetDir + '*')) {
                $psi.EnvironmentVariables['Path'] = $wingetDir + ';' + $oldPath
            }
        }
        catch { }
    }
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        throw "winget timed out after ${TimeoutSec}s"
    }
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    # Keep ScreenConnect logs readable: only echo upgrade noise when not QuietOutput
    if (-not $QuietOutput) {
        if ($stdout) { Write-VulnLog $stdout }
        if ($stderr) { Write-VulnLog $stderr 'WARN' }
    }
    return [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $stdout; StdErr = $stderr }
}

function Get-WingetVersionFromLine {
    param([string]$Line, [string]$WingetId)
    # winget columns are often single-spaced; find Id token then Version [Available] Source
    $escaped = [regex]::Escape($WingetId)
    if ($Line -notmatch $escaped) { return $null }
    if ($Line -match ("{0}\s+(\S+)(?:\s+(\S+))?(?:\s+(\S+))?\s*$" -f $escaped)) {
        $v1 = $Matches[1]
        $v2 = $Matches[2]
        $v3 = $Matches[3]
        # Patterns: Id Version Source  OR  Id Version Available Source
        if ($v3 -and $v3 -match '^(winget|msstore)$' -and $v2 -notmatch '^(winget|msstore)$') {
            return [pscustomobject]@{ Installed = $v1; Available = $v2; HasUpgradeColumn = $true }
        }
        if ($v2 -match '^(winget|msstore)$') {
            return [pscustomobject]@{ Installed = $v1; Available = $null; HasUpgradeColumn = $false }
        }
        if ($v1 -notmatch '^(winget|msstore)$') {
            return [pscustomobject]@{ Installed = $v1; Available = $null; HasUpgradeColumn = $false }
        }
    }
    return $null
}

function Read-WingetListedPackage {
    param([string]$Text, [string]$WingetId)
    $found = $null
    foreach ($line in ($Text -split "`r?`n")) {
        $parsed = Get-WingetVersionFromLine -Line $line -WingetId $WingetId
        if ($parsed) { $found = $parsed }
    }
    return $found
}

function Get-WingetPackageState {
    param([string]$WingetPath, [string]$WingetId)
    # IMPORTANT: never call `winget upgrade --id ...` here - that APPLIES updates.
    # --upgrade-available lists only packages with a newer version. An empty
    # result means "no upgrade", not "not installed".
    $plainArgs = @(
        'list', '--id', $WingetId, '--exact',
        '--accept-source-agreements', '--disable-interactivity'
    )
    $list = Invoke-Winget -WingetPath $WingetPath -ArgumentList @(
        'list', '--id', $WingetId, '--exact',
        '--upgrade-available',
        '--accept-source-agreements', '--disable-interactivity'
    ) -TimeoutSec 180 -QuietOutput

    $filtered = $true
    # Older winget may not support --upgrade-available; fall back to plain list
    if ($list.ExitCode -ne 0 -or ($list.StdErr -match 'upgrade-available|unrecognized')) {
        $filtered = $false
        $list = Invoke-Winget -WingetPath $WingetPath -ArgumentList $plainArgs -TimeoutSec 180 -QuietOutput
    }

    $parsed = Read-WingetListedPackage -Text $list.StdOut -WingetId $WingetId
    if ($filtered -and -not $parsed) {
        $list = Invoke-Winget -WingetPath $WingetPath -ArgumentList $plainArgs -TimeoutSec 180 -QuietOutput
        $parsed = Read-WingetListedPackage -Text $list.StdOut -WingetId $WingetId
    }

    $installed = $null
    $available = $null
    $needsUpdate = $false
    if ($parsed) {
        $installed = $parsed.Installed
        if ($parsed.HasUpgradeColumn -and $parsed.Available) {
            $available = $parsed.Available
            $needsUpdate = $true
        }
    }

    # Older winget has no --upgrade-available column. A full upgrade listing
    # (no package id, so it does not apply updates) is the only remaining signal.
    # Current winget already answered with the filtered list, and that full
    # listing can sit until the timeout on a quiet package.
    if ($installed -and -not $needsUpdate -and -not $filtered) {
        $upgradeList = Invoke-Winget -WingetPath $WingetPath -ArgumentList @(
            'upgrade', '--accept-source-agreements', '--disable-interactivity', '--include-unknown'
        ) -TimeoutSec 180 -QuietOutput
        foreach ($line in ($upgradeList.StdOut -split "`r?`n")) {
            $parsed = Get-WingetVersionFromLine -Line $line -WingetId $WingetId
            if (-not $parsed) { continue }
            $needsUpdate = $true
            if ($parsed.HasUpgradeColumn -and $parsed.Available) { $available = $parsed.Available }
            elseif ($parsed.Available) { $available = $parsed.Available }
            break
        }
    }

    if ($installed -or $needsUpdate) {
        return [pscustomobject]@{
            Present     = $true
            Installed   = $installed
            Available   = $available
            NeedsUpdate = [bool]$needsUpdate
        }
    }
    return [pscustomobject]@{ Present = $false; Installed = $null; Available = $null; NeedsUpdate = $false }
}

function Update-WingetPackage {
    param([string]$WingetPath, [string]$WingetId)
    $r = Invoke-Winget -WingetPath $WingetPath -ArgumentList @(
        'upgrade', '--id', $WingetId, '--exact',
        '--silent',
        '--disable-interactivity',
        '--accept-package-agreements',
        '--accept-source-agreements',
        '--include-unknown',
        '--scope', 'machine'
    ) -TimeoutSec 1200
    # Retry without --scope machine if package is user-scoped only
    if ($r.ExitCode -ne 0 -and ($r.StdOut + $r.StdErr) -match 'scope|installed in a different|different installer technology') {
        Write-VulnLog 'Retrying winget upgrade without --scope machine (likely user-scope install).' 'WARN'
        $r = Invoke-Winget -WingetPath $WingetPath -ArgumentList @(
            'upgrade', '--id', $WingetId, '--exact',
            '--silent',
            '--disable-interactivity',
            '--accept-package-agreements',
            '--accept-source-agreements',
            '--include-unknown'
        ) -TimeoutSec 1200
    }
    return $r
}

function Install-WingetPackage {
    param([string]$WingetPath, [string]$WingetId)
    return Invoke-Winget -WingetPath $WingetPath -ArgumentList @(
        'install', '--id', $WingetId, '--exact',
        '--silent',
        '--disable-interactivity',
        '--accept-package-agreements',
        '--accept-source-agreements',
        '--scope', 'machine'
    ) -TimeoutSec 1200
}

function Get-UninstallAppEntries {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    try {
        Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object {
            $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$'
        } | ForEach-Object {
            $paths += (Join-Path $_.PSPath 'Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
        }
    }
    catch { }

    $apps = foreach ($p in $paths) {
        Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_.DisplayName)
        } | ForEach-Object {
            $keyName = [string]$_.PSChildName
            [pscustomobject]@{
                DisplayName          = [string]$_.DisplayName
                DisplayVersion       = [string]$_.DisplayVersion
                Publisher            = [string]$_.Publisher
                InstallLocation      = [string]$_.InstallLocation
                UninstallString      = [string]$_.UninstallString
                QuietUninstallString = [string]$_.QuietUninstallString
                ProductCode          = $(if ($keyName -match '^\{[0-9A-Fa-f-]+\}$') { $keyName } else { '' })
                Hive                 = $(if ([string]$_.PSPath -match 'WOW6432Node') { 'x86' } else { 'native' })
            }
        }
    }
    # Do not use "return , $array": @( ) on PS 5.1 nests it and property access becomes System.Object[].
    return $apps
}

function ConvertTo-SevenZipVersion {
    param([string]$DisplayVersion, [string]$DisplayName)
    foreach ($text in @($DisplayVersion, $DisplayName)) {
        if ($text -match '(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?') {
            $build = 0
            $rev = 0
            if ($Matches[3]) { $build = [int]$Matches[3] }
            if ($Matches[4]) { $rev = [int]$Matches[4] }
            try { return [version]::new([int]$Matches[1], [int]$Matches[2], $build, $rev) } catch { }
        }
    }
    return $null
}

function Get-SevenZipArch {
    param($Entry)
    if ($Entry.DisplayName -match '\(x64\)') { return 'x64' }
    if ($Entry.DisplayName -match '\(x86\)') { return 'x86' }
    if ($Entry.InstallLocation -match 'Program Files \(x86\)') { return 'x86' }
    if ($Entry.Hive -eq 'x86') { return 'x86' }
    return 'x64'
}

function Get-SevenZipInstalls {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($app in (Get-UninstallAppEntries)) {
        if ($app.DisplayName -notmatch '^7-Zip(\s+\d|\s*\(|$)') { continue }
        if ($app.DisplayName -match '^7-Zip\s+(ZS|Extra)\b') { continue }
        [void]$rows.Add([pscustomobject]@{
                DisplayName          = $app.DisplayName
                DisplayVersion       = $app.DisplayVersion
                Version              = (ConvertTo-SevenZipVersion -DisplayVersion $app.DisplayVersion -DisplayName $app.DisplayName)
                Arch                 = (Get-SevenZipArch -Entry $app)
                ProductCode          = $app.ProductCode
                UninstallString      = $app.UninstallString
                QuietUninstallString = $app.QuietUninstallString
            })
    }
    return $rows.ToArray()
}

function Get-SevenZipKey {
    param($Entry)
    if ($Entry.ProductCode) { return $Entry.ProductCode }
    return '{0}|{1}|{2}|{3}' -f $Entry.DisplayName, $Entry.DisplayVersion, $Entry.Arch, $Entry.UninstallString
}

function Format-SevenZipList {
    param($Installs)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($item in @($Installs)) {
        if ($null -eq $item -or $item -is [System.Array]) { continue }
        $ver = if ($item.Version) { [string]$item.Version } elseif ($item.DisplayVersion) { [string]$item.DisplayVersion } else { 'unknown' }
        $arch = if ($item.Arch) { [string]$item.Arch } else { 'unknown' }
        $name = if ($item.DisplayName) { [string]$item.DisplayName } else { '7-Zip' }
        [void]$parts.Add(('{0} {1} ({2})' -f $name, $ver, $arch))
    }
    if ($parts.Count -eq 0) { return 'none' }
    return ($parts.ToArray() -join ', ')
}

function Select-SevenZipKeeper {
    param($Installs)
    $known = @($Installs | Where-Object { $_.Version })
    if ($known.Count -eq 0) { return $null }
    # Do not Sort-Object on [version] (PS 5.1 ArgumentException). Pick max via CompareTo.
    $maxItem = Select-VulnNewestItem -Items $known -VersionScript { param($i) $i.Version }
    if (-not $maxItem) { return $null }
    $max = ConvertTo-VulnVersionObject $maxItem.Version
    $top = @($known | Where-Object { (Compare-VulnVersion -Left $_.Version -Right $max) -eq 0 })
    $x64 = @($top | Where-Object { $_.Arch -eq 'x64' })
    if ($x64.Count -ge 1) { return $x64[0] }
    return $top[0]
}

function Get-MsiProductCodeFromText {
    param([string]$Text)
    if ($Text -match '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}') {
        return $Matches[0]
    }
    return $null
}

function Uninstall-SevenZipCopy {
    param($Entry)
    $code = $Entry.ProductCode
    if (-not $code) { $code = Get-MsiProductCodeFromText $Entry.QuietUninstallString }
    if (-not $code) { $code = Get-MsiProductCodeFromText $Entry.UninstallString }
    if ($code) {
        Write-VulnLog ("Removing 7-Zip {0} {1} ({2})" -f $Entry.DisplayVersion, $Entry.Arch, $code)
        $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/X', $code, '/qn', '/norestart') -Wait -PassThru -WindowStyle Hidden
        return [int]$p.ExitCode
    }

    $src = if ($Entry.QuietUninstallString) { $Entry.QuietUninstallString } else { $Entry.UninstallString }
    $exe = $null
    if ($src -match '^"([^"]+\.exe)"') { $exe = $Matches[1] }
    elseif ($src -match '^(\S+\.exe)') { $exe = $Matches[1] }
    if ($exe -and (Test-Path -LiteralPath $exe)) {
        Write-VulnLog ("Removing 7-Zip {0} {1} via {2}" -f $Entry.DisplayVersion, $Entry.Arch, $exe)
        $p = Start-Process -FilePath $exe -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
        return [int]$p.ExitCode
    }
    throw ("No quiet uninstall for {0} {1}" -f $Entry.DisplayName, $Entry.DisplayVersion)
}

function Invoke-SevenZipKeepLatest {
    param(
        [string]$WingetPath,
        [switch]$CheckOnly,
        [switch]$Force
    )

    $before = @(Get-SevenZipInstalls)
    if ($before.Count -eq 0) {
        Add-Result -Id 'SevenZip' -Name '7-Zip' -Status 'SKIPPED_NOT_INSTALLED' `
            -Detail 'Not detected in uninstall registry.'
        return
    }

    $listText = Format-SevenZipList -Installs $before
    Write-VulnLog ("7-Zip installs: {0}" -f $listText)
    $keeper = Select-SevenZipKeeper -Installs $before
    $keepKey = if ($keeper) { Get-SevenZipKey -Entry $keeper } else { '' }
    $extra = @($before | Where-Object { (Get-SevenZipKey -Entry $_) -ne $keepKey })

    $state = $null
    $needsWinget = $false
    if ($WingetPath) {
        $state = Get-WingetPackageState -WingetPath $WingetPath -WingetId '7zip.7zip'
        # Force retries an upgrade later. It does not invent an available update.
        $needsWinget = [bool]($state.NeedsUpdate -or -not $state.Present)
    }
    $stale = ($extra.Count -gt 0) -or (-not $keeper)

    if ($CheckOnly) {
        if (-not $WingetPath) {
            $detail = "Installed: $listText. winget is missing, so the kept copy cannot be upgraded."
            if ($keeper) { $detail += " Would keep $($keeper.Version) $($keeper.Arch)." }
            if ($extra.Count -gt 0) { $detail += " Would remove $($extra.Count) other install(s)." }
            Add-Result -Id 'SevenZip' -Name '7-Zip' -Status 'MANUAL' -Detail $detail -InstalledVersion $listText
            return
        }
        if ($stale -or $needsWinget) {
            $detail = "Installed: $listText."
            if ($keeper) { $detail += " Would keep $($keeper.Version) $($keeper.Arch)." }
            if ($extra.Count -gt 0) { $detail += " Would remove $($extra.Count) other install(s)." }
            if ($needsWinget -and $state.Available) { $detail += " winget target $($state.Available)." }
            elseif ($needsWinget -and -not $state.Present) { $detail += ' Not tracked by winget; would install 7zip.7zip, then remove older copies.' }
            Add-Result -Id 'SevenZip' -Name '7-Zip' -Status 'UPDATE_AVAILABLE' -Detail $detail `
                -InstalledVersion $listText -TargetVersion $state.Available
        }
        else {
            Add-Result -Id 'SevenZip' -Name '7-Zip' -Status 'UP_TO_DATE' `
                -Detail ("Single current install: {0}." -f $listText) -InstalledVersion $listText
        }
        return
    }

    $wingetChanged = $false
    $wingetCurrent = $false
    if ($WingetPath -and ($needsWinget -or ($Force -and $state.Present))) {
        if ($state.Present) {
            $up = Update-WingetPackage -WingetPath $WingetPath -WingetId '7zip.7zip'
            Write-VulnLog ("7-Zip winget upgrade exit {0}" -f $up.ExitCode)
        }
        else {
            $up = Install-WingetPackage -WingetPath $WingetPath -WingetId '7zip.7zip'
            Write-VulnLog ("7-Zip winget install exit {0}" -f $up.ExitCode)
        }
        $wingetText = [string]$up.StdOut + [string]$up.StdErr
        # 0x8A15002B: no newer package version is available.
        $wingetCurrent = ($up.ExitCode -eq -1978335189) -or ($wingetText -match 'No available upgrade found|No newer package versions are available')
        $wingetChanged = ($up.ExitCode -eq 0) -and -not $wingetCurrent
    }

    $current = @(Get-SevenZipInstalls)
    $keeper = Select-SevenZipKeeper -Installs $current
    if (-not $keeper) {
        Add-Result -Id 'SevenZip' -Name '7-Zip' -Status 'ERROR' `
            -Detail ("Could not identify a latest 7-Zip to keep. Installed: {0}" -f (Format-SevenZipList -Installs $current)) `
            -InstalledVersion (Format-SevenZipList -Installs $current)
        return
    }

    $keepKey = Get-SevenZipKey -Entry $keeper
    $removed = 0
    $failed = 0
    foreach ($copy in @($current)) {
        if ((Get-SevenZipKey -Entry $copy) -eq $keepKey) { continue }
        if (-not $copy.Version) {
            Write-VulnLog ("Skipping uninstall of {0}; version could not be parsed." -f $copy.DisplayName) 'WARN'
            $failed++
            continue
        }
        try {
            $code = Uninstall-SevenZipCopy -Entry $copy
            if ($code -in 0, 3010, 1641, 1605) { $removed++ }
            else {
                Write-VulnLog ("7-Zip uninstall exit {0} for {1} {2}" -f $code, $copy.DisplayVersion, $copy.Arch) 'WARN'
                $failed++
            }
        }
        catch {
            Write-VulnLog $_.Exception.Message 'WARN'
            $failed++
        }
    }

    $left = @(Get-SevenZipInstalls)
    $leftText = Format-SevenZipList -Installs $left
    $stillBehind = $false
    if ($WingetPath -and $needsWinget -and -not $wingetCurrent) {
        $after = Get-WingetPackageState -WingetPath $WingetPath -WingetId '7zip.7zip'
        $stillBehind = [bool]($after.NeedsUpdate -or -not $after.Present)
    }
    if ($failed -gt 0 -or $left.Count -gt 1 -or $stillBehind) {
        Add-Result -Id 'SevenZip' -Name '7-Zip' -Status 'UPDATE_AVAILABLE' `
            -Detail ("Removed {0} older install(s); {1} could not be removed. Remaining: {2}. Update pending: {3}" -f $removed, $failed, $leftText, $stillBehind) `
            -InstalledVersion $leftText
        return
    }

    if (-not $WingetPath) {
        Add-Result -Id 'SevenZip' -Name '7-Zip' -Status 'MANUAL' `
            -Detail ("winget is missing, so the kept copy was not upgraded. Remaining: {0}. Removed {1} older install(s)." -f $leftText, $removed) `
            -InstalledVersion $leftText
        return
    }

    $status = if ($wingetChanged -or $removed -gt 0) { 'UPDATED' } else { 'UP_TO_DATE' }
    Add-Result -Id 'SevenZip' -Name '7-Zip' -Status $status `
        -Detail ("Remaining: {0}. Removed {1} older install(s)." -f $leftText, $removed) `
        -InstalledVersion $leftText
}

function Get-MyToolsScript {
    param([Parameter(Mandatory)][string]$RelativePath)
    $uri = "https://raw.githubusercontent.com/$MyToolsRepo/$MyToolsRef/$RelativePath"
    Write-VulnLog ("Fetching script: {0}" -f $RelativePath)
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', "VulnSoftwareUpdate/$ScriptVersion")
    $wc.Headers.Add('Accept', 'application/vnd.github.raw')
    return $wc.DownloadString($uri)
}

function Invoke-MyToolsScriptBlock {
    param(
        [Parameter(Mandatory)][string]$RelativePath,
        [hashtable]$Arguments
    )
    $text = Get-MyToolsScript -RelativePath $RelativePath
    $sb = [scriptblock]::Create($text)
    # Never pass -Exit into nested tools (would kill this orchestrator).
    $delegateArgs = @{}
    if ($Arguments) {
        foreach ($k in $Arguments.Keys) {
            if ($k -eq 'Exit') { continue }
            $delegateArgs[$k] = $Arguments[$k]
        }
    }
    $delegateArgs['NoExit'] = $true
    & $sb @args
}

function Test-M365Present {
    $cfg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue
    if (-not $cfg) {
        $cfg = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue
    }
    return [bool]$cfg
}

function Resolve-AdobeWingetId {
    param($Matches)
    $names = @($Matches | ForEach-Object { $_.DisplayName }) -join ' | '
    if ($names -match 'Reader') { return 'Adobe.Acrobat.Reader.64-bit' }
    if ($names -match 'Pro|Adobe Acrobat \(') { return 'Adobe.Acrobat.Pro' }
    # "Adobe Acrobat (64-bit)" often = Reader DC branding varies; prefer Reader 64-bit if unsure and Reader present
    if ($names -match 'Acrobat') { return 'Adobe.Acrobat.Reader.64-bit' }
    return 'Adobe.Acrobat.Reader.64-bit'
}

function ConvertTo-DottedVersion {
    param([string]$Text)
    # Extract a dotted numeric run, then normalize to four parts for PS 5.1 -lt safety.
    if ($Text -match '(\d+(?:\.\d+){1,3})') {
        return ConvertTo-VulnVersion $Matches[1]
    }
    return ConvertTo-VulnVersion $Text
}

function Get-PeMachine {
    param([string]$Path)
    $stream = $null
    $reader = $null
    try {
        $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $reader = New-Object IO.BinaryReader $stream
        $stream.Position = 0x3C
        $pe = $reader.ReadInt32()
        $stream.Position = $pe + 4
        return [int]$reader.ReadUInt16()
    }
    catch { return 0 }
    finally {
        if ($reader) { $reader.Dispose() }
        elseif ($stream) { $stream.Dispose() }
    }
}

function Get-FirefoxOsToken {
    param($Hit)
    $name = [string]$Hit.DisplayName
    $loc = [string]$Hit.InstallLocation
    if ($name -match 'ARM64|aarch64') { return 'win64-aarch64' }
    $exe = $null
    if ($loc) { $exe = Join-Path $loc 'firefox.exe' }
    if ($exe -and (Test-Path -LiteralPath $exe)) {
        $machine = Get-PeMachine $exe
        if ($machine -eq 0x14C) { return 'win' }
        if ($machine -eq 0xAA64) { return 'win64-aarch64' }
        if ($machine -eq 0x8664) { return 'win64' }
    }
    if ($name -match '\bx86\b' -or $loc -match 'Program Files \(x86\)') { return 'win' }
    return 'win64'
}

function Get-FirefoxLocale {
    param([string]$DisplayName)
    if ($DisplayName -match '\b([a-z]{2,3}-[A-Za-z]{2})\b') { return $Matches[1] }
    return 'en-US'
}

function Get-MozillaLatestFirefoxVersion {
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', "VulnSoftwareUpdate/$ScriptVersion")
    $raw = $wc.DownloadString('https://product-details.mozilla.org/1.0/firefox_versions.json')
    $json = $raw | ConvertFrom-Json
    $latest = [string]$json.LATEST_FIREFOX_VERSION
    if (-not $latest) { throw 'Mozilla did not return LATEST_FIREFOX_VERSION.' }
    return $latest
}

function Install-MozillaFirefoxLatest {
    param([string]$Os, [string]$Lang)
    $url = "https://download.mozilla.org/?product=firefox-latest-ssl&os=$Os&lang=$Lang"
    $dest = Join-Path $env:TEMP 'mytools-FirefoxSetup.exe'
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force }
    Write-VulnLog ("Downloading Firefox installer ({0}, {1})" -f $Os, $Lang)
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', "VulnSoftwareUpdate/$ScriptVersion")
    $wc.DownloadFile($url, $dest)
    $size = (Get-Item -LiteralPath $dest).Length
    if ($size -lt 1MB) { throw "Firefox installer download was too small ($size bytes)." }
    Write-VulnLog 'Running Firefox installer /S'
    $proc = Start-Process -FilePath $dest -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
    return [int]$proc.ExitCode
}

function Update-FirefoxWithoutWinget {
    param(
        $Hits,
        [switch]$CheckOnly
    )
    $chosen = @($Hits | Where-Object { $_.DisplayName -notmatch 'ESR|Beta|Developer Edition|Nightly' } | Select-Object -First 1)
    if (-not $chosen) {
        Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'MANUAL' `
            -Detail 'Only a non-stable Firefox channel is installed. The rapid-release installer was not run.'
        return
    }
    $localText = [string]$chosen.DisplayVersion
    $local = ConvertTo-DottedVersion $localText
    try {
        $latestText = Get-MozillaLatestFirefoxVersion
    }
    catch {
        Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'ERROR' `
            -Detail ("winget is not installed, and Mozilla's version list could not be read. {0}" -f $_.Exception.Message) `
            -InstalledVersion $localText
        return
    }
    $latest = ConvertTo-DottedVersion $latestText
    $behind = $true
    if ($local -and $latest) { $behind = (Test-VulnVersionOlder -Left $local -Right $latest) }
    if (-not $behind) {
        Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'UP_TO_DATE' `
            -Detail ("Installed {0}. Mozilla latest is {1}. winget is not installed." -f $localText, $latestText) `
            -InstalledVersion $localText -TargetVersion $latestText
        return
    }
    $os = Get-FirefoxOsToken $chosen
    $lang = Get-FirefoxLocale $chosen.DisplayName
    if ($CheckOnly) {
        Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'UPDATE_AVAILABLE' `
            -Detail ("Installed {0}. Mozilla latest is {1}. winget is not installed; would run the {2} {3} installer." -f $localText, $latestText, $os, $lang) `
            -InstalledVersion $localText -TargetVersion $latestText
        return
    }
    try {
        $code = Install-MozillaFirefoxLatest -Os $os -Lang $lang
    }
    catch {
        $brief = Write-VulnErrorRecord -ErrorRecord $_ -Context 'Mozilla Firefox'
        Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'ERROR' `
            -Detail $brief -InstalledVersion $localText -TargetVersion $latestText
        return
    }
    $afterText = $localText
    $afterHit = @(Get-InstalledApps | Where-Object { $_.DisplayName -eq $chosen.DisplayName } | Select-Object -First 1)
    if ($afterHit) { $afterText = [string]$afterHit.DisplayVersion }
    $after = ConvertTo-DottedVersion $afterText
    if ($code -eq 0 -and $after -and $latest -and -not (Test-VulnVersionOlder -Left $after -Right $latest)) {
        Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'UPDATED' `
            -Detail ("Mozilla installer exit 0. Now {0}." -f $afterText) `
            -InstalledVersion $afterText -TargetVersion $latestText
        return
    }
    if ($code -eq 0) {
        Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'UPDATE_AVAILABLE' `
            -Detail ("Mozilla installer exit 0, but the registry still shows {0}. Latest is {1}." -f $afterText, $latestText) `
            -InstalledVersion $afterText -TargetVersion $latestText
        return
    }
    Add-Result -Id 'Firefox' -Name 'Mozilla Firefox' -Status 'ERROR' `
        -Detail ("Mozilla installer exit {0}. Installed {1}; latest {2}." -f $code, $afterText, $latestText) `
        -InstalledVersion $afterText -TargetVersion $latestText
}


function Test-TeamViewerLegacyWindows {
    # Windows 7 / 8 / 8.1 and matching Server SKUs stay on the 15.64 branch.
    try {
        $v = [Environment]::OSVersion.Version
        if ($v.Major -eq 6 -and $v.Minor -ge 1 -and $v.Minor -le 3) { return $true }
    }
    catch { }
    return $false
}

function Get-TeamViewerOsArch {
    $arch = [string]$env:PROCESSOR_ARCHITECTURE
    if ($arch -match '^(?i)ARM64$') { return 'arm64' }
    if ($arch -match '^(?i)AMD64$') { return 'x64' }
    if ([Environment]::Is64BitOperatingSystem) { return 'x64' }
    return 'x86'
}

function Get-TeamViewerFileVersion {
    param([string]$ExePath)
    if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath)) { return $null }
    try {
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($ExePath)
        $text = [string]$info.ProductVersion
        if ([string]::IsNullOrWhiteSpace($text)) { $text = [string]$info.FileVersion }
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        return $text.Trim()
    }
    catch { return $null }
}

function Get-TeamViewerRegistryHints {
    $hints = [pscustomobject]@{
        CustomConfigId = ''
        ClientId       = ''
        InstallDir     = ''
        VersionText    = ''
    }
    $keys = @(
        'HKLM:\SOFTWARE\TeamViewer'
        'HKLM:\SOFTWARE\WOW6432Node\TeamViewer'
    )
    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        try {
            $p = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            if (-not $hints.CustomConfigId) {
                foreach ($n in @('CustomConfigID', 'CustomConfigId', 'ConfigID')) {
                    $val = [string]($p.$n)
                    if (-not [string]::IsNullOrWhiteSpace($val)) { $hints.CustomConfigId = $val.Trim(); break }
                }
            }
            if (-not $hints.ClientId) {
                foreach ($n in @('ClientID', 'ClientId')) {
                    $val = [string]($p.$n)
                    if (-not [string]::IsNullOrWhiteSpace($val)) { $hints.ClientId = $val.Trim(); break }
                }
            }
            if (-not $hints.InstallDir) {
                foreach ($n in @('InstallationDirectory', 'InstallationPath')) {
                    $val = [string]($p.$n)
                    if (-not [string]::IsNullOrWhiteSpace($val)) { $hints.InstallDir = $val.Trim(); break }
                }
            }
            if (-not $hints.VersionText) {
                foreach ($n in @('Version', 'ProductVersion', 'ClientVersion')) {
                    $val = [string]($p.$n)
                    if (-not [string]::IsNullOrWhiteSpace($val)) { $hints.VersionText = $val.Trim(); break }
                }
            }
        }
        catch { }
    }
    return $hints
}

function Test-TeamViewerUninstallName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if ($Name -match '(?i)QuickSupport|Quick Support|Meeting Add|Outlook|Remote Management|Tensor Web|Assist AR|Frontline|DEX|Engage|Remote Access Addon') {
        return $false
    }
    return ($Name -match '(?i)^TeamViewer(\s+Host)?(\s*\(.*\))?$')
}

function Get-TeamViewerInstall {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($item in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            try { $app = Get-ItemProperty -LiteralPath $item.PSPath -ErrorAction SilentlyContinue } catch { continue }
            if (-not $app) { continue }
            $name = [string]$app.DisplayName
            if (-not (Test-TeamViewerUninstallName $name)) { continue }
            $uninstall = [string]$app.UninstallString
            $isMsi = $false
            if ($app.WindowsInstaller -eq 1) { $isMsi = $true }
            if ($uninstall -match '(?i)msiexec') { $isMsi = $true }
            $edition = 'Full'
            if ($name -match '(?i)\bHost\b') { $edition = 'Host' }
            $installLoc = [string]$app.InstallLocation
            if ($installLoc -match '(?i)TeamViewer Host') { $edition = 'Host' }
            $verText = [string]$app.DisplayVersion
            $exe = $null
            if ($installLoc) {
                $candidate = Join-Path $installLoc 'TeamViewer.exe'
                if (Test-Path -LiteralPath $candidate) { $exe = $candidate }
            }
            [void]$rows.Add([pscustomobject]@{
                    DisplayName     = $name
                    DisplayVersion  = $verText
                    Edition         = $edition
                    InstallLocation = $installLoc
                    UninstallString = $uninstall
                    IsMsi           = $isMsi
                    ExePath         = $exe
                    Publisher       = [string]$app.Publisher
                    Hive            = $root
                })
        }
    }

    $hints = Get-TeamViewerRegistryHints
    $exeCandidates = New-Object System.Collections.Generic.List[string]
    if ($hints.InstallDir) {
        [void]$exeCandidates.Add((Join-Path $hints.InstallDir 'TeamViewer.exe'))
    }
    foreach ($base in @(${env:ProgramFiles}, ${env:ProgramFiles(x86)}, ${env:ProgramW6432})) {
        if (-not $base) { continue }
        [void]$exeCandidates.Add((Join-Path $base 'TeamViewer\TeamViewer.exe'))
        [void]$exeCandidates.Add((Join-Path $base 'TeamViewer Host\TeamViewer.exe'))
    }
    foreach ($exe in @($exeCandidates | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $exe)) { continue }
        $already = $false
        foreach ($row in $rows) {
            if ($row.ExePath -and ([string]$row.ExePath).ToLowerInvariant() -eq $exe.ToLowerInvariant()) {
                $already = $true
                break
            }
        }
        if ($already) { continue }
        $edition = if ($exe -match '(?i)\\TeamViewer Host\\') { 'Host' } else { 'Full' }
        $verText = Get-TeamViewerFileVersion -ExePath $exe
        [void]$rows.Add([pscustomobject]@{
                DisplayName     = ("TeamViewer{0}" -f $(if ($edition -eq 'Host') { ' Host' } else { '' }))
                DisplayVersion  = $verText
                Edition         = $edition
                InstallLocation = (Split-Path -Parent $exe)
                UninstallString = ''
                IsMsi           = $false
                ExePath         = $exe
                Publisher       = 'TeamViewer'
                Hive            = 'File'
            })
    }

    if ($rows.Count -eq 0) { return $null }

    # Pass ToArray(); never wrap a List[object] variable in an @() array subexpression:
    # Windows PowerShell 5.1 throws ArgumentException 'Argument types do not match' (RENO-APP1).
    $pick = Select-TeamViewerPreferredInstall -Rows ($rows.ToArray())
    $exePath = [string]$pick.ExePath
    if (-not $exePath -and $pick.InstallLocation) {
        $candidate = Join-Path $pick.InstallLocation 'TeamViewer.exe'
        if (Test-Path -LiteralPath $candidate) { $exePath = $candidate }
    }
    $fileVer = Get-TeamViewerFileVersion -ExePath $exePath
    $verText = $fileVer
    if ([string]::IsNullOrWhiteSpace($verText)) { $verText = [string]$pick.DisplayVersion }
    if ([string]::IsNullOrWhiteSpace($verText)) { $verText = [string]$hints.VersionText }
    $verObj = ConvertTo-VulnVersion $verText
    $arch = Get-TeamViewerOsArch
    if ($exePath) {
        $machine = Get-PeMachine -Path $exePath
        if ($machine -eq 0x8664) { $arch = 'x64' }
        elseif ($machine -eq 0xAA64) { $arch = 'arm64' }
        elseif ($machine -eq 0x14C) { $arch = 'x86' }
    }
    $isMsi = [bool]$pick.IsMsi
    $customId = [string]$hints.CustomConfigId
    $corporate = $isMsi -or (-not [string]::IsNullOrWhiteSpace($customId))
    return [pscustomobject]@{
        Present         = $true
        DisplayName     = [string]$pick.DisplayName
        Edition         = [string]$pick.Edition
        VersionText     = $verText
        Version         = $verObj
        Arch            = $arch
        ExePath         = $exePath
        InstallLocation = [string]$pick.InstallLocation
        IsMsi           = $isMsi
        CustomConfigId  = $customId
        ClientId        = [string]$hints.ClientId
        Corporate       = $corporate
    }
}

function Select-TeamViewerPreferredInstall {
    param($Rows)
    # Prefer Host when both Full and Host appear (corporate Host is the managed endpoint).
    # Callers must pass an array (List.ToArray()); do not wrap a List[object] in @() on PS 5.1.
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        # Skip scalar debris if a single PSCustomObject was wrongly expanded into [object[]].
        if ($r -is [string] -or $r -is [ValueType]) { continue }
        if (-not ($r.PSObject.Properties.Name -contains 'DisplayVersion')) { continue }
        [void]$all.Add($r)
    }
    if ($all.Count -eq 0) { return $null }
    $hostRows = New-Object System.Collections.Generic.List[object]
    foreach ($r in $all) {
        if ($r.Edition -eq 'Host') { [void]$hostRows.Add($r) }
    }
    $pool = if ($hostRows.Count -gt 0) { @($hostRows.ToArray()) } else { @($all.ToArray()) }
    return (Select-VulnNewestItem -Items $pool -VersionScript { param($row) $row.DisplayVersion })
}

function Find-TeamViewerPortableOrQs {
    $hits = New-Object System.Collections.Generic.List[object]
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($profile in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
        if ($profile.Name -match '^(?i)(Public|Default|Default User|All Users)$') { continue }
        [void]$roots.Add((Join-Path $profile.FullName 'Downloads'))
        [void]$roots.Add((Join-Path $profile.FullName 'Desktop'))
    }
    [void]$roots.Add((Join-Path $env:PUBLIC 'Desktop'))
    [void]$roots.Add((Join-Path $env:PUBLIC 'Downloads'))
    foreach ($root in @($roots | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $root -File -ErrorAction SilentlyContinue | Where-Object {
                    $_.Name -match '(?i)^TeamViewerQS.*\.exe$' -or
                    $_.Name -match '(?i)^TeamViewerPortable.*\.exe$' -or
                    ($_.Name -match '(?i)^TeamViewer\.exe$' -and $_.DirectoryName -match '(?i)portable')
                })) {
            [void]$hits.Add([pscustomobject]@{
                    Path    = $file.FullName
                    Kind    = if ($file.Name -match '(?i)QS') { 'QuickSupport' } else { 'Portable' }
                    Version = Get-TeamViewerFileVersion -ExePath $file.FullName
                })
        }
    }
    return @($hits.ToArray())
}

function Get-TeamViewerFixedTarget {
    param(
        [version]$InstalledVersion,
        [string]$Edition = 'Full',
        [string]$Arch = 'x64',
        [bool]$LegacyOs = $false
    )
    $edition = if ($Edition -eq 'Host') { 'Host' } else { 'Full' }
    $arch = if ($Arch -eq 'arm64') { 'arm64' } elseif ($Arch -eq 'x86') { 'x86' } else { 'x64' }

    if (-not $InstalledVersion) {
        if ($LegacyOs) {
            # Unparsed install on Win7/8: target the legacy 15.64 fixed build.
            $file = if ($edition -eq 'Host') {
                if ($arch -eq 'x64') { 'TeamViewer_Host_Setup_x64.exe' } else { 'TeamViewer_Host_Setup.exe' }
            }
            else {
                if ($arch -eq 'x64') { 'TeamViewer_Setup_x64.exe' } else { 'TeamViewer_Setup.exe' }
            }
            return [pscustomobject]@{
                Branch         = '15.64'
                FixedVersion   = (ConvertTo-VulnVersion '15.64.12')
                FixedText      = '15.64.12'
                CanDownload    = $true
                ManualReason   = ''
                Url            = ("https://download.teamviewer.com/download/version_15x/15.64.12/{0}" -f $file)
                WingetId       = if ($edition -eq 'Host') { 'TeamViewer.TeamViewer.Host' } else { 'TeamViewer.TeamViewer' }
                SessionWarning = $true
            }
        }
        return [pscustomobject]@{
            Branch         = 'unknown'
            FixedVersion   = $null
            FixedText      = ''
            CanDownload    = $false
            ManualReason   = 'Installed TeamViewer version could not be parsed.'
            Url            = ''
            WingetId       = ''
            SessionWarning = $true
        }
    }

    $installedNorm = ConvertTo-VulnVersionObject $InstalledVersion
    $major = if ($installedNorm) { [int]$installedNorm.Major } else { [int]$InstalledVersion.Major }
    # Win7/8 only pins the 15.64 line. 13.x/14.x Full stay MANUAL (in-product); Host keeps
    # its own downloadable floors below. Never silently jump those Full clients to 15.64.12.
    if ($LegacyOs -and $major -eq 15) {
        $fixed = ConvertTo-VulnVersion '15.64.12'
        $file = if ($edition -eq 'Host') {
            if ($arch -eq 'x64') { 'TeamViewer_Host_Setup_x64.exe' } else { 'TeamViewer_Host_Setup.exe' }
        }
        else {
            if ($arch -eq 'x64') { 'TeamViewer_Setup_x64.exe' } else { 'TeamViewer_Setup.exe' }
        }
        return [pscustomobject]@{
            Branch         = '15.64'
            FixedVersion   = $fixed
            FixedText      = '15.64.12'
            CanDownload    = $true
            ManualReason   = ''
            Url            = ("https://download.teamviewer.com/download/version_15x/15.64.12/{0}" -f $file)
            WingetId       = if ($edition -eq 'Host') { 'TeamViewer.TeamViewer.Host' } else { 'TeamViewer.TeamViewer' }
            SessionWarning = $true
        }
    }

    if ($major -eq 15) {
        $fixed = ConvertTo-VulnVersion '15.84.7'
        if ($arch -eq 'arm64') {
            $url = if ($edition -eq 'Host') {
                'https://download.teamviewer.com/download/version_15x/TeamViewer_Host_Setup_ARM64.exe'
            }
            else {
                'https://download.teamviewer.com/download/TeamViewer_Setup_ARM64.exe'
            }
        }
        elseif ($edition -eq 'Host') {
            $url = if ($arch -eq 'x64') {
                'https://download.teamviewer.com/download/version_15x/TeamViewer_Host_Setup_x64.exe'
            }
            else {
                'https://download.teamviewer.com/download/version_15x/TeamViewer_Host_Setup.exe'
            }
        }
        else {
            $url = if ($arch -eq 'x64') {
                'https://download.teamviewer.com/download/TeamViewer_Setup_x64.exe'
            }
            else {
                'https://download.teamviewer.com/download/TeamViewer_Setup.exe'
            }
        }
        return [pscustomobject]@{
            Branch         = '15'
            FixedVersion   = $fixed
            FixedText      = '15.84.7'
            CanDownload    = $true
            ManualReason   = ''
            Url            = $url
            WingetId       = if ($edition -eq 'Host') { 'TeamViewer.TeamViewer.Host' } else { 'TeamViewer.TeamViewer' }
            SessionWarning = $true
        }
    }

    if ($major -eq 14) {
        $fixed = ConvertTo-VulnVersion '14.7.48883'
        if ($edition -eq 'Full') {
            return [pscustomobject]@{
                Branch         = '14.7'
                FixedVersion   = $fixed
                FixedText      = '14.7.48883'
                CanDownload    = $false
                ManualReason   = 'TeamViewer Full Client on the 14.7 branch is in-product update only (TV-2026-1017). Use Help / Check for updates inside TeamViewer, or upgrade to a supported 15.x build with management approval.'
                Url            = ''
                WingetId       = ''
                SessionWarning = $true
            }
        }
        return [pscustomobject]@{
            Branch         = '14.7'
            FixedVersion   = $fixed
            FixedText      = '14.7.48883'
            CanDownload    = $true
            ManualReason   = ''
            Url            = 'https://download.teamviewer.com/download/version_14x/TeamViewer_Host_Setup.exe'
            WingetId       = 'TeamViewer.TeamViewer.Host'
            SessionWarning = $true
        }
    }

    if ($major -eq 13) {
        $fixed = ConvertTo-VulnVersion '13.2.36233'
        if ($edition -eq 'Full') {
            return [pscustomobject]@{
                Branch         = '13.2'
                FixedVersion   = $fixed
                FixedText      = '13.2.36233'
                CanDownload    = $false
                ManualReason   = 'TeamViewer Full Client on the 13.2 branch is in-product update only (TV-2026-1017). Use Help / Check for updates inside TeamViewer, or upgrade to a supported 15.x build with management approval.'
                Url            = ''
                WingetId       = ''
                SessionWarning = $true
            }
        }
        return [pscustomobject]@{
            Branch         = '13.2'
            FixedVersion   = $fixed
            FixedText      = '13.2.36233'
            CanDownload    = $true
            ManualReason   = ''
            Url            = 'https://download.teamviewer.com/download/version_13x/TeamViewer_Host_Setup.exe'
            WingetId       = 'TeamViewer.TeamViewer.Host'
            SessionWarning = $true
        }
    }

    return [pscustomobject]@{
        Branch         = ("{0}.x" -f $major)
        FixedVersion   = $null
        FixedText      = ''
        CanDownload    = $false
        ManualReason   = ("Unsupported TeamViewer major {0}.x for automated patching of CVE-2026-125690. Upgrade manually to a supported branch." -f $major)
        Url            = ''
        WingetId       = ''
        SessionWarning = $true
    }
}

function Test-TeamViewerAuthenticode {
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop
        if ($sig.Status -ne 'Valid') {
            return [pscustomobject]@{ Ok = $false; Detail = ("Authenticode status {0}" -f $sig.Status) }
        }
        $subject = ''
        if ($sig.SignerCertificate) { $subject = [string]$sig.SignerCertificate.Subject }
        if ($subject -notmatch '(?i)TeamViewer') {
            return [pscustomobject]@{ Ok = $false; Detail = ("Signer is not TeamViewer: {0}" -f $subject) }
        }
        return [pscustomobject]@{ Ok = $true; Detail = $subject }
    }
    catch {
        return [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message }
    }
}

function Save-TeamViewerInstaller {
    param([string]$Url, [string]$WorkDir, [string]$FileName)
    if (-not (Test-Path -LiteralPath $WorkDir)) {
        New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    }
    $dest = Join-Path $WorkDir $FileName
    Write-VulnLog ("Downloading TeamViewer installer: {0}" -f $Url)
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', "VulnSoftwareUpdate/$ScriptVersion")
    $wc.DownloadFile($Url, $dest)
    $item = Get-Item -LiteralPath $dest -ErrorAction SilentlyContinue
    if (-not $item -or $item.Length -lt 1000000) {
        throw "TeamViewer installer download looks empty: $dest"
    }
    $sig = Test-TeamViewerAuthenticode -Path $dest
    if (-not $sig.Ok) {
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
        throw ("TeamViewer installer signature check failed: {0}" -f $sig.Detail)
    }
    Write-VulnLog ("Authenticode OK: {0}" -f $sig.Detail)
    return $dest
}

function Test-WindowsInstallerBusy {
    # True when a Windows Installer transaction or TeamViewer setup is active.
    try {
        $inProg = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress' -ErrorAction SilentlyContinue
        if ($inProg) { return $true }
    }
    catch { }

    try {
        $mutex = [Threading.Mutex]::OpenExisting('Global\_MSIExecute')
        if ($mutex) {
            try { $mutex.Dispose() } catch { }
            return $true
        }
    }
    catch {
        # WaitHandleCannotBeOpenedException => mutex absent (idle). Other errors: fall through.
        if ($_.Exception -and $_.Exception.GetType().Name -ne 'WaitHandleCannotBeOpenedException') {
            # keep scanning processes
        }
    }

    try {
        $procs = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue)
        foreach ($p in $procs) {
            $cmd = [string]$p.CommandLine
            if ($cmd -match '(?i)\s/([iufxp]|package|update)\b') { return $true }
        }
    }
    catch {
        try {
            $procs = @(Get-WmiObject -Class Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue)
            foreach ($p in $procs) {
                $cmd = [string]$p.CommandLine
                if ($cmd -match '(?i)\s/([iufxp]|package|update)\b') { return $true }
            }
        }
        catch { }
    }

    try {
        $tvSetup = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
                $_.ProcessName -match '(?i)^TeamViewer_Setup' -or
                $_.ProcessName -match '(?i)^TeamViewer_Host_Setup'
            })
        if ($tvSetup.Count -gt 0) { return $true }
    }
    catch { }

    return $false
}

function Wait-WindowsInstallerIdle {
    param(
        [int]$TimeoutSec = 600,
        [int]$PollSec = 5
    )
    if ($TimeoutSec -lt 1) { $TimeoutSec = 1 }
    if ($PollSec -lt 1) { $PollSec = 1 }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    if (-not (Test-WindowsInstallerBusy)) {
        return [pscustomobject]@{ Idle = $true; WaitedSec = 0; TimedOut = $false }
    }
    Write-VulnLog ("Waiting for Windows Installer / TeamViewer setup to finish (timeout {0}s)." -f $TimeoutSec)
    $start = Get-Date
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $PollSec
        if (-not (Test-WindowsInstallerBusy)) {
            $waited = [int]((Get-Date) - $start).TotalSeconds
            Write-VulnLog ("Windows Installer idle after {0}s." -f $waited)
            return [pscustomobject]@{ Idle = $true; WaitedSec = $waited; TimedOut = $false }
        }
    }
    $waited = [int]((Get-Date) - $start).TotalSeconds
    Write-VulnLog ("Windows Installer still busy after {0}s; continuing." -f $waited) 'WARN'
    return [pscustomobject]@{ Idle = $false; WaitedSec = $waited; TimedOut = $true }
}

function Test-InstallerExitCodeBusy {
    param(
        [int]$ExitCode,
        [string]$StdOut = '',
        [string]$StdErr = ''
    )
    if ($ExitCode -eq 1618) { return $true }
    $text = (([string]$StdOut) + ' ' + ([string]$StdErr))
    if ($text -match '(?i)Another installation is already in progress|error\s*1618|ERROR_INSTALL_ALREADY_RUNNING') {
        return $true
    }
    return $false
}

function Test-TeamViewerShouldPollAfterVendorExit {
    param([int]$ExitCode)
    # Exit 2 is common when the EXE hands off to a background/MSI phase.
    return ($ExitCode -eq 2)
}

function Wait-TeamViewerVersionAtLeast {
    param(
        [version]$MinVersion,
        [int]$TimeoutSec = 120,
        [int]$IntervalSec = 5
    )
    if ($TimeoutSec -lt 1) { $TimeoutSec = 1 }
    if ($IntervalSec -lt 1) { $IntervalSec = 1 }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $last = $null
    while ($true) {
        $last = Get-TeamViewerInstall
        if ($last -and $last.Version -and $MinVersion -and -not (Test-VulnVersionOlder -Left $last.Version -Right $MinVersion)) {
            return $last
        }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds $IntervalSec
    }
    return $last
}

function Install-TeamViewerSilent {
    param([string]$Path)
    Wait-WindowsInstallerIdle -TimeoutSec 600 | Out-Null
    Write-VulnLog ("Running silent TeamViewer installer: {0} /S" -f $Path)
    Write-VulnLog 'NOTE: This update drops active TeamViewer sessions.' 'WARN'
    $p = Start-Process -FilePath $Path -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
    $code = 0
    if ($p -and $null -ne $p.ExitCode) { $code = [int]$p.ExitCode }
    Write-VulnLog ("TeamViewer installer exit code: {0}" -f $code)
    # Vendor EXE often exits before nested msiexec finishes (exit 2 on corporate/MSI hosts).
    Wait-WindowsInstallerIdle -TimeoutSec 600 | Out-Null
    return $code
}

function Get-TeamViewerServiceStartType {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return 'Unknown' }
    $filter = ("Name='{0}'" -f ($Name -replace "'", "''"))
    try {
        $cim = Get-CimInstance -ClassName Win32_Service -Filter $filter -ErrorAction SilentlyContinue
        if ($cim -and $cim.StartMode) { return [string]$cim.StartMode }
    }
    catch { }
    try {
        $wmi = Get-WmiObject -Class Win32_Service -Filter $filter -ErrorAction SilentlyContinue
        if ($wmi -and $wmi.StartMode) { return [string]$wmi.StartMode }
    }
    catch { }
    try {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($svc -and ($null -ne $svc.StartType)) { return [string]$svc.StartType }
    }
    catch { }
    return 'Unknown'
}

function Get-TeamViewerServiceSnapshot {
    # Capture Status/StartType before the installer. Do not wrap List[object] in @().
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($name in @('TeamViewer', 'TeamViewer_Service')) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        $status = [string]$svc.Status
        $startType = Get-TeamViewerServiceStartType -Name $svc.Name
        [void]$list.Add([pscustomobject]@{
                Name       = [string]$svc.Name
                Status     = $status
                StartType  = $startType
                WasRunning = ($status -eq 'Running')
            })
    }
    return $list.ToArray()
}

function Test-TeamViewerServiceShouldRestart {
    param($PriorSnapshot)
    foreach ($p in @($PriorSnapshot)) {
        if ($null -eq $p) { continue }
        if ($p -is [string] -or $p -is [ValueType]) { continue }
        if ($p.WasRunning) { return $true }
    }
    return $false
}

function Sync-TeamViewerServiceAfterUpdate {
    param($PriorSnapshot)
    # Only restart/start if the service was Running before the update.
    # Never change StartType (Disabled/Manual stay as the host configured them).
    $priors = @($PriorSnapshot)
    if (-not (Test-TeamViewerServiceShouldRestart -PriorSnapshot $priors)) {
        if ($priors.Count -eq 0) {
            Write-VulnLog 'TeamViewer service not found before update; leaving service state as is.' 'INFO'
        }
        else {
            foreach ($p in $priors) {
                if ($null -eq $p -or ($p -is [string]) -or ($p -is [ValueType])) { continue }
                Write-VulnLog ("TeamViewer service was {0}/{1} before update; leaving it as is" -f $p.Status, $p.StartType) 'INFO'
            }
        }
        return $false
    }

    foreach ($p in $priors) {
        if ($null -eq $p -or -not $p.WasRunning) { continue }
        $svc = Get-Service -Name $p.Name -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        try {
            Write-VulnLog ("Restarting service {0} (was Running/{1} before update)" -f $svc.Name, $p.StartType)
            if ($svc.Status -eq 'Running') {
                Restart-Service -Name $svc.Name -Force -ErrorAction Stop
            }
            else {
                Start-Service -Name $svc.Name -ErrorAction Stop
            }
            return $true
        }
        catch {
            Write-VulnLog ("Service restart failed for {0}: {1}" -f $svc.Name, $_.Exception.Message) 'WARN'
            try {
                Start-Service -Name $svc.Name -ErrorAction SilentlyContinue
                return $true
            }
            catch { }
        }
    }
    return $false
}

function Update-TeamViewerViaWinget {
    param(
        [string]$WingetPath,
        [string]$WingetId,
        [version]$FixedVersion,
        [int]$MaxAttempts = 3
    )
    if (-not $WingetPath -or [string]::IsNullOrWhiteSpace($WingetId)) {
        return [pscustomobject]@{ Ok = $false; Detail = 'winget unavailable' }
    }
    if ($MaxAttempts -lt 1) { $MaxAttempts = 1 }
    Write-VulnLog ("Trying winget fallback for {0}" -f $WingetId)
    # No separate vendor-MSI path: official MSIs need CUSTOMCONFIGID/ASSIGNMENTID and
    # can reassign or drop branding if mis-parameterized. In-place EXE /S already
    # preserves assignment/config/ID; winget serves the MSI update package for MSI
    # installs. Wait/retry on 1618 is the safe fix for overlapping installer transactions.
    $up = $null
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        Wait-WindowsInstallerIdle -TimeoutSec 600 | Out-Null
        $up = Update-WingetPackage -WingetPath $WingetPath -WingetId $WingetId
        $busy = Test-InstallerExitCodeBusy -ExitCode ([int]$up.ExitCode) -StdOut $up.StdOut -StdErr $up.StdErr
        if (-not $busy) { break }
        Write-VulnLog ("winget/msiexec 1618 (another install in progress) attempt {0}/{1}." -f $attempt, $MaxAttempts) 'WARN'
        if ($attempt -ge $MaxAttempts) { break }
        $backoff = 30 * $attempt
        Wait-WindowsInstallerIdle -TimeoutSec 600 | Out-Null
        Write-VulnLog ("Backing off {0}s before winget retry." -f $backoff)
        Start-Sleep -Seconds $backoff
    }
    Wait-WindowsInstallerIdle -TimeoutSec 300 | Out-Null
    $after = Get-TeamViewerInstall
    if (-not $after -or -not $after.Version) {
        return [pscustomobject]@{ Ok = $false; Detail = ("winget exit {0}; could not re-read TeamViewer version" -f $up.ExitCode) }
    }
    if ($FixedVersion -and (Test-VulnVersionOlder -Left $after.Version -Right $FixedVersion)) {
        return [pscustomobject]@{ Ok = $false; Detail = ("winget left TeamViewer at {0}, below fixed {1}" -f $after.VersionText, $FixedVersion) }
    }
    return [pscustomobject]@{ Ok = $true; Detail = ("winget exit {0}; now {1}" -f $up.ExitCode, $after.VersionText); Install = $after }
}

function Invoke-TeamViewerCatalogItem {
    param(
        $CatalogItem,
        [switch]$CheckOnly,
        [switch]$Force,
        [string]$WingetPath
    )
    $portable = @(Find-TeamViewerPortableOrQs)
    foreach ($p in $portable) {
        Write-VulnLog ("REVIEW only (not installed): {0} {1} at {2}" -f $p.Kind, $p.Version, $p.Path) 'WARN'
    }

    $install = Get-TeamViewerInstall
    if (-not $install) {
        $detail = 'TeamViewer Full/Host not detected in uninstall registry or Program Files.'
        if ($portable.Count -gt 0) {
            $detail += (" Found {0} QuickSupport/portable copy(ies) under Downloads/Desktop for manual review; not deleted." -f $portable.Count)
        }
        Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'SKIPPED_NOT_INSTALLED' -Detail $detail
        return
    }

    $legacyOs = Test-TeamViewerLegacyWindows
    $target = Get-TeamViewerFixedTarget -InstalledVersion $install.Version -Edition $install.Edition `
        -Arch $install.Arch -LegacyOs:$legacyOs

    $notes = New-Object System.Collections.Generic.List[string]
    [void]$notes.Add(("Detected {0} {1} ({2}, arch {3})." -f $install.DisplayName, $install.VersionText, $install.Edition, $install.Arch))
    if ($install.Corporate) {
        [void]$notes.Add('Corporate/MSI or custom config ID detected. Update uses in-place silent installer only (no uninstall/reassign) to keep assignment, config, and ID.')
        [void]$notes.Add('No direct vendor-MSI fallback: MSI needs customer CUSTOMCONFIGID/ASSIGNMENTID; wrong properties risk reassignment. EXE /S plus winget MSI package with installer-idle wait/1618 retry is the safe path.')
        if ($install.CustomConfigId) { [void]$notes.Add(("CustomConfigID present ({0})." -f $install.CustomConfigId)) }
        if ($install.ClientId) { [void]$notes.Add(("Existing ClientID {0} will be preserved by in-place upgrade." -f $install.ClientId)) }
    }
    if ($portable.Count -gt 0) {
        [void]$notes.Add(("Also found {0} QuickSupport/portable copy(ies) for REVIEW only; left untouched." -f $portable.Count))
    }
    [void]$notes.Add('CVE-2026-125690 / TV-2026-1017: compare against fixed branch version, not latest.')
    [void]$notes.Add('NOTE: Applying an update drops active TeamViewer sessions.')

    if ($target.ManualReason -and -not $target.CanDownload) {
        $behind = $false
        if ($target.FixedVersion -and $install.Version -and (Test-VulnVersionOlder -Left $install.Version -Right $target.FixedVersion)) { $behind = $true }
        elseif ($target.FixedVersion -and -not $install.Version) { $behind = $true }
        $status = if ($behind -or -not $target.FixedVersion) { 'MANUAL' } else { 'UP_TO_DATE' }
        if ($status -eq 'UP_TO_DATE' -and -not $Force) {
            Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'UP_TO_DATE' `
                -Detail (($notes + ("At or above fixed {0}." -f $target.FixedText)) -join ' ') `
                -InstalledVersion $install.VersionText -TargetVersion $target.FixedText
            return
        }
        Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'MANUAL' `
            -Detail (($notes + $target.ManualReason) -join ' ') `
            -InstalledVersion $install.VersionText -TargetVersion $target.FixedText
        return
    }

    if (-not $target.FixedVersion) {
        Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'MANUAL' `
            -Detail (($notes + $target.ManualReason) -join ' ') `
            -InstalledVersion $install.VersionText
        return
    }

    $behind = (-not $install.Version) -or (Test-VulnVersionOlder -Left $install.Version -Right $target.FixedVersion)
    if (-not $behind -and -not $Force) {
        Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'UP_TO_DATE' `
            -Detail (($notes + ("At or above fixed {0} (branch {1})." -f $target.FixedText, $target.Branch)) -join ' ') `
            -InstalledVersion $install.VersionText -TargetVersion $target.FixedText
        return
    }

    if ($CheckOnly) {
        Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'UPDATE_AVAILABLE' `
            -Detail (($notes + ("Needs update to fixed {0} (branch {1})." -f $target.FixedText, $target.Branch)) -join ' ') `
            -InstalledVersion $install.VersionText -TargetVersion $target.FixedText
        return
    }

    $workDir = Join-Path $env:ProgramData 'VulnSoftwareUpdate\TeamViewer'
    $updatedOk = $false
    $detailExtra = ''
    $svcSnap = Get-TeamViewerServiceSnapshot
    try {
        $fileName = [IO.Path]::GetFileName(([Uri]$target.Url).AbsolutePath)
        if ([string]::IsNullOrWhiteSpace($fileName)) { $fileName = 'TeamViewer_Setup.exe' }
        Wait-WindowsInstallerIdle -TimeoutSec 600 | Out-Null
        $installer = Save-TeamViewerInstaller -Url $target.Url -WorkDir $workDir -FileName $fileName
        $code = Install-TeamViewerSilent -Path $installer
        Sync-TeamViewerServiceAfterUpdate -PriorSnapshot $svcSnap | Out-Null
        $after = $null
        if (Test-TeamViewerShouldPollAfterVendorExit -ExitCode $code) {
            Write-VulnLog ("Vendor setup exit {0}; polling installed version before winget fallback." -f $code)
            $after = Wait-TeamViewerVersionAtLeast -MinVersion $target.FixedVersion -TimeoutSec 120 -IntervalSec 5
        }
        else {
            Start-Sleep -Seconds 3
            $after = Get-TeamViewerInstall
        }
        if ($after -and $after.Version -and -not (Test-VulnVersionOlder -Left $after.Version -Right $target.FixedVersion)) {
            $updatedOk = $true
            $detailExtra = ("Vendor installer exit {0}; now {1}." -f $code, $after.VersionText)
            $install = $after
        }
        else {
            $detailExtra = ("Vendor installer exit {0}; version still {1}." -f $code, $(if ($after) { $after.VersionText } else { 'unknown' }))
        }
    }
    catch {
        $detailExtra = ("Vendor download/install failed: {0}" -f $_.Exception.Message)
        Write-VulnLog $detailExtra 'WARN'
    }

    if (-not $updatedOk) {
        $wg = Update-TeamViewerViaWinget -WingetPath $WingetPath -WingetId $target.WingetId -FixedVersion $target.FixedVersion
        if ($wg.Ok) {
            $updatedOk = $true
            $detailExtra = ($detailExtra + ' ' + $wg.Detail).Trim()
            if ($wg.Install) { $install = $wg.Install }
            Sync-TeamViewerServiceAfterUpdate -PriorSnapshot $svcSnap | Out-Null
        }
        else {
            $detailExtra = ($detailExtra + ' ' + $wg.Detail).Trim()
        }
    }

    if ($updatedOk) {
        Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'UPDATED' `
            -Detail (($notes + $detailExtra + ("Fixed target {0}." -f $target.FixedText)) -join ' ') `
            -InstalledVersion $install.VersionText -TargetVersion $target.FixedText
    }
    else {
        Add-Result -Id $CatalogItem.Id -Name $CatalogItem.Name -Status 'UPDATE_AVAILABLE' `
            -Detail (($notes + $detailExtra + ' Update still needed or failed.') -join ' ') `
            -InstalledVersion $install.VersionText -TargetVersion $target.FixedText
    }
}

function Add-Result {
    param(
        [string]$Id,
        [string]$Name,
        [string]$Status,
        [string]$Detail,
        [string]$InstalledVersion,
        [string]$TargetVersion
    )
    $script:Results.Add([pscustomobject]@{
            Id               = $Id
            Name             = $Name
            Status           = $Status
            Detail           = $Detail
            InstalledVersion = $InstalledVersion
            TargetVersion    = $TargetVersion
        }) | Out-Null
    Write-VulnVerdict -ProductName $Name -Status $Status -Detail $Detail
}

if ($MyInvocation.InvocationName -eq '.') { return }

# --- main ---
$script:VulnSummaryLines = New-Object System.Collections.Generic.List[string]
$vulnLogFolder = Join-Path $env:ProgramData 'VulnSoftwareUpdate\Logs'
Initialize-VulnLog -LogFolder $vulnLogFolder | Out-Null
$finalCode = 1
try {
Write-VulnLog ("VulnSoftwareUpdate {0}" -f $ScriptVersion)
Write-VulnLog ("Catalog last updated: {0}" -f $CatalogUpdated)
Write-VulnLog ("User: {0} | CheckOnly={1} Force={2} IncludeBrowsers={3}" -f `
        [Security.Principal.WindowsIdentity]::GetCurrent().Name, $CheckOnly, $Force, $IncludeBrowsers)
if ($script:VulnLogFile) { Write-VulnLog ("Full log: {0}" -f $script:VulnLogFile) }

$catalog = @(Get-VulnCatalog)
$runCatalog = $true

if ($List) {
    Write-VulnLog 'Catalog IDs:'
    $shown = 0
    foreach ($c in $catalog) {
        $opt = if ($c.OptionalGroup) { (" [opt-in: -IncludeBrowsers or -Product {0}]" -f $c.Id) } else { '' }
        $line = ("{0} {1} {2}{3}" -f $c.Id, $c.Name, $c.Method, $opt)
        Write-VulnLog $line
        if ($c.Notes) { Write-VulnLog ("notes {0}: {1}" -f $c.Id, $c.Notes) }
        if ($shown -lt 12) {
            $hostLine = $line
            if ($hostLine.Length -gt 100) { $hostLine = $hostLine.Substring(0, 97) + '...' }
            Write-Host $hostLine
            $shown++
        }
    }
    if ($catalog.Count -gt $shown) {
        Write-Host ("... {0} more catalog id(s) in the log" -f ($catalog.Count - $shown))
    }
    $finalCode = 0
    Write-Host (Format-VulnResultLine -ExitCode 0 -TeamViewer 'n/a')
    $runCatalog = $false
}

$selected = @()
if ($runCatalog) {
    $selected = $catalog
    if ($Product -and $Product.Count -gt 0) {
        # Support -Product A,B,C (single string) and -Product A -Product B
        # Explicit -Product Chrome/Edge/Firefox does not require -IncludeBrowsers.
        $wanted = @(
            $Product |
                ForEach-Object { $_ -split ',' } |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ }
        )
        $selected = @($catalog | Where-Object { $wanted -contains $_.Id })
        $missing = @($wanted | Where-Object { $id = $_; -not ($catalog | Where-Object { $_.Id -eq $id }) })
        foreach ($m in $missing) {
            Write-VulnLog ("Unknown catalog Id: {0} (use -List)" -f $m) 'WARN'
        }
        if ($selected.Count -eq 0) {
            Write-VulnLog 'No matching catalog products.' 'ERROR'
            $finalCode = 1
            Write-Host (Format-VulnResultLine -ExitCode 1 -Errors 1 -TeamViewer 'n/a')
            $runCatalog = $false
        }
    }
    elseif (-not $IncludeBrowsers) {
        $selected = @($catalog | Where-Object { $_.OptionalGroup -ne 'Browsers' })
        Write-VulnLog 'Browsers (Chrome/Edge/Firefox) skipped by default. Pass -IncludeBrowsers or -Product Chrome,Edge,Firefox to opt in.'
    }
    else {
        Write-VulnLog 'IncludeBrowsers enabled - Chrome/Edge/Firefox will be assessed (updates may close open browser sessions).' 'WARN'
    }
}

if ($runCatalog) {
$installedApps = @(Get-InstalledApps)
$winget = Get-WingetPath
if ($winget) {
    Write-VulnLog ("winget: {0}" -f $winget)
}
else {
    Write-VulnLog 'winget not found - winget-based products will be MANUAL/ERROR.' 'WARN'
}

foreach ($item in $selected) {
    Write-VulnLog ("--- {0} ({1}) ---" -f $item.Id, $item.Method)

    switch ($item.Method) {
        'M365C2R' {
            if (-not (Test-M365Present)) {
                Add-Result -Id $item.Id -Name $item.Name -Status 'SKIPPED_NOT_INSTALLED' `
                    -Detail 'Office Click-to-Run configuration not present on this host.'
                break
            }
            try {
                if ($CheckOnly) {
                    Invoke-MyToolsScriptBlock -RelativePath 'M365AppsUpdate/Update-M365Apps.ps1' -Arguments @{
                        CheckOnly = $true
                    }
                    $code = 0
                    try { $code = [int]$global:M365AppsUpdateResultCode } catch { }
                    $status = if ($code -eq 0) { 'UP_TO_DATE' } elseif ($code -eq 2) { 'UPDATE_AVAILABLE' } else { 'UNKNOWN' }
                    Add-Result -Id $item.Id -Name $item.Name -Status $status `
                        -Detail ("Delegated to M365AppsUpdate (result {0}). See log above." -f $code)
                }
                else {
                    $delegateArgs = @{ }
                    if ($Force) { $delegateArgs['Force'] = $true }
                    if ($ForceAppShutdown) { $delegateArgs['ForceAppShutdown'] = $true }
                    Invoke-MyToolsScriptBlock -RelativePath 'M365AppsUpdate/Update-M365Apps.ps1' -Arguments $delegateArgs
                    $code = 0
                    try { $code = [int]$global:M365AppsUpdateResultCode } catch { }
                    $status = if ($code -eq 0) { 'UP_TO_DATE' } elseif ($code -eq 2) { 'UPDATE_AVAILABLE' } else { 'ERROR' }
                    if ($code -eq 0) { $status = 'UPDATED_OR_CURRENT' }
                    Add-Result -Id $item.Id -Name $item.Name -Status $status `
                        -Detail ("Delegated to M365AppsUpdate (result {0}). Re-check if apps were open." -f $code)
                }
            }
            catch {
                $brief = Write-VulnErrorRecord -ErrorRecord $_ -Context $item.Name
                Add-Result -Id $item.Id -Name $item.Name -Status 'ERROR' -Detail $brief
            }
        }

        'Delegate' {
            if (-not $item.AlwaysRun -and $item.Match -and -not $Force) {
                $hits = Find-InstalledMatches -CatalogItem $item -InstalledApps $installedApps
                if ($hits.Count -eq 0) {
                    Add-Result -Id $item.Id -Name $item.Name -Status 'SKIPPED_NOT_INSTALLED' `
                        -Detail ("{0} not detected." -f $item.Name)
                    break
                }
            }
            try {
                $delegateArgs = @{ }
                # Safety: some delegates (HPSA) remediating by default is destructive - force check-only.
                if ($CheckOnly -or $item.CheckOnlyDelegate) { $delegateArgs['CheckOnly'] = $true }
                if ($Force -and -not $item.CheckOnlyDelegate) { $delegateArgs['Force'] = $true }
                if ($item.CheckOnlyDelegate -and -not $CheckOnly) {
                    Write-VulnLog ("{0}: orchestrator will not remediate this product (check-only). Use the dedicated tool to change the system." -f $item.Id) 'WARN'
                }
                # Clear prior nested result so we don't reuse a stale code
                $rv = if ($item.ResultVariable) { [string]$item.ResultVariable } else { 'DelegateResultCode' }
                try { Remove-Variable -Name $rv -Scope Global -ErrorAction SilentlyContinue } catch { }
                try { Set-Variable -Name $rv -Scope Global -Value $null } catch { }
                Invoke-MyToolsScriptBlock -RelativePath $item.DelegatePath -Arguments $delegateArgs
                $code = 0
                try {
                    $raw = Get-Variable -Name $rv -Scope Global -ValueOnly -ErrorAction SilentlyContinue
                    if ($null -ne $raw) { $code = [int]$raw }
                }
                catch { }
                $status = switch ($code) {
                    0 { 'UP_TO_DATE' }
                    2 { 'UPDATE_AVAILABLE' }
                    3 { 'ERROR' }
                    1 { 'ERROR' }
                    default { 'UNKNOWN' }
                }
                Add-Result -Id $item.Id -Name $item.Name -Status $status `
                    -Detail ("Delegated to {0} (result {1}). See log above." -f $item.DelegatePath, $code)
            }
            catch {
                $brief = Write-VulnErrorRecord -ErrorRecord $_ -Context $item.Name
                Add-Result -Id $item.Id -Name $item.Name -Status 'ERROR' -Detail $brief
            }
        }

        'Winget' {
            if ($item.Id -eq 'SevenZip') {
                Invoke-SevenZipKeepLatest -WingetPath $winget -CheckOnly:$CheckOnly -Force:$Force
                break
            }
            if ($item.Id -eq 'Firefox') {
                $hits = @(Get-FirefoxInstalls -InstalledApps $installedApps)
            }
            else {
                $hits = Find-InstalledMatches -CatalogItem $item -InstalledApps $installedApps
            }
            if ($hits.Count -eq 0) {
                $missing = 'Not detected in uninstall registry.'
                if ($item.Id -eq 'Firefox') {
                    $missing = 'Not detected in the uninstall registry, the Mozilla registry key, or Program Files.'
                }
                Add-Result -Id $item.Id -Name $item.Name -Status 'SKIPPED_NOT_INSTALLED' `
                    -Detail $missing
                break
            }
            $localVer = ($hits | Select-Object -First 1).DisplayVersion
            if (-not $winget) {
                if ($item.Id -eq 'Firefox') {
                    Write-VulnLog 'winget not found. Updating Firefox from Mozilla.' 'WARN'
                    Update-FirefoxWithoutWinget -Hits $hits -CheckOnly:$CheckOnly
                    break
                }
                Add-Result -Id $item.Id -Name $item.Name -Status 'MANUAL' `
                    -Detail ("Installed {0} but winget missing - update manually." -f $localVer) `
                    -InstalledVersion $localVer
                break
            }
            try {
                $state = Get-WingetPackageState -WingetPath $winget -WingetId $item.WingetId
                if (-not $state.Present -and $hits.Count -gt 0) {
                    # Registry says installed; winget may not track it
                    Add-Result -Id $item.Id -Name $item.Name -Status 'MANUAL' `
                        -Detail ("Installed locally ({0}) but not tracked by winget id {1}." -f $localVer, $item.WingetId) `
                        -InstalledVersion $localVer
                    break
                }
                if ($state.NeedsUpdate -or $Force) {
                    if ($CheckOnly) {
                        Add-Result -Id $item.Id -Name $item.Name -Status 'UPDATE_AVAILABLE' `
                            -Detail ("Local {0}; winget reports update available ({1})." -f $localVer, $state.Available) `
                            -InstalledVersion $localVer -TargetVersion $state.Available
                    }
                    else {
                        $up = Update-WingetPackage -WingetPath $winget -WingetId $item.WingetId
                        $after = Get-WingetPackageState -WingetPath $winget -WingetId $item.WingetId
                        if (-not $after.NeedsUpdate) {
                            Add-Result -Id $item.Id -Name $item.Name -Status 'UPDATED' `
                                -Detail ("winget upgrade exit {0}; now current." -f $up.ExitCode) `
                                -InstalledVersion $after.Installed
                        }
                        else {
                            Add-Result -Id $item.Id -Name $item.Name -Status 'UPDATE_AVAILABLE' `
                                -Detail ("winget upgrade exit {0}; update may still be pending." -f $up.ExitCode) `
                                -InstalledVersion $localVer -TargetVersion $state.Available
                        }
                    }
                }
                else {
                    Add-Result -Id $item.Id -Name $item.Name -Status 'UP_TO_DATE' `
                        -Detail ("No winget upgrade for {0} (installed {1})." -f $item.WingetId, $localVer) `
                        -InstalledVersion $localVer
                }
            }
            catch {
                $brief = Write-VulnErrorRecord -ErrorRecord $_ -Context $item.Name
                Add-Result -Id $item.Id -Name $item.Name -Status 'ERROR' -Detail $brief `
                    -InstalledVersion $localVer
            }
        }

        'Adobe' {
            $hits = Find-InstalledMatches -CatalogItem $item -InstalledApps $installedApps
            if ($hits.Count -eq 0) {
                Add-Result -Id $item.Id -Name $item.Name -Status 'SKIPPED_NOT_INSTALLED' `
                    -Detail 'Adobe Acrobat / Reader not detected.'
                break
            }
            $wingetId = Resolve-AdobeWingetId -Matches $hits
            $localVer = ($hits | Select-Object -First 1).DisplayVersion
            if (-not $winget) {
                Add-Result -Id $item.Id -Name $item.Name -Status 'MANUAL' `
                    -Detail ("Installed {0}; winget missing." -f $localVer) -InstalledVersion $localVer
                break
            }
            try {
                $item2 = [pscustomobject]@{ WingetId = $wingetId; Match = $item.Match; Id = $item.Id; Name = "$($item.Name) [$wingetId]" }
                $state = Get-WingetPackageState -WingetPath $winget -WingetId $wingetId
                if (-not $state.Present) {
                    Add-Result -Id $item.Id -Name $item2.Name -Status 'MANUAL' `
                        -Detail ("Installed locally ({0}) but not tracked by winget id {1}." -f $localVer, $wingetId) `
                        -InstalledVersion $localVer
                    break
                }
                if ($state.NeedsUpdate -or $Force) {
                    if ($CheckOnly) {
                        Add-Result -Id $item.Id -Name $item2.Name -Status 'UPDATE_AVAILABLE' `
                            -Detail ("Local {0}; update available via {1}." -f $localVer, $wingetId) `
                            -InstalledVersion $localVer -TargetVersion $state.Available
                    }
                    else {
                        $up = Update-WingetPackage -WingetPath $winget -WingetId $wingetId
                        $after = Get-WingetPackageState -WingetPath $winget -WingetId $wingetId
                        if (-not $after.NeedsUpdate) {
                            Add-Result -Id $item.Id -Name $item2.Name -Status 'UPDATED' `
                                -Detail ("winget upgrade exit {0}; now current." -f $up.ExitCode) `
                                -InstalledVersion $after.Installed
                        }
                        else {
                            Add-Result -Id $item.Id -Name $item2.Name -Status 'UPDATE_AVAILABLE' `
                                -Detail ("winget upgrade exit {0}; update may still be pending." -f $up.ExitCode) `
                                -InstalledVersion $localVer -TargetVersion $state.Available
                        }
                    }
                }
                else {
                    Add-Result -Id $item.Id -Name $item2.Name -Status 'UP_TO_DATE' `
                        -Detail ("No winget upgrade ({0}). Local {1}." -f $wingetId, $localVer) `
                        -InstalledVersion $localVer
                }
            }
            catch {
                $brief = Write-VulnErrorRecord -ErrorRecord $_ -Context $item.Name
                Add-Result -Id $item.Id -Name $item.Name -Status 'ERROR' -Detail $brief
            }
        }

        'TeamViewer' {
            try {
                Invoke-TeamViewerCatalogItem -CatalogItem $item -CheckOnly:$CheckOnly -Force:$Force -WingetPath $winget
            }
            catch {
                $brief = Write-VulnErrorRecord -ErrorRecord $_ -Context $item.Name
                Add-Result -Id $item.Id -Name $item.Name -Status 'ERROR' -Detail $brief
            }
        }

        'Manual' {
            $hits = Find-InstalledMatches -CatalogItem $item -InstalledApps $installedApps
            if ($hits.Count -eq 0) {
                Add-Result -Id $item.Id -Name $item.Name -Status 'SKIPPED_NOT_INSTALLED' `
                    -Detail 'Not detected.'
            }
            else {
                $v = ($hits | Select-Object -First 1).DisplayVersion
                Add-Result -Id $item.Id -Name $item.Name -Status 'MANUAL' `
                    -Detail ("Installed {0}. {1}" -f $v, $item.Notes) -InstalledVersion $v
            }
        }

        default {
            Add-Result -Id $item.Id -Name $item.Name -Status 'ERROR' -Detail ("Unknown method {0}" -f $item.Method)
        }
    }
}

Write-Host ''
Write-VulnLog '===== SUMMARY ====='
foreach ($r in $script:Results) {
    $line = ("{0,-22} {1,-22} {2}" -f $r.Id, $r.Status, $r.Detail)
    Write-VulnLog $line
    [void]$script:VulnSummaryLines.Add(("{0} {1}" -f $r.Id, $r.Status))
}

$needs = @($script:Results | Where-Object { $_.Status -in @('UPDATE_AVAILABLE', 'MANUAL', 'ERROR', 'UNKNOWN') })
$hard = @($script:Results | Where-Object { $_.Status -eq 'ERROR' })
$updated = @($script:Results | Where-Object { $_.Status -eq 'UPDATED' }).Count
$manual = @($script:Results | Where-Object { $_.Status -eq 'MANUAL' }).Count
$needUpdate = @($script:Results | Where-Object { $_.Status -eq 'UPDATE_AVAILABLE' }).Count
$tvStatus = 'none'
$tvRow = @($script:Results | Where-Object { $_.Id -eq 'TeamViewer' } | Select-Object -First 1)
if ($tvRow) { $tvStatus = [string]$tvRow.Status }

if ($hard.Count -gt 0) { $finalCode = 1 }
elseif ($needs.Count -gt 0) { $finalCode = 2 }
else { $finalCode = 0 }

$resultLine = Format-VulnResultLine -ExitCode $finalCode -Updated $updated -Needs $needUpdate `
    -Manual $manual -Errors $hard.Count -TeamViewer $tvStatus
$summary = Format-VulnRunSummary -Lines @($script:VulnSummaryLines) -ResultLine $resultLine
Write-Host ''
Write-Host $summary
Write-Host ''
Write-VulnLog $resultLine
} # if ($runCatalog)
}
catch {
    Write-VulnLog ("ERROR: {0}" -f $_.Exception.Message) 'ERROR'
    $finalCode = 1
    Write-Host (Format-VulnResultLine -ExitCode 1 -Errors 1 -TeamViewer 'n/a')
}
finally {
    Close-VulnLog
}
Complete-Vuln -Code $finalCode
return
