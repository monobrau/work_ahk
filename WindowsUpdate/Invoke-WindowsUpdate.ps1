#Requires -Version 5.1
<#
.SYNOPSIS
    Scan or install Windows Update quality, feature, or BIOS/firmware updates.

.DESCRIPTION
    Quality and Firmware use the Windows Update Agent COM API (no
    PSWindowsUpdate module).
    Quality: cumulative / security / SSU / .NET  -  excludes Feature Update titles.
    Feature: upgrades to Windows 11 26H2 (build 26300). 22H2 and 23H2 go
    there in one hop and do not stop on 24H2 or 25H2. Media older than
    build 26300 is not used. Setup runs as
    setup.exe /Auto Upgrade /Quiet /NoReboot. An ISO already in
    C:\Temp\WindowsFeatureISO is used when its name is build 26300 or
    newer; otherwise the download link is resolved by Fido and rejected
    unless it is 26H2, then the fallback URL. It stages first; -Reboot
    restarts only after setup has staged. SentinelOne must be
    uninstalled before a feature upgrade (see the SentinelOne pre-check).
    Firmware: BIOS, UEFI, and system-firmware drivers only. Other drivers stay.

    Always runs a pre-check (disk space, recovery partition, WU services,
    policy, pending reboot). Default install does not reboot. -Reboot
    restarts when the installer reports RebootRequired.

    Apply turns wuauserv, bits, dosvc, UsoSvc, and WaaSMedicSvc back to
    Manual and starts them when policy allows. If the service stops during
    search or install (0x8024001E), Apply starts it and tries once more.

    Windows Server and domain controllers exit before any change unless
    -AllowServer is set. The launcher adds that switch only after a
    confirmation.
    On Windows 11 22H2 and 23H2 (builds before 26100), Apply turns WinRE
    back on and installs pending cumulative updates before the 26H2 upgrade.

.PARAMETER CheckOnly
    Search and report only. No download or install.

.PARAMETER Quality
    Target non-feature Windows Updates (default if neither switch is set).

.PARAMETER Feature
    Upgrade to Windows 11 26H2 from ISO media. 22H2 and 23H2 skip 24H2
    and 25H2. Pending cumulative and driver updates still go through
    Windows Update first. A build 26300 ISO is cached under
    C:\Temp\WindowsFeatureISO and reused on later runs.

.PARAMETER Firmware
    Target BIOS, UEFI, and system-firmware driver updates only.

.PARAMETER Reboot
    Restart automatically when the install reports a reboot is required.

.PARAMETER Force
    Include Preview updates. Continue Apply after non-critical pre-check
    Fail. Still stops on critical disk (under 5 GB quality / 10 GB feature).

.PARAMETER AllowServer
    Run on Windows Server and domain controllers. Without this switch the
    script exits before it changes services or searches for updates.

.PARAMETER IsoUrl
    Feature only. Download the Windows 11 ISO from this URL instead of
    asking Microsoft for a link through Fido. A cached ISO is used first
    only when its name is build 26300 or newer. Use this where Microsoft's
    download service refuses the PC's network.

.PARAMETER IsoFallbackUrl
    Feature only. Try Fido first. If Fido cannot be downloaded or returns
    no URL, download the ISO from this URL instead. The launcher passes
    this so a banned Microsoft download still has media. -IsoUrl skips
    Fido and takes priority over this parameter.

.PARAMETER AllowSentinelOne
    Feature only. Continue the ISO upgrade even though SentinelOne is
    installed. Without this switch a feature upgrade stops when
    SentinelOne is detected, because its protected files can fail the
    Safe OS phase (0x80070005) and roll the upgrade back.

.PARAMETER PauseDefenderDuringPatch
    Opt-in, Server 2016 (build 14393) quality installs only: pause
    Microsoft Defender real-time monitoring for the install, then always
    re-enable it in a finally block. Off by default. Skipped when Defender
    is not the active AV, Tamper Protection is on, or EDR blocks the change.

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage). Does not call exit.

.PARAMETER Exit
    Call exit with a status code (ScreenConnect Commands). Omit in Backstage.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Quality,
    [switch]$Feature,
    [switch]$Firmware,
    [switch]$Reboot,
    [switch]$Force,
    [switch]$AllowServer,
    [string]$IsoUrl,
    [string]$IsoFallbackUrl,
    [switch]$AllowSentinelOne,
    [switch]$PauseDefenderDuringPatch,
    [switch]$NoExit,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$script:ExitCode = 0
$script:PreCheckFails = 0
$script:PreCheckWarns = 0

$modeCount = 0
if ($Quality) { $modeCount++ }
if ($Feature) { $modeCount++ }
if ($Firmware) { $modeCount++ }
if ($modeCount -gt 1) {
    Write-Error 'Specify only one of -Quality, -Feature, or -Firmware.'
    if ($Exit) { exit 2 }
    return
}
if ($modeCount -eq 0) { $Quality = $true }
$script:Channel = $(if ($Firmware) { 'Firmware' } elseif ($Feature) { 'Feature' } else { 'Quality' })
$script:OsBuild = 0
$script:FeatureTargetBuild = 26300
$script:PreGermanium = $false
$script:QualityFirst = $false
$script:DriversFirst = $false
try {
    $script:OsBuild = [int](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).BuildNumber
    $script:PreGermanium = ($script:OsBuild -gt 0 -and $script:OsBuild -lt 26100)
} catch { }

function Write-Line([string]$Message) {
    Write-Host $Message
    try { [Console]::Out.Flush() } catch { }
}

function Write-Section([string]$Message) {
    Write-Line "=== $Message ==="
}

function Test-IsWindowsServer {
    $productType = 0
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $productType = [int]$os.ProductType
    } catch { }
    # 1 = workstation, 2 = domain controller, 3 = server.
    if ($productType -eq 2 -or $productType -eq 3) { return $true }
    try {
        $kind = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).InstallationType
        if ($kind -eq 'Server' -or $kind -eq 'Server Core') { return $true }
    } catch { }
    return $false
}

function Write-Check {
    param(
        [ValidateSet('Pass', 'Warn', 'Fail')]
        [string]$Level,
        [string]$Name,
        [string]$Detail
    )
    Write-Line ("PreCheck {0}: {1}  -  {2}" -f $Level, $Name, $Detail)
    if ($Level -eq 'Fail') { $script:PreCheckFails++ }
    if ($Level -eq 'Warn') { $script:PreCheckWarns++ }
}

function Get-KbList($Update) {
    try {
        $ids = @($Update.KBArticleIDs)
        if ($ids.Count -gt 0) { return ($ids | ForEach-Object { "KB$_" }) -join ',' }
    } catch { }
    return '-'
}

function Test-IsFeatureUpdate($Update) {
    $title = [string]$Update.Title
    if ($title -match '(?i)feature update|enablement package') { return $true }
    try {
        foreach ($c in @($Update.Categories)) {
            if ([string]$c.Name -match '(?i)^Upgrades$|Feature Packs') { return $true }
        }
    } catch { }
    return $false
}

function Test-IsServicingUpdate($Update) {
    if (Test-IsFeatureUpdate $Update) { return $false }
    $title = [string]$Update.Title
    if ($title -match '(?i)Defender|Security Intelligence|Malicious Software Removal|Definition Update') { return $false }
    return ($title -match '(?i)Cumulative Update|Servicing Stack')
}

function Test-IsSsuUpdate($Update) {
    return ([string]$Update.Title -match '(?i)Servicing Stack')
}

function Test-IsOsCumulativeUpdate($Update) {
    $title = [string]$Update.Title
    if ($title -match '(?i)Servicing Stack|\.NET|(?i)\bPreview\b') { return $false }
    return ($title -match '(?i)Cumulative Update')
}

function Get-WuUpdateMonth($Update) {
    $title = [string]$Update.Title
    if ($title -match '^(\d{4}-\d{2})\b') { return $Matches[1] }
    if ($title -match '(\d{4}-\d{2}) Cumulative Update') { return $Matches[1] }
    return ''
}

function Get-WuUpdateKbNumber($Update) {
    try {
        $ids = @($Update.KBArticleIDs | ForEach-Object { [string]$_ } | Where-Object { $_ })
        $n = 0
        if ($ids.Count -gt 0 -and [int]::TryParse($ids[0], [ref]$n)) { return $n }
    } catch { }
    if ([string]$Update.Title -match 'KB(\d{6,8})') {
        $n = 0
        if ([int]::TryParse($Matches[1], [ref]$n)) { return $n }
    }
    return 0
}

function Select-LatestWuOffer {
    param([object[]]$Updates)
    $best = $null
    $bestMonth = ''
    $bestKb = 0
    foreach ($u in @($Updates)) {
        if (-not $u) { continue }
        $month = Get-WuUpdateMonth $u
        $kb = Get-WuUpdateKbNumber $u
        $take = $false
        if (-not $best) { $take = $true }
        elseif ($month -and $bestMonth -and ($month -gt $bestMonth)) { $take = $true }
        elseif (($month -eq $bestMonth) -or (-not $month -and -not $bestMonth)) {
            if ($kb -gt $bestKb) { $take = $true }
        }
        elseif (-not $bestMonth -and $month) { $take = $true }
        if ($take) { $best = $u; $bestMonth = $month; $bestKb = $kb }
    }
    return $best
}

function Select-QualityInstallSet {
    # SSU first, then only the latest OS cumulative update. Older/superseded LCUs
    # are dropped so Server 2016 does not run a second DISM/CBS pass.
    param([object[]]$Updates)
    $ssu = @()
    $cu = @()
    $other = @()
    foreach ($u in @($Updates)) {
        if (-not $u) { continue }
        if (Test-IsSsuUpdate $u) { $ssu += $u }
        elseif (Test-IsOsCumulativeUpdate $u) { $cu += $u }
        else { $other += $u }
    }
    $keepSsu = @()
    $latestSsu = Select-LatestWuOffer -Updates $ssu
    if ($latestSsu) {
        $keepSsu = @($latestSsu)
        foreach ($u in $ssu) {
            if ([string]$u.Title -ne [string]$latestSsu.Title) {
                Write-Line ("Skip (superseded SSU): {0}" -f $u.Title)
            }
        }
    }
    $keepCu = @()
    $latestCu = Select-LatestWuOffer -Updates $cu
    if ($latestCu) {
        $keepCu = @($latestCu)
        foreach ($u in $cu) {
            if ([string]$u.Title -ne [string]$latestCu.Title) {
                Write-Line ("Skip (superseded LCU): {0}" -f $u.Title)
            }
        }
    }
    return @($keepSsu + $keepCu + $other)
}

function Get-ActivePowerSchemeGuid {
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

function Start-Server2016PatchFastPath {
    param([switch]$PauseDefender)
    $state = [pscustomobject]@{
        Applied = $false
        OriginalScheme = $null
        PowerChanged = $false
        DefenderPaused = $false
    }
    if ([int]$script:OsBuild -ne 14393) { return $state }
    $state.Applied = $true
    $hp = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    try {
        $orig = Get-ActivePowerSchemeGuid
        $state.OriginalScheme = $orig
        if ($orig -and ($orig -eq $hp)) {
            Write-Line 'Server 2016 patch fast-path: High Performance power scheme already active.'
        } elseif ($orig) {
            $exe = Join-Path $env:windir 'System32\powercfg.exe'
            & $exe /setactive $hp | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $state.PowerChanged = $true
                Write-Line ("Server 2016 patch fast-path: switched power scheme to High Performance (was {0})." -f $orig)
            } else {
                Write-Line 'Server 2016 patch fast-path: powercfg could not switch to High Performance; continuing.'
            }
        } else {
            Write-Line 'Server 2016 patch fast-path: could not read the active power scheme; leaving powercfg unchanged.'
        }
    } catch {
        Write-Line ("Server 2016 patch fast-path: powercfg skipped ({0})." -f $_.Exception.Message)
    }
    if ($PauseDefender) {
        try {
            if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
                Write-Line 'PauseDefenderDuringPatch: Defender cmdlets unavailable; skipping.'
            } else {
                $st = Get-MpComputerStatus -ErrorAction Stop
                $tamper = $false
                try { $tamper = [bool]$st.IsTamperProtected } catch { }
                $amOn = $false
                try { $amOn = [bool]$st.AMServiceEnabled } catch { }
                $mode = ''
                try { $mode = [string]$st.AMRunningMode } catch { }
                if (-not $amOn -or ($mode -and ($mode -notmatch '(?i)^Normal$'))) {
                    Write-Line 'PauseDefenderDuringPatch: Defender is not the active AV; skipping.'
                } elseif ($tamper) {
                    Write-Line 'PauseDefenderDuringPatch: Tamper Protection is on; leaving Defender unchanged.'
                } else {
                    $pref = Get-MpPreference -ErrorAction Stop
                    if (-not [bool]$pref.DisableRealtimeMonitoring) {
                        Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
                        $state.DefenderPaused = $true
                        Write-Line 'PauseDefenderDuringPatch: paused Defender real-time monitoring.'
                    }
                }
            }
        } catch {
            Write-Line ("PauseDefenderDuringPatch: could not pause Defender ({0}). Continuing." -f $_.Exception.Message)
        }
    }
    return $state
}

function Stop-Server2016PatchFastPath {
    param($State)
    if (-not $State -or -not $State.Applied) { return }
    if ($State.DefenderPaused) {
        try {
            Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
            Write-Line 'PauseDefenderDuringPatch: re-enabled Defender real-time monitoring.'
        } catch {
            Write-Line ("PauseDefenderDuringPatch: failed to re-enable Defender ({0})." -f $_.Exception.Message)
        }
    }
    if ($State.PowerChanged -and $State.OriginalScheme) {
        try {
            $exe = Join-Path $env:windir 'System32\powercfg.exe'
            & $exe /setactive $State.OriginalScheme | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Line ("Server 2016 patch fast-path: restored power scheme {0}." -f $State.OriginalScheme)
            } else {
                Write-Line ("Server 2016 patch fast-path: could not restore power scheme {0}." -f $State.OriginalScheme)
            }
        } catch {
            Write-Line ("Server 2016 patch fast-path: power scheme restore skipped ({0})." -f $_.Exception.Message)
        }
    }
}

function Test-UpdateAccessBlocked {
    $disableAccess = $null
    try {
        $disableAccess = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop).DisableWindowsUpdateAccess
    } catch { }
    return ($disableAccess -eq 1)
}

function Enable-UpdateService {
    param([string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Line ("Prep: {0} is not installed." -f $Name)
        return
    }
    if ($svc.StartType -eq 'Disabled') {
        try {
            Set-Service -Name $Name -StartupType Manual -ErrorAction Stop
            Write-Line ("Prep: {0} startup set to Manual (was Disabled)." -f $Name)
        } catch {
            Write-Line ("Prep: could not enable {0}: {1}" -f $Name, $_.Exception.Message)
            return
        }
        $svc.Refresh()
    }
    if ($svc.Status -ne 'Running') {
        try {
            Start-Service -Name $Name -ErrorAction Stop
            Write-Line ("Prep: {0} started." -f $Name)
        } catch {
            Write-Line ("Prep: could not start {0}: {1}" -f $Name, $_.Exception.Message)
        }
    }
}

function Invoke-UpdateServicePrep {
    param([string]$Reason)
    if (Test-UpdateAccessBlocked) {
        Write-Line 'Prep: DisableWindowsUpdateAccess=1. Leaving services unchanged.'
        return $false
    }
    if ($Reason) { Write-Line ("Prep: {0}" -f $Reason) }
    foreach ($n in @('wuauserv', 'bits', 'dosvc', 'UsoSvc', 'WaaSMedicSvc')) {
        Enable-UpdateService -Name $n
    }
    return $true
}

function Invoke-PreGermaniumPrep {
    Write-Section 'Prep (before 24H2)'
    [void](Invoke-UpdateServicePrep)
    $winre = Get-WinReStatus
    if ($winre -and $winre.Enabled -eq 'Disabled') {
        Write-Line 'Prep: Windows RE is disabled. Running reagentc /enable.'
        $out = ''
        try { $out = (& reagentc.exe /enable 2>&1 | Out-String) } catch { $out = $_.Exception.Message }
        if (-not [string]::IsNullOrWhiteSpace($out)) { Write-Line $out.Trim() }
        if ($LASTEXITCODE -ne 0) {
            Write-Line ("Prep: reagentc /enable exited {0}." -f $LASTEXITCODE)
        }
    }
}

function ConvertTo-WuHResult {
    param($HResult)
    # 0xFFFFFFFF is -1 in Windows PowerShell, so -band against it keeps the sign
    # and [uint32] then throws on every failure HRESULT.
    $n = 0L
    try { $n = [int64]$HResult } catch { return 0L }
    $n = $n -band 4294967295L
    if ($n -lt 0) { $n += 4294967296L }
    return $n
}

function Format-WuHResult {
    param($HResult)
    try { return ('0x{0:X8}' -f (ConvertTo-WuHResult $HResult)) } catch { return '0x????????' }
}

function Get-WuResultHint {
    param($HResult)
    switch (ConvertTo-WuHResult $HResult) {
        0x80240016L { return 'A reboot is still required, or another install is already running.' }
        0x8024001EL { return 'The Windows Update service stopped during this operation. Apply sets wuauserv to Manual, starts it, and tries once more.' }
        0x80240034L { return 'Download failed. BITS, Delivery Optimization (dosvc), or access to Windows Update is the usual cause.' }
        0x80240022L { return 'Every update in the batch failed.' }
        0x8007045BL { return 'A shutdown or restart is already in progress. Wait until the PC is back, then run the install again.' }
        0x80070643L { return 'Usually WinRE. Enable it and keep the recovery partition at 1 GB or larger before a 22H2/23H2 jump to 26H2.' }
        0x8007139FL { return 'ERROR_INVALID_STATE (0x8007139F): the update was not fully staged before install ran, or a prior setup state in C:\$WINDOWS.~BT is incomplete.' }
        0xC1900101L { return 'A driver failed in the Safe OS phase and setup rolled back. The compatibility scan names the driver.' }
        0xC1900208L { return 'The version upgrade is blocked by an incompatible app or driver.' }
        0xC1900200L { return 'This PC does not meet the requirements for that Windows version.' }
        0xC1900210L { return 'Compatibility scan found no hard block.' }
        default { return $null }
    }
}

function Write-UpdateOperationResults {
    param($Result, $Updates, [string]$Stage)
    $n = 0
    try { $n = [int]$Updates.Count } catch { return }
    for ($i = 0; $i -lt $n; $i++) {
        $title = ''
        try { $title = [string]$Updates.Item($i).Title } catch { }
        $one = $null
        try { $one = $Result.GetUpdateResult($i) } catch { }
        if (-not $one) { continue }
        if ($one.ResultCode -in 2, 3) { continue }
        $hr = 0
        try { $hr = [int64]$one.HResult } catch { }
        $hrText = Format-WuHResult $hr
        Write-Line ("{0} failed: {1} | ResultCode={2} | HResult={3}" -f $Stage, $title, $one.ResultCode, $hrText)
        $hint = Get-WuResultHint -HResult $hr
        if ($hint) { Write-Line ("Hint: {0}" -f $hint) }
    }
}

function Get-IsoBuildFromName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    if ($Name -match '_(\d{5})_') { return [int]$Matches[1] }
    if ($Name -match '(?i)26H2') { return 26300 }
    if ($Name -match '(?i)25H2|24H2') { return 26100 }
    return $null
}

function Test-IsoMeetsFeatureTarget {
    param([string]$Name)
    $build = Get-IsoBuildFromName $Name
    if ($null -eq $build) { return $false }
    return ($build -ge $script:FeatureTargetBuild)
}

function Write-FeatureSetupDetail {
    $panther = Join-Path $env:SystemDrive '$WINDOWS.~BT\Sources\Panther'
    $errLog = Join-Path $panther 'setuperr.log'
    if (Test-Path -LiteralPath $errLog) {
        $lines = @(Get-Content -LiteralPath $errLog -Tail 80 -ErrorAction SilentlyContinue |
                Where-Object { $_ -match 'Error|0xC190|0x8007|Fail' })
        foreach ($line in @($lines | Select-Object -Last 8)) {
            $text = ([string]$line).Trim()
            if ($text.Length -gt 240) { $text = $text.Substring(0, 240) }
            Write-Line ("setuperr: {0}" -f $text)
        }
    }
    $xml = Get-ChildItem -LiteralPath $panther -Filter 'CompatData*.xml' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $xml) { return }
    $raw = ''
    try { $raw = [IO.File]::ReadAllText($xml.FullName) } catch { return }
    $shown = 0
    foreach ($m in [regex]::Matches($raw, '(?i)(?:inf|friendlyName|name)="([^"]+)"[^>]{0,180}blockMigration="True"|blockMigration="True"[^>]{0,180}(?:inf|friendlyName|name)="([^"]+)"')) {
        $name = $m.Groups[1].Value
        if ([string]::IsNullOrWhiteSpace($name)) { $name = $m.Groups[2].Value }
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        Write-Line ("Compat block: {0}" -f $name)
        $shown++
        if ($shown -ge 8) { break }
    }
}

function Clear-FailedFeatureState {
    if (Test-FeatureSetupRunning) {
        Write-Line 'Setup is still running. Leaving C:\$WINDOWS.~BT in place.'
        return
    }
    $bt = Join-Path $env:SystemDrive '$WINDOWS.~BT'
    if (-not (Test-Path -LiteralPath $bt)) { return }
    Write-Line 'Removing the failed setup folder so the next run does not reuse it.'
    try { Remove-Item -LiteralPath $bt -Recurse -Force -ErrorAction Stop } catch {
        Write-Line ("Could not remove {0}: {1}" -f $bt, $_.Exception.Message)
    }
}

function Get-SystemDriveInfo {
    $letter = $env:SystemDrive
    if ([string]::IsNullOrWhiteSpace($letter)) { $letter = 'C:' }
    $vol = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $letter) -ErrorAction SilentlyContinue
    if (-not $vol) { return $null }
    [pscustomobject]@{
        DeviceID = $vol.DeviceID
        FreeGB   = [math]::Round($vol.FreeSpace / 1GB, 1)
        SizeGB   = [math]::Round($vol.Size / 1GB, 1)
    }
}

function Get-RecoveryPartitions {
    $out = @()
    $parts = @()
    try { $parts = @(Get-Partition -ErrorAction Stop) } catch { $parts = @() }
    if ($parts.Count -eq 0) {
        try {
            $parts = @(Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Partition -ErrorAction Stop)
        } catch { $parts = @() }
    }
    foreach ($p in $parts) {
        $gpt = ''
        try { $gpt = [string]$p.GptType } catch { }
        $type = ''
        try { $type = [string]$p.Type } catch { }
        $isRec = ($gpt -eq '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}') -or ($type -eq 'Recovery')
        if (-not $isRec) { continue }
        $mb = 0
        try { $mb = [math]::Round([double]$p.Size / 1MB, 0) } catch { }
        $disk = $null
        try { $disk = $p.DiskNumber } catch { }
        $num = $null
        try { $num = $p.PartitionNumber } catch { }
        $out += [pscustomobject]@{ Disk = $disk; Partition = $num; SizeMB = $mb }
    }
    return $out
}

function Get-EfiPartitionMB {
    $smallest = $null
    $parts = @()
    try { $parts = @(Get-Partition -ErrorAction Stop) } catch { return $null }
    foreach ($p in $parts) {
        $gpt = ''
        try { $gpt = [string]$p.GptType } catch { }
        if ($gpt -ne '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}') { continue }
        $mb = 0
        try { $mb = [math]::Round([double]$p.Size / 1MB, 0) } catch { }
        if ($null -eq $smallest -or $mb -lt $smallest) { $smallest = $mb }
    }
    return $smallest
}

function Get-WinReStatus {
    $text = ''
    try {
        $text = (& reagentc.exe /info 2>&1 | Out-String)
    } catch {
        return $null
    }
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $enabled = $null
    if ($text -match '(?i)Windows RE status:\s+(Enabled|Disabled)') {
        $enabled = $Matches[1]
    }
    $loc = ''
    if ($text -match '(?i)Windows RE location:\s+(\S+)') {
        $loc = $Matches[1]
    }
    [pscustomobject]@{ Enabled = $enabled; Location = $loc; Raw = $text.Trim() }
}

function Write-SafeguardHolds {
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators'
    if (-not (Test-Path -LiteralPath $base)) {
        Write-Check Pass 'SafeguardHold' 'No upgrade-experience indicators.'
        return
    }
    $found = $false
    foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
        $p = $null
        try { $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop } catch { continue }
        $gStatus = [string]$p.GStatus
        $upgEx = [string]$p.UpgEx
        $blockId = @($p.GatedBlockId) | Where-Object { $_ -and [string]$_ -ne 'None' }
        $red = @($p.RedReason) | Where-Object { $_ -and [string]$_ -ne 'None' }
        if ($gStatus -eq '0') {
            $found = $true
            $idText = 'no id'
            if ($blockId) { $idText = ($blockId -join ',') }
            Write-Check Warn 'SafeguardHold' ("{0} GStatus=0 id={1}. Microsoft is blocking this version upgrade." -f $k.PSChildName, $idText)
        } elseif ($upgEx -eq 'Red' -and $red) {
            $found = $true
            Write-Check Warn 'SafeguardHold' ("{0} UpgEx=Red reason={1}." -f $k.PSChildName, ($red -join ','))
        }
    }
    if (-not $found) {
        Write-Check Pass 'SafeguardHold' 'No safeguard hold and no red upgrade block.'
    }
}

function Test-FeatureSetupRunning {
    foreach ($n in @('SetupHost', 'Windows10UpgraderApp')) {
        if (Get-Process -Name $n -ErrorAction SilentlyContinue) { return $true }
    }
    return $false
}

function Get-SentinelOneState {
    $services = @(Get-Service -Name '*Sentinel*' -ErrorAction SilentlyContinue)
    $procs = @(Get-Process -Name '*Sentinel*' -ErrorAction SilentlyContinue)
    $uninst = @()
    foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        $uninst += @(Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Sentinel' })
    }
    # An empty leftover folder is not an install; the agent exe is.
    $agentExe = $false
    if (Test-Path -LiteralPath 'C:\Program Files\SentinelOne') {
        $agentExe = [bool](Get-ChildItem -LiteralPath 'C:\Program Files\SentinelOne' -Recurse -Filter 'SentinelAgent.exe' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
    }
    $installed = ($services.Count -gt 0 -or $procs.Count -gt 0 -or $uninst.Count -gt 0 -or $agentExe)
    [pscustomobject]@{
        Installed = $installed
        Detail    = ("services={0} processes={1} uninstallEntries={2} agentExe={3}" -f $services.Count, $procs.Count, $uninst.Count, $agentExe)
    }
}

function Write-SentinelOneCheck {
    $s1 = Get-SentinelOneState
    if ($s1.Installed) {
        Write-Check Fail 'SentinelOne' ("Installed ({0}). Setup cannot move SentinelOne-protected files in the Safe OS phase (0x80070005) and the upgrade rolls back." -f $s1.Detail)
    } else {
        Write-Check Pass 'SentinelOne' ("Not installed ({0})." -f $s1.Detail)
    }
}

function Get-LatestFidoScript {
    param([string]$Dir)
    $tag = 'master'
    try {
        $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/pbatard/Fido/releases/latest' -UseBasicParsing -ErrorAction Stop
        if ([string]$rel.tag_name -match '^v[0-9]') { $tag = [string]$rel.tag_name }
    } catch { }
    $path = Join-Path $Dir 'Fido.ps1'
    Invoke-WebRequest -Uri ("https://raw.githubusercontent.com/pbatard/Fido/{0}/Fido.ps1" -f $tag) -OutFile $path -UseBasicParsing -ErrorAction Stop
    Write-Line ("Fido: {0}" -f $tag)
    return $path
}

function Invoke-FeatureSetupTask {
    param(
        [string]$Dir,
        [string]$SetupPath,
        [string]$Account,
        [string]$ArgumentList,
        [int]$TimeoutHours = 4,
        [switch]$Interactive
    )
    $runner = Join-Path $Dir 'Run-FeatureSetup.ps1'
    $resultFile = Join-Path $Dir 'setup-result.txt'
    Remove-Item -LiteralPath $resultFile -Force -ErrorAction SilentlyContinue
    @(
        ("`$p = Start-Process -FilePath '{0}' -ArgumentList '{1}' -Wait -PassThru" -f $SetupPath, $ArgumentList),
        ("Set-Content -LiteralPath '{0}' -Value `$p.ExitCode" -f $resultFile)
    ) | Set-Content -LiteralPath $runner -Encoding ASCII
    $taskName = 'mytools-FeatureUpgrade'
    $taskRun = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$runner`""
    $taskAt = (Get-Date).AddMinutes(2).ToString('HH:mm')
    $createArgs = @('/Create', '/TN', $taskName, '/TR', $taskRun, '/SC', 'ONCE', '/ST', $taskAt, '/RL', 'HIGHEST', '/RU', $Account, '/F')
    if ($Interactive) { $createArgs += '/IT' }
    & schtasks.exe @createArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { return $null }
    & schtasks.exe /Run /TN $taskName | Out-Null
    Write-Line ("Setup launched as {0}. Waiting here for it to finish." -f $Account)
    Write-Line 'Setup status prints below only when the percent moves.'
    $deadline = (Get-Date).AddHours($TimeoutHours)
    $lastProgress = $null
    $lastHost = $null
    while (-not (Test-Path -LiteralPath $resultFile) -and (Get-Date) -lt $deadline) {
        $progress = $null
        try { $progress = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\Setup\MoSetup\Volatile' -ErrorAction Stop).SetupProgress } catch { }
        if ($null -eq $progress) { $progress = 'n/a' }
        $hostUp = [bool](Get-Process -Name SetupHost -ErrorAction SilentlyContinue)
        if ($progress -ne $lastProgress -or $hostUp -ne $lastHost) {
            Write-Line ("Setup status: {0:HH:mm:ss} progress={1} host={2}" -f (Get-Date), $progress, $hostUp)
            $lastProgress = $progress
            $lastHost = $hostUp
        }
        Start-Sleep -Seconds 20
    }
    & schtasks.exe /Delete /TN $taskName /F | Out-Null
    if (-not (Test-Path -LiteralPath $resultFile)) { return $null }
    try { return [int](Get-Content -LiteralPath $resultFile -Raw).Trim() } catch { return $null }
}

function Invoke-FeatureSetupOnce {
    param(
        [string]$Dir,
        [string]$SetupPath,
        [string]$ArgumentList,
        [int]$TimeoutHours = 4
    )
    $mySession = 1
    try { $mySession = (Get-Process -Id $PID -ErrorAction Stop).SessionId } catch { }
    if ($mySession -ne 0) {
        $setup = Start-Process -FilePath $SetupPath -ArgumentList $ArgumentList -Wait -PassThru -ErrorAction Stop
        return $setup.ExitCode
    }
    # Running setup.exe straight out of Backstage dies during
    # automation initialization (0x8007007F). A scheduled task running
    # as SYSTEM gets a proper service context. Only if that still
    # returns 0x8007007F do we fall back to the signed-in session.
    Write-Line 'Backstage session: launching setup through a scheduled task as SYSTEM.'
    $setupExit = Invoke-FeatureSetupTask -Dir $Dir -SetupPath $SetupPath -Account 'SYSTEM' -ArgumentList $ArgumentList -TimeoutHours $TimeoutHours
    if ($setupExit -eq -2147024769) {
        $explorerProc = Get-Process -Name explorer -ErrorAction SilentlyContinue | Select-Object -First 1
        $owner = $null
        if ($explorerProc) {
            try {
                $proc = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId={0}" -f $explorerProc.Id) -ErrorAction Stop
                $o = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction Stop
                if ($o.ReturnValue -eq 0) { $owner = "{0}\{1}" -f $o.Domain, $o.User }
            } catch { }
        }
        if ($owner) {
            Write-Line ("Setup as SYSTEM returned 0x8007007F. Retrying in the signed-in session ({0})." -f $owner)
            $setupExit = Invoke-FeatureSetupTask -Dir $Dir -SetupPath $SetupPath -Account $owner -ArgumentList $ArgumentList -TimeoutHours $TimeoutHours -Interactive
        }
    }
    return $setupExit
}

function Invoke-FeatureIsoUpgrade {
    Write-Section 'Feature upgrade (ISO)'
    if (Test-FeatureSetupRunning) {
        Write-Line 'Result: Setup is already running. Not starting another copy.'
        $script:ExitCode = 1
        return
    }
    # Hard gate, even with -Force: a staged ISO upgrade still rolls back
    # in Safe OS while SentinelOne protects its files.
    $s1 = Get-SentinelOneState
    if ($s1.Installed) {
        if ($AllowSentinelOne) {
            Write-Line ("Warning: SentinelOne is installed ({0}). -AllowSentinelOne was set, so the upgrade continues. It can still roll back in the Safe OS phase on a SentinelOne-protected file (0x80070005)." -f $s1.Detail)
        } else {
            Write-Line ("Result: SentinelOne is installed ({0}). Not starting the upgrade." -f $s1.Detail)
            Write-Line 'Uninstall it with the normal methods first: SentinelOne console (select the device, Actions, Uninstall), or Programs and Features with the site passphrase when prompted. Reboot, then run -Feature again. Reinstall SentinelOne after the upgrade. Or rerun with -AllowSentinelOne to force the upgrade anyway.'
            $script:ExitCode = 4
            return
        }
    }

    $dir = Join-Path $env:SystemDrive 'Temp\WindowsFeatureISO'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

    $uiCulture = ''
    try { $uiCulture = [System.Globalization.CultureInfo]::CurrentUICulture.Name } catch { }
    if (-not $uiCulture) {
        try { $uiCulture = (Get-WinSystemLocale -ErrorAction Stop).Name } catch { }
    }

    # A cached ISO is used only when its name is Windows 11 26H2 (build
    # 26300) or newer. 24H2 and 25H2 media is left on disk and ignored.
    # 22H2 and 23H2 go straight to 26H2.
    $iso = $null
    $isoName = $null
    $cachedCandidates = @(Get-ChildItem -LiteralPath $dir -Filter '*.iso' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -gt 5GB } |
            Sort-Object LastWriteTime -Descending)
    $cachedIso = $null
    foreach ($cand in $cachedCandidates) {
        if (Test-IsoMeetsFeatureTarget $cand.Name) { $cachedIso = $cand; break }
    }
    if (-not $cachedIso -and $cachedCandidates.Count -gt 0) {
        Write-Line ("Skipping cached ISO {0}. Feature target is Windows 11 26H2 (build {1})." -f $cachedCandidates[0].Name, $script:FeatureTargetBuild)
    }
    # A truncated ISO still passes a size floor and then fails as
    # "corrupted and unreadable" when its files are copied. When the
    # caller supplied the source URL, only trust the cache if its size
    # matches what the server says the file is. A fallback URL is checked
    # only when the cached file name is that fallback file, so a complete
    # ISO from Fido is not thrown out for being a different size.
    $sizeCheckUrl = $null
    if (-not [string]::IsNullOrWhiteSpace($IsoUrl)) {
        $sizeCheckUrl = $IsoUrl.Trim()
    } elseif ($cachedIso -and -not [string]::IsNullOrWhiteSpace($IsoFallbackUrl)) {
        $fallbackName = [IO.Path]::GetFileName(($IsoFallbackUrl.Trim() -split '\?')[0])
        if ($fallbackName -and ($cachedIso.Name -eq $fallbackName)) { $sizeCheckUrl = $IsoFallbackUrl.Trim() }
    }
    if ($cachedIso -and $sizeCheckUrl) {
        $remoteSize = $null
        try {
            $head = @(& curl.exe -sI -L $sizeCheckUrl 2>$null)
            $lenLine = $head | Where-Object { $_ -match '^Content-Length:' } | Select-Object -Last 1
            if ($lenLine -match '(\d+)\s*$') { $remoteSize = [int64]$Matches[1] }
        } catch { }
        if ($remoteSize -and $remoteSize -ne $cachedIso.Length) {
            Write-Line ("Cached ISO is {0:N0} bytes but the source is {1:N0} bytes. It is incomplete and will be resumed, not reused." -f $cachedIso.Length, $remoteSize)
            $cachedIso = $null
        }
    }
    if ($cachedIso) {
        $iso = $cachedIso.FullName
        $isoName = $cachedIso.Name
        Write-Line ("Using ISO already on this PC: {0}. Not calling Fido." -f $iso)
    } else {
        $url = $null
        if (-not [string]::IsNullOrWhiteSpace($IsoUrl)) {
            $url = $IsoUrl.Trim()
            Write-Line ("ISO source: {0}" -f $url)
        } else {
            $fido = $null
            $fidoOut = @()
            try { $fido = Get-LatestFidoScript -Dir $dir } catch {
                Write-Line ("Could not download Fido: {0}" -f $_.Exception.Message)
            }
            if ($fido) {
                # Fido's default language pick can choose English International
                # on an en-US PC, and setup then blocks the keep-apps upgrade
                # (0xC1900204). Ask for the language matching this PC's UI culture.
                $fidoArgs = @('-ExecutionPolicy', 'Bypass', '-File', $fido, '-Win', 'Windows 11', '-Rel', 'Latest', '-Ed', 'Pro', '-Arch', 'x64', '-PlatformArch', 'x64', '-GetUrl')
                if ($uiCulture -eq 'en-US') {
                    $fidoArgs += @('-Lang', '^English$')
                    Write-Line 'ISO language: English (en-US host).'
                } elseif ($uiCulture -like 'en-*') {
                    $fidoArgs += @('-Lang', 'International')
                    Write-Line ("ISO language: English International ({0} host)." -f $uiCulture)
                }
                # Microsoft's download protection ("Sentinel marked this
                # request as rejected") trips on repeated Fido calls from one
                # address and takes a while to clear, so retry slowly. A
                # fallback URL means the first miss is enough: do not sit
                # through the retries before using media that is already known.
                $maxAttempts = 3
                if (-not [string]::IsNullOrWhiteSpace($IsoFallbackUrl)) { $maxAttempts = 1 }
                for ($attempt = 1; $attempt -le $maxAttempts -and -not $url; $attempt++) {
                    $fidoOut = @(& powershell.exe @fidoArgs 2>&1)
                    $url = $fidoOut | ForEach-Object { if ($_ -match '(https://\S+)') { $Matches[1] } } | Select-Object -Last 1
                    if (-not $url -and $attempt -lt $maxAttempts) {
                        Write-Line 'Fido returned no URL. Waiting 60 seconds before trying again.'
                        Start-Sleep -Seconds 60
                    }
                }
            }
            if ($url -and [string]::IsNullOrWhiteSpace($IsoUrl)) {
                $fidoName = [IO.Path]::GetFileName(($url -split '\?')[0])
                if (-not (Test-IsoMeetsFeatureTarget $fidoName)) {
                    Write-Line ("Fido media '{0}' is not Windows 11 26H2. It will not be used." -f $fidoName)
                    $url = $null
                }
            }
            if (-not $url -and -not [string]::IsNullOrWhiteSpace($IsoFallbackUrl)) {
                $url = $IsoFallbackUrl.Trim()
                Write-Line ("Fido did not return a 26H2 ISO URL. Using fallback: {0}" -f $url)
            }
            if (-not $url) {
                Write-Line 'Result: Fido did not return an ISO download URL from Microsoft.'
                $fidoOut | Select-Object -Last 5 | ForEach-Object {
                    $t = [string]$_
                    if ($t.Length -gt 200) { $t = $t.Substring(0, 200) }
                    Write-Line ("Fido output: {0}" -f $t)
                }
                Write-Line ("Workaround: copy a Windows 11 26H2 ISO (build {0}) into {1} and rerun, or pass -IsoUrl or -IsoFallbackUrl." -f $script:FeatureTargetBuild, $dir)
                $script:ExitCode = 2
                return
            }
        }
        $isoName = [IO.Path]::GetFileName(($url -split '\?')[0])
        if ([string]::IsNullOrWhiteSpace($isoName)) { $isoName = 'Win11_Latest_x64.iso' }
        $iso = Join-Path $dir $isoName
        Write-Line ("ISO: {0}" -f $iso)
        Write-Line 'This call prints nothing new until the ISO download finishes.'
        $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
        if ($curl) {
            & curl.exe -L --fail --retry 3 -C - -o $iso $url
            if ($LASTEXITCODE -ne 0) {
                Write-Line ("Result: ISO download failed (curl exited {0})." -f $LASTEXITCODE)
                $script:ExitCode = 2
                return
            }
        } else {
            try { Start-BitsTransfer -Source $url -Destination $iso -ErrorAction Stop } catch {
                Write-Line ("Result: ISO download failed: {0}" -f $_.Exception.Message)
                $script:ExitCode = 2
                return
            }
        }
    }
    Write-Line ("ISO size: {0:N0} bytes" -f (Get-Item -LiteralPath $iso).Length)
    if (-not (Test-IsoMeetsFeatureTarget $isoName)) {
        Write-Line ("Result: ISO '{0}' is not Windows 11 26H2 (build {1}). 24H2 and 25H2 media is not used. Not starting setup." -f $isoName, $script:FeatureTargetBuild)
        $script:ExitCode = 2
        return
    }

    if ($isoName -match '_(\d{5})_') {
        $isoBuild = [int]$Matches[1]
        if ($script:OsBuild -ge $isoBuild) {
            Write-Line ("Result: This PC is on build {0}; the ISO is build {1}. Nothing to install." -f $script:OsBuild, $isoBuild)
            $script:ExitCode = 0
            return
        }
        Write-Line ("Upgrading build {0} to build {1} from ISO." -f $script:OsBuild, $isoBuild)
    }

    # Copy the media to a local folder and run setup from there. Setup
    # launched straight from a mounted ISO can exit 0x8007007F when its
    # child processes cannot load from the mounted drive.
    $media = Join-Path $dir 'media'
    $setupPath = Join-Path $media 'setup.exe'
    $mediaStamp = Join-Path $media 'iso-source.txt'
    $mediaComplete = (Test-Path -LiteralPath $setupPath) -and
        ((Test-Path -LiteralPath (Join-Path $media 'Sources\install.wim')) -or
         (Test-Path -LiteralPath (Join-Path $media 'Sources\install.esd')))
    $stampOk = $false
    if ($mediaComplete -and (Test-Path -LiteralPath $mediaStamp)) {
        $stampName = ''
        try { $stampName = (Get-Content -LiteralPath $mediaStamp -Raw -ErrorAction Stop).Trim() } catch { }
        $stampOk = ($stampName -eq $isoName)
    }
    if ($mediaComplete -and $stampOk) {
        Write-Line 'ISO media already copied locally. Reusing it.'
    } else {
        # A copy interrupted partway leaves a setup.exe behind and looks
        # reusable. Clear any partial media so setup gets a full set.
        if (Test-Path -LiteralPath $media) {
            if ($mediaComplete) {
                Write-Line 'Local media is from a different ISO. Removing it so 26H2 media is copied.'
            } else {
                Write-Line 'Removing incomplete local media copy.'
            }
            Remove-Item -LiteralPath $media -Recurse -Force -ErrorAction SilentlyContinue
        }
        $mounted = $false
        try {
            $img = Mount-DiskImage -ImagePath $iso -PassThru -ErrorAction Stop
            $mounted = $true
            $drive = ($img | Get-Volume).DriveLetter
            if (-not $drive) { throw 'Mounted ISO has no drive letter.' }
            New-Item -ItemType Directory -Force -Path $media | Out-Null
            Write-Line 'Copying ISO media to a local folder before running setup.'
            Copy-Item -Path ("{0}:\*" -f $drive) -Destination $media -Recurse -Force -ErrorAction Stop
            Set-Content -LiteralPath $mediaStamp -Value $isoName -Encoding ASCII
        } catch {
            Write-Line ("Result: Could not copy ISO media locally: {0}" -f $_.Exception.Message)
            $script:ExitCode = 2
            return
        } finally {
            if ($mounted) { Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue | Out-Null }
        }
    }

    # A language mismatch blocks the keep-apps upgrade (0xC1900204)
    # before setup does any work. Catch it here, where it is cheap.
    $langIni = Join-Path $media 'Sources\lang.ini'
    if ($uiCulture -and (Test-Path -LiteralPath $langIni)) {
        $mediaLang = $null
        $inLangSection = $false
        foreach ($line in @(Get-Content -LiteralPath $langIni -ErrorAction SilentlyContinue)) {
            if ($line -match '^\[Available UI Languages\]') { $inLangSection = $true; continue }
            if ($inLangSection -and $line -match '^\[') { break }
            if ($inLangSection -and $line -match '^\s*([a-z]{2}-[a-z]{2})\s*=') { $mediaLang = $Matches[1]; break }
        }
        if ($mediaLang) {
            Write-Line ("ISO media language: {0} (host {1})." -f $mediaLang, $uiCulture)
            if ($mediaLang -ne $uiCulture.ToLower()) {
                Write-Line ("Result: ISO language {0} does not match this PC's {1}. Setup would block the upgrade (0xC1900204). Not running setup." -f $mediaLang, $uiCulture)
                Write-Line ("Replace the ISO in {0} with one in {1}, delete the '{2}' folder so the media is copied again, and rerun." -f $dir, $uiCulture, $media)
                $script:ExitCode = 2
                return
            }
        }
    }

    $setupArgs = '/Auto Upgrade /Quiet /DynamicUpdate Disable /Compat IgnoreWarning /NoReboot /EULA Accept'
    if ($script:PreGermanium) {
        $setupArgs = '/Auto Upgrade /Quiet /DynamicUpdate Enable /Compat IgnoreWarning /NoReboot /EULA Accept'
        Write-Line '22H2/23H2 to 26H2: Dynamic Update is on so setup can fetch Safe OS and driver fixes.'
        Write-Line 'Compatibility scan before the 26H2 upgrade.'
        $scanExit = $null
        try {
            $scanExit = Invoke-FeatureSetupOnce -Dir $dir -SetupPath $setupPath -ArgumentList '/Auto Upgrade /Quiet /DynamicUpdate Disable /Compat ScanOnly /NoReboot /EULA Accept' -TimeoutHours 1
        } catch {
            Write-Line ("Result: Compatibility scan did not start: {0}" -f $_.Exception.Message)
            $script:ExitCode = 2
            return
        }
        if ($null -eq $scanExit) {
            Write-Line 'Result: Compatibility scan did not report back. Setup was not started.'
            $script:ExitCode = 1
            return
        }
        $scanCode = ConvertTo-WuHResult $scanExit
        Write-Line ("Compatibility scan exit: {0} ({1})" -f $scanExit, (Format-WuHResult $scanExit))
        if ($scanCode -ne 0 -and $scanCode -ne 0xC1900210L) {
            Write-Line 'Result: Compatibility scan blocked the 26H2 upgrade. Setup was not started.'
            $hint = Get-WuResultHint $scanExit
            if ($hint) { Write-Line $hint }
            Write-FeatureSetupDetail
            Clear-FailedFeatureState
            $script:ExitCode = 4
            return
        }
        Write-Line 'Compatibility scan found no hard block.'
    }

    $setupExit = $null
    try {
        $setupExit = Invoke-FeatureSetupOnce -Dir $dir -SetupPath $setupPath -ArgumentList $setupArgs -TimeoutHours 4
    } catch {
        Write-Line ("Result: ISO setup did not start: {0}" -f $_.Exception.Message)
        $script:ExitCode = 2
        return
    }
    if ($null -eq $setupExit) {
        Write-Line 'Result: Setup did not report back. It may still be running; check for SetupHost before starting anything else.'
        $script:ExitCode = 1
        return
    }

    Write-Line ("Setup exit: {0} ({1})" -f $setupExit, (Format-WuHResult $setupExit))
    if ($setupExit -ne 0) {
        Write-Line 'Result: Setup stopped before staging. Not rebooting.'
        $hint = Get-WuResultHint $setupExit
        if ($hint) { Write-Line $hint }
        Write-FeatureSetupDetail
        Clear-FailedFeatureState
        $script:ExitCode = 2
        return
    }
    Write-Line 'PENDING_REBOOT'
    if ($Reboot) {
        Write-Line 'Reboot: restarting now because the upgrade is staged (ScreenConnect session will drop).'
        $script:ExitCode = 3
        Restart-Computer -Force
        return
    }
    Write-Line 'Result: Upgrade staged. Reboot is required. Not rebooting.'
    $script:ExitCode = 1
}

function Test-FeatureInstallInProgress {
    $searcher = $null
    try { $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher() } catch { return $false }
    $n = 0
    try { $n = [int]$searcher.GetTotalHistoryCount() } catch { return $false }
    if ($n -lt 1) { return $false }
    $take = $n
    if ($take -gt 15) { $take = 15 }
    $hist = @()
    try { $hist = @($searcher.QueryHistory(0, $take)) } catch { return $false }
    foreach ($h in $hist) {
        $title = [string]$h.Title
        if ($title -notmatch '(?i)version \d\dH\d|feature update|enablement package') { continue }
        return ([int]$h.ResultCode -eq 1)
    }
    return $false
}

function Test-PendingReboot {
    $reasons = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $reasons += 'CBS RebootPending'
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $reasons += 'WU RebootRequired'
    }
    try {
        $pf = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop).PendingFileRenameOperations
        if ($pf) { $reasons += 'PendingFileRenameOperations' }
    } catch { }
    return $reasons
}

function Invoke-UpdatePreCheck {
    Write-Section ("Pre-check ({0})" -f $script:Channel)

    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($os) {
        Write-Line ("OS: {0} ({1}.{2})" -f $os.Caption.Trim(), $os.Version, $os.BuildNumber)
    }
    if ($script:PreGermanium -and -not $Firmware) {
        Write-Line ("Note: Build {0} is before Windows 11 24H2. Apply installs pending cumulative updates, then the next -Feature run upgrades straight to 26H2." -f $script:OsBuild)
    }
    Write-Line ("ComputerName: {0}" -f $env:COMPUTERNAME)
    Write-Line ("Channel: {0}" -f $script:Channel)
    Write-Line ("RebootIfRequired: {0}" -f $(if ($Reboot) { 'Yes' } else { 'No' }))

    $disk = Get-SystemDriveInfo
    if (-not $disk) {
        Write-Check Fail 'SystemDrive' 'Could not read system volume free space.'
    } else {
        Write-Line ("SystemDrive: {0} {1} GB free / {2} GB" -f $disk.DeviceID, $disk.FreeGB, $disk.SizeGB)
        if ($Feature -and $script:PreGermanium) {
            if ($disk.FreeGB -lt 10) { Write-Check Fail 'DiskSpace' ("{0} GB free; the 26H2 jump needs at least 32 GB (critical below 10 GB)." -f $disk.FreeGB) }
            elseif ($disk.FreeGB -lt 32) { Write-Check Fail 'DiskSpace' ("{0} GB free; 22H2/23H2 to 26H2 needs at least 32 GB." -f $disk.FreeGB) }
            elseif ($disk.FreeGB -lt 40) { Write-Check Warn 'DiskSpace' ("{0} GB free; 40+ GB recommended for the 26H2 jump." -f $disk.FreeGB) }
            else { Write-Check Pass 'DiskSpace' ("{0} GB free." -f $disk.FreeGB) }
        } elseif ($Feature) {
            if ($disk.FreeGB -lt 10) { Write-Check Fail 'DiskSpace' ("{0} GB free; feature update needs at least 20 GB (critical below 10 GB)." -f $disk.FreeGB) }
            elseif ($disk.FreeGB -lt 20) { Write-Check Fail 'DiskSpace' ("{0} GB free; feature update typically needs 20+ GB." -f $disk.FreeGB) }
            elseif ($disk.FreeGB -lt 30) { Write-Check Warn 'DiskSpace' ("{0} GB free; 30+ GB recommended for feature update." -f $disk.FreeGB) }
            else { Write-Check Pass 'DiskSpace' ("{0} GB free." -f $disk.FreeGB) }
        } elseif ($Firmware) {
            if ($disk.FreeGB -lt 1) { Write-Check Fail 'DiskSpace' ("{0} GB free; firmware install needs at least 1 GB." -f $disk.FreeGB) }
            else { Write-Check Pass 'DiskSpace' ("{0} GB free." -f $disk.FreeGB) }
        } else {
            if ($disk.FreeGB -lt 5) { Write-Check Fail 'DiskSpace' ("{0} GB free; quality updates need at least 8 GB (critical below 5 GB)." -f $disk.FreeGB) }
            elseif ($disk.FreeGB -lt 8) { Write-Check Fail 'DiskSpace' ("{0} GB free; quality updates typically need 8+ GB." -f $disk.FreeGB) }
            elseif ($disk.FreeGB -lt 15) { Write-Check Warn 'DiskSpace' ("{0} GB free; 15+ GB recommended." -f $disk.FreeGB) }
            else { Write-Check Pass 'DiskSpace' ("{0} GB free." -f $disk.FreeGB) }
        }
    }

    $recs = @(Get-RecoveryPartitions)
    if ($recs.Count -eq 0) {
        if ($Feature -and $script:PreGermanium) {
            Write-Check Fail 'RecoveryPartition' 'No GPT Recovery / WinRE partition found. The 26H2 jump fails without one.'
        } else {
            Write-Check Warn 'RecoveryPartition' 'No GPT Recovery / WinRE partition found. Feature updates and some CUs can fail if WinRE cannot be updated.'
        }
    } else {
        foreach ($r in $recs) {
            $label = 'disk{0}p{1} {2} MB' -f $r.Disk, $r.Partition, $r.SizeMB
            if ($r.SizeMB -gt 0 -and $r.SizeMB -lt 250 -and -not $Firmware) {
                Write-Check Fail 'RecoveryPartition' ("{0}  -  too small (need 250+ MB; 1 GB for a 22H2/23H2 jump to 26H2)." -f $label)
            } elseif ($r.SizeMB -gt 0 -and $r.SizeMB -lt 250) {
                Write-Check Warn 'RecoveryPartition' ("{0}  -  small WinRE partition. Firmware install does not use it." -f $label)
            } elseif ($Feature -and $script:PreGermanium -and $r.SizeMB -gt 0 -and $r.SizeMB -lt 1000) {
                Write-Check Fail 'RecoveryPartition' ("{0}  -  under 1000 MB. The 26H2 jump needs a larger recovery partition." -f $label)
            } elseif ($Feature -and $r.SizeMB -lt 750) {
                Write-Check Warn 'RecoveryPartition' ("{0}  -  under 750 MB; feature updates often fail until WinRE is resized." -f $label)
            } elseif ($r.SizeMB -lt 500 -and -not $Firmware) {
                Write-Check Warn 'RecoveryPartition' ("{0}  -  under 500 MB; some cumulative updates fail (resize WinRE)." -f $label)
            } else {
                Write-Check Pass 'RecoveryPartition' $label
            }
        }
    }

    if ($Feature -and $script:PreGermanium) {
        $efiMb = Get-EfiPartitionMB
        if ($null -ne $efiMb -and $efiMb -gt 0 -and $efiMb -lt 200) {
            Write-Check Warn 'EfiPartition' ("{0} MB. Under 200 MB can fail the 26H2 jump." -f $efiMb)
        }
    }

    $winre = Get-WinReStatus
    if (-not $winre) {
        Write-Check Warn 'WinRE' 'Could not read reagentc /info (need elevation, or WinRE tools missing).'
    } elseif ($winre.Enabled -eq 'Disabled') {
        if ($Feature) {
            Write-Check Fail 'WinRE' 'Windows RE is Disabled  -  feature updates often fail until WinRE is enabled/resized.'
        } else {
            Write-Check Warn 'WinRE' 'Windows RE is Disabled  -  some cumulative updates fail when WinRE cannot be patched.'
        }
    } elseif ($winre.Enabled -eq 'Enabled') {
        $loc = $winre.Location
        if ([string]::IsNullOrWhiteSpace($loc)) { $loc = 'location not reported' }
        Write-Check Pass 'WinRE' ("Enabled ({0})" -f $loc)
    } else {
        Write-Check Warn 'WinRE' 'reagentc did not report Enabled/Disabled.'
    }

    foreach ($svcName in @('wuauserv', 'bits', 'TrustedInstaller', 'cryptsvc')) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-Check Fail $svcName 'Service not installed.'
            continue
        }
        if ($svc.StartType -eq 'Disabled') {
            Write-Check Fail $svcName 'StartType is Disabled  -  Windows Update cannot run.'
        } else {
            Write-Check Pass $svcName ("{0} ({1})" -f $svc.Status, $svc.StartType)
        }
    }
    $medic = Get-Service -Name 'WaaSMedicSvc' -ErrorAction SilentlyContinue
    if ($medic) {
        if ($medic.StartType -eq 'Disabled') {
            Write-Check Warn 'WaaSMedicSvc' 'Disabled  -  Windows Update Medic cannot repair the agent.'
        } else {
            Write-Check Pass 'WaaSMedicSvc' ("{0} ({1})" -f $medic.Status, $medic.StartType)
        }
    }

    $polWu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $polAu = Join-Path $polWu 'AU'
    $disableAccess = $null
    try { $disableAccess = (Get-ItemProperty -LiteralPath $polWu -ErrorAction Stop).DisableWindowsUpdateAccess } catch { }
    if ($disableAccess -eq 1) {
        Write-Check Fail 'WUPolicy' 'DisableWindowsUpdateAccess=1  -  policy blocks Windows Update.'
    } else {
        Write-Check Pass 'WUPolicy' 'DisableWindowsUpdateAccess is not set to 1.'
    }
    $useWsus = $null
    $wsus = $null
    try { $useWsus = (Get-ItemProperty -LiteralPath $polAu -ErrorAction Stop).UseWUServer } catch { }
    try { $wsus = (Get-ItemProperty -LiteralPath $polWu -ErrorAction Stop).WUServer } catch { }
    if ($useWsus -eq 1) {
        if ([string]::IsNullOrWhiteSpace([string]$wsus)) {
            Write-Check Fail 'WSUS' 'UseWUServer=1 but WUServer is empty.'
        } else {
            Write-Check Warn 'WSUS' ("UseWUServer=1; WUServer={0}  -  scan/install uses WSUS, not Microsoft Update." -f $wsus)
        }
    } else {
        Write-Check Pass 'WSUS' 'Not forced to WSUS (or AU policy missing).'
    }

    $pending = @(Test-PendingReboot)
    if ($pending.Count -gt 0) {
        $onlyRename = ($pending.Count -eq 1 -and $pending[0] -eq 'PendingFileRenameOperations')
        if ($onlyRename) {
            Write-Check Warn 'PendingReboot' 'PendingFileRenameOperations only. No CBS or Windows Update reboot is pending, so this does not stop the install.'
        } elseif ($Feature -and $script:PreGermanium) {
            Write-Check Fail 'PendingReboot' (($pending -join ', ') + '  -  reboot before the 26H2 jump.')
        } else {
            Write-Check Warn 'PendingReboot' (($pending -join ', ') + '  -  finish the reboot before a reliable install.')
        }
    } else {
        Write-Check Pass 'PendingReboot' 'No CBS/WU pending-reboot keys.'
    }

    if ($Feature) {
        Write-SafeguardHolds
    }

    if ($Feature) {
        Write-SentinelOneCheck
    }

    if ($Feature -and $os) {
        $ramGB = 0
        try { $ramGB = [math]::Round([double]$os.TotalVisibleMemorySize / 1MB, 1) } catch { }
        if ($ramGB -gt 0 -and $ramGB -lt 4) {
            Write-Check Fail 'RAM' ("{0} GB RAM  -  feature updates to current Windows need 4+ GB." -f $ramGB)
        } elseif ($ramGB -gt 0) {
            Write-Check Pass 'RAM' ("{0} GB." -f $ramGB)
        }
    }

    Write-Line ("PreCheckSummary: Fail={0} Warn={1}" -f $script:PreCheckFails, $script:PreCheckWarns)
}

function Test-IsFirmwareUpdate($Update) {
    $title = [string]$Update.Title
    if ($title -match '(?i)\bBIOS\b|\bUEFI\b|System Firmware|\bFirmware\b') { return $true }
    try {
        $class = [string]$Update.DriverClass
        if ($class -match '(?i)Firmware|BIOS|UEFI') { return $true }
    } catch { }
    try {
        foreach ($c in @($Update.Categories)) {
            if ([string]$c.Name -match '(?i)Firmware|BIOS|UEFI') { return $true }
        }
    } catch { }
    return $false
}

function Search-FirmwareUpdates {
    param($Session, $Searcher)
    Write-Line 'Searching (IsInstalled=0 IsHidden=0 Type=Driver)...'
    $drivers = @()
    try {
        $dResult = $Searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Driver'")
        for ($i = 0; $i -lt $dResult.Updates.Count; $i++) {
            $drivers += $dResult.Updates.Item($i)
        }
    } catch {
        throw
    }
    $picked = @()
    $skipped = 0
    foreach ($u in $drivers) {
        if (Test-IsFirmwareUpdate $u) {
            $picked += $u
            continue
        }
        $skipped++
        Write-Line ("Skip (not BIOS/firmware): {0}" -f $u.Title)
    }
    Write-Line ("FirmwareFound: {0}" -f $picked.Count)
    Write-Line ("OtherDriversSkipped: {0}" -f $skipped)
    foreach ($u in $picked) {
        $mb = 0
        try { $mb = [math]::Round($u.MaxDownloadSize / 1MB, 0) } catch { }
        $dl = $false
        try { $dl = [bool]$u.IsDownloaded } catch { }
        $class = ''
        try { $class = [string]$u.DriverClass } catch { }
        if ($class) { $class = " | class $class" }
        Write-Line ("Update: {0} | {1}{2} | max {3} MB | Downloaded={4}" -f $u.Title, (Get-KbList $u), $class, $mb, $dl)
    }
    if ($picked.Count -eq 0) {
        Write-Line 'Result: No BIOS or system-firmware updates waiting. Other drivers were not selected. A BIOS that is not published to Windows Update will not appear here.'
    }
    return @{ Session = $Session; Updates = $picked; Drivers = @() }
}

function Search-WindowsUpdates {
    Write-Section 'Windows Update search'
    foreach ($n in @('wuauserv', 'bits')) {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($s -and $s.Status -ne 'Running' -and $s.StartType -ne 'Disabled') {
            try { Start-Service -Name $n -ErrorAction Stop } catch { Write-Line ("Start-Service {0}: {1}" -f $n, $_.Exception.Message) }
        }
    }

    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'mytools-WindowsUpdate'
    $searcher = $session.CreateUpdateSearcher()
    if ($Firmware) {
        return Search-FirmwareUpdates -Session $session -Searcher $searcher
    }
    Write-Line 'Searching (IsInstalled=0 IsHidden=0 Type=Software)...'
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $all = @()
    for ($i = 0; $i -lt $result.Updates.Count; $i++) {
        $all += $result.Updates.Item($i)
    }

    $qualityFirst = @()
    if ($Feature -and $script:PreGermanium) {
        foreach ($u in $all) {
            if (-not (Test-IsServicingUpdate $u)) { continue }
            $title = [string]$u.Title
            if (-not $Force -and $title -match '(?i)\bPreview\b') { continue }
            $qualityFirst += $u
        }
        if ($qualityFirst.Count -gt 0) {
            Write-Line ("Build {0}: {1} cumulative or servicing-stack update(s) are still pending." -f $script:OsBuild, $qualityFirst.Count)
            foreach ($u in $qualityFirst) {
                Write-Line ("QualityPending: {0} | {1}" -f $u.Title, (Get-KbList $u))
            }
            if ($CheckOnly) {
                Write-Line 'Install these before the 26H2 upgrade. This scan does not install them.'
            } else {
                Write-Line 'This run installs those updates first. Reboot, then run -Feature again. That run upgrades straight to Windows 11 26H2.'
                $script:QualityFirst = $true
            }
        }
    }

    $picked = @()
    if ($script:QualityFirst) {
        $picked = $qualityFirst
        foreach ($u in $all) {
            if (Test-IsFeatureUpdate $u) {
                Write-Line ("FeatureDeferred: {0} | {1}" -f $u.Title, (Get-KbList $u))
            }
        }
    } else {
        foreach ($u in $all) {
            $isFeat = Test-IsFeatureUpdate $u
            if ($Feature -and -not $isFeat) { continue }
            if ($Quality -and $isFeat) { continue }
            $title = [string]$u.Title
            if (-not $Force -and $title -match '(?i)\bPreview\b') {
                Write-Line ("Skip (Preview; use -Force): {0}" -f $title)
                continue
            }
            $picked += $u
        }
    }

    if ($Quality -or $script:QualityFirst) {
        $picked = @(Select-QualityInstallSet -Updates $picked)
    }

    Write-Line ("UpdatesFound: {0}" -f $picked.Count)
    foreach ($u in $picked) {
        $mb = 0
        try { $mb = [math]::Round($u.MaxDownloadSize / 1MB, 0) } catch { }
        $dl = $false
        try { $dl = [bool]$u.IsDownloaded } catch { }
        Write-Line ("Update: {0} | {1} | max {2} MB (catalog size, not required free space) | Downloaded={3}" -f $u.Title, (Get-KbList $u), $mb, $dl)
    }
    if ($picked.Count -eq 0) {
        Write-Line ("Result: No {0} updates waiting." -f $script:Channel.ToLower())
    }

    $drivers = @()
    if ($Feature) {
        try {
            Write-Line 'Searching (IsInstalled=0 IsHidden=0 Type=Driver)...'
            $dResult = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Driver'")
            for ($i = 0; $i -lt $dResult.Updates.Count; $i++) {
                $drivers += $dResult.Updates.Item($i)
            }
        } catch {
            Write-Line ("Driver search failed: {0}" -f $_.Exception.Message)
        }
        Write-Line ("DriversFound: {0}" -f $drivers.Count)
        foreach ($u in $drivers) {
            Write-Line ("DriverPending: {0}" -f $u.Title)
        }
        if ($drivers.Count -gt 0 -and $CheckOnly) {
            Write-Line 'Driver updates are pending. An install, not this scan, clears them before the version upgrade.'
        } elseif ($drivers.Count -gt 0) {
            Write-Line 'Driver updates are installed before the version upgrade. They block it while they are still downloading or installing.'
        }
    }
    return @{ Session = $session; Updates = $picked; Drivers = $drivers }
}

function Install-WindowsUpdates {
    param($Session, $Updates)
    if (-not $Updates -or $Updates.Count -eq 0) {
        Write-Line 'Nothing to install.'
        return
    }

    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $Updates) {
        $title = [string]$u.Title
        try {
            if ($u.InstallationBehavior.CanRequestUserInput) {
                if ($Feature -or $Firmware) {
                    Write-Line ("No desktop prompt in Backstage. Continuing: {0}" -f $title)
                } elseif (-not $Force) {
                    Write-Line ("Skip (may prompt; use -Force): {0}" -f $title)
                    continue
                }
            }
        } catch { }
        try {
            if (-not $u.EulaAccepted) {
                $u.AcceptEula()
                Write-Line ("EULA accepted: {0}" -f $title)
            }
        } catch {
            Write-Line ("EULA accept failed: {0}  -  {1}" -f $title, $_.Exception.Message)
        }
        [void]$coll.Add($u)
    }
    if ($coll.Count -eq 0) {
        Write-Line 'Result: No updates left to install after skips.'
        $script:ExitCode = 1
        return
    }

    $needDownload = $false
    foreach ($u in $coll) {
        $have = $false
        try { $have = [bool]$u.IsDownloaded } catch { $have = $false }
        if (-not $have) { $needDownload = $true; break }
    }

    Write-Section 'Download'
    if (-not $needDownload) {
        Write-Line 'Already downloaded. Skipping the download call.'
    } else {
        Write-Line 'This call prints nothing until Windows Update finishes.'
        [void](Invoke-UpdateServicePrep -Reason 'before download')
        $downloader = $Session.CreateUpdateDownloader()
        $downloader.Updates = $coll
        $dlResult = $downloader.Download()
        Write-Line ("Download ResultCode: {0} (1=InProgress 2=Succeeded 3=SucceededWithErrors 4=Failed)" -f $dlResult.ResultCode)
        $wu = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
        if ($dlResult.ResultCode -in 3, 4 -and $wu -and $wu.Status -ne 'Running') {
            Write-Line 'Download ended with errors and wuauserv is stopped. Starting it and downloading once more.'
            [void](Invoke-UpdateServicePrep -Reason 'download retry')
            $dlResult = $downloader.Download()
            Write-Line ("Download ResultCode: {0} (1=InProgress 2=Succeeded 3=SucceededWithErrors 4=Failed)" -f $dlResult.ResultCode)
        }
        if ($dlResult.ResultCode -eq 1) {
            Write-Line 'Result: Download is still in progress. Not installing and not rebooting.'
            $script:ExitCode = 1
            return
        }
        if ($dlResult.ResultCode -notin 2, 3) {
            Write-UpdateOperationResults -Result $dlResult -Updates $coll -Stage 'Download'
            Write-Line 'Result: Download failed.'
            $script:ExitCode = 2
            return
        }
        if ($dlResult.ResultCode -eq 3) {
            Write-Line 'Download finished with errors. Only updates that finished downloading will be installed.'
            Write-UpdateOperationResults -Result $dlResult -Updates $coll -Stage 'Download'
        }
        $ready = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $coll) {
            $have = $false
            try { $have = [bool]$u.IsDownloaded } catch { $have = $false }
            if ($have) {
                [void]$ready.Add($u)
            } else {
                Write-Line ("Skip (not downloaded): {0}" -f $u.Title)
            }
        }
        if ($ready.Count -eq 0) {
            Write-Line 'Result: Nothing downloaded. Not installing.'
            $script:ExitCode = 2
            return
        }
        $coll = $ready
    }

    Write-Section 'Install'
    $installer = $Session.CreateUpdateInstaller()
    $installer.Updates = $coll
    $inst = $null
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Stop'
    $installTry = 0
    try {
        while ($installTry -lt 2 -and -not $inst) {
            $installTry++
            [void](Invoke-UpdateServicePrep -Reason $(if ($installTry -eq 1) { 'before install' } else { 'Windows Update service stopped. Retrying install.' }))
            try {
                $inst = $installer.Install()
                break
            } catch {
                $hr = $_.Exception.HResult
                Write-Line ("Install failed: {0}" -f (Format-WuHResult $hr))
                $hint = Get-WuResultHint $hr
                if ($hint) { Write-Line $hint }
                $stopped = (ConvertTo-WuHResult $hr) -eq 0x8024001EL
                if ($stopped -and $installTry -lt 2) { continue }
                Write-Line 'Result: Install did not start. Not rebooting.'
                $script:ExitCode = 2
                return
            }
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if (-not $inst) {
        Write-Line 'Result: Install did not return a result. Not rebooting.'
        $script:ExitCode = 2
        return
    }
    Write-Line ("Install ResultCode: {0} (1=InProgress 2=Succeeded 3=SucceededWithErrors 4=Failed)" -f $inst.ResultCode)
    Write-Line ("RebootRequired: {0}" -f $inst.RebootRequired)
    if ($inst.ResultCode -eq 4 -or $inst.ResultCode -eq 5) {
        Write-UpdateOperationResults -Result $inst -Updates $coll -Stage 'Install'
        Write-Line 'Result: Install failed or aborted. Not rebooting.'
        $script:ExitCode = 2
        return
    }
    if ($inst.ResultCode -eq 1 -and -not $inst.RebootRequired) {
        Write-Line 'Result: Install is still in progress. A reboot is not required yet. Not starting another copy.'
        $script:ExitCode = 1
        return
    }
    if ($inst.RebootRequired) {
        Write-Line 'PENDING_REBOOT'
        if ($script:QualityFirst) {
            Write-Line 'Reboot finishes the cumulative updates. Run -Feature again after the PC is back. That run upgrades straight to Windows 11 26H2.'
        }
        if ($script:DriversFirst) {
            Write-Line 'Driver updates need a restart before the version upgrade. Run -Feature again after the PC is back.'
        }
        if ($Firmware) {
            Write-Line 'Firmware is staged. It does not load until the next restart.'
        }
        if ($Reboot) {
            Write-Line 'Reboot: restarting now because this update requires it (ScreenConnect session will drop).'
            $script:ExitCode = 3
            Restart-Computer -Force
            return
        }
        Write-Line 'Result: Installed. Reboot is required. Not rebooting.'
        if ($script:QualityFirst) {
            Write-Line 'Reboot, then run -Feature again. That run upgrades straight to Windows 11 26H2.'
        }
        $script:ExitCode = 1
        return
    }
    if ($inst.ResultCode -eq 3) {
        Write-Line 'Result: Installed with errors. No reboot reported.'
        $script:ExitCode = 2
        return
    }
    Write-Line 'Result: Installed. No reboot required.'
    if ($script:QualityFirst) {
        Write-Line 'Cumulative updates installed. Run -Feature again. That run upgrades straight to Windows 11 26H2.'
    }
    $script:ExitCode = 0
}

Write-Section ("Windows Update {0}" -f $script:Channel)
if (Test-IsWindowsServer) {
    if (-not $AllowServer) {
        Write-Line 'Result: This is a Windows Server. Nothing was changed.'
        Write-Line 'Windows Update does not run here unless -AllowServer was confirmed in the launcher.'
        $script:ExitCode = 5
        if ($Exit) { exit $script:ExitCode }
        return
    }
    Write-Line 'AllowServer: this Windows Server is included.'
}
if (-not $CheckOnly) {
    if ($script:PreGermanium -and -not $Firmware) {
        Invoke-PreGermaniumPrep
    } else {
        Write-Section 'Prep'
        [void](Invoke-UpdateServicePrep -Reason 'Windows Update has to be running before a search or install.')
    }
}
Invoke-UpdatePreCheck

$blockApply = $false
if ($script:PreCheckFails -gt 0) {
    $disk = Get-SystemDriveInfo
    $criticalDisk = $false
    if ($disk) {
        if ($Feature -and $disk.FreeGB -lt 10) { $criticalDisk = $true }
        if ($Quality -and $disk.FreeGB -lt 5) { $criticalDisk = $true }
        if ($Firmware -and $disk.FreeGB -lt 1) { $criticalDisk = $true }
    }
    if ($criticalDisk) {
        Write-Line 'Result: Pre-check FAIL  -  not enough disk space. Search will still run; install is blocked.'
        $blockApply = $true
        $script:ExitCode = 4
    } elseif (-not $Force) {
        Write-Line 'Result: Pre-check FAIL  -  fix showstoppers (or re-run with -Force to try anyway, except critical disk).'
        $blockApply = $true
        $script:ExitCode = 4
    } else {
        Write-Line 'Warning: -Force continuing after pre-check FAIL (not critical disk).'
    }
}

if ($Feature -and -not $CheckOnly -and -not $blockApply -and (Test-FeatureInstallInProgress)) {
    $realReboot = @(@(Test-PendingReboot) | Where-Object { $_ -ne 'PendingFileRenameOperations' })
    if ((Test-FeatureSetupRunning) -or $realReboot.Count -gt 0) {
        Write-Line 'Result: A version upgrade is already in progress. Not starting another.'
        if ($realReboot.Count -gt 0) {
            Write-Line 'PENDING_REBOOT'
            if ($Reboot) {
                Write-Line 'Reboot: restarting now because a reboot is already required (ScreenConnect session will drop).'
                $script:ExitCode = 3
                Restart-Computer -Force
            } else {
                Write-Line 'Result: Reboot is required to finish the upgrade. Not rebooting.'
                $script:ExitCode = 1
            }
        } else {
            Write-Line 'Result: Setup is still running. A reboot is not required yet.'
            $script:ExitCode = 1
        }
        if ($Exit) { exit $script:ExitCode }
        return
    }
    Write-Line 'Warning: Update history still says the version upgrade is in progress, but setup is not running and no reboot is pending. Continuing.'
}

$found = $null
$searchTry = 0
while ($searchTry -lt 2 -and -not $found) {
    $searchTry++
    try {
        $found = Search-WindowsUpdates
    } catch {
        $hr = $_.Exception.HResult
        $retry = (-not $CheckOnly -and $searchTry -lt 2 -and (ConvertTo-WuHResult $hr) -eq 0x8024001EL)
        Write-Line ("ERROR: Windows Update search failed: {0}" -f $_.Exception.Message)
        Write-Line ("HResult: {0}" -f (Format-WuHResult $hr))
        $hint = Get-WuResultHint $hr
        if ($hint) { Write-Line $hint }
        if ($retry) {
            Write-Line 'Starting the Windows Update service and searching once more.'
            [void](Invoke-UpdateServicePrep -Reason 'search retry')
            continue
        }
        Write-Line 'Exception: WU service/policy/WSUS may be blocking the agent. See pre-check.'
        $script:ExitCode = 2
        if ($Exit) { exit $script:ExitCode }
        return
    }
}

if ($CheckOnly) {
    Write-Line 'Action: CheckOnly'
    if ($script:PreCheckFails -gt 0) {
        Write-Line 'Result: Pre-check FAIL  -  do not install until showstoppers are fixed.'
        $script:ExitCode = 4
    } elseif ($found.Updates.Count -gt 0) {
        Write-Line ("Result: {0} {1} update(s) available." -f $found.Updates.Count, $script:Channel.ToLower())
        $script:ExitCode = 1
    } elseif ($Feature -and @($found.Drivers).Count -gt 0) {
        Write-Line ("Result: {0} driver update(s) pending before a version upgrade." -f @($found.Drivers).Count)
        $script:ExitCode = 1
    } elseif ($Feature) {
        Write-Line 'Result: No quality or driver updates waiting. Running -Feature without -CheckOnly upgrades straight to Windows 11 26H2 from ISO.'
        $script:ExitCode = 1
    } else {
        Write-Line 'Result: Nothing to install.'
        $script:ExitCode = 0
    }
    if ($Exit) { exit $script:ExitCode }
    return
}

if ($blockApply) {
    Write-Line 'Action: Install skipped (pre-check FAIL).'
    if ($found.Updates.Count -gt 0) {
        $kind = $(if ($script:QualityFirst) { 'quality' } else { $script:Channel.ToLower() })
        Write-Line ("Pending (not installed): {0} {1} update(s)." -f $found.Updates.Count, $kind)
    }
    $script:ExitCode = 4
    if ($Exit) { exit $script:ExitCode }
    return
}

$driverQueue = @()
if ($Feature -and $found.Drivers) { $driverQueue = @($found.Drivers) }
if ($Feature -and $driverQueue.Count -gt 0 -and -not $script:QualityFirst) {
    Write-Line 'Action: Install driver updates before the version upgrade.'
    $script:DriversFirst = $true
    Install-WindowsUpdates -Session $found.Session -Updates $driverQueue
    $script:DriversFirst = $false
    if ($script:ExitCode -ne 0) {
        if ($Exit) { exit $script:ExitCode }
        return
    }
    Write-Line 'Driver updates finished and did not require a reboot. Continuing with the version upgrade.'
}

Write-Line 'Action: Install'
$fastPath = $null
try {
    if (($Quality -or $script:QualityFirst) -and [int]$script:OsBuild -eq 14393) {
        $fastPath = Start-Server2016PatchFastPath -PauseDefender:$PauseDefenderDuringPatch
    }
    if ($Feature -and -not $script:QualityFirst) {
        Invoke-FeatureIsoUpgrade
    } elseif ($Quality -or $script:QualityFirst) {
        $ssu = @($found.Updates | Where-Object { Test-IsSsuUpdate $_ })
        $rest = @($found.Updates | Where-Object { -not (Test-IsSsuUpdate $_) })
        $ssuExit = 0
        $needReboot = $false
        if ($ssu.Count -gt 0) {
            Write-Line ("Installing {0} servicing-stack update(s) before the LCU." -f $ssu.Count)
            Install-WindowsUpdates -Session $found.Session -Updates $ssu
            $ssuExit = $script:ExitCode
            if ($ssuExit -in 1, 3) { $needReboot = $true }
        }
        if ($rest.Count -gt 0) {
            if ($ssu.Count -gt 0 -and $ssuExit -eq 2) {
                Write-Line 'SSU install failed. Still attempting the latest LCU.'
            }
            Install-WindowsUpdates -Session $found.Session -Updates $rest
            if ($script:ExitCode -in 1, 3) { $needReboot = $true }
            if ($ssuExit -eq 2) { $script:ExitCode = 2 }
            elseif ($needReboot -and $script:ExitCode -eq 0) { $script:ExitCode = 1 }
        } elseif ($ssu.Count -eq 0) {
            Install-WindowsUpdates -Session $found.Session -Updates $found.Updates
        }
    } else {
        Install-WindowsUpdates -Session $found.Session -Updates $found.Updates
    }
} finally {
    Stop-Server2016PatchFastPath -State $fastPath
}
if ($Exit) { exit $script:ExitCode }
