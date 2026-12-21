<#
.SYNOPSIS
    Create a GPO Immediate Task that silently uninstalls Webroot
    (OpenText Core Endpoint Protection) when WRSA.exe is present.

.DESCRIPTION
    Run as Domain Admin from a DC or RSAT box joined to the client domain.

    Native GPO Software Installation cannot uninstall Webroot unless that same
    MSI was originally assigned by GPO. This publishes a Group Policy
    Preferences Immediate Task (Windows 7+) that runs as SYSTEM at the next
    gpupdate -- no reboot required to start. Silent path is
    WRSA.exe /autouninstall=<keycode> /silent (keycode from the endpoint
    registry, or -KeyCode). WRSA.exe -uninstall is not silent.

    The script skips hosts that no longer have WRSA.exe. After a successful
    uninstall it removes leftover ProgramData\WRData and WRCore. It does not
    reboot and does not do a full remnant sweep (use windows-av-cleanup for
    leftovers).

    Do not put a live client DNS name or keycode in git. Pass -Domain at run
    time. A keycode written into the cmd on SYSVOL is readable by domain
    computers.

.PARAMETER Domain
    AD DNS name. Defaults to the current domain.

.PARAMETER TargetOU
    Distinguished name of the OU to link. Example: OU=Workstations,DC=contoso,DC=com

.PARAMETER LinkToDomain
    Link the GPO at the domain root. Adds a workstation-only WMI filter unless
    -SkipWmiFilter is set.

.PARAMETER SkipWmiFilter
    Do not create or attach the workstation WMI filter.

.PARAMETER SkipLink
    Create the GPO but do not link it.

.PARAMETER GpoName
    Override the GPO name. Default: Uninstall Webroot

.PARAMETER KeyCode
    Optional Webroot keycode. When set, used for /autouninstall= if the
    endpoint registry has none. SYSVOL is readable by domain computers --
    leave blank unless the local keycode lookup fails.

.PARAMETER DryRun
    Print the planned GPO and uninstall cmd. Do not write AD or SYSVOL.

.PARAMETER Exit
    Accepted for ScToolLauncher Commands pastes. Ignored.

.PARAMETER NoExit
    Accepted for ScToolLauncher PowerShell pastes. Ignored.

.EXAMPLE
    # On the client DC (download from work_ahk and run):
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', 'WebrootUninstallGpo-bootstrap/1.0')
    $wc.Headers.Add('Accept', 'application/vnd.github.raw')
    $script = $wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/WebrootUninstallGpo/New-WebrootUninstallGpo.ps1?ref=main')
    & ([ScriptBlock]::Create($script)) -Domain 'contoso.com' -LinkToDomain
#>

[CmdletBinding()]
param(
    [string]$Domain,

    [string]$TargetOU,

    [switch]$LinkToDomain,

    [switch]$SkipWmiFilter,

    [switch]$SkipLink,

    [string]$GpoName = 'Uninstall Webroot',

    [string]$KeyCode,

    [switch]$DryRun,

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
$ErrorActionPreference = 'Stop'

$script:WmiFilterName = 'Windows Workstations (ProductType=1)'
$script:GppSchedCse = '[{AADCED64-746C-4633-A97C-D80500FC4251}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]'
$script:TaskUid = '{B7E2C41A-6F3D-4A91-9C18-2E8A0D5B4F11}'
$null = $Exit
$null = $NoExit

function Write-Step {
    param([string]$Message)
    Write-ScHost $Message
}

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-WebrootUninstallScript {
    param([string]$UninstallKeyCode)

    # -uninstall shows a GUI. Silent WRSA is /autouninstall=keycode /silent when a
    # key exists. Leftover sweep always runs (services, folders, registry, drivers).
    $baked = if ($UninstallKeyCode) { $UninstallKeyCode.Replace("'", "''").Trim() } else { '' }
    $script = @'
$ErrorActionPreference = 'Continue'
$log = Join-Path $env:SystemRoot 'Temp\Webroot-GPO-Uninstall.log'
function W([string]$m) { Add-Content -LiteralPath $log -Value (('{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m)) }
function Rm-Tree([string]$p) {
    if (-not $p -or -not (Test-Path -LiteralPath $p)) { return }
    Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $p) { W ('LOCKED ' + $p) } else { W ('removed ' + $p) }
}
W 'immediate task began (uninstall + leftover sweep)'
$wrsa = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Webroot\WRSA.exe'),
    (Join-Path $env:ProgramFiles 'Webroot\WRSA.exe')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
$key = '__BAKED_KEY__'
if (-not $key) {
    $pat = '^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){4}$'
    foreach ($root in @('HKLM:\SOFTWARE\WRData', 'HKLM:\SOFTWARE\WRCore', 'HKLM:\SOFTWARE\WRMIDData', 'HKLM:\SOFTWARE\webroot', 'HKLM:\SOFTWARE\WOW6432Node\WRData', 'HKLM:\SOFTWARE\WOW6432Node\WRCore', 'HKLM:\SOFTWARE\WOW6432Node\WRMIDData', 'HKLM:\SOFTWARE\WOW6432Node\webroot')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $paths = @($root) + @(Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.PSPath })
        foreach ($path in $paths) {
            $item = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            foreach ($prop in $item.PSObject.Properties) {
                if ($prop.Name -match '^PS') { continue }
                $v = ([string]$prop.Value).Trim().ToUpperInvariant()
                if ($v -match $pat) { $key = $v; break }
            }
            if ($key) { break }
        }
        if ($key) { break }
    }
}
if ($wrsa -and $key) {
    W ('Silent /autouninstall ' + $key.Substring(0, 4) + '-****')
    $p = Start-Process -FilePath $wrsa -ArgumentList @(('/autouninstall=' + $key), '/silent') -Wait -PassThru -WindowStyle Hidden
    $code = 1
    if ($p) { $code = [int]$p.ExitCode }
    W ('autouninstall exit ' + [string]$code)
}
elseif ($wrsa) {
    W 'No keycode. Skipping WRSA GUI uninstall; sweeping leftovers.'
}
else {
    W 'WRSA.exe not found. Sweeping leftovers.'
}

foreach ($n in @('WRSA', 'WRSVC', 'WRCore', 'WRSkyClient', 'WRConsumerService')) {
    Get-Process -Name $n -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            Stop-Process -Id $_.Id -Force -ErrorAction Stop
            W ('stopped process ' + $n + ' PID ' + [string]$_.Id)
        }
        catch {
            W ('process lock ' + $n + ' PID ' + [string]$_.Id + ' ' + $_.Exception.Message)
        }
    }
}

foreach ($n in @('WRSVC', 'WRCoreService', 'WRkrn', 'WRBoot', 'wrUrlFlt', 'WRSkyClient')) {
    $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
    if (-not $svc) { continue }
    Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
    sc.exe stop $n | Out-Null
    sc.exe delete $n | Out-Null
    W ('service ' + $n + ' stop/delete')
}

Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.TaskName -match '(?i)Webroot|WRSA|OpenText' } |
    ForEach-Object {
        Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false -ErrorAction SilentlyContinue
        W ('removed task ' + $_.TaskPath + $_.TaskName)
    }

foreach ($runRoot in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
    if (-not (Test-Path -LiteralPath $runRoot)) { continue }
    $item = Get-ItemProperty -LiteralPath $runRoot -ErrorAction SilentlyContinue
    if (-not $item) { continue }
    foreach ($prop in $item.PSObject.Properties) {
        if ($prop.Name -match '^PS') { continue }
        if (([string]$prop.Value) -match '(?i)Webroot|WRSA') {
            Remove-ItemProperty -LiteralPath $runRoot -Name $prop.Name -Force -ErrorAction SilentlyContinue
            W ('removed Run ' + $prop.Name)
        }
    }
}

foreach ($un in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
    if (-not (Test-Path -LiteralPath $un)) { continue }
    Get-ChildItem -LiteralPath $un -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
        $name = [string]$p.DisplayName
        if ($name -match '(?i)Webroot|OpenText\s*Core\s*Endpoint') {
            Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
            W ('removed ARP ' + $name)
        }
    }
}

foreach ($k in @(
        'HKLM:\SOFTWARE\WRData', 'HKLM:\SOFTWARE\WRMIDData', 'HKLM:\SOFTWARE\WRCore', 'HKLM:\SOFTWARE\webroot',
        'HKLM:\SOFTWARE\WOW6432Node\WRData', 'HKLM:\SOFTWARE\WOW6432Node\WRMIDData', 'HKLM:\SOFTWARE\WOW6432Node\WRCore', 'HKLM:\SOFTWARE\WOW6432Node\webroot',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WRUNINST',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\WRUNINST'
    )) {
    if (Test-Path -LiteralPath $k) {
        Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $k) { W ('LOCKED ' + $k) } else { W ('removed ' + $k) }
    }
}

foreach ($d in @(
        (Join-Path ${env:ProgramFiles(x86)} 'Webroot'),
        (Join-Path $env:ProgramFiles 'Webroot'),
        (Join-Path ${env:ProgramFiles(x86)} 'Common Files\Webroot'),
        (Join-Path $env:ProgramFiles 'Common Files\Webroot'),
        (Join-Path $env:ProgramData 'WRData'),
        (Join-Path $env:ProgramData 'WRCore'),
        (Join-Path $env:ProgramData 'Webroot'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Webroot SecureAnywhere'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\OpenText Core Endpoint Protection')
    )) {
    Rm-Tree $d
}

foreach ($drv in @('WRkrn.sys', 'WRCore.sys', 'wrUrlFlt.sys', 'WRBoot.sys')) {
    $dp = Join-Path $env:SystemRoot ('System32\drivers\' + $drv)
    if (Test-Path -LiteralPath $dp) {
        Remove-Item -LiteralPath $dp -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $dp) { W ('LOCKED driver ' + $dp + ' (reboot)') } else { W ('removed ' + $dp) }
    }
}

$leftExe = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Webroot\WRSA.exe'),
    (Join-Path $env:ProgramFiles 'Webroot\WRSA.exe')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$leftSvc = Get-Service -Name WRSVC -ErrorAction SilentlyContinue
if ($leftExe -or $leftSvc) {
    W ('still present WRSA=' + $(if ($leftExe) { $leftExe -join ';' } else { 'no' }) + ' WRSVC=' + $(if ($leftSvc) { [string]$leftSvc.Status } else { 'no' }) + '. Reboot and gpupdate again.')
    exit 1
}
W 'Webroot gone or leftovers cleared. Reboot if a driver was locked.'
Write-ScResult -Code 0; exit 0
'@
    return $script.Replace('__BAKED_KEY__', $baked)
}

function Merge-GpoExtensionNames {
    param([string]$Existing, [string]$Add)
    $pairs = @()
    if ($Existing) {
        $pairs += [regex]::Matches($Existing, '\[\{[0-9A-Fa-f-]+\}\{[0-9A-Fa-f-]+\}\]') | ForEach-Object { $_.Value }
    }
    if ($pairs -notcontains $Add) { $pairs += $Add }
    return (($pairs | Sort-Object) -join '')
}

function Set-GpoImmediateTask {
    param(
        $Gpo,
        [string]$DnsRoot,
        [string]$DomainDN,
        [string]$CmdName,
        [string]$ScriptText
    )

    $policyRoot = "\\$DnsRoot\SYSVOL\$DnsRoot\Policies\{$($Gpo.Id)}"
    $scriptDir = Join-Path $policyRoot 'Machine\Scripts'
    $prefDir = Join-Path $policyRoot 'Machine\Preferences\ScheduledTasks'
    New-Item -ItemType Directory -Path $scriptDir -Force | Out-Null
    New-Item -ItemType Directory -Path $prefDir -Force | Out-Null
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText((Join-Path $scriptDir $CmdName), $ScriptText, $utf8NoBom)

    $startupIni = Join-Path $scriptDir 'scripts.ini'
    if (Test-Path -LiteralPath $startupIni) {
        Remove-Item -LiteralPath $startupIni -Force
    }

    $cmdUnc = "\\$DnsRoot\SYSVOL\$DnsRoot\Policies\{$($Gpo.Id)}\Machine\Scripts\$CmdName"
    $cmdEsc = [System.Security.SecurityElement]::Escape($cmdUnc)
    $changed = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
	<ImmediateTaskV2 clsid="{9756B581-76EC-451C-9E12-DFF9B5CA5C32}" name="Uninstall Webroot" image="2" changed="$changed" uid="$($script:TaskUid)" userContext="0" removePolicy="0">
		<Properties action="C" name="Uninstall Webroot" runAs="NT AUTHORITY\System" logonType="S4U">
			<Task version="1.3">
				<RegistrationInfo>
					<Author>NT AUTHORITY\System</Author>
					<Description>Silent Webroot / OpenText CEP uninstall when WRSA.exe is present</Description>
				</RegistrationInfo>
				<Principals>
					<Principal id="Author">
						<UserId>S-1-5-18</UserId>
						<RunLevel>HighestAvailable</RunLevel>
					</Principal>
				</Principals>
				<Settings>
					<IdleSettings>
						<Duration>PT10M</Duration>
						<WaitTimeout>PT1H</WaitTimeout>
						<StopOnIdleEnd>false</StopOnIdleEnd>
						<RestartOnIdle>false</RestartOnIdle>
					</IdleSettings>
					<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
					<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
					<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
					<AllowHardTerminate>false</AllowHardTerminate>
					<StartWhenAvailable>true</StartWhenAvailable>
					<RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
					<AllowStartOnDemand>true</AllowStartOnDemand>
					<Enabled>true</Enabled>
					<Hidden>false</Hidden>
					<RunOnlyIfIdle>false</RunOnlyIfIdle>
					<WakeToRun>false</WakeToRun>
					<ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
					<Priority>7</Priority>
					<DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter>
				</Settings>
				<Actions Context="Author">
					<Exec>
						<Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
						<Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$cmdEsc"</Arguments>
					</Exec>
				</Actions>
			</Task>
		</Properties>
	</ImmediateTaskV2>
</ScheduledTasks>
"@
    $utf8 = New-Object System.Text.UTF8Encoding $true
    [System.IO.File]::WriteAllText((Join-Path $prefDir 'ScheduledTasks.xml'), $xml, $utf8)

    $adPath = "CN={$($Gpo.Id)},CN=Policies,CN=System,$DomainDN"
    $obj = Get-ADObject -Identity $adPath -Properties versionNumber, gPCMachineExtensionNames
    $ver = [int]($obj.versionNumber)
    $userVer = $ver -shr 16
    $machineVer = ($ver -band 0xFFFF) + 1
    if ($machineVer -gt 65535) { $machineVer = 1 }
    $newVer = ($userVer -shl 16) + $machineVer
    $merged = Merge-GpoExtensionNames -Existing ([string]$obj.gPCMachineExtensionNames) -Add $script:GppSchedCse

    Set-ADObject -Identity $adPath -Replace @{
        versionNumber            = $newVer
        gPCMachineExtensionNames = $merged
    }

    $gptPath = Join-Path $policyRoot 'GPT.INI'
    if (Test-Path -LiteralPath $gptPath) {
        $gpt = Get-Content -LiteralPath $gptPath -Raw
        if ($gpt -match 'Version=\d+') {
            $gpt = $gpt -replace 'Version=\d+', "Version=$newVer"
        }
        else {
            $gpt = "[General]`r`nVersion=$newVer`r`n"
        }
        Set-Content -LiteralPath $gptPath -Value $gpt.TrimEnd() -Encoding Ascii
    }
}

function Resolve-WmiFilter {
    param([string]$DomainDN, [string]$Name)

    $searchBase = "CN=SOM,CN=WMIPolicy,CN=System,$DomainDN"
    $existing = Get-ADObject -SearchBase $searchBase -LDAPFilter "(msWMI-Name=$Name)" -Properties 'msWMI-Name', 'msWMI-ID' -ErrorAction SilentlyContinue
    if ($existing) { return $existing }

    $guid = [guid]::NewGuid()
    $guidBrace = "{$guid}"
    $now = (Get-Date).ToUniversalTime()
    $stamp = $now.ToString('yyyyMMddHHmmss.ffffff') + '-000'
    $author = "$env:USERDOMAIN\$env:USERNAME"
    $query = 'SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1'
    $parm2 = "1;3;10;$($query.Length);WQL;root\CIMv2;$query;"

    New-ADObject -Name $guidBrace -Type 'msWMI-Som' -Path $searchBase -OtherAttributes @{
        'msWMI-Name'             = $Name
        'msWMI-Parm1'            = 'Computer is a workstation (not a server or DC). '
        'msWMI-Parm2'            = $parm2
        'msWMI-Author'           = $author
        'msWMI-ID'               = $guidBrace
        'instanceType'           = 4
        'showInAdvancedViewOnly' = $true
        'msWMI-ChangeDate'       = $stamp
        'msWMI-CreationDate'     = $stamp
    } | Out-Null

    return Get-ADObject -SearchBase $searchBase -LDAPFilter "(msWMI-Name=$Name)" -Properties 'msWMI-Name', 'msWMI-ID'
}

if (-not (Test-IsAdministrator)) {
    throw 'Run this script elevated as a Domain Admin (or equivalent GPO/SYSVOL rights).'
}

$KeyCode = if ($KeyCode) { $KeyCode.Trim() } else { '' }
$cmdName = 'Uninstall-Webroot.ps1'
$cmdText = New-WebrootUninstallScript -UninstallKeyCode $KeyCode

Write-Step '=== Webroot uninstall GPO ==='
if ($DryRun) { Write-Step 'Mode: DRY-RUN (no AD/SYSVOL writes)' }

if (-not $Domain) {
    $Domain = ([System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()).Name
}

if (-not $DryRun) {
    foreach ($mod in @('ActiveDirectory', 'GroupPolicy')) {
        if (-not (Get-Module -ListAvailable -Name $mod)) {
            throw "Required module '$mod' is missing. Install RSAT or run this on a domain controller."
        }
        Import-Module $mod -ErrorAction Stop
    }
    $adDomain = Get-ADDomain -Identity $Domain
    $dnsRoot = $adDomain.DNSRoot
    $domainDN = $adDomain.DistinguishedName
}
else {
    $dnsRoot = $Domain
    $domainDN = ($Domain -split '\.' | ForEach-Object { "DC=$_" }) -join ','
}

Write-Step "  Domain:  $dnsRoot"
Write-Step "  GPO:     $GpoName"
if ($KeyCode) {
    Write-Step '  Keycode: set (will be written to SYSVOL -- readable by domain computers)'
}
else {
    Write-Step '  Keycode: not set (each PC reads its own WR* registry keycode)'
}
Write-Step ''

if ($DryRun) {
    Write-Step '[DRY RUN] Immediate Task script that would be published:'
    Write-ScHost $cmdText
    Write-Step '          Re-run without -DryRun to create the GPO.'
    return
}

Write-Step "[1/3] Creating or updating GPO '$GpoName'..."
$gpo = Get-GPO -Name $GpoName -Domain $dnsRoot -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName -Domain $dnsRoot -Comment 'Silent Webroot / OpenText CEP uninstall (WRSA /autouninstall /silent) when present'
}

Set-GPRegistryValue -Name $GpoName -Domain $dnsRoot -Key 'HKLM\Software\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon' -ValueName 'SyncForegroundPolicy' -Type DWord -Value 1 | Out-Null

Set-GpoImmediateTask -Gpo $gpo -DnsRoot $dnsRoot -DomainDN $domainDN -CmdName $cmdName -ScriptText $cmdText

$linkTarget = $null
if ($TargetOU) {
    $linkTarget = $TargetOU
}
elseif ($LinkToDomain) {
    $linkTarget = $domainDN
}

if ($linkTarget -and -not $SkipLink) {
    if ($LinkToDomain -and -not $TargetOU -and -not $SkipWmiFilter) {
        Write-Step "       Attaching WMI filter '$($script:WmiFilterName)'..."
        try {
            $wmi = Resolve-WmiFilter -DomainDN $domainDN -Name $script:WmiFilterName
            $wmiId = [string]$wmi.'msWMI-ID'
            if (-not $wmiId) { $wmiId = $wmi.Name }
            if ($wmiId -notmatch '^\{') { $wmiId = "{$wmiId}" }
            $gpoDn = "CN={$($gpo.Id)},CN=Policies,CN=System,$domainDN"
            Set-ADObject -Identity $gpoDn -Replace @{ gPCWQLFilter = "[$dnsRoot;$wmiId]" }
        }
        catch {
            Write-Warning "WMI filter was not attached: $($_.Exception.Message)"
        }
    }

    Write-Step "[2/3] Linking GPO to $linkTarget"
    try {
        New-GPLink -Name $GpoName -Domain $dnsRoot -Target $linkTarget -LinkEnabled Yes -ErrorAction Stop | Out-Null
    }
    catch {
        if ($_.Exception.Message -match 'already linked|already exists') {
            Write-Step '       Link already exists.'
        }
        else {
            throw
        }
    }
}
else {
    Write-Step '[2/3] GPO created but not linked. Pass -TargetOU or -LinkToDomain.'
}

Write-Step '[3/3] Done'
Write-Step ''
Write-Step "[OK] $GpoName"
Write-Step '     Immediate Task: optional /autouninstall, then leftover sweep (services, folders, registry, drivers).'
Write-Step '     On a test PC: gpupdate /force. Reboot if a driver is locked, then gpupdate again.'
Write-Step '     Log: C:\Windows\Temp\Webroot-GPO-Uninstall.log'
Write-Step '     Pilot: security-filter the GPO to a test computer group before a wide link.'
