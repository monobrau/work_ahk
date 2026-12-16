<#
.SYNOPSIS
    Phase 2 (gated): deploy or repair the standard ConnectWise Automate agent
    deployment GPO on a client domain controller. DRY RUN by default.

.DESCRIPTION
    Generated per client by DepMap after a reviewed phase 1 audit. Changes
    nothing unless -Apply is given.

    Standard deployment (Automate is MSI-only now; the old .EXE installer and
    probe push-deploy are gone):
      - the per-location package (Agent_Install.msi + Agent_Install.mst from the
        location installer token download) is staged unchanged in
        \\<domain>\NETLOGON\Automate\<client>-loc<id>\
      - a computer GPO "RR Automate Agent Deploy (loc <id>)" runs an immediate
        scheduled task (Group Policy Preferences) as SYSTEM at every policy
        refresh; the task runs Install-Automate.cmd from the GPO's SYSVOL folder
      - Install-Automate.cmd exits at once when LTService exists; otherwise it
        runs: msiexec /i Agent_Install.msi TRANSFORMS=Agent_Install.mst /qn
        (the MST carries the server, location and server password, so nothing
        secret is written into the GPO or the script)

    Before any change with -Apply:
      - Backup-GPO of the standard GPO (if it exists) and of every duplicate
        listed in the plan, into %ProgramData%\AutomateGPO\Backups\<stamp>
      - a copy of any staged files that will be overwritten
      - rollback.ps1 written next to the backup
    Duplicates are only unlinked (links disabled), never deleted, and only when
    the plan lists them and -DisableListedDuplicates is given.

    Version 1.0.0. Windows PowerShell 5.1, Server 2012 R2 through 2025.
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$DisableListedDuplicates,
    [switch]$Rollback,
    [string]$BackupDir,
    [string]$PackagePath,
    [string]$TargetOU,
    [switch]$NoLink,
    [string]$DepMapUrl,
    [string]$DepMapToken,
    [switch]$NoPost,
    [switch]$SelfTest,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# ---- plan values filled in by DepMap ----
$PlanClient = '__CLIENT__'
$PlanId = '__PLAN_ID__'
$PlanAction = '__ACTION__'
$PlanLocationId = '__LOCATION_ID__'
$PlanExpectedServer = '__SERVER__'
$PlanPackageSha256 = '__PACKAGE_SHA256__'
$PlanPackageName = '__PACKAGE_NAME__'
$PlanDuplicateGuids = '__DUPLICATES__'
# ---- end plan values ----

$ScriptVersion = '1.0.0'
$pdRoot = $env:ProgramData
if ([string]::IsNullOrWhiteSpace($pdRoot)) { $pdRoot = [IO.Path]::GetTempPath() }
$script:DataRoot = Join-Path $pdRoot 'AutomateGPO'
$script:LogDir = Join-Path $script:DataRoot 'Logs'
$script:BackupRoot = Join-Path $script:DataRoot 'Backups'
$script:PackageDir = Join-Path $script:DataRoot 'packages'
$script:Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$script:LogPath = Join-Path $script:LogDir ('gpo-phase2-{0}.log' -f $script:Stamp)
$script:Out = New-Object 'System.Collections.Generic.List[string]'
$script:Errors = New-Object 'System.Collections.Generic.List[string]'
$script:Changes = New-Object 'System.Collections.Generic.List[string]'

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    try {
        if (-not (Test-Path -LiteralPath $script:LogDir)) { New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null }
        Add-Content -LiteralPath $script:LogPath -Value ('[{0}][{1}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Message) -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    catch { }
}

function Say {
    param([string]$Message)
    Write-Log $Message
    $script:Out.Add($Message)
}

function Finish {
    param([string]$Result)
    $used = 0
    foreach ($line in $script:Out) {
        if ($used + $line.Length -gt 4700) { Write-Output ('... truncated; full log ' + $script:LogPath); break }
        Write-Output $line
        $used += $line.Length + 2
    }
    Write-Log $Result
    Write-Output $Result
}

function Get-Sha256File {
    param([string]$Path)
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { return '' }
}

function Test-IsDomainController {
    $role = -1
    try { $role = [int](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole } catch { $role = -1 }
    if ($role -ne 4 -and $role -ne 5) { return $false }
    if (-not (Get-Module -ListAvailable -Name GroupPolicy)) { return $false }
    return $true
}

function Get-DomainInfo {
    $d = New-Object 'System.Collections.Specialized.OrderedDictionary'
    $d['dns'] = ''
    $d['dn'] = ''
    try { $d['dns'] = [string]([DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()).Name } catch { }
    try { $d['dn'] = [string]([ADSI]'LDAP://RootDSE').Properties['defaultNamingContext'].Value } catch { }
    return $d
}

function Read-MsiProps {
    param([string]$Path, [switch]$IsTransform)
    $r = New-Object 'System.Collections.Hashtable' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $inst = $null; $db = $null; $view = $null
    try {
        $inst = New-Object -ComObject WindowsInstaller.Installer
        $mode = 0
        if ($IsTransform) { $mode = 32 }
        $db = $inst.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $inst, ([object[]]($Path, $mode)))
        $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, ([object[]](, 'SELECT Property, Value FROM Property')))
        [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
        while ($true) {
            $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
            if ($null -eq $rec) { break }
            $k = [string]$rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, ([object[]](, 1)))
            $v = [string]$rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, ([object[]](, 2)))
            if ($k) { $r[$k] = $v }
        }
    }
    catch { }
    finally {
        if ($view) { try { [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) } catch { } }
        if ($db) { try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db) } catch { } }
        if ($inst) { try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($inst) } catch { } }
    }
    return $r
}

function Get-ServerHost {
    param([string]$Value)
    if (-not $Value) { return '' }
    $v = $Value.Trim() -replace '(?i)^https?://', ''
    return (($v -split '/')[0]).ToLowerInvariant()
}

function Find-Package {
    <# Looks for the uploaded per-location package on this DC. Returns a path or ''. #>
    if ($PackagePath -and (Test-Path -LiteralPath $PackagePath)) { return (Get-Item -LiteralPath $PackagePath).FullName }
    $cands = New-Object 'System.Collections.Generic.List[string]'
    if (Test-Path -LiteralPath $script:PackageDir) {
        foreach ($f in (Get-ChildItem -LiteralPath $script:PackageDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)) {
            if ($f.Extension -match '(?i)^\.(zip|msi)$') { $cands.Add($f.FullName) }
        }
    }
    if ($PlanPackageSha256 -and $PlanPackageSha256 -notlike '__*') {
        foreach ($c in $cands) { if ((Get-Sha256File $c) -eq $PlanPackageSha256.ToLowerInvariant()) { return $c } }
        return ''
    }
    if ($cands.Count -gt 0) { return $cands[0] }
    return ''
}

function Expand-Package {
    <# Extracts the package to a work folder and returns msi/mst paths. #>
    param([string]$Path, [string]$Work)
    $r = New-Object 'System.Collections.Specialized.OrderedDictionary'
    $r['msi'] = ''
    $r['mst'] = ''
    $r['error'] = ''
    try {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -gt 4 -and $bytes[0] -eq 0x50 -and $bytes[1] -eq 0x4B) {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            [IO.Compression.ZipFile]::ExtractToDirectory($Path, $Work)
        }
        else {
            Copy-Item -LiteralPath $Path -Destination (Join-Path $Work ([IO.Path]::GetFileName($Path))) -Force
            $side = [IO.Path]::ChangeExtension($Path, '.mst')
            if (Test-Path -LiteralPath $side) { Copy-Item -LiteralPath $side -Destination $Work -Force }
        }
        $msi = Get-ChildItem -LiteralPath $Work -Recurse -File -Filter '*.msi' | Select-Object -First 1
        $mst = Get-ChildItem -LiteralPath $Work -Recurse -File -Filter '*.mst' | Select-Object -First 1
        if ($msi) { $r['msi'] = $msi.FullName }
        if ($mst) { $r['mst'] = $mst.FullName }
    }
    catch { $r['error'] = $_.Exception.Message }
    return $r
}

function Get-InstallCmdText {
    param([string]$MsiUnc, [string]$MstUnc)
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('echo off')
    $lines.Add('rem River Run standard Automate agent deployment (managed by DepMap). Installs only when LTService is missing.')
    $lines.Add('set LOG=%SystemRoot%\Temp\Automate-GPO-Install.log')
    $lines.Add('sc.exe query LTService >nul 2>&1')
    $lines.Add('if not errorlevel 1 exit /b 0')
    $lines.Add('if not exist "' + $MsiUnc + '" exit /b 2')
    if ($MstUnc) {
        $lines.Add('if not exist "' + $MstUnc + '" exit /b 3')
        $lines.Add('echo %DATE% %TIME% installing Automate from ' + $MsiUnc + '>>"%LOG%"')
        $lines.Add('msiexec.exe /i "' + $MsiUnc + '" TRANSFORMS="' + $MstUnc + '" /qn /norestart /l*v "%SystemRoot%\Temp\Automate-GPO-Install.msi.log"')
    }
    else {
        $lines.Add('echo %DATE% %TIME% installing Automate from ' + $MsiUnc + '>>"%LOG%"')
        $lines.Add('msiexec.exe /i "' + $MsiUnc + '" /qn /norestart /l*v "%SystemRoot%\Temp\Automate-GPO-Install.msi.log"')
    }
    $lines.Add('echo %DATE% %TIME% msiexec exit %ERRORLEVEL%>>"%LOG%"')
    $lines.Add('exit /b 0')
    return (($lines.ToArray()) -join "`r`n") + "`r`n"
}

function Get-TaskXml {
    param([string]$CmdUnc, [string]$Uid)
    $cmdEsc = [Security.SecurityElement]::Escape($CmdUnc)
    $changed = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $x = New-Object 'System.Collections.Generic.List[string]'
    $x.Add('<?xml version="1.0" encoding="utf-8"?>')
    $x.Add('<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">')
    $x.Add('  <ImmediateTaskV2 clsid="{9756B581-76EC-451C-9E12-DFF9B5CA5C32}" name="RR Install Automate" image="2" changed="' + $changed + '" uid="' + $Uid + '" userContext="0" removePolicy="0">')
    $x.Add('    <Properties action="U" name="RR Install Automate" runAs="NT AUTHORITY\System" logonType="S4U">')
    $x.Add('      <Task version="1.3">')
    $x.Add('        <RegistrationInfo><Author>River Run</Author><Description>Install ConnectWise Automate (MSI + MST) when LTService is missing</Description></RegistrationInfo>')
    $x.Add('        <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>')
    $x.Add('        <Settings>')
    $x.Add('          <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>')
    $x.Add('          <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>')
    $x.Add('          <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>')
    $x.Add('          <AllowHardTerminate>false</AllowHardTerminate>')
    $x.Add('          <StartWhenAvailable>true</StartWhenAvailable>')
    $x.Add('          <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>')
    $x.Add('          <AllowStartOnDemand>true</AllowStartOnDemand>')
    $x.Add('          <Enabled>true</Enabled>')
    $x.Add('          <Hidden>true</Hidden>')
    $x.Add('          <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>')
    $x.Add('        </Settings>')
    $x.Add('        <Actions Context="Author"><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c "' + $cmdEsc + '"</Arguments></Exec></Actions>')
    $x.Add('      </Task>')
    $x.Add('    </Properties>')
    $x.Add('  </ImmediateTaskV2>')
    $x.Add('</ScheduledTasks>')
    return (($x.ToArray()) -join "`r`n") + "`r`n"
}

function Merge-ExtensionNames {
    param([string]$Existing, [string]$Add)
    $text = [string]$Existing
    $parts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in [regex]::Matches($Add, '\[[^\]]+\]')) {
        $need = New-Object 'System.Collections.Generic.List[string]'
        foreach ($g in [regex]::Matches($m.Value, '\{[0-9A-Fa-f\-]+\}')) { $need.Add($g.Value.ToUpperInvariant()) }
        $missing = $false
        foreach ($g in $need) { if ($text.ToUpperInvariant().IndexOf($g) -lt 0) { $missing = $true } }
        if ($missing) { $parts.Add($m.Value.ToUpperInvariant()) }
    }
    if ($parts.Count -eq 0) { return $text }
    $all = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in [regex]::Matches($text, '\[[^\]]+\]')) { $all.Add($m.Value) }
    foreach ($p in $parts) { $all.Add($p) }
    $sorted = $all.ToArray()
    [Array]::Sort($sorted, [StringComparer]::OrdinalIgnoreCase)
    return ($sorted -join '')
}

function Set-GpoTaskExtension {
    <# Registers the GPP Scheduled Tasks CSE on the GPO and bumps the computer version. #>
    param([string]$Guid, [string]$DomainDn, [string]$PolicyDir)
    $cse = '[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]'
    $dn = 'CN=' + $Guid + ',CN=Policies,CN=System,' + $DomainDn
    $obj = [ADSI]('LDAP://' + $dn)
    $ver = [int]$obj.Properties['versionNumber'].Value
    $userVer = $ver -shr 16
    $machineVer = ($ver -band 0xFFFF) + 1
    if ($machineVer -gt 65535) { $machineVer = 1 }
    $newVer = ($userVer -shl 16) + $machineVer
    $merged = Merge-ExtensionNames -Existing ([string]$obj.Properties['gPCMachineExtensionNames'].Value) -Add $cse
    $obj.Properties['versionNumber'].Value = $newVer
    $obj.Properties['gPCMachineExtensionNames'].Value = $merged
    $obj.CommitChanges()
    $gpt = Join-Path $PolicyDir 'GPT.INI'
    $content = "[General]`r`nVersion=" + $newVer + "`r`n"
    if (Test-Path -LiteralPath $gpt) {
        $cur = [IO.File]::ReadAllText($gpt)
        if ($cur -match 'Version=\d+') { $content = $cur -replace 'Version=\d+', ('Version=' + $newVer) }
    }
    [IO.File]::WriteAllText($gpt, $content.TrimEnd() + "`r`n", [Text.Encoding]::ASCII)
}

function Grant-ReadOnly {
    param([string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path
        foreach ($id in 'BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM') {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        }
        foreach ($id in 'Domain Computers', 'Authenticated Users') {
            try { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) } catch { }
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
        return $true
    }
    catch { $script:Errors.Add('ACL update failed on ' + $Path + ': ' + $_.Exception.Message); return $false }
}

function Write-RollbackScript {
    param([string]$Dir, $State)
    $rb = Join-Path $Dir 'rollback.ps1'
    $l = New-Object 'System.Collections.Generic.List[string]'
    $l.Add('# Rollback for DepMap Automate GPO phase 2 run ' + $script:Stamp + ' (client ' + $PlanClient + ', plan ' + $PlanId + ')')
    $l.Add('# Run on the same DC as Domain Admin:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $rb + '"')
    $l.Add('$ErrorActionPreference = ''Continue''')
    $l.Add('Import-Module GroupPolicy')
    $l.Add('$bk = ''' + $Dir + '''')
    if ($State['gpo_created']) {
        $l.Add('# The standard GPO was created by this run: unlink and remove it.')
        $l.Add('Remove-GPO -Guid ''' + $State['gpo_guid'] + ''' -ErrorAction Continue')
    }
    elseif ($State['gpo_backup_id']) {
        $l.Add('# Restore the standard GPO as it was before this run.')
        $l.Add('Restore-GPO -BackupId ''' + $State['gpo_backup_id'] + ''' -Path $bk -ErrorAction Continue')
    }
    foreach ($d in $State['dup_backups']) {
        $l.Add('Restore-GPO -BackupId ''' + $d + ''' -Path $bk -ErrorAction Continue')
    }
    if ($State['stage_backup']) {
        $l.Add('# Put back the previously staged installer files.')
        $l.Add('Copy-Item -Path (Join-Path $bk ''stage-before\*'') -Destination ''' + $State['stage_dir'] + ''' -Recurse -Force')
    }
    elseif ($State['stage_created']) {
        $l.Add('# The staging folder did not exist before this run.')
        $l.Add('Remove-Item -LiteralPath ''' + $State['stage_dir'] + ''' -Recurse -Force -ErrorAction Continue')
    }
    $l.Add('Write-Output ''Rollback finished. Run gpupdate /force on a pilot client to confirm.''')
    [IO.File]::WriteAllLines($rb, $l.ToArray(), [Text.Encoding]::ASCII)
    return $rb
}

function Invoke-Rollback {
    if (-not $BackupDir) {
        $latest = Get-ChildItem -LiteralPath $script:BackupRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if ($latest) { $BackupDir = $latest.FullName }
    }
    if (-not $BackupDir -or -not (Test-Path -LiteralPath (Join-Path $BackupDir 'rollback.ps1'))) {
        Finish 'RESULT: rollback failed; no backup folder with rollback.ps1 found'
        return
    }
    Say ('Rollback using ' + $BackupDir)
    if (-not $Apply) {
        foreach ($line in (Get-Content -LiteralPath (Join-Path $BackupDir 'rollback.ps1'))) { Say ('  ' + $line) }
        Finish 'RESULT: dry run; rollback not executed (add -Apply to roll back)'
        return
    }
    & (Join-Path $BackupDir 'rollback.ps1') | ForEach-Object { Say ([string]$_) }
    Finish ('RESULT: rollback executed from ' + $BackupDir)
}

function Invoke-SelfTest {
    $pass = 0; $fail = 0
    $cmd = Get-InstallCmdText -MsiUnc '\\d\NETLOGON\Automate\x\Agent_Install.msi' -MstUnc '\\d\NETLOGON\Automate\x\Agent_Install.mst'
    if ($cmd -match 'if not errorlevel 1 exit /b 0' -and $cmd -match 'TRANSFORMS=') { $pass++ } else { $fail++; Write-Output 'FAIL cmd text' }
    if ($cmd.IndexOf('sc.exe query LTService') -lt $cmd.IndexOf('msiexec.exe')) { $pass++ } else { $fail++; Write-Output 'FAIL order' }
    $xml = Get-TaskXml -CmdUnc '\\d\SYSVOL\d\Policies\{X}\Machine\Scripts\Install-Automate.cmd' -Uid '{11111111-2222-3333-4444-555555555555}'
    try { $d = New-Object Xml.XmlDocument; $d.LoadXml($xml); $pass++ } catch { $fail++; Write-Output 'FAIL task xml' }
    $m = Merge-ExtensionNames -Existing '' -Add '[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]'
    if ($m -match 'CAB54552') { $pass++ } else { $fail++; Write-Output 'FAIL merge' }
    $m2 = Merge-ExtensionNames -Existing $m -Add '[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]'
    if ($m2 -eq $m) { $pass++ } else { $fail++; Write-Output 'FAIL merge idempotent' }
    $script:stSummary = ('SELFTEST: ' + $pass + ' passed, ' + $fail + ' failed')
    if ($fail -gt 0) { Write-Output $script:stSummary }
    return $fail
}

# ---------------------------------------------------------------- main
Write-Log ('Invoke-AutomateGpoDeploy ' + $ScriptVersion + ' client=' + $PlanClient + ' plan=' + $PlanId + ' apply=' + [bool]$Apply)

if ($SelfTest) {
    $null = Invoke-SelfTest
    Write-Output $script:stSummary
    Finish ('RESULT: ' + $script:stSummary)
    return
}

if (-not (Test-IsDomainController)) {
    Finish 'RESULT: not a domain controller'
    return
}
if ($Rollback) { Invoke-Rollback; return }

$mode = 'DRY RUN'
if ($Apply) { $mode = 'APPLY' }
Say ('Automate GPO phase 2 (' + $PlanAction + ') for ' + $PlanClient + ' - mode: ' + $mode)
Say ('Log: ' + $script:LogPath)

try { Import-Module GroupPolicy -ErrorAction Stop; Import-Module ActiveDirectory -ErrorAction SilentlyContinue }
catch { Finish 'RESULT: GroupPolicy module failed to load'; return }

$domain = Get-DomainInfo
$dns = $domain['dns']
$loc = $PlanLocationId
if (-not $loc -or $loc -like '__*') {
    Finish 'RESULT: plan has no location ID; regenerate the plan in DepMap'
    return
}
$clientTag = ($PlanClient -replace '[^A-Za-z0-9]+', '')
if ($clientTag.Length -gt 24) { $clientTag = $clientTag.Substring(0, 24) }
if (-not $clientTag) { $clientTag = 'Client' }
$gpoName = 'RR Automate Agent Deploy (loc ' + $loc + ')'
$stageDir = '\\' + $dns + '\NETLOGON\Automate\' + $clientTag + '-loc' + $loc
Say ('Domain: ' + $dns + '; standard GPO: ' + $gpoName + '; staging folder: ' + $stageDir)

# ---- package ----
$pkg = Find-Package
$pkgOk = $false
$work = Join-Path $env:TEMP ('AutomateGPO-p2-' + [guid]::NewGuid().ToString('N'))
$msiSrc = ''
$mstSrc = ''
$pkgHasMst = $false
if (-not $pkg) {
    Say ('Package: NOT FOUND. Put the per-location installer (zip from the location installer token, or MSI + MST) in ' + $script:PackageDir + ' or pass -PackagePath.')
    if ($PlanPackageSha256 -and $PlanPackageSha256 -notlike '__*') { Say ('  Expected package SHA-256: ' + $PlanPackageSha256) }
}
else {
    $sha = Get-Sha256File $pkg
    Say ('Package: ' + $pkg + ' sha256=' + $sha)
    if ($PlanPackageSha256 -and $PlanPackageSha256 -notlike '__*' -and $sha -ne $PlanPackageSha256.ToLowerInvariant()) {
        Say '  Package SHA-256 does not match the plan. Refusing to use it.'
    }
    else {
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $ex = Expand-Package -Path $pkg -Work $work
        $msiSrc = $ex['msi']; $mstSrc = $ex['mst']
        if ($ex['error']) { Say ('  Package extract error: ' + $ex['error']) }
        if (-not $msiSrc) { Say '  No MSI in the package (legacy EXE packages are not accepted; Automate is MSI-only).' }
        else {
            $props = Read-MsiProps $msiSrc
            $srv = ''
            $lid = ''
            if ($mstSrc) {
                $pkgHasMst = $true
                $tp = Read-MsiProps -Path $mstSrc -IsTransform
                foreach ($k in $tp.Keys) {
                    if ($k -match '(?i)^SERVER(ADDRESS)?$' -and $tp[$k]) { $srv = Get-ServerHost ([string]$tp[$k]) }
                    if ($k -match '(?i)^LOCATION(ID)?$' -and $tp[$k]) { $lid = ([string]$tp[$k]).Trim() }
                }
            }
            if (-not $srv) { foreach ($k in $props.Keys) { if ($k -match '(?i)^SERVER(ADDRESS)?$' -and $props[$k]) { $srv = Get-ServerHost ([string]$props[$k]) } } }
            if (-not $lid) { foreach ($k in $props.Keys) { if ($k -match '(?i)^LOCATION(ID)?$' -and $props[$k]) { $lid = ([string]$props[$k]).Trim() } } }
            $sig = ''
            try { $sig = [string](Get-AuthenticodeSignature -LiteralPath $msiSrc).Status } catch { }
            Say ('  MSI: ' + [IO.Path]::GetFileName($msiSrc) + ' version ' + [string]$props['ProductVersion'] + ' signature ' + $sig + '; MST: ' + $(if ($mstSrc) { 'present' } else { 'MISSING' }))
            Say ('  Package server: ' + $srv + '; package location: ' + $lid)
            $pkgOk = $true
            if (-not $mstSrc -and -not $srv) { Say '  MSI has no embedded server and no MST: it cannot register to the right location.'; $pkgOk = $false }
            if ($PlanExpectedServer -and $PlanExpectedServer -notlike '__*' -and $srv -and $srv -ne $PlanExpectedServer.ToLowerInvariant()) {
                Say ('  Package server ' + $srv + ' is not ' + $PlanExpectedServer + '. Refusing.'); $pkgOk = $false
            }
            if ($lid -and $lid -ne $loc) { Say ('  Package location ' + $lid + ' is not the plan location ' + $loc + '. Refusing.'); $pkgOk = $false }
            if ($sig -eq 'HashMismatch') { Say '  MSI signature hash mismatch (tampered). Refusing.'; $pkgOk = $false }
        }
    }
}

# ---- current state ----
$existing = $null
try { $existing = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue } catch { $existing = $null }
$gpoGuid = ''
if ($existing) { $gpoGuid = '{' + ([string]$existing.Id).ToUpperInvariant() + '}'; Say ('Standard GPO exists: ' + $gpoGuid + ' status ' + [string]$existing.GpoStatus) }
else { Say 'Standard GPO does not exist yet: it would be created.' }
$stageExists = Test-Path -LiteralPath $stageDir
Say ('Staging folder exists: ' + [bool]$stageExists)

$dups = New-Object 'System.Collections.Generic.List[string]'
if ($PlanDuplicateGuids -and $PlanDuplicateGuids -notlike '__*') {
    foreach ($g in ($PlanDuplicateGuids -split '[,; ]+')) { if ($g -match '^\{?[0-9A-Fa-f\-]{36}\}?$') { $gg = $g.ToUpperInvariant(); if (-not $gg.StartsWith('{')) { $gg = '{' + $gg + '}' }; $dups.Add($gg) } }
}
Say ('Duplicates listed in plan: ' + $dups.Count + $(if ($dups.Count -gt 0 -and -not $DisableListedDuplicates) { ' (left alone unless -DisableListedDuplicates)' } else { '' }))

$linkTarget = $domain['dn']
if ($TargetOU) { $linkTarget = $TargetOU }

# ---- planned actions ----
Say 'Planned actions:'
$n = 1
Say ('  ' + $n + '. Back up the standard GPO and listed duplicates with Backup-GPO, copy staged files, write rollback.ps1'); $n++
if ($pkgOk) { Say ('  ' + $n + '. Stage Agent_Install.msi' + $(if ($pkgHasMst) { ' + Agent_Install.mst' } else { '' }) + ' to ' + $stageDir + ' (Domain Computers read)'); $n++ }
else { Say ('  ' + $n + '. Stage installer: BLOCKED (no usable package)'); $n++ }
Say ('  ' + $n + '. ' + $(if ($existing) { 'Update' } else { 'Create' }) + ' GPO ' + $gpoName + ' with an immediate task that runs Install-Automate.cmd (installs only if LTService is missing)'); $n++
if (-not $NoLink) { Say ('  ' + $n + '. Link the GPO to ' + $linkTarget + ' (enabled)'); $n++ }
if ($dups.Count -gt 0 -and $DisableListedDuplicates) { Say ('  ' + $n + '. Disable links of listed duplicate GPOs (not deleted): ' + (($dups.ToArray()) -join ', ')); $n++ }

if (-not $Apply) {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    Finish ('RESULT: dry run; nothing changed; package usable=' + $pkgOk + '; standard GPO exists=' + [bool]$existing)
    return
}

# ---- apply ----
if (-not $pkgOk) {
    Finish 'RESULT: apply refused; no usable per-location package'
    return
}
$bkDir = Join-Path $script:BackupRoot $script:Stamp
New-Item -ItemType Directory -Path $bkDir -Force | Out-Null
$state = New-Object 'System.Collections.Hashtable'
$state['gpo_created'] = $false
$state['gpo_guid'] = ''
$state['gpo_backup_id'] = ''
$state['dup_backups'] = New-Object 'System.Collections.Generic.List[string]'
$state['stage_backup'] = $false
$state['stage_created'] = $false
$state['stage_dir'] = $stageDir

try {
    if ($existing) {
        $b = Backup-GPO -Guid $existing.Id -Path $bkDir -Comment ('DepMap phase 2 before ' + $PlanAction) -ErrorAction Stop
        $state['gpo_backup_id'] = [string]$b.Id
        $state['gpo_guid'] = $gpoGuid
        Say ('Backed up standard GPO: backup id ' + $b.Id)
    }
    foreach ($dg in $dups) {
        if (-not $DisableListedDuplicates) { break }
        try {
            $b = Backup-GPO -Guid $dg.Trim('{}') -Path $bkDir -Comment 'DepMap phase 2 duplicate before unlink' -ErrorAction Stop
            $state['dup_backups'].Add([string]$b.Id)
        }
        catch { $script:Errors.Add('Backup of duplicate ' + $dg + ' failed: ' + $_.Exception.Message) }
    }
    if ($stageExists) {
        $sb = Join-Path $bkDir 'stage-before'
        New-Item -ItemType Directory -Path $sb -Force | Out-Null
        Copy-Item -Path (Join-Path $stageDir '*') -Destination $sb -Recurse -Force -ErrorAction SilentlyContinue
        $state['stage_backup'] = $true
    }
    else { $state['stage_created'] = $true }
    if (-not $existing) { $state['gpo_created'] = $true }

    # staging
    if (-not $stageExists) { New-Item -ItemType Directory -Path $stageDir -Force | Out-Null }
    Copy-Item -LiteralPath $msiSrc -Destination (Join-Path $stageDir 'Agent_Install.msi') -Force -ErrorAction Stop
    if ($mstSrc) { Copy-Item -LiteralPath $mstSrc -Destination (Join-Path $stageDir 'Agent_Install.mst') -Force -ErrorAction Stop }
    [void](Grant-ReadOnly $stageDir)
    $script:Changes.Add('staged installer')
    Say ('Staged installer in ' + $stageDir)

    # GPO
    if (-not $existing) {
        $existing = New-GPO -Name $gpoName -Comment ('River Run standard Automate agent deployment for ' + $PlanClient + ' location ' + $loc + ' (DepMap plan ' + $PlanId + ')') -ErrorAction Stop
        $gpoGuid = '{' + ([string]$existing.Id).ToUpperInvariant() + '}'
        Say ('Created GPO ' + $gpoName + ' ' + $gpoGuid)
    }
    $state['gpo_guid'] = $gpoGuid
    $policyDir = '\\' + $dns + '\SYSVOL\' + $dns + '\Policies\' + $gpoGuid
    $machScripts = Join-Path $policyDir 'Machine\Scripts'
    $prefDir = Join-Path $policyDir 'Machine\Preferences\ScheduledTasks'
    New-Item -ItemType Directory -Path $machScripts -Force | Out-Null
    New-Item -ItemType Directory -Path $prefDir -Force | Out-Null
    $msiUnc = Join-Path $stageDir 'Agent_Install.msi'
    $mstUnc = ''
    if ($mstSrc) { $mstUnc = Join-Path $stageDir 'Agent_Install.mst' }
    [IO.File]::WriteAllText((Join-Path $machScripts 'Install-Automate.cmd'), (Get-InstallCmdText -MsiUnc $msiUnc -MstUnc $mstUnc), [Text.Encoding]::ASCII)
    $cmdUnc = Join-Path $machScripts 'Install-Automate.cmd'
    $uid = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
    [IO.File]::WriteAllText((Join-Path $prefDir 'ScheduledTasks.xml'), (Get-TaskXml -CmdUnc $cmdUnc -Uid $uid), (New-Object Text.UTF8Encoding $true))
    Set-GpoTaskExtension -Guid $gpoGuid -DomainDn $domain['dn'] -PolicyDir $policyDir
    $script:Changes.Add('configured GPO task')
    Say 'Configured immediate task in the standard GPO.'

    if (-not $NoLink) {
        try { New-GPLink -Guid $gpoGuid.Trim('{}') -Target $linkTarget -LinkEnabled Yes -ErrorAction Stop | Out-Null; Say ('Linked to ' + $linkTarget) }
        catch {
            if ($_.Exception.Message -match '(?i)already') {
                try { Set-GPLink -Guid $gpoGuid.Trim('{}') -Target $linkTarget -LinkEnabled Yes -ErrorAction Stop | Out-Null; Say ('Link to ' + $linkTarget + ' enabled') } catch { $script:Errors.Add('Enabling link failed: ' + $_.Exception.Message) }
            }
            else { $script:Errors.Add('Linking failed: ' + $_.Exception.Message) }
        }
        $script:Changes.Add('linked GPO')
    }

    if ($DisableListedDuplicates) {
        foreach ($dg in $dups) {
            try {
                $dupGpo = Get-GPO -Guid $dg.Trim('{}') -ErrorAction Stop
                [xml]$rep = Get-GPOReport -Guid $dupGpo.Id -ReportType Xml -ErrorAction Stop
                # disable every link of the duplicate by walking SOMs that link it
                $searcher = New-Object DirectoryServices.DirectorySearcher
                $searcher.SearchRoot = [ADSI]('LDAP://' + $domain['dn'])
                $searcher.Filter = '(gPLink=*' + $dg + '*)'
                $searcher.PageSize = 500
                foreach ($hit in $searcher.FindAll()) {
                    $som = [string]$hit.Properties['distinguishedname'][0]
                    try { Set-GPLink -Guid $dupGpo.Id -Target $som -LinkEnabled No -ErrorAction Stop | Out-Null; Say ('Disabled link of duplicate ' + $dupGpo.DisplayName + ' on ' + $som) }
                    catch { $script:Errors.Add('Disabling duplicate link on ' + $som + ' failed: ' + $_.Exception.Message) }
                }
            }
            catch { $script:Errors.Add('Duplicate ' + $dg + ': ' + $_.Exception.Message) }
        }
        $script:Changes.Add('disabled duplicate links')
    }
}
catch {
    $script:Errors.Add('Apply failed: ' + $_.Exception.Message + ' line ' + $_.InvocationInfo.ScriptLineNumber)
}
finally {
    $rb = Write-RollbackScript -Dir $bkDir -State $state
    Say ('Backup folder: ' + $bkDir)
    Say ('Rollback (dry run): powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<this script>" -Rollback -BackupDir "' + $bkDir + '"')
    Say ('Rollback script: ' + $rb + ' (run with -Apply through the wrapper, or directly on the DC)')
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

$res = 'applied'
if ($script:Errors.Count -gt 0) { $res = 'applied with errors' }
foreach ($e in $script:Errors) { Say ('ERROR: ' + $e) }
Finish ('RESULT: ' + $res + '; changes=' + (($script:Changes.ToArray()) -join ',') + '; errors=' + $script:Errors.Count + '; backup=' + $bkDir)
