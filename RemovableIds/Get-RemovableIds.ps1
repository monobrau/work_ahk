#Requires -Version 5.1
<#
.SYNOPSIS
    USB/SD removable storage device IDs for device-control whitelisting.

.DESCRIPTION
    Lists current USB and SD removable storage with identifiers needed for
    device-control whitelisting: disk model, USBSTOR instance path, disk serial,
    parent USB reader instance ID, VID_PID, reader serial, and SD CID fields.
    A native SD host (PNP path SD\...) is asked for the raw 16-byte CID with
    SD command 10, which adds the manufacturing date. USB readers cannot
    expose the card CID. Also includes drive letter, volume serial, and size.
    Generic or placeholder serials (e.g., 0123456789ABCDE or all same
    character) are flagged as 'not unique - whitelist by VID_PID instead'.

    Exports a CSV to %TEMP% and displays a history of every USBSTOR device
    ever seen (present flag, last arrival).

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
$script:ScToolName = 'RemovableIds'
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



Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

function Complete-RemovableIdsRun {
    param([int]$Code)
    Write-ScResult -Code $Code
    
    Write-ScResult -Code $Code
if ($Exit) { Write-ScResult -Code $Code; exit $Code }
    if ($NoExit) { return }
    if ($PSCommandPath) { Write-ScResult -Code $Code; exit $Code }
}

function Test-GenericSerial {
    param([string]$Serial)
    if (-not $Serial -or $Serial.Length -lt 3) { return $false }
    # Check for common placeholder patterns
    if ($Serial -match '^0+$') { return $true }
    if ($Serial -match '^(0123456789ABCDEF?|123456789|ABCDEFGH)') { return $true }
    # Check if all characters are the same
    if ($Serial -match '^(.)\1+$' -and $Serial.Length -gt 2) { return $true }
    return $false
}

function Get-SffdiskCommandLayout {
    # SFFDISK_DEVICE_COMMAND_DATA is 24 bytes on x64 and 20 on x86
    # (ULONG_PTR Information). SDCMD_DESCRIPTOR is 20 bytes on both:
    # UCHAR Cmd, 3 padding bytes, then four 4-byte enums.
    $header = if ([IntPtr]::Size -eq 8) { 24 } else { 20 }
    [pscustomobject]@{
        HeaderSize            = $header
        ProtocolArgumentSize  = 20
        DeviceDataBufferSize  = 16
        TotalSize             = $header + 20 + 16
    }
}

function New-SdSendCidBuffer {
    $layout = Get-SffdiskCommandLayout
    $buf = New-Object byte[] $layout.TotalSize
    [BitConverter]::GetBytes([uint16]$layout.HeaderSize).CopyTo($buf, 0)
    # SFFDISK_DC_DEVICE_COMMAND = 3. The command code itself is 10, not an enum name.
    [BitConverter]::GetBytes([uint32]3).CopyTo($buf, 4)
    [BitConverter]::GetBytes([uint16]$layout.ProtocolArgumentSize).CopyTo($buf, 8)
    [BitConverter]::GetBytes([uint32]$layout.DeviceDataBufferSize).CopyTo($buf, 12)
    $desc = $layout.HeaderSize
    $buf[$desc] = 10
    # SDTD_READ = 1, SDTT_CMD_ONLY = 1, SDRT_2 = 4. CmdClass stays SDCC_STANDARD (0).
    [BitConverter]::GetBytes([uint32]1).CopyTo($buf, $desc + 8)
    [BitConverter]::GetBytes([uint32]1).CopyTo($buf, $desc + 12)
    [BitConverter]::GetBytes([uint32]4).CopyTo($buf, $desc + 16)
    ,$buf
}

function ConvertTo-SdCidFields {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -lt 16) { return $null }
    $aligned = Format-SdCidAtOffset -Bytes $Bytes -Offset 0 -RequireEndBit
    if ($aligned) { return $aligned }
    # Some hosts return 00 plus the first 15 CID bytes and drop the CRC byte.
    if ($Bytes[0] -eq 0) {
        return Format-SdCidAtOffset -Bytes $Bytes -Offset 1
    }
    return $null
}

function Format-SdCidAtOffset {
    param([byte[]]$Bytes, [int]$Offset, [switch]$RequireEndBit)
    if ($Offset -lt 0 -or ($Offset + 14) -ge $Bytes.Length) { return $null }
    if ($RequireEndBit) {
        if (($Offset + 15) -ge $Bytes.Length) { return $null }
        if (([int]$Bytes[$Offset + 15] -band 1) -ne 1) { return $null }
    }
    $any = $false
    for ($i = 0; $i -lt 15; $i++) {
        if ([int]$Bytes[$Offset + $i] -ne 0) { $any = $true; break }
    }
    if (-not $any) { return $null }
    for ($i = 0; $i -lt 5; $i++) {
        $c = [int]$Bytes[$Offset + 3 + $i]
        if ($c -lt 0x20 -or $c -gt 0x7E) { return $null }
    }
    $month = [int]$Bytes[$Offset + 14] -band 0x0F
    $year = (([int]$Bytes[$Offset + 13] -band 0x0F) -shl 4) -bor (([int]$Bytes[$Offset + 14] -band 0xF0) -shr 4)
    if ($month -lt 1 -or $month -gt 12) { return $null }
    if ($year -gt 127) { return $null }
    $pnm = [System.Text.Encoding]::ASCII.GetString($Bytes, $Offset + 3, 5).Trim()
    if (-not $pnm) { return $null }
    $mid = '{0:X2}' -f [int]$Bytes[$Offset]
    $oid = '{0:X2}{1:X2}' -f [int]$Bytes[$Offset + 1], [int]$Bytes[$Offset + 2]
    $prv = '{0:X2}' -f [int]$Bytes[$Offset + 8]
    $psn = '{0:X2}{1:X2}{2:X2}{3:X2}' -f [int]$Bytes[$Offset + 9], [int]$Bytes[$Offset + 10], [int]$Bytes[$Offset + 11], [int]$Bytes[$Offset + 12]
    $mdt = '{0:D4}-{1:D2}' -f (2000 + $year), $month
    $raw = ($Bytes[0..15] | ForEach-Object { '{0:X2}' -f [int]$_ }) -join ''
    "MID=$mid OID=$oid PNM=$pnm PRV=$prv PSN=$psn MDT=$mdt RAW=$raw"
}

function Initialize-SdCidNative {
    if ($null -ne $script:SdCidNativeReady) { return $script:SdCidNativeReady }
    if ('SdCidNative' -as [type]) {
        $script:SdCidNativeReady = $true
        return $true
    }
    try {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class SdCidNative {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, EntryPoint="CreateFileW")]
  public static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inSize, [In, Out] byte[] outBuf, int outSize, out int returned, IntPtr overlapped);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool CloseHandle(IntPtr h);
}
'@
        $script:SdCidNativeReady = $true
    }
    catch {
        $script:SdCidNativeReady = $false
    }
    return $script:SdCidNativeReady
}

function Close-SdCidHandle {
    param([IntPtr]$Handle)
    $invalid = New-Object IntPtr -1
    if ($Handle -eq [IntPtr]::Zero -or $Handle -eq $invalid) { return }
    [void][SdCidNative]::CloseHandle($Handle)
}

function Read-SdCidRegister {
    param([string]$DriveLetter)
    if (-not $DriveLetter) { return $null }
    if (-not (Initialize-SdCidNative)) { return $null }
    $letter = $DriveLetter.Trim()
    if ($letter -notmatch '^[A-Za-z]:$') { return $null }
    $path = '\\.\' + $letter
    $access = [uint32]3221225472  # GENERIC_READ | GENERIC_WRITE
    $share = [uint32]7            # read, write, delete
    $handle = [SdCidNative]::CreateFile($path, $access, $share, [IntPtr]::Zero, [uint32]3, [uint32]0x80, [IntPtr]::Zero)
    $invalid = New-Object IntPtr -1
    if ($handle -eq $invalid -or $handle -eq [IntPtr]::Zero) { return $null }
    try {
        $query = New-Object byte[] 20
        [BitConverter]::GetBytes([uint16]20).CopyTo($query, 0)
        $returned = 0
        $queried = [SdCidNative]::DeviceIoControl($handle, [uint32]0x71E80, $query, $query.Length, $query, $query.Length, [ref]$returned, [IntPtr]::Zero)
        if ($queried) {
            $sd = [byte[]](0xA8, 0x36, 0x75, 0xAD, 0x55, 0xD0, 0x40, 0x4C, 0xAA, 0x4D, 0x96, 0x31, 0x2D, 0xDB, 0x6B, 0x38)
            $match = $true
            for ($i = 0; $i -lt 16; $i++) {
                if ([int]$query[4 + $i] -ne [int]$sd[$i]) { $match = $false; break }
            }
            if (-not $match) { return $null }
        }
        $cmd = New-SdSendCidBuffer
        $out = New-Object byte[] $cmd.Length
        [Array]::Copy($cmd, $out, $cmd.Length)
        $returned = 0
        $sent = [SdCidNative]::DeviceIoControl($handle, [uint32]0x79E84, $cmd, $cmd.Length, $out, $out.Length, [ref]$returned, [IntPtr]::Zero)
        if (-not $sent) { return $null }
        $layout = Get-SffdiskCommandLayout
        $cid = New-Object byte[] 16
        [Array]::Copy($out, $layout.HeaderSize + $layout.ProtocolArgumentSize, $cid, 0, 16)
        return ConvertTo-SdCidFields -Bytes $cid
    }
    catch {
        return $null
    }
    finally {
        Close-SdCidHandle -Handle $handle
    }
}

if ($MyInvocation.InvocationName -ne '.') {

Write-ScHost "`n=== Removable Storage Device IDs ===" -ForegroundColor Cyan

$disks = Get-CimInstance Win32_DiskDrive | Where-Object {
    $_.InterfaceType -eq 'USB' -or
    $_.PNPDeviceID -like 'SD*' -or
    $_.MediaType -like '*Removable*'
}

if (-not $disks) {
    Write-ScHost "`nNo removable storage devices found." -ForegroundColor Yellow
    Complete-RemovableIdsRun 0
    return
}

$out = foreach ($d in $disks) {
    $parent = (Get-PnpDeviceProperty -InstanceId $d.PNPDeviceID -KeyName DEVPKEY_Device_Parent -ErrorAction SilentlyContinue).Data
    $vols = Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition |
        ForEach-Object { Get-CimAssociatedInstance -InputObject $_ -ResultClassName Win32_LogicalDisk }

    $cid = $null
    if ($d.PNPDeviceID -match '^SD\\VID_([0-9A-F]+)&OID_([0-9A-F]+)&PID_([^&]+)&REV_([^\\]+)\\(.+)$') {
        $cid = "MID=$($matches[1]) OID=$($matches[2]) PNM=$($matches[3]) PRV=$($matches[4]) PSN=$($matches[5])"
    }
    if ($d.PNPDeviceID -like 'SD*') {
        foreach ($vol in @($vols)) {
            $fromCard = Read-SdCidRegister -DriveLetter ([string]$vol.DeviceID)
            if ($fromCard) { $cid = $fromCard; break }
        }
    }

    $diskSerial = ($d.SerialNumber -as [string]).Trim()
    $readerSerial = if ($parent -match '^USB\\[^\\]+\\(.+)$') { $matches[1] } else { $null }

    # Flag generic serials
    if ($diskSerial -and (Test-GenericSerial $diskSerial)) {
        $diskSerial = "$diskSerial (not unique - whitelist by VID_PID instead)"
    }
    if ($readerSerial -and (Test-GenericSerial $readerSerial)) {
        $readerSerial = "$readerSerial (not unique - whitelist by VID_PID instead)"
    }

    [pscustomobject]@{
        Model          = $d.Model
        DiskInstanceId = $d.PNPDeviceID
        DiskSerial     = $diskSerial
        ParentReader   = $parent
        VidPid         = if ($parent -match 'VID_([0-9A-F]{4})&PID_([0-9A-F]{4})') { "$($matches[1])_$($matches[2])" } else { $null }
        ReaderSerial   = $readerSerial
        SD_CID_Fields  = if ($cid) { $cid } elseif ($d.InterfaceType -eq 'USB') { 'N/A - USB reader hides card CID' } else { $null }
        Drive          = ($vols.DeviceID -join ',')
        VolumeSerial   = ($vols.VolumeSerialNumber -join ',')
        SizeGB         = [math]::Round($d.Size/1GB,1)
    }
}

$shown = 0
foreach ($row in @($out)) {
    Write-ScToolLog ("device model={0} serial={1} vidpid={2} drive={3} sizeGB={4} id={5}" -f $row.Model, $row.DiskSerial, $row.VidPid, $row.Drive, $row.SizeGB, $row.DiskInstanceId)
    if ($shown -lt 12) {
        Write-ScHost ("{0} serial={1} vidpid={2}" -f $row.Model, $row.DiskSerial, $row.VidPid)
        $shown++
    }
}
if (@($out).Count -gt $shown) {
    Write-ScHost ("... {0} more device(s) in the log" -f (@($out).Count - $shown))
}
$csv = "$env:TEMP\RemovableIds_$env:COMPUTERNAME.csv"
$out | Export-Csv $csv -NoTypeInformation
Write-ScHost ("Saved: {0}" -f $csv)

# History: every USB storage device ever seen (works even if unplugged)
Write-ScHost 'USB storage history:'
$hist = @(Get-PnpDevice | Where-Object InstanceId -like 'USBSTOR*' | ForEach-Object {
    $p = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Parent -ErrorAction SilentlyContinue).Data
    $last = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_LastArrivalDate -ErrorAction SilentlyContinue).Data
    [pscustomobject]@{
        Name           = $_.FriendlyName
        Present        = ($_.Status -eq 'OK')
        LastArrival    = $last
        InstancePathId = $_.InstanceId
        ParentUsb      = $p
    }
})
$shown = 0
foreach ($row in $hist) {
    Write-ScToolLog ("history present={0} name={1} id={2} parent={3} last={4}" -f $row.Present, $row.Name, $row.InstancePathId, $row.ParentUsb, $row.LastArrival)
    if ($shown -lt 12) {
        Write-ScHost ("history {0} present={1}" -f $row.Name, $row.Present)
        $shown++
    }
}
if ($hist.Count -gt $shown) {
    Write-ScHost ("... {0} more history row(s) in the log" -f ($hist.Count - $shown))
}

Complete-RemovableIdsRun 0

}
