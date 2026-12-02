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

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

function Complete-RemovableIdsRun {
    param([int]$Code)
    if ($Exit) { exit $Code }
    if ($NoExit) { return }
    if ($PSCommandPath) { exit $Code }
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

Write-Host "`n=== Removable Storage Device IDs ===" -ForegroundColor Cyan

$disks = Get-CimInstance Win32_DiskDrive | Where-Object {
    $_.InterfaceType -eq 'USB' -or
    $_.PNPDeviceID -like 'SD*' -or
    $_.MediaType -like '*Removable*'
}

if (-not $disks) {
    Write-Host "`nNo removable storage devices found." -ForegroundColor Yellow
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

$out | Format-List
$csv = "$env:TEMP\RemovableIds_$env:COMPUTERNAME.csv"
$out | Export-Csv $csv -NoTypeInformation
Write-Host "`nSaved: $csv" -ForegroundColor Green

# History: every USB storage device ever seen (works even if unplugged)
Write-Host "`n--- USB storage history ---" -ForegroundColor Cyan
Get-PnpDevice | Where-Object InstanceId -like 'USBSTOR*' | ForEach-Object {
    $p = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Parent -ErrorAction SilentlyContinue).Data
    $last = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_LastArrivalDate -ErrorAction SilentlyContinue).Data
    [pscustomobject]@{
        Name           = $_.FriendlyName
        Present        = ($_.Status -eq 'OK')
        LastArrival    = $last
        InstancePathId = $_.InstanceId
        ParentUsb      = $p
    }
} | Format-List

Complete-RemovableIdsRun 0

}
