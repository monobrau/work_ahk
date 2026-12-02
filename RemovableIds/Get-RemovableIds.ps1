#Requires -Version 5.1
<#
.SYNOPSIS
    USB/SD removable storage device IDs for device-control whitelisting.

.DESCRIPTION
    Lists current USB and SD removable storage with identifiers needed for
    device-control whitelisting: disk model, USBSTOR instance path, disk serial,
    parent USB reader instance ID, VID_PID, reader serial, and SD CID fields
    (parsed from SD\VID_..\OID_..\PID_..\REV_.. instance paths on native SD hosts;
    USB readers cannot expose CID). Also includes drive letter, volume serial,
    and size. Generic or placeholder serials (e.g., 0123456789ABCDE or all same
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
