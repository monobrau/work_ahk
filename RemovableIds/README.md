# Removable Storage Device IDs

Read-only tool that lists USB and SD removable storage device identifiers for device-control whitelisting.

## What it reports

For each currently connected removable storage device:

| Field | Description |
| --- | --- |
| `Model` | Disk model name |
| `DiskInstanceId` | USBSTOR instance path |
| `DiskSerial` | Disk serial number (flagged if generic/placeholder) |
| `ParentReader` | Parent USB reader instance ID |
| `VidPid` | USB Vendor ID and Product ID (formatted as `VID_PID`) |
| `ReaderSerial` | USB reader serial number (flagged if generic/placeholder) |
| `SD_CID_Fields` | SD card CID fields (MID, OID, PNM, PRV, PSN) on native SD hosts, or N/A for USB readers |
| `Drive` | Drive letter(s) |
| `VolumeSerial` | Volume serial number(s) |
| `SizeGB` | Storage size in GB |

**Generic serials:** Placeholder or all-same-character serials (e.g., `0123456789ABCDE`, `000000000`, `1111111`) are flagged as `(not unique - whitelist by VID_PID instead)`. Use VID_PID for whitelisting these devices.

**SD CID:** Native SD card readers expose the Card Identification Register (CID) with manufacturer, OEM, product name, revision, and serial. USB readers cannot expose this; the script notes `N/A - USB reader hides card CID` for those.

**USB storage history:** After listing current devices, the script shows every USBSTOR device ever seen on the PC (present flag, last arrival date), including those currently unplugged.

**Export:** A CSV is saved to `%TEMP%\RemovableIds_<COMPUTERNAME>.csv`.

## ScreenConnect

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1). Or use ScToolLauncher (**Untested** → Removable storage IDs). The launcher downloads the script from GitHub `main`.

## Run directly from GitHub

Tested on Windows PowerShell 5.1 and PowerShell 7.

```powershell
irm https://raw.githubusercontent.com/monobrau/work_ahk/main/RemovableIds/Get-RemovableIds.ps1 | iex
```

No parameters are needed for interactive use. The script displays output and saves a CSV.

## Parameters

- `-Exit`: Call `exit` with a status code (ScreenConnect Commands use)
- `-NoExit`: Keep the PowerShell host open (Backstage use)

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- Read-only. Does not modify any device settings.

## License

For personal and internal use.
