# Lenovo system update

Installs quiet Lenovo driver, BIOS, and firmware updates on **Lenovo PCs only**. Other manufacturers exit `0` and do not download anything.

Lenovo System Update (`tvsu.exe`) left maintenance on 31 Oct 2026. This script uses [Commercial Vantage Lite](https://docs.lenovocdrt.com/guides/lcv/deployment/) and [SU Helper](https://docs.lenovocdrt.com/guides/lcv/suhelper/). The Commercial Vantage store app is not installed.

Apply runs:

```
suhelper.exe -autoupdate -reboottype 0,3 -noreboot
```

Reboot types 0 and 3 install without Lenovo forcing a restart. Types 1, 4, and 5 (including a BIOS package that reboots within five minutes) are skipped unless `-Reboot` is set. `-Reboot` still passes `-noreboot`, then this script restarts after a package installs.

The first run downloads the enterprise package (about 657 MB) to `%ProgramData%\LenovoSystemUpdate` and reuses it. Later runs use the installed SU Helper until `-Force`.

| Switch | Action |
| --- | --- |
| _(none)_ | Install quiet updates. No reboot. Exit `3010` when a package was installed |
| `-CheckOnly` | List applicable updates. Exit `2` when any are found |
| `-Reboot` | Include packages that force a restart, then restart when one was installed |
| `-Force` | Download the package again and run the installer again |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Not Lenovo, nothing applicable, or nothing new installed |
| `1` | Not elevated, download failed, or the update session did not finish |
| `2` | Check-only and applicable updates exist |
| `3010` | At least one package installed. Restart may be required. The script did not reboot |

## ScreenConnect

ScToolLauncher: **Software updates** → **Lenovo system update**. Scan first. Prefer elevated. The first apply can take a long time because of the package download (2-hour Commands timeout). Reload the launcher after pull (`1.0.0`).

See [`ScreenConnect-Commands.ps1`](ScreenConnect-Commands.ps1).
