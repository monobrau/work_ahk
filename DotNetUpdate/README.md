# DotNetUpdate

Silently patch **.NET Framework** (including ASP.NET) and installed **.NET 6+** components to the latest security release. Script **v1.4.1** (NemesIIS still calls `-FrameworkOnly`); live-tested with NemesIIS on Windows Server **2016, 2019, 2022, and 2025**.

## .NET Framework 3.5 / 4.x (ASP.NET)

- Installs the .NET Framework updates Windows Update offers. Previews are skipped.
- Then checks the December 2026 security update for **CVE-2026-142748** (ASP.NET runtime compilation, remote code execution) for this exact Windows build and .NET Framework version. Build **28000** is Windows 11 26H1 only. A later build such as 29000 / 27H2 is not given the 26H1 KBs.
- When Windows Update did not install the update, the script looks up the current monthly .NET Framework cumulative update for that build, architecture, and Framework family in the Microsoft Update Catalog (search HTML or structured metadata). A newer month at or after 2026-12 is installed first. If that package fails, it falls back to the December 2026 floor KB and installs it with `wusa /quiet /norestart`. If `wusa` fails with a Windows Update service error such as `0x80080005`, the script extracts the `.cab` with `expand.exe` and installs it with DISM. A superseded LCU (Server 2016 `KB5134786` after `KB5143581`) is not queued.
- A later month's .NET Framework update for the **same 4.x family** also counts as patched. A **Preview** title and a **3.5-only** title do not satisfy a 4.8 or 4.8.1 cumulative update. A 4.8 title does not satisfy a 4.8.1 row.
- Does not reboot. The fix finishes after a restart. When the security update is installed/staged and a reboot is pending, returns exit `3` (`PendingRestart`) even if `System.Web.dll` on disk is still the pre-reboot version (so NemesIIS `-Reboot` can fire). That is not `NEEDS_REVIEW`.
- **`-CheckOnly`:** skips the live Windows Update search when CVE-2026-142748 is already verified patched by KB/UBR (avoids multi-minute WU scans on already-patched hosts).
- **Server 2016 / Release 394802 (.NET 4.6.2):** the Release registry value can stay `394802` while `System.Web.dll` reports `4.7.4152.0` after KB5143581; the 4.7.4152.0 floor stays unpinned for release `< 461808`, and KB/UBR is authoritative.

| Windows | .NET Framework | KB |
| --- | --- | --- |
| Windows 11 26H2 (build 26300) | 3.5, 4.8.1 | 5137299 |
| Windows 11 26H1 (build 28000 only) | 4.8.1 / 3.5 | 5137297 / 5138063 (3.5 comes from Windows Update only) |
| Windows 11 23H2 (build 22631) | 3.5, 4.8.1 | 5137286 (may be absent from the catalog; `System.Web.dll` file versions still apply) |
| Windows 11 24H2, 25H2, Server 2025 | 3.5, 4.8.1 | 5137282 |
| Server 2022 | 3.5, 4.8 / 3.5, 4.8.1 | 5137287 / 5137284 |
| Windows 10 21H2, 22H2 | 3.5, 4.8 / 3.5, 4.8.1 | 5137288 / 5137285 |
| Windows 10 1809, Server 2019 | 3.5, 4.7.2 / 3.5, 4.8 | 5137290 / 5137289 |
| Windows 10 1607, Server 2016 | 4.8 / 3.5 and 4.6.2-4.7.2 | 5137295 / 5134786 (Windows cumulative update; the 2026-12-10 out-of-band update 5143581 also counts) |

A Windows build that is not in the table (for example a future 27H2 build) is not treated as 26H1. The catalog lookup above supplies the current monthly CU when one is published. If no package can be resolved, the tool reports that and exits `2`.

## .NET 6+

- Updates: `Microsoft.NETCore.App`, `Microsoft.WindowsDesktop.App`, `Microsoft.AspNetCore.App`, SDK
- Updates the ASP.NET Core IIS **hosting bundle** when it is installed. The hosting bundle installer restarts IIS (`WAS` / `W3SVC`).
- **`-SkipHosting`** skips Hosting Bundle updates so runtimes and SDKs can be patched during business hours without bouncing IIS. A needed hosting update is listed as `SKIPPED_HOSTING` in the assessment and in the summary. It is not a clean all-clear. The ScreenConnect launchers expose this as **Skip IIS hosting bundle (do not restart IIS)**.
- **Does not** jump majors (no 6 to 8, no 8 to 9)
- **Does not** install majors that are not already present
- Architecture: native `Program Files\dotnet` on Windows ARM64 is `win-arm64`. An emulated install under `Program Files\dotnet\x64` is `win-x64`. `Program Files (x86)\dotnet` is `win-x86`. Download URLs and the Hosting Bundle use the same RID (`win-arm64`, `win-x64`, `win-x86`). Hosting x64 keeps the historical `dotnet-hosting-win.exe` link.
- **EOL majors:** `releases.json` `support-phase` of `eol` (for example .NET 6 or 7 sitting on its final patch) is warned in the per-component assessment and in the final summary. That is not `UP TO DATE - NO UPDATES NEEDED`.
- **Stale side-by-side copies:** every older runtime patch under a newer patch of the same major and architecture, and every older SDK feature band, is reported. The default is report-only.
- **`-RemoveStale`** uninstalls those stale copies only when you pass the switch. It uses the registered QuietUninstallString (or UninstallString), or `dotnet-core-uninstall` when that tool is already installed (`--runtime`, `--aspnet-runtime`, `--sdk`, `--hosting-bundle`, plus `--yes`). Desktop runtime has no `dotnet-core-uninstall` path and is left in place unless a matching uninstaller is registered. The script never deletes a `dotnet` directory. `-CheckOnly` still only reports. This switch is not on the ScreenConnect launcher checkboxes.
- **`-Major`** scopes the run. Values are `Framework` and .NET 6+ majors such as `6`, `8`, `8.0`, or `8,10` (case-insensitive). When omitted, behavior is unchanged: .NET Framework and every installed .NET 6+ major. When set, only the listed targets are patched or assessed. Unselected majors are not reported as `UP_TO_DATE_WITH_EOL` or `STALE_SIDE_BY_SIDE`. `-RemoveStale` then uninstalls stale copies only for the majors in `-Major`. `-FrameworkOnly` still patches .NET Framework only. Combining `-FrameworkOnly` with a .NET 6+ `-Major` value is rejected.
- **`-RemoveMajor`** uninstalls every installed component of the listed .NET 6+ majors: `Microsoft.NETCore.App`, `Microsoft.WindowsDesktop.App`, `Microsoft.AspNetCore.App`, SDK, and the Hosting Bundle. Values such as `6`, `9.0`, or `6,7` are accepted. `Framework` and majors below 6 are rejected so .NET Framework is never targeted. A major listed here is not patched in the same run. `-CheckOnly` only reports and exits `2` when any matching component is present (`0` when none are present). Apply mode uses the same safe uninstall path as `-RemoveStale` and never deletes a `dotnet` directory. `-SkipHosting` leaves that major's Hosting Bundle in place and reports `HOSTING_SKIPPED` so IIS is not restarted.

Uses Microsoft release-metadata installer URLs (fallback `aka.ms/dotnet/{major}.0/dotnet-runtime-...` etc.) with `/install /quiet /norestart`.

`-FrameworkOnly` skips this section and patches .NET Framework only. [NemesIIS repair](../NemesIIS) uses it. EOL and stale-copy handling does not change the Framework-only result. `-Major 8` skips .NET Framework and assesses only .NET 8.

Also wired into [VulnSoftwareUpdate](../VulnSoftwareUpdate/) as catalog id `DotNet`.

## ScreenConnect (`#!ps`)

```
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','DotNetUpdate-bootstrap/1.4.1'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/DotNetUpdate/Update-DotNetRuntimes.ps1?ref=main'); & ([scriptblock]::Create($script)) -CheckOnly -Exit
```

Update (no `-CheckOnly`):

```
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','DotNetUpdate-bootstrap/1.4.1'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/DotNetUpdate/Update-DotNetRuntimes.ps1?ref=main'); & ([scriptblock]::Create($script)) -Exit
```

Exit codes (unchanged for callers that already treat `2` as "not all-clear"):

| Code | Meaning |
| --- | --- |
| `0` | Supported components are current, and no EOL major, stale side-by-side copy, or skipped Hosting Bundle needs attention. Nothing installed is also `0`. |
| `3` | Patched, but a reboot is still needed (`PENDING_REBOOT` / caller `-PendingWindowsReboot`). A pending reboot is not replaced by an attention code. |
| `2` | Updates needed, still behind, `NEEDS_REVIEW`, or supported patches are current but an EOL .NET major is still installed, a stale side-by-side copy remains, or `-SkipHosting` left a Hosting Bundle update unapplied. |
| `1` | Error (metadata lookup failed, or an install failed and the machine is still behind). |

The ScreenConnect summary is kept under 5,000 characters and ends with a `RESULT:` line. Full logs are written under `%ProgramData%\DotNetUpdate\Logs`.

`RESULT:` headlines:

| Headline | When |
| --- | --- |
| `UP_TO_DATE` | Exit `0`. Supported versions are current. |
| `UP_TO_DATE_WITH_EOL` | Exit `2`. Supported versions are current, and at least one installed .NET 6+ major has `support-phase` `eol`. |
| `STALE_SIDE_BY_SIDE` | Exit `2`. Newest patches are current, and older runtime patches or SDK feature bands are still on disk. |
| `HOSTING_SKIPPED` | Exit `2`. `-SkipHosting` left a Hosting Bundle update unapplied. IIS was not restarted. |
| `UPDATE_AVAILABLE` | Exit `2`. A runtime, SDK, or .NET Framework update is still missing, or `NEEDS_REVIEW`. |
| `PENDING_REBOOT` | Exit `3`. |
| `ERROR` | Exit `1`. |

An EOL warning does not hide a real install failure or a pending reboot. The `RESULT:` line also lists `eol=`, `stale=`, `hosting=`, `scope=`, and `removed_majors=` so monitoring can tell the cases apart. `hosting=skipped` means `-SkipHosting` applied. `scope=all` is the default; `scope=8` or `scope=Framework,8` is the `-Major` list. `removed_majors=none` is the default; `removed_majors=6,7` is the `-RemoveMajor` list.

## Local

```powershell
.\Update-DotNetRuntimes.ps1 -CheckOnly
.\Update-DotNetRuntimes.ps1
.\Update-DotNetRuntimes.ps1 -SkipHosting
.\Update-DotNetRuntimes.ps1 -RemoveStale
.\Update-DotNetRuntimes.ps1 -Major Framework -CheckOnly
.\Update-DotNetRuntimes.ps1 -Major 8
.\Update-DotNetRuntimes.ps1 -Major 8,10 -RemoveStale
.\Update-DotNetRuntimes.ps1 -RemoveMajor 6 -CheckOnly
.\Update-DotNetRuntimes.ps1 -RemoveMajor 6,7 -SkipHosting
```

## Note vs old `dotnet-updater`

The older standalone `dotnet-updater` repo could jump majors (e.g. 7/8 → 9). This tool intentionally stays on the installed major and only applies security patches.
