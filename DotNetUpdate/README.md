# DotNetUpdate

Silently patch **.NET Framework** (including ASP.NET) and installed **.NET 6+** components to the latest security release. Suite **v1.3.6** (used by [NemesIIS repair](../NemesIIS)); live-tested with NemesIIS on Windows Server **2016, 2019, 2022, and 2025**.

## .NET Framework 3.5 / 4.x (ASP.NET)

- Installs the .NET Framework updates Windows Update offers. Previews are skipped.
- Then checks the December 2026 security update for **CVE-2026-142748** (ASP.NET runtime compilation, remote code execution) for this Windows build and .NET Framework version. When Windows Update did not install it, the `.msu` is downloaded from the Microsoft Update Catalog and installed with `wusa /quiet /norestart`.
- A later month's .NET Framework update also counts as patched.
- Does not reboot. The fix finishes after a restart. When the security update is installed/staged and a reboot is pending, returns exit `3` (`PendingRestart`) even if `System.Web.dll` on disk is still the pre-reboot version (so NemesIIS `-Reboot` can fire). That is not `NEEDS_REVIEW`.
- **`-CheckOnly`:** skips the live Windows Update search when CVE-2026-142748 is already verified patched by KB/UBR (avoids multi-minute WU scans on already-patched hosts).
- **Server 2016 / Release 394802 (.NET 4.6.2):** the Release registry value can stay `394802` while `System.Web.dll` reports `4.7.4152.0` after KB5143581; the 4.7.4152.0 floor stays unpinned for release `< 461808`, and KB/UBR is authoritative.

| Windows | .NET Framework | KB |
| --- | --- | --- |
| Windows 11 26H2 | 3.5, 4.8.1 | 5137299 |
| Windows 11 26H1 | 4.8.1 / 3.5 | 5137297 / 5138063 (3.5 comes from Windows Update only) |
| Windows 11 24H2, 25H2, Server 2025 | 3.5, 4.8.1 | 5137282 |
| Server 2022 | 3.5, 4.8 / 3.5, 4.8.1 | 5137287 / 5137284 |
| Windows 10 21H2, 22H2 | 3.5, 4.8 / 3.5, 4.8.1 | 5137288 / 5137285 |
| Windows 10 1809, Server 2019 | 3.5, 4.7.2 / 3.5, 4.8 | 5137290 / 5137289 |
| Windows 10 1607, Server 2016 | 4.8 / 3.5 and 4.6.2-4.7.2 | 5137295 / 5134786 (Windows cumulative update; the 2026-12-10 out-of-band update 5143581 also counts) |

Other Windows versions (for example Windows 11 23H2) have no fix for this CVE. The tool reports them and exits `2`.

## .NET 6+

- Updates: `Microsoft.NETCore.App`, `Microsoft.WindowsDesktop.App`, `Microsoft.AspNetCore.App`, SDK
- Updates the ASP.NET Core IIS **hosting bundle** when it is installed. The hosting bundle installer restarts IIS.
- **Does not** jump majors (no 6→8, no 8→9)
- **Does not** install majors that are not already present

Uses Microsoft release-metadata installer URLs (fallback `aka.ms/dotnet/{major}.0/dotnet-runtime-...` etc.) with `/install /quiet /norestart`.

`-FrameworkOnly` skips this section and patches .NET Framework only. [NemesIIS repair](../NemesIIS) uses it.

Also wired into [VulnSoftwareUpdate](../VulnSoftwareUpdate/) as catalog id `DotNet`.

## ScreenConnect (`#!ps`)

```
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','DotNetUpdate-bootstrap/1.1.1'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/DotNetUpdate/Update-DotNetRuntimes.ps1?ref=main'); & ([scriptblock]::Create($script)) -CheckOnly -Exit
```

Update (no `-CheckOnly`):

```
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','DotNetUpdate-bootstrap/1.1.1'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/DotNetUpdate/Update-DotNetRuntimes.ps1?ref=main'); & ([scriptblock]::Create($script)) -Exit
```

Exit: `0` up to date / nothing installed, `3` patched but reboot still needed (`PENDING_REBOOT` / caller `-PendingWindowsReboot`), `2` updates needed, still behind, or `NEEDS_REVIEW`, `1` error.

## Local

```powershell
.\Update-DotNetRuntimes.ps1 -CheckOnly
.\Update-DotNetRuntimes.ps1
```

## Note vs old `dotnet-updater`

The older standalone `dotnet-updater` repo could jump majors (e.g. 7/8 → 9). This tool intentionally stays on the installed major and only applies security patches.
