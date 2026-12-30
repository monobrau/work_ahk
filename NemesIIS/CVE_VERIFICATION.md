# CVE Verification - Official Microsoft Sources

## Summary

Based on official Microsoft advisories fetched during this verification, **both CVEs require SEPARATE updates** and affected systems need restarts after each update.

## Sources Fetched and Verified

1. CVE-2026-105519 MSRC Blog: https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519
2. KB5143580 (Server 2025): https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5143580-windows-server-2025-security-update
3. KB5143579 (Windows 11): https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5143579-windows-11-24h2-25h2-26h2-security-update
4. CVE-2026-142748 MSRC: https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2026-142748
5. .NET Framework Dec 2026: https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update

## CVE-2026-105519 (IIS - December 10, 2026)

Type: IIS Application Access Restriction Bypass
Severity: Critical
Exploited: Yes (actively exploited in the wild)

### Official Quote from KB5143580:

"Note: This update is separate from the cumulative update for .NET Framework released on December 8, 2026, which addresses CVE-2026-142748. Install the latest applicable Windows and .NET Framework security updates for your configuration to ensure both vulnerabilities are addressed."

Restart Required: YES

## CVE-2026-142748 (.NET Framework - December 8, 2026)

Type: .NET Framework Remote Code Execution (NemesIIS)
Severity: Critical (CVSS 9.8/9.1)
Exploited: Yes

### Official Quote from MSRC:

"Customers should install the .NET Framework security updates listed in this CVE on all affected Windows and Windows Server systems, then restart those systems."

KB5137299 verified on DELLIO2 (Win11 Pro, build 26300) via Windows Update on 2026-12-10

Restart Required: YES

## KEY FINDING: Updates Are SEPARATE

All Windows KB articles explicitly state the .NET Framework update is SEPARATE.

## CVE-2026-145705 (iis2bleed)

Type: HTTP.sys / IIS HTTP/2 memory disclosure (machineKey leak target when static keys are in web.config)
Notes used by `Check-NemesIIS.ps1` (suite v1.3.14):

- Covered by the December 8/10 2026 cumulative / OOB updates (same wave as the other Dec 2026 IIS fixes).
- Windows Server 2016 (build 14393) is **not affected**.
- Audit `EnableHttp2Tls`, `EnableHttp2Cleartext`, and `EnableHttp3` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`.
- Log signal (not proof alone): `WEB~1.CON` HTTP 404 followed by HTTP 206 with Win32 status 998.
- Bare HTTP 200 or 404 alone is never treated as proof of compromise or of safety.

## Servicing stack prerequisites (suite v1.3.14)

| OS | Symptom without SSU | Prerequisite |
| --- | --- | --- |
| Server 2016 (14393) | Dec 2026 LCU / KB5143581 may fail | KB5134638; July 2025 CU KB5062560 (UBR 8246+) for some standalone/WSUS paths |
| Server 2019 (17763) | KB5143582 via Catalog `wusa` returns `0x80240017` on old stacks (e.g. CBS `10.0.17763.733` on build `17763.737`) | KB5005112 / CBS servicing stack >= `10.0.17763.2108` |

## Conclusion

1. Both updates are REQUIRED
2. Restarts required after each
3. The script correctly installs BOTH (with OS-scoped SSU preflights on Server 2016 and 2019)
4. Check script v1.3.14 also reports iis2bleed (CVE-2026-145705) posture separately from CVE-2026-142748. The "Event logs not cleared" check matches only `Microsoft-Windows-Eventlog` Security 1102 and System 104.
5. Live-tested on Windows Server 2016, 2019, 2022, and 2025 (see [Live Verification Matrix](README.md#live-verification-matrix-v136) in `NemesIIS/README.md`)
