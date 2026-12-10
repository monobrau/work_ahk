# CVE Verification - Official Microsoft Sources

## Summary

Based on official Microsoft advisories, Chris's summary is **CORRECT**: Both CVEs require separate updates, and affected systems need restarts.

## CVE-2026-142748 (NemesIIS - December 8, 2026)

**Type:** .NET Framework Remote Code Execution Vulnerability  
**Severity:** Critical (CVSS 9.8/9.1)  
**Exploited:** Yes (actively exploited in the wild, added to CISA KEV on Dec 9, 2026)  
**Release Date:** December 8, 2026  
**Affected:** ASP.NET on .NET Framework (NOT .NET Core or .NET 5+)

### Official Sources

1. **MSRC Advisory:** https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2026-142748
2. **Microsoft Learn:** https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
3. **Azure Blog:** https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359

### Fix: .NET Framework Cumulative Updates (December 8, 2026)

| Windows Version | .NET Framework Version | KB Number | Notes |
|-----------------|------------------------|-----------|-------|
| Windows 11 26H2 | 3.5 and 4.8.1 | KB5137299 | Cumulative | ✅ Verified on DELLIO2 (Win11 Pro, build 26300) via Windows Update on 2026-12-10 |
| Windows 11 26H1 | 4.8.1 | KB5137297 | Cumulative |
| Windows 11 26H1 | 3.5 | KB5138063 | Full product installer |
| Windows 11 24H2/25H2 | 3.5 and 4.8.1 | KB5137282 | Cumulative |
| Windows Server 2025 | 3.5 and 4.8.1 | KB5137282 | Cumulative |
| Windows Server 2022 | 3.5 and 4.8 | KB5137287 | Cumulative |
| Windows Server 2022 | 3.5 and 4.8.1 | KB5137284 | Cumulative |
| Windows 10 21H2/22H2 | 3.5 and 4.8 | KB5137288 | Cumulative |
| Windows 10 21H2/22H2 | 3.5 and 4.8.1 | KB5137285 | Cumulative |
| Windows Server 2019 / Win10 1809 | 3.5 and 4.7.2 | KB5137290 | Cumulative |
| Windows Server 2019 / Win10 1809 | 3.5 and 4.8 | KB5137289 | Cumulative |
| Windows Server 2016 / Win10 1607 | 3.5, 4.6.2, 4.7.x, 4.7.2 | KB5134786 | Windows CU (not standalone) |
| Windows Server 2016 / Win10 1607 | 4.8 | KB5137295 | Cumulative |

**Restart Required:** YES (after .NET Framework update)

### Exploitation Details

- **Attack:** Unauthenticated attacker sends specially crafted HTTP request to ASP.NET application
- **Impact:** Code injection in ASP.NET dynamic compilation pipeline → Remote Code Execution
- **Default config vulnerable:** YES (default IIS + ASP.NET is affected)
- **Privileges:** Code runs as IIS application pool identity
- **Additional risk:** Attackers stealing ASP.NET machine keys to forge authentication even after patching

## CVE-2026-105519 (IIS - December 10, 2026)

**Type:** IIS Application Access Restriction Bypass  
**Severity:** Critical  
**Exploited:** Yes (actively exploited)  
**Release Date:** December 10, 2026 (Out-of-band)  
**Affected:** IIS on supported Windows versions

### Official Sources

1. **MSRC Blog:** https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519
2. **KB5143580 (Server 2025):** https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5143580-windows-server-2025-security-update
3. **KB5143584 (Server 2022):** https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5143584-windows-server-2022-security-update
4. **KB5143579 (Win11 24H2/25H2/26H2):** https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5143579-windows-11-24h2-25h2-26h2-security-update
5. **KB5143583 (Win10 21H2/22H2):** https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5143583-windows-10-21h2-22h2-security-update

### Fix: Windows Out-of-Band Cumulative Updates (December 10, 2026)

| Windows Version | KB Number | Build Number |
|-----------------|-----------|--------------|
| Windows Server 2025 | KB5143580 | 26100.34034 |
| Windows Server 2022 | KB5143584 | 20348.6019 |
| Windows 11 24H2/25H2/26H2 | KB5143579 | Multiple |
| Windows 10 21H2/22H2 | KB5143583 | 19045.7943 / 19044.7943 |

**Restart Required:** YES (after Windows cumulative update)

## KEY FINDING: Updates Are Separate

**From KB5143580 (Server 2025):**
> "Note: This update is separate from the cumulative update for .NET Framework released on December 8, 2026, which addresses CVE-2026-142748. **Install the latest applicable Windows and .NET Framework security updates for your configuration to ensure both vulnerabilities are addressed.**"

**From KB5143579 (Windows 11):**
> "Note: This update is separate from the cumulative update for .NET Framework released on December 8, 2026, which addresses CVE-2026-142748. **Install the latest applicable Windows and .NET Framework security updates for your configuration to ensure both vulnerabilities are addressed.**"

**From KB5143583 (Windows 10):**
> "Note: This update is separate from the cumulative update for .NET Framework released on December 8, 2026, which addresses CVE-2026-142748. **Install the latest applicable Windows and .NET Framework security updates for your configuration to ensure both vulnerabilities are addressed.**"

## Conclusion

1. ✅ **CVE-2026-105519** (Dec 10 IIS OOB) is an **IIS vulnerability** fixed by Windows cumulative updates
2. ✅ **CVE-2026-142748** (Dec 8 NemesIIS) is a **.NET Framework vulnerability** fixed by .NET Framework cumulative updates
3. ✅ **Both updates are required** - the Dec 10 Windows OOB does NOT supersede the Dec 8 .NET Framework fix
4. ✅ **Restarts are required** after installing either update
5. ✅ The script's approach of calling `Update-DotNetRuntimes.ps1` to install .NET Framework updates is **CORRECT**
6. ✅ The script must ALSO install the Windows cumulative update (CVE-2026-105519) separately

## Script Corrections Needed

The current script labels are **INCORRECT**:
- Currently calls CVE-2026-105519 "out-of-band cumulative update"
- Currently treats CVE-2026-142748 as ".NET Framework update" (this is correct)

**Should be:**
- CVE-2026-105519: Windows IIS cumulative update (Dec 10, 2026)
- CVE-2026-142748: .NET Framework cumulative update for ASP.NET (Dec 8, 2026)

Both are needed. The Windows cumulative update includes the December 8 baseline updates PLUS the IIS fix, but it does NOT include the .NET Framework fix.

## Windows Server 2012/2012 R2 Note

**From Sophos advisory:**
> "Windows Server 2012 and 2012 R2 are affected, but Extended Security Updates for them ended in October 2026, and Microsoft has not released an update for them. Upgrade these servers, or remove them from untrusted networks."

Script should detect and warn about Server 2012/2012 R2 (builds 9200 and 9600).

## Real-World Verification

**Test by Chris on 2026-12-10:**
- **System:** DELLIO2, Windows 11 Pro (build 26300)
- **Result:** Windows Update offered and installed KB5137299 (.NET Framework 3.5 and 4.8.1)
- **Behavior:** Script correctly identified workstation role, installed updates, reported CVE-2026-105519 status, and did NOT reboot (correct: workstations must never be rebooted)
- **Exit code:** 3 (indicating restart needed but not performed)
- **Verification:** ✅ KB5137299 is confirmed as the Dec 2026 .NET Framework security update for CVE-2026-142748 on Windows 11 26H2 (build 26300)
