# ConnectSecure agent repair + reinstall

Requires **Windows PowerShell 3.0+** (Windows 7 / Server 2008 R2 / 2012 with
WMF 3.0, Server 2012 R2, and PowerShell 5.0 / 5.1 hosts).

Scan reports service/folder state.

**`-Remediate`** wipes then reinstalls: synchronous local stop/kill/`sc delete`,
MMC close, `reg delete /f` of service keys, folder remove with retry (no portal
`uninstallservice`), then a fresh download + install.

**`-SkipIfRunning`** (fleet / scan-prep): if `CyberCNSAgent` is already **Running**,
report and exit 0 with no wipe. Pair with `-Remediate` when you run this on every
machine before a scan so healthy agents are left alone. Without `-SkipIfRunning`,
`-Remediate` always wipes even if the agent is Running.

## Safety

- **Never commit** real `-CompanyId`, `-EnvironmentId`, or `-InstallToken` values.
  In ScToolLauncher, paste the same official portal install script used for a
  fresh install. Company (`-c`), environment (`-e`), and token (`-j`) are read
  from it and are not saved.
- Prefer elevated ScreenConnect **Backstage** / SYSTEM.
- Remediate uses a local wipe only. For each CyberCNS / ConnectSecure service
  (including legacy **CyberCNSAgentV2** / **CyberCNSAgentV2Monitor**, leftover
  **CyberCNS_DissolvableAgent**, and any `CyberCNS*` match):
  1. Disable auto-start and clear SCM failure recovery (`sc config start= disabled`,
     `sc failure reset= 0 actions= ""`) so SCM cannot respawn `cybercnsagentv2.exe`.
  2. Stop the service, then force-kill matching processes (`cybercnsagentv2`,
     `cybercnsagent`, monitors, helpers) with bounded retries.
  3. `sc delete` the service.
  Then MSI uninstall of legacy CyberCNS v2 ARP entries (`msiexec /x {GUID} /qn /norestart`
  with a 60s timeout), remove install folders with retry
  (`CyberCNSAgent` / `CyberCNSAgentV2` under Program Files, Program Files (x86),
  and ProgramData), and drop orphaned v2 ARP keys that still point at deleted
  paths. It does **not** call `cybercnsagent.exe --internalAssetArgument uninstallservice`
  (async `uninstall.bat` race + cloned-image portal deletion risk).
- After the folder is gone, leftover SCM keys are deleted (`sc delete` + service registry). That is the usual **Failed to Read Description** ghost service.
- Pre-install verification refuses to download/install if any `cybercns*` process is still running.
- After install, services are set to `start= auto` and polled up to 15s (start once if Stopped). No blind `sc stop` / `sc start` right after `-i`.
- Stdout ends with a `RESULT:` line. Full log under `%ProgramData%\ConnectSecureAgentRepair\Logs\`.
- If a service is still registered after that (often "marked for deletion"), **reboot** then re-run `-Remediate`.

## ScreenConnect

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1). Or use ScToolLauncher
(**Agents** -> ConnectSecure agent repair + reinstall).
