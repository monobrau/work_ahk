# ConnectSecure agent repair + reinstall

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
- Remediate uses a local wipe only: `sc stop` (wait up to 10s) on monitor/agent services, `taskkill` of agent helpers, `sc delete`, then remove `CyberCNSAgent` / `CyberCNSAgentV2` folders with retry. It does **not** call `cybercnsagent.exe --internalAssetArgument uninstallservice` (async `uninstall.bat` race + cloned-image portal deletion risk).
- After the folder is gone, leftover SCM keys are deleted (`sc delete` + service registry). That is the usual **Failed to Read Description** ghost service.
- After install, services are set to `start= auto` and polled up to 15s (start once if Stopped). No blind `sc stop` / `sc start` right after `-i`.
- If a service is still registered after that (often "marked for deletion"), **reboot** then re-run `-Remediate`.

## ScreenConnect

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1). Or use ScToolLauncher
(**Agents** -> ConnectSecure agent repair + reinstall).
