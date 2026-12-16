# AutomateGpoAudit

Read-only audit (phase 1) and gated deploy/repair (phase 2) of Group Policy objects that
deploy the ConnectWise Automate agent. Results go to **DepMap** ("Agent deployment GPOs",
https://depmap.lab.river-run.com/gpo).

River Run's Automate is past 2025.5: probe push-deploy is gone and agent deployment is
MSI-only. The primary domain path is a GPO that installs the per-location
**Agent_Install.msi + Agent_Install.mst**. A GPO that still uses the old **.EXE** installer
is flagged as a misconfiguration.

## Files

| File | Purpose |
| --- | --- |
| Get-AutomateDeployGPO.ps1 | Phase 1, read-only DC audit. Posts JSON to DepMap /api/v1/gpo |
| Invoke-AutomateGpoDeploy.ps1 | Phase 2 template. DepMap fills in the plan values per client |

## Phase 1: Get-AutomateDeployGPO.ps1

Exits at once with `RESULT: not a domain controller` unless the machine is a DC
(DomainRole 4 or 5) with the GroupPolicy module. On a DC it changes nothing and:

- Lists every GPO (Get-GPO -All + Get-GPOReport XML + SYSVOL files) and finds those that
  deploy the agent by software installation, startup scripts (scripts.ini / psscripts.ini),
  GPP scheduled tasks / files / registry, or any reference to LTSvc, LTService, LabTech,
  Automate, Agent_Install, hostedrmm or Deployment.aspx.
- For each matching GPO: name, GUID, enabled state, links (enabled / enforced, computer
  count in the linked OU), WMI filter and a rough verdict, security filtering, modified
  date, deployment methods, loopback.
- For every deployment folder / share: path, reachability, share and NTFS permissions
  (Domain Computers read; write access for Everyone / Authenticated Users / Users is a
  security finding), and every file in it.
- For every script (bat/cmd/ps1/vbs): what it calls, installer and arguments, the
  only-if-LTService-missing logic, uninstall/force logic, downloads, and hardcoded
  credentials or tokens (fingerprint only, never the value).
- For every MSI/EXE/MST/ZIP: size, age, SHA-256, signature, version; MSI/MST Property
  tables for server and location ID, and secret properties as fingerprints only.
- Misconfigurations: wrong server, wrong or default location ID (1), MSI without its MST,
  unsigned or tampered payload, stale installer (default 90 days), legacy .EXE installer,
  unlinked / disabled GPO, security filtering, WMI filter excluding all or servers only,
  duplicate GPOs on the same link, loopback, broken or missing only-if-missing logic,
  missing script files, orphan scripts, UNC by IP, broad write permissions.
- Version 1.1.0 also audits **ScreenConnect client deployment** GPOs (software installation
  MSIs, startup scripts, scheduled tasks for "ScreenConnect Client (<thumbprint>)"). For each it
  reports the instance thumbprint and host/relay (from the package name or MSI/MST properties),
  compares them with River Run's instance (thumbprint 8e1512c8736de3b9, rrchelp.screenconnect.com,
  relay instance-py06tp-relay.screenconnect.com; foreign thumbprints are a red security finding),
  compares the MSI version with the current client (26.8.2.9832), flags duplicate SC GPOs and
  cross-product upgrade relationships (for example an Automate package set to upgrade the
  ScreenConnect package, which makes installing Automate remove the ScreenConnect client),
  and checks share permissions the same way as for Automate. Each GPO gets a `products` list.
- Version 1.2.0 classifies deployment payloads and software-installation packages by **content
  first** (MSI ProductName, Manufacturer, ProductCode, UpgradeCode, server/location properties,
  embedded ScreenConnect thumbprint and relay host), using names and file names only as a
  fallback, and never by folder name. Folder files no longer inherit the product of the GPO that
  uses the folder. ITSPlatform / ConnectWise RMM and other remote tools (TeamViewer, AnyDesk,
  and similar) are classified as their own products (`connectwise-rmm`, `other-remote`).
  Startup/logon scripts, GPP scheduled tasks/files/registry, and MSI files in the GPO's SYSVOL
  folder are also matched by inspecting the MSI they reference.
- Fixes from the first real DC run: software installation packages are `<MsiApplication>` in
  real GPO reports (were not parsed); paths with spaces are taken exactly from the report;
  `.aas` advertisement files are not treated as installers; access denied is reported as
  "access denied" (amber) instead of missing (red); SYSVOL/NETLOGON share ACLs that grant
  Authenticated Users Full are normal and no longer flagged (NTFS decides); Test-Path errors
  no longer leak to the console.
- Records the domain computer count. Computers lacking LTService are not queried remotely;
  DepMap cross-checks its own device data instead.

Parameters: `-DepMapUrl`, `-DepMapToken`, `-Client` (else DEPMAP_URL / DEPMAP_TOKEN /
DEPMAP_CLIENT, else %ProgramData%\DepMap\config.json), `-ExpectedServer`
(default river-run.hostedrmm.com), `-ExpectedLocationIds` (comma list), `-StaleDays`
(default 90), `-ExpectedScThumbprint`, `-ExpectedScHost`, `-ExpectedScRelay`, `-ExpectedScVersion`, `-NoPost`, `-SaveJson`, `-SelfTest`, `-Exit`.

Logs: %ProgramData%\AutomateGPO\Logs\ (last 30). Console output stays under 5000
characters and ends with a `RESULT:` line.

### ScreenConnect / Automate one-liner (SHA-256 pinned)

~~~
#!ps
#timeout=900000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'AutomateGPO'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-AutomateDeployGPO.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/20d8710ec0d5e00e90b18c0b7cf53967868cdb34/AutomateGpoAudit/Get-AutomateDeployGPO.ps1',$f); if((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -ne 'ae71075061d1050d5cdd7caff37103e6ed3271b5915103da8682963db9399ea2'){ 'RESULT: script hash mismatch; not run' } else { $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Exit }
~~~

Replace `65ba0238e766634da8856d5f90e36c3c48945198` with the merged commit SHA and `2be2c12aaef39cf0c179ff0d16ae8e7b91278e8c85d3c9d5070a72ee35099a0d` with the SHA-256 of the
script at that commit. The DepMap URL, token and client come from
%ProgramData%\DepMap\config.json when deployed by the DepMap scanner rollout.

## Phase 2: Invoke-AutomateGpoDeploy.ps1 (gated)

Generated per client by DepMap from a reviewed audit. **Dry run by default**; changes only
with `-Apply`. Refuses to run off a DC.

1. Finds the per-location package in %ProgramData%\AutomateGPO\packages\ (or
   `-PackagePath`), checks its SHA-256 against the plan, and checks the MST/MSI server and
   location against the plan. EXE packages are refused.
2. With `-Apply`: Backup-GPO of the standard GPO (if it exists) and of listed duplicates,
   copies any previously staged files, and writes rollback.ps1 to
   %ProgramData%\AutomateGPO\Backups\<stamp>\.
3. Stages Agent_Install.msi + Agent_Install.mst unchanged in
   \\<domain>\NETLOGON\Automate\<client>-loc<id>\ and grants Domain Computers read.
   The MST is not baked in, so the MSI signature stays valid.
4. Creates or updates "RR Automate Agent Deploy (loc <id>)": a GPP immediate scheduled task
   running Install-Automate.cmd from the GPO's SYSVOL folder at each policy refresh. The cmd
   exits when LTService exists, otherwise runs
   `msiexec /i Agent_Install.msi TRANSFORMS=Agent_Install.mst /qn /norestart`.
5. Links the GPO to the domain root (or `-TargetOU`), unless `-NoLink`.
6. Disables (never deletes) links of duplicates only when the plan lists them **and**
   `-DisableListedDuplicates` is given.

Rollback: `-Rollback [-BackupDir <folder>]` shows the rollback script (dry run);
add `-Apply` to run it.

## Tests

- `-SelfTest` on both scripts runs parser checks on synthetic GPO report XML, scripts.ini,
  GPP XML, command lines and secret masking.
- Lab test VMs 155-158 (not DCs): self-tests pass and both scripts exit with
  `RESULT: not a domain controller`. No client DC has been run yet.
