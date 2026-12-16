# IISInventory

Read-only inventory of **public-facing IIS** across Windows Servers, feeding the DepMap **Public IIS** page
(`https://depmap.lab.river-run.com/iis`, internal / WireGuard only).

**Changes nothing on the server.** No installs, no service or IIS changes, no key rotation. It only writes its own
log and `last-inventory.json` under `%ProgramData%\IISInventory\`.

Current version: **1.0.0**.

## What it reports

| Area | Details |
|------|---------|
| IIS | installed?, W3SVC state + start type, IIS version, shared config |
| Sites | id, name, state, physical path, apps and their app pools |
| Bindings | protocol, IP, port, host header, IP scope (public / private / cgnat / loopback / wildcard) |
| Certificates | https binding cert subject, issuer, expiry, days left, self-signed, thumbprint fingerprint (first 12 hex) |
| App pools | state, .NET CLR version, pipeline, identity, 32-bit |
| Network | local IPs with public ones flagged, egress public IP (one HTTPS call to api.ipify.org, 5 s timeout, `-NoEgress` skips) |
| Exposure hints | public binding?, all-unassigned (*) binding?, public client IPs in the newest IIS logs (tail 2 MB of up to 3 files per site, last 7 days), host headers that resolve to public IPs |
| Firewall | profile states, enabled inbound allow rules covering TCP 80/443, count of any-port allow rules |
| OS / patch | caption, build.UBR, newest hotfix + date, reboot pending, NemesIIS last-result summary |
| ASP.NET keys | AutoGenKeys (HKLM + loaded HKU) with creation time and a fingerprint, static machineKey in machine.config / root web.config / site web.config (fingerprint only), externalized count |
| Key rotation | last rotation date + age in days and its source (see below) |

Key values are **never** printed or posted: only short SHA-256 fingerprints.

### Key rotation evidence (newest wins)

1. NemesIIS rotation: `%ProgramData%\NemesIIS-Repair\KeyBackups-<host>-yyyyMMdd-HHmmss\` folders that contain backups,
   `last-result.json` with `Keys = rotated N; backup ...`, or a NemesIIS log line `AutoGenKeys values cleared` /
   `rotated N; backup`.
2. ASP.NET AutoGen key creation time (`AutoGenKeyCreationTime` FILETIME under each AutoGenKeys\<SID>). ASP.NET
   writes it when it generates a key, including right after a NemesIIS rotation clears the old values.
3. Static machineKey only: the config file date is reported as low confidence (DepMap shows it as Unknown).

### Exposure verdict (endpoint side)

- **no**: W3SVC not running, or no started site.
- **yes**: a started binding on a public IP; an all-unassigned binding on a host that has a public IP; or public
  client IPs in the IIS logs.
- **unknown**: private IP only and no public clients in the logs (may still be published via NAT / port-forward);
  or IIS Shared Configuration is enabled in `redirection.config` but the remote `applicationHost.config` is not
  readable (`shared config unreadable`) — never a false **no** from a stale local copy.

DepMap can refine **unknown** with its on-demand external check (one TCP/TLS handshake + HEAD per public target; a
match on the server's own certificate thumbprint confirms exposure).

## Posting to DepMap

Uses the existing public token-protected ingest path, so Caddy needs no change:

```http
POST /api/v1/inventory?kind=iis
Authorization: Bearer <DEPMAP_INGEST_TOKEN>
Content-Type: application/json

{ "schema_version": 1, "payload_type": "iis_exposure", "hostname": "...", "client": "...", ... }
```

Config order (same as RuntimeInventory): `-DepMapUrl` / `-DepMapToken` / `-Client`, then `DEPMAP_URL` /
`DEPMAP_TOKEN` / `DEPMAP_CLIENT`, then `%ProgramData%\DepMap\config.json`. Only a token fingerprint is logged.
`-NoPost` collects and prints only.

Workstations exit at once (`RESULT: IIS not present (workstation, skipped)`). Servers without IIS post a tiny
not-present record (so DepMap shows the server as polled) and print `RESULT: IIS not present`.

## Running

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) for the ScreenConnect and Automate one-liners
(DownloadFile into `%ProgramData%\IISInventory\`, then 64-bit `powershell.exe -NoProfile -ExecutionPolicy Bypass -File`).

Pinned commit `a31fc4e8d1aa231faf7d31483e54aa81ffa2628f` (`Get-IISExposure.ps1` sha256 `2c85186d77c6e7a2a3eb454a96bde1bbb1b6ad425e6fef20abe19aeb8b710f69`):

```
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'IISInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-IISExposure.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/a31fc4e8d1aa231faf7d31483e54aa81ffa2628f/IISInventory/Get-IISExposure.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -NoPost -Exit
```

Local collect-only:

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File Get-IISExposure.ps1 -NoPost -Exit
```

Typical run time is 3-10 s (25 s worst seen with an unreachable egress check). Output stays under 5,000 characters
and ends with one line such as:

```
RESULT: IIS exposure=unknown sites=1 started=1 public_bindings=no wildcard=yes https=0 key_age_days=4 post=ok
```

Exit codes: 0 ok (including not present / skipped), 1 DepMap post failed.

## Script rules

7-bit ASCII, PowerShell 4.0 / 5.1, Windows Server 2012 R2 through 2025, no `#Requires`, no `@` characters
(ConnectWise Automate replaces `@name@`), no `DownloadString|iex`, never assigns `$args`, no `@()` around
`List[object]`, never `-NoNewWindow` with `-WindowStyle Hidden`. 32-bit hosts relaunch into SysNative 64-bit PowerShell.

Tested on Proxmox test VMs: Server 2016 (14393), 2019 (17763), 2022 (20348), 2025 (26100), including a 32-bit
PowerShell launch and fixtures for an https binding, a host-header binding, a static machineKey, a public client IP
in the IIS log and a NemesIIS KeyBackups folder (no key material leaked to the log or JSON).
