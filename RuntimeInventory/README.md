# RuntimeInventory

Read-only workstation / server scan for .NET Framework, modern .NET, Visual C++ redistributables, Java JREs/JDKs, legacy EOL runtimes, data-access drivers, app runtimes (Crystal/VSTO/VB6/DirectX9/WebView2), Python/Node, and bundled OpenSSL/log4j finds. Posts one JSON snapshot to **DepMap** (`POST /api/v1/inventory`) so usage can be reviewed across clients before any removal decisions.

**No uninstalls, installs, or service changes.**

DepMap itself lives in a separate private repo; this folder is only the endpoint scanner and ScreenConnect bootstrap.

Current scanner version: **1.2.0**. Payload field additions are documented in [PAYLOAD.md](PAYLOAD.md).

## Pieces

| Piece | Path | Role |
|-------|------|------|
| Scan script | [Invoke-RuntimeInventory.ps1](Invoke-RuntimeInventory.ps1) | SYSTEM-friendly PS 5.1 inventory |
| Payload contract | [PAYLOAD.md](PAYLOAD.md) | schema_version 1 fields for DepMap |
| SC snippets | [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) | DownloadFile + 64-bit `-File` bootstrap |

## Config

1. `-DepMapUrl` / `-DepMapToken` / `-Client`
2. else `DEPMAP_URL` / `DEPMAP_TOKEN` / `DEPMAP_CLIENT`
3. else `%ProgramData%\DepMap\config.json` keys `DepMapUrl`, `DepMapToken`, `Client`

`DepMapUrl` may be the site root (`https://depmap.lab.river-run.com`) or a full `/api/v1/inventory` URL.

Auth header: `Authorization: Bearer <token>` (logs fingerprint only).

## Sample ScreenConnect command

```
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'RuntimeInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Invoke-RuntimeInventory.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/RuntimeInventory/Invoke-RuntimeInventory.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -DepMapUrl 'https://depmap.lab.river-run.com' -DepMapToken '<write-token>' -Client 'Acme' -Exit
```

Use `#timeout=1800000` (30 minutes) with the 1.2 default `MaxScanSeconds=1500` so ScreenConnect does not kill the host before the PE/app budget ends.

Prefer pinning the raw URL to a commit SHA instead of `main` for production pushes.

## Payload (schema_version 1)

Posts JSON with `scanner_version`, `collected_utc`, `client`, `hostname`, `device_id` (MachineGuid), `os`, `runtimes[]`, `dependencies[]`, optional `dnim`, and `errors[]`.

**1.1 additions** (backward compatible): `scan{}`, `bundled_libraries[]`, plus optional runtime fields (`family`, `product`, `vendor`, `install_path`, `install_date`, `is_eol`, `version_raw`) and dependency `requires.version_raw` / better `requires.arch` / `vc_year`.

**1.2 additions:** `scan.partial`, `scan.core_complete`, `scan.pe_truncated`, `scan.time_truncated`, `scan.pe_files_scanned`, `scan.pe_files_cap`. `scan.truncated` is true only when core inventory was cut short; PE-only budget hits set `partial=true` and leave `truncated=false`. See [PAYLOAD.md](PAYLOAD.md).

Runtime `kind` values include 1.0 kinds (`dotnet-framework`, `dotnet-runtime`, `aspnetcore`, `desktop`, `sdk`, `hosting`, `vcredist`) plus 1.1 kinds (`java`, `msxml4`, `silverlight`, `adobe-flash`, `adobe-air`, `powershell2`, `sqlncli`, `msodbcsql`, `msoledbsql`, `ace`, `sql-express`, `crystal-reports`, `vb6-runtime`, `vsto`, `directx9-legacy`, `webview2`, `python`, `nodejs`).

Dependency `evidence`: `runtimeconfig`, `deps-json`, `exe-config`, `pe-import`, `app-local-dll`.

## Scan budget (1.2 defaults)

| Parameter | Default |
|-----------|---------|
| `MaxScanSeconds` | 1500 |
| `MaxFiles` | 100000 |
| `MaxPeFiles` | 20000 |

Roots (in order): Program Files, Program Files (x86), ProgramData, then per-user `AppData\Local\Programs`. Core inventory runs first; the PE/app wall-clock budget starts afterward. Truncation reason (`time` / `files` / `pe` / `deps`) is reported in `scan.truncate_reason`, `errors[]`, and the `RESULT:` line.

## Self-test

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File Invoke-RuntimeInventory.ps1 -SelfTest -Exit
```

Runs parser/normalization checks on synthetic inputs (no DepMap post, no uninstall changes).

## Optional DNIM

Works without DNIM. To attach Microsoft .NET Install Manager results:

- `-DnimPath C:\path\dnim-win-x64.exe`, or
- `-DownloadDnim -DnimDownloadUrl <direct-url> -DnimSha256 <hex>` (hash-checked into `%ProgramData%\DepMap\`)

Runs `scan` and `update --what-if` only (`-a -v quiet`, JSON). Never runs uninstall/update for real.

## Logs / offline payloads

- Logs: `%ProgramData%\DepMap\logs\`
- If URL/token unset or the post fails: payload saved under `%ProgramData%\DepMap\`
- Console stays under ~5000 characters and ends with a `RESULT:` line.
