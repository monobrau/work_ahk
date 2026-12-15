# RuntimeInventory

Read-only workstation scan for .NET Framework, modern .NET, and Visual C++ redistributables, plus app dependency hints. Posts one JSON snapshot to **DepMap** (`POST /api/v1/inventory`) so Chris can see usage across clients and decide what is safe to remove.

**No uninstalls, installs, or service changes.**

DepMap itself lives in a separate private repo; this folder is only the endpoint scanner and ScreenConnect bootstrap.

## Pieces

| Piece | Path | Role |
|-------|------|------|
| Scan script | [Invoke-RuntimeInventory.ps1](Invoke-RuntimeInventory.ps1) | SYSTEM-friendly PS 5.1 inventory |
| SC snippets | [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) | DownloadFile + 64-bit `-File` bootstrap |

## Config

1. `-DepMapUrl` / `-DepMapToken` / `-Client`
2. else `DEPMAP_URL` / `DEPMAP_TOKEN` / `DEPMAP_CLIENT`
3. else `%ProgramData%\DepMap\config.json` keys `DepMapUrl`, `DepMapToken`, `Client`

`DepMapUrl` may be the site root (`https://depmap.lab.river-run.com`) or a full `/api/v1/inventory` URL.

Auth header: `Authorization: Bearer <token>`.

## Sample ScreenConnect command

```
#!ps
#timeout=900000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'RuntimeInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Invoke-RuntimeInventory.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/RuntimeInventory/Invoke-RuntimeInventory.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -DepMapUrl 'https://depmap.lab.river-run.com' -DepMapToken '<write-token>' -Client 'Acme' -Exit
```

Prefer pinning the raw URL to a commit SHA instead of `main` for production pushes.

## Payload (schema_version 1)

Posts JSON with `scanner_version`, `collected_utc`, `client`, `hostname`, `device_id` (MachineGuid), `os`, `runtimes[]`, `dependencies[]`, optional `dnim`, and `errors[]`. Runtime `kind` values: `dotnet-framework`, `dotnet-runtime`, `aspnetcore`, `desktop`, `sdk`, `hosting`, `vcredist`. Dependency `evidence`: `runtimeconfig`, `deps-json`, `exe-config`, `pe-import`, `app-local-dll`.

## Optional DNIM

Works without DNIM. To attach Microsoft .NET Install Manager results:

- `-DnimPath C:\path\dnim-win-x64.exe`, or
- `-DownloadDnim -DnimDownloadUrl <direct-url> -DnimSha256 <hex>` (hash-checked into `%ProgramData%\DepMap\`)

Runs `scan` and `update --what-if` only (`-a -v quiet`, JSON). Never runs uninstall/update for real.

## Logs / offline payloads

- Logs: `%ProgramData%\DepMap\logs\`
- If URL/token unset or the post fails: payload saved under `%ProgramData%\DepMap\`
- Console stays under ~5000 characters and ends with a `RESULT:` line.
