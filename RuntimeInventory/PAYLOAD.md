# RuntimeInventory payload contract (schema_version 1)

Scanner: `Invoke-RuntimeInventory.ps1` **1.2.0**  
Endpoint: `POST /api/v1/inventory`  
Auth: `Authorization: Bearer <write-token>` (scanner logs a 12-hex fingerprint only)

This document describes fields the DepMap server should accept. **Existing v1.0 / v1.1 fields remain.** v1.2 adds scan-phase fields and clarifies truncation semantics so PE-budget hits do not mark the whole snapshot low-confidence. Unknown fields should be ignored by older server builds; new servers should persist the additions below.

## Top-level object

| Field | Type | Since | Notes |
|-------|------|-------|-------|
| `schema_version` | int | 1.0 | Always `1` |
| `scanner_version` | string | 1.0 | e.g. `1.2.0` |
| `collected_utc` | string | 1.0 | ISO-8601 UTC |
| `client` | string | 1.0 | Org/client label |
| `hostname` | string | 1.0 | |
| `device_id` | string | 1.0 | MachineGuid (or fallback) |
| `os` | object | 1.0 | `caption`, `version`, `build`, `edition`, `arch`, `is_server` |
| `runtimes` | array | 1.0 | Installed / discovered runtimes |
| `dependencies` | array | 1.0 | App evidence of runtime use |
| `dnim` | object/null | 1.0 | Optional DNIM read-only JSON |
| `errors` | string[] | 1.0 | Includes truncation / partial messages |
| `scan` | object | **1.1** | Scan budget / truncation metadata (extended in **1.2**) |
| `bundled_libraries` | array | **1.1** | OpenSSL / log4j finds under app folders |

## Scan phases (1.2)

1. **Core inventory** (always first): uninstall/registry runtimes, kinds, optional DNIM. Not subject to the PE/file wall-clock budget.
2. **PE / app evidence** (second): Program Files / ProgramData / user Local\\Programs walk for configs, PE imports, app-local VC++ DLLs, bundled libraries. Uses `MaxScanSeconds` / `MaxFiles` / `MaxPeFiles`. Skips non-app trees (WinSxS, Windows\\Installer, `$Recycle.Bin`, DriverStore, caches, etc.).

## `scan` (1.1, extended in 1.2)

| Field | Type | Since | Notes |
|-------|------|-------|-------|
| `truncated` | bool | 1.1 | **1.2:** `true` only if **core** inventory was cut short. PE-only budget hits leave this `false`. |
| `partial` | bool | **1.2** | `true` when PE/app evidence was incomplete (time/files/pe/deps) but core finished. |
| `truncate_reason` | string | 1.1 | Comma-joined: `time`, `files`, `pe`, `deps` (empty if complete). Still set for PE-only partial scans (e.g. `pe` or `pe,time`). |
| `core_complete` | bool | **1.2** | `true` after registry/kinds/DNIM finished successfully. |
| `pe_truncated` | bool | **1.2** | `true` if `MaxPeFiles` was hit. |
| `time_truncated` | bool | **1.2** | `true` if PE/app wall-clock budget was hit. |
| `files_scanned` | int | 1.1 | |
| `files_skipped` | int | 1.1 | |
| `pe_parsed` | int | 1.1 | Same count as `pe_files_scanned` (kept for back-compat). |
| `pe_files_scanned` | int | **1.2** | PE files successfully parsed for imports. |
| `pe_files_cap` | int | **1.2** | Effective `MaxPeFiles`. |
| `max_scan_seconds` | int | 1.1 | Effective PE/app budget (armed after core). |
| `max_files` | int | 1.1 | |
| `max_pe_files` | int | 1.1 | Same as `pe_files_cap`. |
| `latest_vc2015_2022` | string | 1.1 | Highest normalized 14.x / 2015-2022 VC++ version seen |

### Truncation semantics (1.2)

| Situation | `truncated` | `partial` | `core_complete` | Typical `truncate_reason` |
|-----------|-------------|-------------|-----------------|---------------------------|
| Full success | false | false | true | (empty) |
| PE cap only | **false** | **true** | true | `pe` |
| PE time only | **false** | **true** | true | `time` |
| PE cap + time | **false** | **true** | true | `pe,time` |
| Core cut short | **true** | may be true | **false** | reason token(s) |

DepMap should treat `truncated=false` + `core_complete=true` as a usable core inventory even when `partial=true` (lower confidence only on bundled / pe-import / app-local evidence).

Defaults (1.2): `MaxScanSeconds=1500`, `MaxFiles=100000`, `MaxPeFiles=20000` (all overridable).

## `runtimes[]`

### Existing fields (1.0)

| Field | Type | Notes |
|-------|------|-------|
| `kind` | string | See kinds below |
| `version` | string | Normalized dotted numeric when possible |
| `arch` | string | `x86` / `x64` / `arm64` / `arm` / empty |
| `display_name` | string | |
| `install_source` | string | `msi`, `bin`, `bundle`, `registry`, `feature`, `bundled`, ... |
| `support_phase` | string | Optional: `active` / `eol` / `unknown` |
| `vc_year` | string | VC++ family only: `2005`..`2013`, `2015-2022` |

### Added fields (1.1)

| Field | Type | Notes |
|-------|------|-------|
| `version_raw` | string | Original version text before normalization |
| `family` | string | Coarse group: `dotnet`, `dotnet-framework`, `vcredist`, `java`, `eol-legacy`, `data-access`, `app-runtime`, `python`, `nodejs` |
| `product` | string | Short product label |
| `vendor` | string | |
| `install_path` | string | When known |
| `install_date` | string | `YYYY-MM-DD` when Uninstall `InstallDate` present |
| `is_eol` | bool | From built-in table when determinable |
| `feature_state` | string | PowerShell 2.0 only: `enabled` / `disabled` / `absent` / `assembly-present` / ... |

### `kind` values

**1.0:** `dotnet-framework`, `dotnet-runtime`, `aspnetcore`, `desktop`, `sdk`, `hosting`, `vcredist`

**1.1 additions:**

| kind | family | Notes |
|------|--------|-------|
| `java` | java | Oracle / Temurin / Corretto / Zulu / Microsoft OpenJDK / Semeru / bundled `java.exe` |
| `msxml4` | eol-legacy | `msxml4.dll` or uninstall |
| `silverlight` | eol-legacy | |
| `adobe-flash` | eol-legacy | Uninstall + `Macromed\Flash` |
| `adobe-air` | eol-legacy | |
| `powershell2` | eol-legacy | Optional feature / server feature / assembly hint |
| `sqlncli` | data-access | SQL Server Native Client 10/11 |
| `msodbcsql` | data-access | ODBC Driver for SQL Server |
| `msoledbsql` | data-access | OLE DB Driver (MSOLEDBSQL) |
| `ace` | data-access | Access Database Engine / Runtime |
| `sql-express` | data-access | Express / LocalDB uninstall + instance registry |
| `crystal-reports` | app-runtime | SAP Crystal Reports runtime |
| `vb6-runtime` | app-runtime | `msvbvm60.dll` |
| `vsto` | app-runtime | VSTO runtime |
| `directx9-legacy` | app-runtime | `d3dx9_*.dll` in system dirs |
| `webview2` | app-runtime | WebView2 Runtime (inventory-only) |
| `python` | python | PythonCore registry, uninstall, bundled `python*.dll` / `python*.exe` |
| `nodejs` | nodejs | Node uninstall key, bundled `node.exe` |

### .NET Framework `is_eol` (built-in table)

| Version | `is_eol` | Notes |
|---------|----------|-------|
| 3.5 | false | Supported OS component |
| 4.5.x / 4.6 / 4.6.1 | true | EOL |
| 4.6.2 / 4.7.x / 4.8.x | false | Supported OS component |

Modern .NET majors: `support_phase`/`is_eol` follow the same local table as 1.0 (majors <= 9 eol as of late 2026; 10/11 active).

### VC++ `vc_year`

- Display name years `2015|2017|2019|2022` -> `2015-2022`
- File / version major `14` -> `2015-2022` (including `14.0`)

## `dependencies[]`

Unchanged shape from 1.0:

| Field | Type | Notes |
|-------|------|-------|
| `app_name` | string | **1.1 quality:** root under Program Files / ProgramData / `Vendor\Product`, not `bin`/`x64`/version folders; exe ProductName when helpful |
| `publisher` | string | |
| `app_version` | string | |
| `path` | string | Evidence file path |
| `evidence` | string | `runtimeconfig`, `deps-json`, `exe-config`, `pe-import`, `app-local-dll` |
| `requires` | object | See below |

### `requires`

| Field | Type | Since | Notes |
|-------|------|-------|-------|
| `kind` | string | 1.0 | |
| `version` | string | 1.0 | **1.1:** normalized; TFM/`framework`/`frameworks` filled for runtimeconfig/deps.json |
| `arch` | string | 1.0 | **1.1:** PE machine type of dependent binary for pe-import / app-local-dll |
| `roll_forward` | string | 1.0 | From runtimeconfig when present |
| `vc_year` | string | 1.0 | **1.1:** always set for vcredist when mappable from stem/version |
| `version_raw` | string | **1.1** | When raw differs from normalized |

Runtime-owned paths (`dotnet\shared|sdk|...`, `Microsoft.NET`, VC redist, Java install trees, WinSxS) are **not** emitted as app dependencies.

## `bundled_libraries[]` (new in 1.1)

| Field | Type | Notes |
|-------|------|-------|
| `library` | string | `openssl` or `log4j-core` |
| `version` | string | Normalized when possible (log4j often from filename) |
| `version_raw` | string | Optional |
| `path` | string | Full path |
| `app_hint` | string | Derived app root / owner name |
| `vulnerable` | bool | Present/true for log4j-core **2.0-2.16** |

OpenSSL matched as `libssl*`, `libcrypto*`, `ssleay32`, `libeay32` (version resource).  
log4j matched as `log4j-core-*.jar` (filename, else jar manifest sniff).

## RESULT line (console)

Console stays under ~5000 characters and ends with one `RESULT:` line. 1.2 status values:

```
RESULT: exit=... status=... fw=... dotnet=... vcredist=... java=... eol=... data=... pynode=... apprt=... deps=... bundled=... trunc=... posted=... dnim=... errors=... log=...
```

`trunc` is `none` or the truncate reason token(s).  
`status=truncated` only when core inventory was cut short.  
`status=partial` when core completed but PE/app evidence hit a budget (`truncated=false`, `partial=true`).
