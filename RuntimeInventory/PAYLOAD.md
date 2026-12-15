# RuntimeInventory payload contract (schema_version 1)

Scanner: `Invoke-RuntimeInventory.ps1` **1.1.0**  
Endpoint: `POST /api/v1/inventory`  
Auth: `Authorization: Bearer <write-token>` (scanner logs a 12-hex fingerprint only)

This document describes fields the DepMap server should accept. **Existing v1.0 fields remain.** v1.1 only **adds** fields and runtime `kind` values. Unknown fields should be ignored by older server builds; new servers should persist the additions below.

## Top-level object

| Field | Type | Since | Notes |
|-------|------|-------|-------|
| `schema_version` | int | 1.0 | Always `1` |
| `scanner_version` | string | 1.0 | e.g. `1.1.0` |
| `collected_utc` | string | 1.0 | ISO-8601 UTC |
| `client` | string | 1.0 | Org/client label |
| `hostname` | string | 1.0 | |
| `device_id` | string | 1.0 | MachineGuid (or fallback) |
| `os` | object | 1.0 | `caption`, `version`, `build`, `edition`, `arch`, `is_server` |
| `runtimes` | array | 1.0 | Installed / discovered runtimes |
| `dependencies` | array | 1.0 | App evidence of runtime use |
| `dnim` | object/null | 1.0 | Optional DNIM read-only JSON |
| `errors` | string[] | 1.0 | Includes truncation messages |
| `scan` | object | **1.1** | Scan budget / truncation metadata |
| `bundled_libraries` | array | **1.1** | OpenSSL / log4j finds under app folders |

## `scan` (new in 1.1)

| Field | Type | Notes |
|-------|------|-------|
| `truncated` | bool | True if time/files/PE/deps budget hit |
| `truncate_reason` | string | Comma-joined: `time`, `files`, `pe`, `deps` (empty if complete) |
| `files_scanned` | int | |
| `files_skipped` | int | |
| `pe_parsed` | int | |
| `max_scan_seconds` | int | Effective budget |
| `max_files` | int | |
| `max_pe_files` | int | |
| `latest_vc2015_2022` | string | Highest normalized 14.x / 2015-2022 VC++ version seen |

Defaults (1.1): `MaxScanSeconds=600`, `MaxFiles=100000`, `MaxPeFiles=2000`.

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

Console stays under ~5000 characters and ends with one `RESULT:` line. 1.1 extends counters:

```
RESULT: exit=... status=... fw=... dotnet=... vcredist=... java=... eol=... data=... pynode=... apprt=... deps=... bundled=... trunc=... posted=... dnim=... errors=... log=...
```

`trunc` is `none` or the truncate reason token(s). `status=truncated` when the scan budget was hit.
