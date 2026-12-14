# Vendor vulnerability response (maintainer guide)

How to ship a fix when a vendor bulletin or CVE ticket lands and ScreenConnect / Automate techs need a pasteable remediation. Use this when the next TeamViewer-style or NemesIIS-style finding shows up.

Related code:

- Catalog updater: [VulnSoftwareUpdate/](../VulnSoftwareUpdate/) (`Update-VulnSoftware.ps1`)
- Standalone suite example: [NemesIIS/](../NemesIIS/) (`Check-NemesIIS.ps1`, `Repair-NemesIIS.ps1`)
- Launcher catalog (Windows owns the list; Linux reads it): [ScToolLauncher/ScToolLauncher.ahk](../ScToolLauncher/ScToolLauncher.ahk), [linux/workshortcuts/sclauncher.py](../linux/workshortcuts/sclauncher.py)

---

## 1. Decision guide: catalog Id vs standalone script

| Question | Prefer catalog Id in VulnSoftwareUpdate | Prefer standalone Check / Repair tool |
| --- | --- | --- |
| What is broken? | A **third-party desktop/server app** with an uninstall entry and a vendor installer (TeamViewer, Zoom, 7-Zip, Chrome, ...) | An **OS role, Windows component, or multi-step compromise/patch path** (IIS/ASP.NET, machineKey, Defender exclusions, ...) |
| Detection | Uninstall registry + optional file version; one product, one verdict | Deep inventory, event logs, DLL floors, KB/WU history, side effects |
| Remediation | Silent vendor installer or winget upgrade of an **already installed** copy | Dedicated repair script with staging, evidence, reboot policy, multiple exit codes |
| Scope | Fits next to other "update this app" findings in one ticket run | Needs its own Scan vs Apply UX, docs, and often Automate-specific footer |
| Example | **TeamViewer** (`Id = TeamViewer`) for CVE-2026-125690 / TV-2026-1017 | **NemesIIS** Check + Repair for IIS / ASP.NET / iis2bleed |

Rules of thumb:

1. If techs already open **Vulnerable software updater (catalog)** for ConnectSecure-style "update required" tickets, and the fix is "detect install, compare to a fixed floor, run vendor silent update," add a **catalog Id**.
2. If the fix needs its own lifecycle (check-only compromise hunt, evidence folders, reboot gates, public-facing confirmations, nested delegates), create a **standalone folder** with Check and/or Repair scripts and wire it as its own launcher tool.
3. Do **not** stuff IIS rebuild logic into the catalog, and do **not** invent a whole suite just to bump one EXE when winget or a vendor `/S` installer is enough.
4. A catalog entry may **delegate** to an existing standalone script (see `DotNet`, `HpSupportAssistant`, `DellSupportAssist`) when that script already owns the remediator.

Once you choose the **catalog**, pick an **update tier** (section 2) before writing code.

---

## 2. Update tiers (how to pick one)

Most catalog work is choosing how the bytes get onto the machine. Pick the lightest tier that stays correct for the bulletin.

| Tier | Meaning | Prefer when | Maintenance load |
| --- | --- | --- | --- |
| **1 - Package manager** | winget (or another PM) installs/upgrades to what the source calls latest | App has a stable winget Id; "latest stable" is an acceptable fix | Low - Id rarely changes |
| **2 - Vendor always-latest URL** | Stable CDN/link that always serves the current Full/Host (or similar) build | Vendor publishes a non-versioned download URL; you still compare to a **fixed floor** after install | Low - URL stays; re-check floor when the next bulletin ships |
| **3 - Hard-coded / pinned version** | Pinned URL (+ version, ideally SHA256) for one exact build | No safe latest link, or latest would jump the wrong branch (legacy OS / major pin) | **High** - bump URL/version/hash when the vendor ships again |
| **4 - Manual only** | Detect and report; no automated install | In-product-only updates, no redistributable, or unsupported major | Low code; techs do the work |

Quick picker:

1. winget Id exists and upgrading to source-latest is OK for this CVE -> **Tier 1**.
2. Else a stable vendor "current" EXE/MSI URL exists for the right edition -> **Tier 2** (still enforce the bulletin floor after install).
3. Else you must pin a build or branch (Win7/8, old major) -> **Tier 3**.
4. Else you can only tell the tech what to do -> **Tier 4**.

Hybrid products (TeamViewer) use **different tiers per edition/branch** inside one catalog `Id`. That is fine; document the matrix in `Notes` and tests.

---

## 3. Tier details, catalog shape, and code paths

Catalog entries live in `Get-VulnCatalog` in [Update-VulnSoftware.ps1](../VulnSoftwareUpdate/Update-VulnSoftware.ps1). Shared fields:

| Field | Purpose |
| --- | --- |
| `Id` | `-Product` token and launcher `ProductList` value after `=` |
| `Name` | Human label in verdicts |
| `Method` | Dispatch key in the main `switch` (`Winget`, `Adobe`, `Manual`, `Delegate`, `M365C2R`, or a custom method such as `TeamViewer`) |
| `Match` | Uninstall `DisplayName` regexes (generic winget / manual / adobe paths) |
| `WingetId` | Tier 1 package Id |
| `Notes` | `-List` text and MANUAL detail |
| `OptionalGroup` | `'Browsers'` excludes from the default run |
| `DelegatePath` / `ResultVariable` | Nested standalone remediator |

Verdicts: `UP_TO_DATE`, `UPDATE_AVAILABLE`, `UPDATED`, `MANUAL`, `SKIPPED_NOT_INSTALLED`, `ERROR`, `UNKNOWN`.

Exit codes: **0** clean, **2** still needed / manual / unknown, **1** hard error. Stdout stays under ~5000 characters and ends with `RESULT:`. Full log under `%ProgramData%\VulnSoftwareUpdate\Logs\`.

### Tier 1 - Package manager (winget today)

**What the script does today:** `Method = 'Winget'` (and `Adobe`, which only resolves a winget Id). Flow: `Find-InstalledMatches` / special-case detectors -> `Get-WingetPath` -> `Get-WingetPackageState` (list only; never upgrade while probing) -> `Update-WingetPackage`.

**Example catalog shape:**

```powershell
[pscustomobject]@{
    Id = 'Zoom'; Name = 'Zoom Workplace'
    Method = 'Winget'; WingetId = 'Zoom.Zoom'
    Match = @('^Zoom( Workplace| Meetings)?(\s*\((64-bit|64bit|x64)\))?$')
    Notes = 'Zoom Workplace via winget Zoom.Zoom. ...'
}
```

**Finding the winget Id:**

```text
winget search TeamViewer
winget show --id TeamViewer.TeamViewer
winget show --id TeamViewer.TeamViewer.Host
```

Prefer the publisher's exact Id (`Publisher.Product`). Pin a major in the Id when a jump is unsafe (example: `GIMP.GIMP.2`, `Python.Python.3.12`).

**Flags the script already passes** (`Update-WingetPackage` / `Install-WingetPackage`):

- `--exact`
- `--silent`
- `--disable-interactivity`
- `--accept-package-agreements`
- `--accept-source-agreements`
- `--include-unknown` (upgrade path)
- `--scope machine` first; retries **without** scope if the install is user-scoped

Also sets `WINGET_DISABLE_INTERACTIVITY=1`.

**SYSTEM / ScreenConnect:** `Get-WingetPath` does not trust PATH alone. It resolves a real `winget.exe` from `Get-Command`, `ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*`, and AppX install locations (including per-user hives). Zero-byte app-execution aliases are skipped. If winget is still missing, Tier 1 products become `MANUAL` (Firefox has a vendor-installer fallback; most do not).

**Fallback behavior today:** no Chocolatey / Scoop path. Missing winget -> MANUAL (or a product-specific vendor fallback if coded). Winget present but package not tracked -> MANUAL. Upgrade exit non-zero / still needs update -> `UPDATE_AVAILABLE`.

**TODOs (not in this PR):**

- Chocolatey / other package managers as alternate Tier 1 backends.
- Declarative `MinVersion` / bulletin floor on pure winget entries (today winget "needs update" means source-latest, not "at least CVE floor").
- Shared helper to assert post-upgrade version >= floor for Tier 1 CVE tickets.

### Tier 2 - Vendor always-latest URL

**Meaning:** Download from a **stable** vendor URL that always returns the current build for that edition (not a version in the path). After silent install, **re-read the installed version** and require `installed >= fixedFloor` from the bulletin. Shipping newer than the floor is OK; shipping older is a failure.

**What the script does today:** There is **no** generic catalog field like `VendorLatestUrl`. Tier 2 is implemented inside **custom methods**:

- TeamViewer modern **15.x** Full/Host use rolling URLs such as:
  - Full x64: `https://download.teamviewer.com/download/TeamViewer_Setup_x64.exe`
  - Host x64: `https://download.teamviewer.com/download/version_15x/TeamViewer_Host_Setup_x64.exe`
  - plus x86 / ARM variants
- Then compare to floor **15.84.7** (TV-2026-1017). Authenticode must be TeamViewer; silent args `/S`; service restart; winget is only a **fallback** if vendor download fails, and only if the result is still >= floor.

Dell SupportAssist (delegate) is a related pattern: bootstrapper URL always current; file version is the moving target.

**Example (conceptual; TeamViewer uses `Method = 'TeamViewer'` rather than declarative URL fields):**

```powershell
[pscustomobject]@{
    Id = 'TeamViewer'
    Name = 'TeamViewer (Full / Host)'
    Method = 'TeamViewer'   # custom switch -> Invoke-TeamViewerCatalogItem
    Match = @('^TeamViewer( Host)?(\s*\(.*\))?$')
    Notes = 'CVE-2026-125690 / TV-2026-1017. ...'
}
```

**TODOs (not in this PR unless a future CVE needs them):**

- Declarative catalog fields for Tier 2 (`VendorLatestUrl`, `SilentArgs`, `FixedFloor`, `PublisherAuthenticode`, `WingetFallbackId`) so every product does not need a bespoke method.
- Optional SHA256 for the downloaded "latest" blob (often skipped because the blob changes; Authenticode is the usual gate today).

### Tier 3 - Hard-coded / pinned version

**Meaning:** Pin a concrete build: version string + download URL (ideally SHA256). Use when "latest" would install the wrong line (legacy OS) or the vendor only publishes versioned artifacts.

**What the script does today:** Again custom-method territory. TeamViewer **Win7/8** path pins **15.64.12** with versioned URLs:

`https://download.teamviewer.com/download/version_15x/15.64.12/TeamViewer_Setup_x64.exe` (and Host / x86 siblings).

TeamViewer **14.7 Host** / **13.2 Host** use the previous-versions Host Setup links (`version_14x` / `version_13x`), which currently serve the fixed Host builds; floors are `14.7.48883` and `13.2.36233`. Treat those as Tier 3 pins (branch locked); when TeamViewer ships a newer 14.7/13.2 Host fix, update the floor and re-verify the URL.

**No SHA256 verification helper exists yet.**

**Maintenance:** When the vendor ships again on that branch, bump the pinned version, URL, tests, README, and `UaVer` / `$ScriptVersion`.

**TODO:** Shared `PinnedUrl` + `PinnedVersion` + `Sha256` catalog fields and a common download/verify/install helper.

### Tier 4 - Manual only

**Meaning:** Detect install, print a clear reason, status `MANUAL`, contribute to exit **2**, and end the run with a `RESULT:` line that still shows attention. **No** download/install.

**What the script does today:**

1. Generic `Method = 'Manual'` (FileZilla, Teams Network Assessment): match uninstall name -> `MANUAL` with `Notes`.
2. Custom logic returning MANUAL with a specific reason (TeamViewer 14.x/13.x **Full** in-product-only; unsupported majors; QS/portable REVIEW notes).

**Example catalog shape (generic):**

```powershell
[pscustomobject]@{
    Id = 'FileZilla'; Name = 'FileZilla'; Method = 'Manual'
    Match = @('FileZilla')
    Notes = 'No winget package. FileZilla does not allow winget to redistribute the installer.'
}
```

---

## 4. Worked example: TeamViewer (`Id = TeamViewer`, script **1.4.13**)

One catalog Id; **tier varies by OS / major / edition**.

| Edition / branch | Tier | Fixed floor | What runs |
| --- | --- | --- | --- |
| Full or Host, modern Windows, major 15 | **2** always-latest vendor EXE | `15.84.7` | Rolling Full/Host URL for arch; `/S`; verify >= floor; winget fallback |
| Full or Host on Win7/8 (legacy OS) | **3** pinned | `15.64.12` | Version-pinned 15.64.12 Full/Host URL |
| Host, major 14 (14.7.x) | **3** pinned branch Host download | `14.7.48883` | `version_14x` Host Setup EXE |
| Full, major 14 | **4** manual | `14.7.48883` | In-product update only; MANUAL reason |
| Host, major 13 (13.2.x) | **3** pinned branch Host download | `13.2.36233` | `version_13x` Host Setup EXE |
| Full, major 13 | **4** manual | `13.2.36233` | In-product update only; MANUAL reason |
| Other major | **4** manual | - | Unsupported major message |
| Not installed | n/a | - | `SKIPPED_NOT_INSTALLED` (never installs) |
| QS / portable under Downloads/Desktop | **4** review only | - | Logged REVIEW; never deleted |

Detection notes for this Id:

1. 64-bit and 32-bit uninstall keys plus `TeamViewer.exe` file version.
2. Full vs Host from DisplayName / path.
3. MSI / `CustomConfigID` / ClientID: upgrade **in place** with `/S` only; keep assignment and config; never pass a new assignment Id.
4. Authenticode subject must match TeamViewer before running the EXE.
5. Log that the update **drops active TeamViewer sessions**.

### Checklist when adding any catalog product

1. Pick tier(s); implement detection + update path; add catalog object; bump `$ScriptVersion`.
2. Bump `$CatalogUpdated = 'yyyy-MM-dd'` in `Update-VulnSoftware.ps1` to today's date whenever the catalog changes (new Id, floor, URL, or Method). The SC Tool Launcher reads that constant from the installed script for the "Catalog last updated" reminder.
3. Update [VulnSoftwareUpdate/README.md](../VulnSoftwareUpdate/README.md).
4. Update [ScreenConnect-Commands.ps1](../VulnSoftwareUpdate/ScreenConnect-Commands.ps1) and [Automate-Commands.ps1](../VulnSoftwareUpdate/Automate-Commands.ps1) (DownloadFile + 64-bit `-File` only).
5. Bump `UaVer`, `Affects`, and `ProductList` (`Label=Id`) on the Vulnerable software updater tool in `ScToolLauncher.ahk`.
6. Add Pester tests for floors / compare / ASCII; extend Linux ASCII / launcher tests as needed.
7. Run those tests before review.

---

## 5. Writing a standalone remediation script

Worked example: **NemesIIS** (`Check-NemesIIS.ps1` + `Repair-NemesIIS.ps1`).

### When to use this shape

OS or server-role issues, compromise indicators, multi-phase repair, evidence capture, or anything that needs Scan vs Apply as a first-class tool rather than one line in the catalog.

### Repo conventions (non-negotiable)

- **Strict 7-bit ASCII** in every `.ps1` (PS 5.1 / WebClient ANSI decode must not invent curly quotes).
- **PowerShell 5.1** (`#Requires -Version 5.1`).
- **Full log** under `%ProgramData\<Tool>\Logs\` (ASCII writer).
- **Stdout under ~5000 characters**, ending in a machine-readable **`RESULT:`** line (Automate truncates `%shellresult%`).
- **Never** `DownloadString | iex` / in-memory `scriptblock::Create` of remote script text for bootstrap. Use `Net.WebClient.DownloadFile` into ProgramData, then:

  ```text
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File <script.ps1> ...
  ```

  Prefer SysNative (64-bit) with System32 fallback.
- **Never print secrets** (machineKeys, tokens, passwords). Fingerprints / hashes / lengths only.
- **Never** combine `-NoNewWindow` with `-WindowStyle Hidden` on `Start-Process`.
- Support `-CheckOnly` (or dedicated Check script) vs repair/apply switches; keep the host open with `-NoExit` when nested; use `-Exit` from Commands/Automate.
- Document ScreenConnect (`#!ps`) and Automate paste blocks beside the scripts.

### Exit codes (NemesIIS-style; adapt per tool)

| Code | Meaning |
| --- | --- |
| **0** | Clean / patched / check OK |
| **1** | Error or high-confidence compromise |
| **2** | Needs review / fix missing / incomplete |
| **3** | Patched but restart still needed (when applicable) |

### Launcher category

| Kind of tool | SC Tool Launcher category |
| --- | --- |
| Compromise / IOC / evidence checks | **Forensics** (example: NemesIIS Check) |
| Patch / repair / update remediations | **Updates** (example: NemesIIS Repair, Vulnerable software updater) |

### Checklist for a new standalone suite

1. New folder with Check and/or Repair `.ps1`, README, ScreenConnect-Commands, Automate-Commands / AUTOMATE.md as needed.
2. ASCII + behavior tests (Pester and/or `linux/tests/test_*_ascii.py`).
3. Wire both Windows and Linux launchers (see below); bump `UaVer` whenever the remote script contract changes.
4. Live-test on the Proxmox Windows Server images before calling the ticket closed.

---

## 6. Wiring into the SC Tool Launcher (Windows + Linux)

Windows owns the catalog. Linux **parses** `ScToolLauncher/ScToolLauncher.ahk`; it does not keep a second product list. Keep them in sync by editing the AHK catalog and the Python bootstrap helpers together when bootstrap shape changes.

### Windows - `ScToolLauncher/ScToolLauncher.ahk`

For a **catalog product** (TeamViewer):

1. Bump `UaVer` on "Vulnerable software updater (catalog)".
2. Add a line to `Affects`.
3. Add `Label=Id` to `ProductList` (alphabetical by label; example `TeamViewer=TeamViewer`).

For a **new tool**:

1. Add a `Map(...)` under the right `Category` (`Forensics` or `Updates`).
2. Set `Fetch`, `Path`, `Script`, `UaPrefix`, `UaVer`, timeouts, `Flags`.
3. If ScreenConnect should use DownloadFile staging, extend the special-case path list next to NemesIIS / VulnSoftwareUpdate (and mirror in Linux).

### Linux - `linux/workshortcuts/sclauncher.py`

1. Confirm `parse_catalog` picks up the new AHK fields (`ProductList`, `Affects`, flags).
2. Keep product UI on **Listbox / radios** - **do not** use `ttk.Combobox` (XWayland drops clicks on the popdown).
3. Mirror DownloadFile bootstrap paths in `_download_body` when Windows special-cases a `Path`.
4. Automate format already uses DownloadFile + 64-bit `-File` for Contents tools.

### Version bumps

| What changed | Bump |
| --- | --- |
| Catalog script behavior / new Id | `$ScriptVersion` in `Update-VulnSoftware.ps1`, `$CatalogUpdated`, **and** launcher `UaVer` |
| Catalog content only (floor/URL/Id) | `$CatalogUpdated` (and `$ScriptVersion` / `UaVer` when behavior or bootstrap changes) |
| Standalone script behavior | Script version **and** that tool's `UaVer` |
| Launcher-only UX | Usually no script `UaVer` bump |

### Tests to add and run

| Area | What to run |
| --- | --- |
| Catalog helpers (floors, compare, ASCII) | `pwsh -Command "Invoke-Pester -Path VulnSoftwareUpdate/tests"` |
| Standalone suite | That folder's `*.Tests.ps1` (example: `NemesIIS/Repair-NemesIIS.Tests.ps1`) |
| Launcher sync / no Combobox / bootstrap | `python -m pytest linux/tests/test_sclauncher.py linux/tests/test_vulnsoftware_ascii.py` (plus existing ASCII tests for other suites) |
| Broader Linux suite | `python -m pytest linux/tests` when you touched shared launcher code |

---

## 7. Live testing

Fixes should be validated on the **Proxmox Windows Server 2016-2025 test VMs**, always starting from a **clean snapshot** before check-only and again before apply. Use the script's `RESULT:` line and ProgramData log as the source of truth during a run; Automate inventory can lag (see below).

### Verifying in ConnectWise Automate

After updating an application, Automate will not show the new version until:

1. Right-click the computer > **Software** > **Resend Software** so the Automate agent re-sends its software inventory.
2. Wait a bit, then refresh the dataview.

Until that inventory refresh lands, treat the remediation script's **`RESULT:`** line and its ProgramData log as the source of truth for whether the update succeeded.

### Proxmox test VMs

| VMID | Name | Role |
| --- | --- | --- |
| 155 | test-win2016 | Windows Server 2016 |
| 156 | test-win2019 | Windows Server 2019 |
| 157 | test-win2022 | Windows Server 2022 |
| 158 | test-win2025 | Windows Server 2025 |

- **Host:** Proxmox node `node-d`, storage `SSD4`.
- **Baseline snapshots:** `fresh` -> `pre-nemesiis` (IIS installed, unpatched). **Never delete or overwrite baselines.**
- **Access:** From Chris's Linux workstation, `ssh root@node-d` (key auth), then use `qm`. Run scripts in the guest with:

  ```text
  qm guest exec <vmid> -- powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand <UTF-16LE base64>
  ```

  Keep helper scripts under ~8 KB. Set `$ProgressPreference = 'SilentlyContinue'`.
- **Script under test:** `Net.WebClient.DownloadFile` from `raw.githubusercontent.com` pinned to a **commit SHA** into `C:\ProgramData\<Folder>\`. Record `Get-FileHash` of the downloaded file.
- **Long runs:** Launch detached via a wrapper that writes `Tag.log` and `Tag.exitcode`, then poll those files.
- **Pitfall:** `SSD4` can only roll back to the **most recent** snapshot. Delete your temp snapshot (after restoring to it) before rolling back to a baseline.
- **Patch runs:** 2016 / 2019 may reboot twice. Wait for a stable `LastBootUpTime` and for CBS `RebootPending` / WU `RebootRequired` to be false.
- **Refusal paths:** Test from the unpatched snapshot and by planting a `RebootRequired` key; verify IIS still serves (HTTP 200) and nothing changed.
- **Secrets / fixtures:** Generate in the guest; print only short SHA-256 fingerprints; grep outputs for planted strings; clean up and roll back after.
- **Clock:** The 2019 guest clock was about 7 hours ahead (expect skewed timestamps in logs).

### Suggested live passes

Suggested live pass for a catalog product like TeamViewer:

1. Restore a clean / baseline snapshot (never overwrite `fresh` or `pre-nemesiis`).
2. Install an affected build (or use a snapshot that already has one).
3. Paste **check-only** `-Product <Id>`; confirm `UPDATE_AVAILABLE` or `MANUAL` as expected; confirm `RESULT:` and ProgramData log.
4. Restore or continue; paste **update**; confirm `UPDATED` / version >= fixed floor; confirm Host/Full identity and ClientID/config still present for corporate installs.
5. Re-run check-only; confirm `UP_TO_DATE` and exit 0.
6. Negative checks: absent product -> `SKIPPED_NOT_INSTALLED`; QS/portable file -> REVIEW only and file still on disk.
7. If checking Automate's software list, Resend Software and refresh the dataview (see above).

Suggested live pass for a standalone suite like NemesIIS: follow that folder's README on each Server SKU from a clean snapshot, including Check-only and Repair, and confirm RESULT / exit matrix. Use the Proxmox procedure above for access, download pinning, long-run polling, and snapshot rollback.
