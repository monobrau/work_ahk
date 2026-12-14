"""Native SC Tool Launcher for Linux.

The tool list is ScToolLauncher/ScToolLauncher.ahk in this repo. This reads
that catalog and copies the same bootstrap the Windows picker copies
(ScreenConnect ``#!ps``, ConnectWise Automate, or plain PowerShell).
Windows does not use this module; ScToolLauncher.ahk owns the chord.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import tkinter as tk
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from tkinter import ttk

DEFAULT_OWNER = "monobrau"
DEFAULT_REPO = "work_ahk"
DEFAULT_REF = "main"

# Paste targets (Windows has had ScreenConnect vs PowerShell since ScToolLauncher
# landed in 6df87a6; Linux never ported that choice until this module grew it).
OUTPUT_FORMATS = ("screenconnect", "automate", "powershell")
_OUTPUT_FORMAT_ALIASES = {
    "screenconnect": "screenconnect",
    "sc": "screenconnect",
    "commands": "screenconnect",
    "#!ps": "screenconnect",
    "automate": "automate",
    "connectwise": "automate",
    "connectwise automate": "automate",
    "cwa": "automate",
    "powershell": "powershell",
    "plain": "powershell",
    "plain powershell": "powershell",
    "backstage": "powershell",
    "one line": "powershell",
    "one-liner": "powershell",
}
CATEGORY_ORDER = (
    "Updates",
    "ScreenConnect",
    "OEM",
    "Antivirus",
    "Hardening",
    "Agents",
    "Power",
    "Forensics",
    "Microsoft 365",
    "This PC",
    "Untested",
    "Clients",
)
# Within each category: root tools first, then folders A–Z.
# Within each folder (and at category root): case-insensitive name order, except
# these workflow chains stay in step order and sort as a block by their first name.
WORKFLOW_CHAINS = (
    ("Vulnerable software updater (catalog)", "Vulnerable Python cleanup"),
    ("EOL dependency use", "EOL dependency audit GPO"),
    (
        "Windows Update (quality)",
        "Windows Update (feature)",
        "Windows Update (BIOS / firmware)",
    ),
    ("Rogue instance IDs", "Remove rogue ScreenConnect"),
    ("Webroot fleet status", "Webroot uninstall GPO"),
    ("SentinelOne silent install", "SentinelOne unload (passphrase)"),
    ("ConnectSecure silent install", "ConnectSecure agent repair + reinstall"),
    (
        "Huntress silent install",
        "Verify scheduled reboot",
        "Cancel scheduled reboot",
    ),
    ("Automate agent uninstall", "Automate agent reinstall"),
    ("PUP remnant cleanup", "PUP install block"),
    ("Pale Moon Portable", "Run Pale Moon Portable"),
    (
        "RemoteOps enroll (token)",
        "RemoteOps remove",
        "Active Directory review (over tunnel)",
    ),
)
MAX_LENGTH = "200000"

_WORKFLOW_STEP: dict[str, tuple[str, int]] = {
    name: (chain[0].casefold(), index)
    for chain in WORKFLOW_CHAINS
    for index, name in enumerate(chain)
}

_PS5 = (
    "if($PSVersionTable.PSVersion.Major -lt 5){$exe=$null; foreach($c in @("
    '"$env:SystemRoot\\SysNative\\WindowsPowerShell\\v1.0\\powershell.exe",'
    '"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",'
    '"$env:SystemRoot\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe"))'
    "{if(Test-Path -LiteralPath $c){try{$v=& $c -NoProfile -Command '$PSVersionTable.PSVersion.Major'}"
    "catch{$v=0}; if(($v -as [int]) -ge 5){$exe=$c; break}}}; if(-not $exe)"
    "{throw 'PowerShell 5.1 required (this host has only 2.0). Install WMF 5.1.'}; "
    "& $exe -NoProfile -ExecutionPolicy Bypass -File $MyInvocation.MyCommand.Path; exit $LASTEXITCODE}; "
)
_TLS = (
    "try{[Net.ServicePointManager]::SecurityProtocol="
    "[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}"
)


class UnsupportedTool(Exception):
    """The Windows launcher builds this snippet from values typed into its window."""


@dataclass(frozen=True)
class ScTool:
    name: str
    category: str
    folder: str
    client: str
    summary: str
    fetch: str
    path: str
    script: str
    owner: str
    repo: str
    url: str
    ua_prefix: str
    ua_ver: str
    temp_name: str
    out_file: str
    exe_args: str
    default_args: str
    body: str
    clipboard_note: str
    flags: frozenset[str]
    timeout_scan: int
    timeout_update: int
    product_list: str = ""
    scan_body: str = ""
    apply_body: str = ""


@dataclass(frozen=True)
class ToolChoice:
    tool: ScTool
    scan: bool
    force: bool
    include_browsers: bool
    options: frozenset[str] = frozenset()
    fields: dict[str, str] = field(default_factory=dict)
    output_format: str = "screenconnect"


def normalize_output_format(value: object) -> str:
    """Map UI / persisted labels onto screenconnect | automate | powershell."""
    if value is None:
        return "screenconnect"
    key = str(value).strip().casefold()
    if not key:
        return "screenconnect"
    if key in _OUTPUT_FORMAT_ALIASES:
        return _OUTPUT_FORMAT_ALIASES[key]
    for alias, normalized in _OUTPUT_FORMAT_ALIASES.items():
        if alias in key:
            return normalized
    return "screenconnect"


def output_format_path() -> Path:
    from .paths import USER_DATA_DIR

    return USER_DATA_DIR / "sc_launcher_output_format"


def load_output_format() -> str:
    path = output_format_path()
    try:
        return normalize_output_format(path.read_text(encoding="utf-8").strip())
    except OSError:
        return "screenconnect"


def save_output_format(value: str) -> None:
    path = output_format_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(normalize_output_format(value) + "\n", encoding="utf-8")


def output_format_heading(fmt: str) -> str:
    fmt = normalize_output_format(fmt)
    if fmt == "automate":
        return "Find a tool, then copy a ConnectWise Automate PowerShell script."
    if fmt == "powershell":
        return "Find a tool, then copy a plain PowerShell snippet."
    return "Find a tool, then copy a ScreenConnect Commands snippet."


def output_format_paste_hint(fmt: str) -> str:
    fmt = normalize_output_format(fmt)
    if fmt == "automate":
        return "Paste it into Automate Execute Script -> PowerShell."
    if fmt == "powershell":
        return "Paste it into an elevated PowerShell console (or other RMM)."
    return "Paste it into ScreenConnect Commands."


def output_format_radio_specs() -> tuple[tuple[str, str], ...]:
    """(value, label) rows for the paste-format radios (Linux + Windows parity)."""
    return (
        ("screenconnect", "ScreenConnect"),
        ("automate", "ConnectWise Automate"),
        ("powershell", "Plain PowerShell"),
    )


def sc_tool_launcher_script(configured: str = "") -> Path | None:
    """The ScToolLauncher script, from config, this repo, or an older mytools checkout."""
    from .paths import REPO_ROOT

    candidates = [Path(configured)] if configured else []
    candidates.append(REPO_ROOT / "ScToolLauncher" / "ScToolLauncher.ahk")
    candidates.append(REPO_ROOT.parent / "mytools" / "ScToolLauncher" / "ScToolLauncher.ahk")
    candidates.append(Path.home() / "git" / "mytools" / "ScToolLauncher" / "ScToolLauncher.ahk")
    for path in candidates:
        if path.is_file():
            return path
    return None


def parse_catalog(text: str) -> list[ScTool]:
    """Tools in file order. The Help row is the Windows intro and is left out."""
    tools: list[ScTool] = []
    for body in _map_bodies(text):
        fields = _pairs(body)
        name = str(fields.get("Name", "")).strip()
        flags = frozenset(str(fields.get("Flags", "")).split())
        if not name or "Help" in flags:
            continue
        tools.append(
            ScTool(
                name=name,
                category=str(fields.get("Category", "Other")),
                folder=str(fields.get("Folder", "")),
                client=str(fields.get("Client", "")),
                summary=str(fields.get("Summary", "")),
                fetch=str(fields.get("Fetch", "Contents") or "Contents"),
                path=str(fields.get("Path", "")),
                script=str(fields.get("Script", "")),
                owner=str(fields.get("Owner", "")),
                repo=str(fields.get("Repo", "")),
                url=str(fields.get("Url", "")),
                ua_prefix=str(fields.get("UaPrefix", "")),
                ua_ver=str(fields.get("UaVer", "") or "1.0.0"),
                temp_name=str(fields.get("TempName", "")),
                out_file=str(fields.get("OutFile", "") or "C:\\Windows\\Temp\\tool.exe"),
                exe_args=str(fields.get("ExeArgList", "")),
                default_args=str(fields.get("DefaultArgs", "")),
                body=str(fields.get("Body", "")),
                clipboard_note=str(fields.get("ClipboardNote", "")),
                flags=flags,
                timeout_scan=_timeout(fields.get("TimeoutScan")),
                timeout_update=_timeout(fields.get("TimeoutUpdate")),
                product_list=str(fields.get("ProductList", "")),
                scan_body=str(fields.get("ScanBody", "")),
                apply_body=str(fields.get("ApplyBody", "")),
            )
        )
    return tools


def tool_label(tool: ScTool) -> str:
    group = tool.folder or tool.client
    if group:
        return f"{tool.category} — {group} — {tool.name}"
    return f"{tool.category} — {tool.name}"


def tool_group(tool: ScTool) -> str:
    """Subfolder under the category (Folder, else Client). Empty means category root."""
    return tool.folder or tool.client or ""


def tool_name_sort_key(name: str) -> tuple[str, int, str]:
    """Sort key for a display name: workflow chain block, else casefold(name)."""
    if name in _WORKFLOW_STEP:
        anchor, step = _WORKFLOW_STEP[name]
        return (anchor, step, name.casefold())
    return (name.casefold(), 0, name.casefold())


def category_rank(category: str) -> int:
    try:
        return CATEGORY_ORDER.index(category)
    except ValueError:
        return len(CATEGORY_ORDER)


def tool_display_sort_key(tool: ScTool) -> tuple:
    """Category order, root before folders, folders A–Z, then within-folder name key."""
    folder = tool_group(tool)
    folder_key = ("", "") if not folder else ("1", folder.casefold())
    return (
        category_rank(tool.category or "Other"),
        tool.category or "Other",
        folder_key,
        tool_name_sort_key(tool.name),
        tool.name,
    )


def tools_in_display_order(tools: list[ScTool]) -> list[ScTool]:
    """Stable, deterministic tree order shared with the Windows launcher."""
    return sorted(tools, key=tool_display_sort_key)


def tool_matches(tool: ScTool, query: str) -> bool:
    """Every word must appear in the name, summary, category, folder, or script."""
    hay = "\n".join(
        (tool.name, tool.summary, tool.category, tool.folder, tool.client, tool.path, tool.script)
    ).casefold()
    return all(token.casefold() in hay for token in query.split() if token.strip())


def populate_tool_tree(
    tree: ttk.Treeview,
    tools: list[ScTool],
    query: str = "",
) -> str:
    """Fill the category/folder Treeview. Returns the first matching tool iid when filtering."""
    tree.delete(*tree.get_children())
    filtering = bool(query.strip())
    matched = [
        (index, tool)
        for index, tool in enumerate(tools)
        if tool_matches(tool, query)
    ]
    matched.sort(key=lambda item: tool_display_sort_key(item[1]))
    grouped: dict[str, list[tuple[int, ScTool]]] = {}
    seen: list[str] = []
    for index, tool in matched:
        category = tool.category or "Other"
        if category not in grouped:
            grouped[category] = []
            seen.append(category)
        grouped[category].append((index, tool))
    categories = [name for name in CATEGORY_ORDER if name in grouped]
    categories.extend(name for name in seen if name not in categories)
    first_tool = ""
    for category in categories:
        category_id = tree.insert("", "end", text=category, open=filtering)
        folders: dict[str, str] = {}
        for index, tool in grouped[category]:
            parent = category_id
            folder = tool_group(tool)
            if folder:
                parent = folders.get(folder, "")
                if not parent:
                    parent = tree.insert(category_id, "end", text=folder, open=filtering)
                    folders[folder] = parent
            item = tree.insert(parent, "end", iid=f"tool:{index}", text=tool.name)
            if not first_tool:
                first_tool = item
    return first_tool if filtering else ""


def build_snippet(
    tool: ScTool,
    *,
    scan: bool,
    force: bool = False,
    include_browsers: bool = False,
    options: frozenset[str] | None = None,
    fields: dict[str, str] | None = None,
    output_format: str = "screenconnect",
) -> str:
    """Clipboard bootstrap for ScreenConnect, Automate, or plain PowerShell."""
    from .scfields import catalog_defaults_path, prepare_fields, special_body, validate_fields

    fmt = normalize_output_format(output_format)
    if tool.path == "PhpUse":
        raise UnsupportedTool(
            f"{tool.name} is assembled in the Windows launcher. Nothing was copied."
        )
    chosen = set(options or ())
    if force:
        chosen.add("Force")
    if include_browsers:
        chosen.add("IncludeBrowsers")
    chosen_options = frozenset(chosen)
    try:
        values = prepare_fields(tool.flags, fields, catalog_defaults_path(sc_tool_launcher_script("")))
        validate_fields(tool.flags, values, scan=scan, options=chosen_options)
    except ValueError as exc:
        raise UnsupportedTool(str(exc)) from exc
    # ScreenConnect keeps the PS 5.1 relaunch prologue; plain/Automate omit it
    # (matching Windows FmtBackstage / Automate Execute Script hosts).
    ps5 = _PS5 if fmt == "screenconnect" else ""
    built = special_body(tool.flags, values, scan=scan, options=chosen_options, ps5=ps5)
    if built is not None:
        body, wrapped = built
        if wrapped:
            return _reformat_prewrapped(body, fmt)
        return _finalize_snippet(tool, body, scan=scan, output_format=fmt)
    if tool.fetch == "Inline":
        if scan and tool.scan_body:
            body = tool.scan_body
        elif not scan and tool.apply_body:
            body = tool.apply_body
        else:
            body = tool.body
        if not body:
            raise UnsupportedTool(
                f"{tool.name} is assembled in the Windows launcher. Nothing was copied."
            )
    elif tool.fetch == "DownloadExe":
        if not tool.url:
            raise UnsupportedTool(f"{tool.name} has no download URL.")
        body = (
            f"{ps5}$ProgressPreference='SilentlyContinue'; {_TLS}; $url='{tool.url}'; "
            f"$out='{tool.out_file}'; Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing; "
            f"Start-Process -FilePath $out -ArgumentList {tool.exe_args} -Wait"
        )
    else:
        switches = _switches(
            tool,
            scan=scan,
            force=force,
            include_browsers=include_browsers,
            options=options,
            fields=values,
            output_format=fmt,
        )
        if fmt == "automate" and tool.fetch in ("Contents", "Raw", "IrmOutFile"):
            body = _automate_download_body(tool, switches)
            return _finalize_snippet(tool, body, scan=scan, output_format=fmt, body_complete=True)
        body = _download_body(tool, include_ps5=(fmt == "screenconnect")) + switches
    return _finalize_snippet(tool, body, scan=scan, output_format=fmt)


def option_specs(tool: ScTool) -> list[tuple[str, str]]:
    """Checkboxes the Windows launcher shows for this tool, in the same order."""
    flags = tool.flags
    rows: list[tuple[str, str]] = []
    if "Force" in flags:
        if "HuntressInstall" in flags:
            label = "Rip and replace (wipe leftover Huntress, then install now; no reboot)"
        elif "Reinstall" in flags:
            label = "Force (reinstall a probe agent)"
        elif "AutomateUninstall" in tool.path:
            label = "Force (uninstall a probe agent)"
        elif "HpImageAssistant" in tool.path:
            label = "Re-download HPIA"
        else:
            label = "Force (skip soft guards / re-run)"
        rows.append(("Force", label))
    if "ForceAppShutdown" in flags:
        rows.append(("ForceAppShutdown", "Close Office apps (Word, Excel, Outlook, …)"))
    if "IncludeBrowsers" in flags:
        rows.append(("IncludeBrowsers", "Include browsers (Chrome, Edge, Firefox)"))
    if "Uninstall" in flags:
        rows.append(("Uninstall", "Uninstall HP Support Assistant"))
    if "Detailed" in flags:
        rows.append(("Detailed", "Detailed Teams check (shortcuts count as fail)"))
    if "BlockReinstall" in flags:
        rows.append(("BlockReinstall", "Block Windows Update reinstall"))
    if "RemoveSupportAssistant" in flags:
        rows.append(("RemoveSupportAssistant", "Also remove HP Support Assistant"))
    if "ClearAllBackupContent" in flags:
        rows.append(("ClearAllBackupContent", "Clear entire Backup folder contents (not just CW/SC)"))
    if "SkipIfRunning" in flags:
        rows.append(("SkipIfRunning", "Only if agent is not running (fleet / scan-prep)"))
    if "ResetPlatform" in flags:
        rows.append(("ResetPlatform", "Nuclear: MpCmdRun -ResetPlatform"))
    if "AutoReboot" in flags:
        if "HuntressInstall" in flags:
            label = "Schedule SYSTEM install + cleanup + reboot at chosen time"
        else:
            label = "Auto reboot when required"
        rows.append(("AutoReboot", label))
    if "AllowServer" in flags:
        rows.append(("AllowServer", "Allow Windows Server (asks before copy)"))
    if "SkipFido" in flags:
        rows.append(("SkipFido", "Skip Fido (download the hosted ISO)"))
    if "SkipHosting" in flags:
        rows.append(("SkipHosting", "Skip IIS hosting bundle (do not restart IIS)"))
    if "IncludeSummary" in flags:
        rows.append(("IncludeSummary", "Include summary and suggestions"))
    if "SaveEvidence" in flags:
        rows.append(("SaveEvidence", "Save evidence first (before any change or restart)"))
    if "IgnoreExchange" in flags:
        rows.append(("IgnoreExchange", "Include Exchange servers in restart"))
    if "InterimMitigate" in flags:
        rows.append(("InterimMitigate", "Interim iis2bleed mitigate (disable HTTP/2+3)"))
    if "ConvertExplicitKeys" in flags:
        rows.append(
            ("ConvertExplicitKeys", "Convert explicit machineKey to AutoGen (single-server)")
        )
    return rows


def mode_labels(tool: ScTool) -> tuple[str | None, str | None]:
    """Scan and apply button text. None hides that button (scan-only or run-only)."""
    flags = tool.flags
    path = tool.path
    run_only = "RunOnly" in flags
    scan_only = "ScanOnly" in flags
    scan = "Scan only (no changes)"
    apply = "Apply changes (update / remove)"
    if "Remediate" in flags:
        scan, apply = "Scan only (report leftovers)", "Clean up / remediate"
    elif "Delete" in flags and "BackupsOnlyDefault" in flags:
        scan, apply = "Scan CW/SC files in Backup", "Remove CW/SC files from Backup"
    elif "Delete" in flags or "PositionalDry" in flags:
        scan, apply = "Scan only (dry-run)", "Remove matched items"
    elif run_only and "SentinelOneInstall" in flags:
        apply = "Silent install (token)"
    elif run_only and "SentinelOneUnload" in flags:
        apply = "Unload agent (passphrase)"
    elif run_only and "HuntressInstall" in flags:
        apply = "Silent install (/ACCT_KEY)"
    elif run_only and tool.fetch == "Inline":
        apply = "Run command"
    elif run_only and "ConnectSecure" in flags:
        apply = "Silent install (-c/-e/-j)"
    elif run_only and "HPbloatware" in tool.temp_name:
        apply = "Remove HP bloat / Wolf"
    elif run_only and tool.script == "Start-PaleMoonPortable.ps1":
        apply = "Launch Pale Moon"
    elif run_only and tool.script == "Get-EntraIntuneEvidence.ps1":
        apply = "Export to OneDrive"
    elif run_only and tool.script == "Export-M365AccessReview.ps1":
        apply = "Export workbook"
    elif run_only:
        apply = "Download and run"
    elif "PowerIdle" in flags:
        scan, apply = "Show plugged-in sleep and hibernate", "Set plugged-in sleep and hibernate to Never"
    elif "FastStartup" in flags:
        scan, apply = "Show Fast Startup", "Turn Fast Startup off"
    elif "EolAudit" in flags:
        scan, apply = "Measure log space (no audit changes)", "Audit sentinel DLLs"
    elif "EolAuditGpo" in flags:
        scan, apply = "Dry-run (no download, no GPO)", "Download script and create GPO"
    elif "PupBlock" in flags:
        scan, apply = "List program names (no block)", "Block these programs and warn"
    elif scan_only and tool.fetch == "Inline":
        scan = "Check pending reboot"
    elif scan_only:
        scan = "Find / report"
    else:
        scan, apply = "Scan only (no changes)", "Apply updates"
    if "ConnectSecure" in flags and "Remediate" in flags:
        scan, apply = "Check agent health", "Repair + reinstall"
    if "WindowsDefender" in path:
        scan, apply = "Check RTP + services", "Re-enable Defender RTP"
    if "AcrobatXiRemoval" in path:
        scan, apply = "Scan Acrobat XI + Foxit", "Uninstall Acrobat XI"
    if "Reinstall" in flags:
        scan, apply = "Scan server, location, cached MSI", "Reinstall from this PC"
    elif "AutomateUninstall" in path:
        scan, apply = "Scan Automate agent", "Uninstall Automate agent"
    if "WindowsUpdate" in path:
        if "-Firmware" in tool.default_args:
            scan, apply = "Scan BIOS / firmware", "Install firmware (no reboot unless option)"
        else:
            scan, apply = "Scan pending updates + pre-check", "Install (no reboot unless option)"
    if "MicrosoftEdgeUpdate" in path:
        scan, apply = "Check Edge version", "Update Microsoft Edge"
    if "PythonCleanup" in path:
        scan, apply = "List vulnerable Python", "Remove vulnerable Python"
    if "ScreenConnectRogueHunt" in path and "Remediate" in flags:
        scan, apply = "List rogue IDs", "Remove rogue installs"
    if "HpImageAssistant" in path:
        scan, apply = "List unattended SoftPaqs", "Install unattended SoftPaqs"
    if "OutlookDisableCache" in path:
        scan, apply = "Scan profiles and cache size", "Force online mode and delete cache"
    if "StaleUserProfile" in path:
        scan, apply = "List profiles that would be removed", "Remove those profiles"
    if "WinVerifyTrustPadding" in path:
        scan, apply = "Check padding registry", "Enable strict signature check"
    if "SpeculativeStoreBypass" in path:
        scan, apply = "Check SSBD mitigation", "Enable SSBD mitigation"
    if "MmioStaleData" in path:
        scan, apply = "Check MMIO mitigation", "Set MMIO registry keys"
    if "PowerShellV2Disable" in path:
        apply = "Disable PowerShell 2.0"
    if "PhpUse" in path:
        scan = "Check whether this host uses PHP"
    if "Delete" in flags and "Inky" in path:
        scan, apply = "List matching rules", "Delete matching rules"
    if "Delete" in flags and "EntraVendorAppRemoval" in path:
        scan, apply = "List matching apps", "Pick apps and delete"
    if "AdReview" in flags:
        apply = "Review AD over the tunnel"
    if "AutomateGpo" in flags:
        scan, apply = "Dry-run (transform only)", "Stage MSI + create GPO"
    if "ScreenConnectGpo" in flags:
        scan, apply = "Dry-run (no SYSVOL write)", "Stage MSI + create GPO"
    if "WebrootUninstallGpo" in flags:
        scan, apply = "Dry-run (print startup script)", "Create uninstall GPO"
    if scan_only:
        return scan, None
    if run_only:
        return None, apply
    return scan, apply


_BUTTON_CHARS = 32
# Left tree stays bounded so the Options column keeps usable width under pack/grid squeeze.
_LEFT_COL_MIN = 260
_RIGHT_COL_MIN = 380
_TREE_COL_WIDTH = 260
_TREE_COL_MIN = 180
_SEARCH_ENTRY_CHARS = 28

OMARCHY_NOTE = """Look at you, on Omarchy, about to ask where AutoHotkey went. It didn't come. This machine copies the snippet itself.

Ctrl+Alt+Shift+S. That's the whole ceremony. Categories are folders, so open one instead of scrolling a wall of headers. The column on the right belongs to the tool you actually picked. Pick ScreenConnect, ConnectWise Automate, or Plain PowerShell, then Copy scan or Copy apply. Paste where that format belongs.

Agent installs take a paste, same as Windows. ConnectSecure's portal script, the Automate ticket, tokens, passphrases. Fill the boxes. None of that is saved, and none of it is written to the log. I have standards.

PHP use still lives on the Windows launcher. Even I have limits.

You're welcome."""


def omarchy_note_path() -> Path:
    from .paths import USER_DATA_DIR

    return USER_DATA_DIR / "sc_launcher_omarchy_seen"


def omarchy_note_pending() -> bool:
    return not omarchy_note_path().is_file()


def dismiss_omarchy_note() -> None:
    path = omarchy_note_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("dismissed\n", encoding="utf-8")


def fit_button_label(text: str, width: int = _BUTTON_CHARS) -> str:
    """Break a label so each line fits inside a button of this many characters."""
    words = text.split()
    if not words:
        return text
    lines: list[str] = []
    line = words[0]
    for word in words[1:]:
        trial = f"{line} {word}"
        if len(trial) <= width:
            line = trial
        else:
            lines.append(line)
            line = word
    lines.append(line)
    return "\n".join(lines)


def _clipboard_text(widget: tk.Misc) -> str:
    try:
        return widget.clipboard_get()
    except tk.TclError:
        pass
    if not shutil.which("wl-paste"):
        return ""
    try:
        return subprocess.check_output(["wl-paste", "-n"], text=True, timeout=3)
    except (subprocess.SubprocessError, OSError):
        return ""


def _build_fields(
    tool: ScTool,
    parent: tk.Frame,
    field_vars: dict[str, tk.StringVar],
    field_checks: dict[str, tk.BooleanVar],
    field_texts: dict[str, tk.Text],
    summary: tk.Label,
    win: tk.Misc,
) -> None:
    from .scfields import (
        catalog_defaults_path,
        default_values,
        input_specs,
        parse_automate_deployment_ticket,
        parse_connectsecure_install_script,
    )

    defaults = default_values(tool.flags, catalog_defaults_path(sc_tool_launcher_script("")))
    if "AutomateGpo" in tool.flags:
        tk.Button(
            parent,
            text=fit_button_label("Paste deployment ticket"),
            width=_BUTTON_CHARS,
            anchor="w",
            justify="left",
            command=lambda: _paste_automate_ticket(field_vars, summary, win),
        ).pack(fill="x", pady=(0, 4))
    for spec in input_specs(tool.flags, tool.product_list):
        initial = defaults.get(spec.key, spec.default)
        if spec.kind == "check":
            var = tk.BooleanVar(value=initial != "0")
            field_checks[spec.key] = var
            tk.Checkbutton(
                parent,
                text=fit_button_label(spec.label),
                width=_BUTTON_CHARS,
                anchor="w",
                justify="left",
                variable=var,
            ).pack(anchor="w", fill="x")
            continue
        tk.Label(parent, text=fit_button_label(spec.label), anchor="w", justify="left").pack(anchor="w")
        if spec.kind == "multi":
            from .scfields import parse_product_multi, product_switch_value

            rows = parse_product_multi("|".join(spec.choices))
            box = tk.Listbox(parent, selectmode="extended", height=8, exportselection=False)
            for label, _ident in rows:
                box.insert("end", label)
            if rows:
                box.selection_set(0)
            var = tk.StringVar(value="")
            field_vars[spec.key] = var

            def sync(_event=None, box=box, rows=rows, var=var) -> None:
                labels = [box.get(index) for index in box.curselection()]
                var.set(product_switch_value(labels, rows))

            box.bind("<<ListboxSelect>>", sync)
            box.pack(fill="x", pady=(0, 2))
            continue
        if spec.kind == "lines":
            text = tk.Text(parent, height=4, width=_BUTTON_CHARS, wrap="word")
            if initial:
                text.insert("1.0", initial)
            text.pack(fill="x")
            field_texts[spec.key] = text
            if spec.key == "cs_script":
                tk.Button(
                    parent,
                    text=fit_button_label("Fill company, environment, and token"),
                    width=_BUTTON_CHARS,
                    anchor="w",
                    justify="left",
                    command=lambda: _fill_connectsecure(field_texts, field_vars, summary),
                ).pack(fill="x", pady=2)
            continue
        var = tk.StringVar(value=initial)
        field_vars[spec.key] = var
        if spec.kind == "choice":
            # Prefer inline radios / listbox over ttk.Combobox: XWayland drops
            # clicks on the Combobox override-redirect popdown when this dialog
            # is -topmost / -type dialog (Omarchy/Hyprland).
            if len(spec.choices) <= 6:
                choice_box = tk.Frame(parent)
                choice_box.pack(fill="x", pady=(0, 2))
                for choice in spec.choices:
                    tk.Radiobutton(
                        choice_box,
                        text=fit_button_label(choice),
                        width=_BUTTON_CHARS,
                        variable=var,
                        value=choice,
                        anchor="w",
                        justify="left",
                        highlightthickness=0,
                    ).pack(anchor="w", fill="x")
            else:
                box = tk.Listbox(
                    parent,
                    selectmode="browse",
                    height=min(len(spec.choices), 6),
                    exportselection=False,
                    highlightthickness=0,
                )
                for choice in spec.choices:
                    box.insert("end", choice)
                try:
                    index = list(spec.choices).index(initial)
                except ValueError:
                    index = 0
                if spec.choices:
                    box.selection_set(index)
                    box.see(index)
                    var.set(spec.choices[index])

                def sync(_event=None, box=box, var=var) -> None:
                    selected = box.curselection()
                    if selected:
                        var.set(box.get(selected[0]))

                box.bind("<<ListboxSelect>>", sync)
                box.pack(fill="x", pady=(0, 2))
        else:
            tk.Entry(
                parent,
                textvariable=var,
                width=_BUTTON_CHARS,
                show="*" if spec.kind == "secret" else "",
            ).pack(fill="x", pady=(0, 2))


def _fill_connectsecure(
    field_texts: dict[str, tk.Text],
    field_vars: dict[str, tk.StringVar],
    summary: tk.Label,
) -> None:
    from .scfields import parse_connectsecure_install_script

    script = field_texts["cs_script"].get("1.0", "end")
    parsed = parse_connectsecure_install_script(script)
    if not parsed["company"] or not parsed["env"] or not parsed["token"]:
        summary.config(text="Could not read -c, -e, and -j from the install script.")
        return
    field_vars["cs_company"].set(parsed["company"])
    field_vars["cs_env"].set(parsed["env"])
    field_vars["cs_token"].set(parsed["token"])
    summary.config(text=f"Parsed company {parsed['company']}, environment {parsed['env']}, token set. Not saved.")


def _paste_automate_ticket(field_vars: dict[str, tk.StringVar], summary: tk.Label, win: tk.Misc) -> None:
    from .scfields import parse_automate_deployment_ticket

    parsed = parse_automate_deployment_ticket(_clipboard_text(win))
    if not any(parsed.values()):
        summary.config(text="Copy the deployment ticket first.")
        return
    mapping = {
        "server": "auto_server",
        "locationId": "auto_loc_id",
        "token": "auto_token",
        "client": "auto_client",
        "locationName": "auto_loc_name",
    }
    for source, key in mapping.items():
        if parsed[source] and key in field_vars:
            field_vars[key].set(parsed[source])
    summary.config(text="Filled server, location, client, and token from the ticket. Not saved.")


@dataclass(frozen=True)
class ColorScheme:
    dark: bool
    bg: str
    fg: str
    field: str
    button: str
    select: str
    select_fg: str
    trough: str


def color_scheme(*, dark: bool) -> ColorScheme:
    """Adwaita-like colors. The window uses these so Tk does not stay light gray."""
    if dark:
        return ColorScheme(
            True, "#242424", "#f6f5f4", "#303030", "#3a3a3a", "#1c71d8", "#ffffff", "#1a1a1a"
        )
    return ColorScheme(
        False, "#fafafa", "#241f31", "#ffffff", "#e8e6e3", "#1c71d8", "#ffffff", "#d6d6d6"
    )


def portal_color_scheme(text: str) -> int | None:
    """xdg-desktop-portal prints ``v u 1``. 1 is dark, 2 is light, 0 is no preference."""
    parts = text.split()
    if len(parts) >= 3 and parts[0] == "v" and parts[1] == "u" and parts[2].isdigit():
        return int(parts[2])
    return None


def prefers_dark_from(*, portal: int | None, gsettings: str = "", kde: str = "") -> bool:
    """An explicit portal choice wins. Otherwise GNOME/Hyprland, then Plasma."""
    if portal == 1:
        return True
    if portal == 2:
        return False
    if "prefer-dark" in gsettings:
        return True
    for raw in kde.splitlines():
        line = raw.strip()
        if line.startswith(("ColorScheme=", "LookAndFeelPackage=")):
            if "dark" in line.split("=", 1)[1].lower():
                return True
    return False


def desktop_color_scheme() -> ColorScheme:
    return color_scheme(dark=_desktop_prefers_dark())


def _desktop_prefers_dark() -> bool:
    return prefers_dark_from(
        portal=_portal_color_scheme(),
        gsettings=_gsettings_color_scheme(),
        kde=_kde_color_scheme(),
    )


def _portal_color_scheme() -> int | None:
    try:
        done = subprocess.run(
            [
                "busctl",
                "--user",
                "call",
                "org.freedesktop.portal.Desktop",
                "/org/freedesktop/portal/desktop",
                "org.freedesktop.portal.Settings",
                "ReadOne",
                "ss",
                "org.freedesktop.appearance",
                "color-scheme",
            ],
            capture_output=True,
            text=True,
            timeout=2,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode:
        return None
    return portal_color_scheme(done.stdout)


def _gsettings_color_scheme() -> str:
    try:
        done = subprocess.run(
            ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
            capture_output=True,
            text=True,
            timeout=2,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout or ""


def _kde_color_scheme() -> str:
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    chunks: list[str] = []
    for path in (config_home / "kdeglobals", config_home / "kdedefaults" / "kdeglobals"):
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(chunks)


def apply_color_scheme(widget: tk.Misc, scheme: ColorScheme) -> None:
    """Paint a launcher window and the controls inside it."""
    _style_for(widget, scheme)
    _paint(widget, scheme, top=True)


def _style_for(widget: tk.Misc, scheme: ColorScheme) -> None:
    style = ttk.Style(widget)
    try:
        if style.theme_use() != "clam":
            style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(
        "WorkShortcuts.Treeview",
        background=scheme.field,
        fieldbackground=scheme.field,
        foreground=scheme.fg,
        bordercolor=scheme.button,
        lightcolor=scheme.field,
        darkcolor=scheme.field,
    )
    style.map(
        "WorkShortcuts.Treeview",
        background=[("selected", scheme.select)],
        foreground=[("selected", scheme.select_fg)],
    )


def _paint(widget: tk.Misc, scheme: ColorScheme, *, top: bool = False) -> None:
    kind = widget.winfo_class()
    if kind == "Treeview":
        try:
            widget.configure(style="WorkShortcuts.Treeview")
        except tk.TclError:
            pass
    else:
        options = _classic_colors(kind, scheme, top=top)
        if options:
            try:
                widget.configure(**options)
            except tk.TclError:
                pass
    for child in widget.winfo_children():
        _paint(child, scheme)


def _classic_colors(kind: str, scheme: ColorScheme, *, top: bool) -> dict[str, object]:
    if top or kind in ("Frame", "Labelframe", "Toplevel", "WorkShortcutsDialog"):
        return {"bg": scheme.bg}
    if kind == "Label":
        return {"bg": scheme.bg, "fg": scheme.fg}
    if kind == "Button":
        return {
            "bg": scheme.button,
            "fg": scheme.fg,
            "activebackground": scheme.select,
            "activeforeground": scheme.select_fg,
            "highlightbackground": scheme.bg,
        }
    if kind == "Listbox":
        return {
            "bg": scheme.field,
            "fg": scheme.fg,
            "selectbackground": scheme.select,
            "selectforeground": scheme.select_fg,
            "highlightbackground": scheme.button,
            "highlightthickness": 0,
        }
    if kind == "Entry":
        return {
            "bg": scheme.field,
            "fg": scheme.fg,
            "insertbackground": scheme.fg,
            "highlightbackground": scheme.button,
        }
    if kind == "Text":
        return {"bg": scheme.field, "fg": scheme.fg, "insertbackground": scheme.fg}
    if kind in ("Checkbutton", "Radiobutton"):
        return {
            "bg": scheme.bg,
            "fg": scheme.fg,
            "selectcolor": scheme.field,
            "activebackground": scheme.bg,
            "activeforeground": scheme.fg,
            "highlightbackground": scheme.bg,
            "highlightthickness": 0,
        }
    if kind == "Scrollbar":
        return {"bg": scheme.button, "troughcolor": scheme.trough, "activebackground": scheme.select}
    if kind == "Canvas":
        return {"bg": scheme.bg, "highlightbackground": scheme.bg, "highlightthickness": 0}
    return {}


@dataclass
class RightColumn:
    """Right pane: scrollable options above action buttons pinned to the bottom."""

    summary: tk.Label
    fields_box: tk.Frame
    checks: tk.Frame
    buttons: tk.Frame
    canvas: tk.Canvas
    scrollbar: tk.Scrollbar
    host: tk.Frame
    refresh_scroll: Callable[[], None]


def _pack_pady_total(widget: tk.Misc) -> int:
    """Top+bottom pady from pack_info. A bare value means that many pixels on each side."""
    pady = widget.pack_info().get("pady", 0)
    if isinstance(pady, (tuple, list)):
        return int(pady[0]) + int(pady[1])
    if isinstance(pady, str):
        parts = pady.split()
        if len(parts) == 2:
            return int(float(parts[0])) + int(float(parts[1]))
        return int(float(parts[0])) * 2
    return int(pady) * 2


def needed_right_column_height(column: RightColumn) -> int:
    """Pixels required so the current options, summary, and buttons fit without scrolling.

    Does not mutate canvas height: Canvas ignores create_window content for reqheight, so
    this sums options chrome + content bbox + bottom-pinned buttons instead.
    """
    column.refresh_scroll()
    bbox = column.canvas.bbox("all")
    content_h = max(int(bbox[3] - bbox[1]) if bbox is not None else 0, 1)
    options = column.summary.master
    top = 0
    for child in options.pack_slaves():
        if child is column.host:
            break
        top += int(child.winfo_reqheight()) + _pack_pady_total(child)
    return top + content_h + int(column.buttons.winfo_reqheight()) + _pack_pady_total(column.buttons)


def canvas_meets_action_buttons(column: RightColumn, *, slack: int = 2) -> bool:
    """True when the options canvas reaches the action buttons (no dead gap above them)."""
    gap = int(column.buttons.winfo_rooty()) - (
        int(column.canvas.winfo_rooty()) + int(column.canvas.winfo_height())
    )
    return gap <= _pack_pady_total(column.buttons) + slack


def lock_right_column_size(
    right: tk.Frame,
    column: RightColumn,
    *,
    content_height: int,
    peer_height: int,
    max_height: int,
) -> int:
    """Lock width/height so options fit on open, match the left pane, and stay on-screen."""
    height = min(max(int(content_height), int(peer_height), 1), max(int(max_height), 1))
    width = max(
        int(right.winfo_reqwidth()),
        int(right.winfo_width()),
        int(column.buttons.winfo_reqwidth()) + 8,
        int(column.summary.winfo_reqwidth()) + 8,
        _RIGHT_COL_MIN,
    )
    right.configure(width=width, height=height)
    right.pack_propagate(False)
    right.grid_propagate(False)
    right.update_idletasks()
    sync_right_text_wrap(column, width)
    column.refresh_scroll()
    return height


def sync_option_host_packing(column: RightColumn) -> None:
    """Repack option hosts so empty frames do not keep a stale reqheight.

    Tk leaves a Frame's requested size after its children are destroyed. Measuring
    every tool at open (including tall ones) then selecting a short tool would
    otherwise leave a large blank gap above the checkbox/controls.
    """
    fields_box = column.fields_box
    checks = column.checks
    has_fields = bool(fields_box.winfo_children())
    has_checks = bool(checks.winfo_children())
    fields_box.pack_forget()
    checks.pack_forget()
    if has_fields:
        fields_box.pack(fill="x", anchor="nw")
    if has_checks:
        checks.pack(fill="x", anchor="nw")


def sync_right_text_wrap(column: RightColumn, width: int | None = None) -> None:
    """Wrap description / option labels to the rendered right-pane width."""
    if width is None:
        width = max(int(column.summary.master.winfo_width()), int(column.canvas.winfo_width()), 1)
    wrap = max(int(width) - 12, 100)
    try:
        if int(column.summary.cget("wraplength") or 0) != wrap:
            column.summary.configure(wraplength=wrap)
    except tk.TclError:
        pass
    for host in (column.fields_box, column.checks):
        for child in host.winfo_children():
            _set_wraplength(child, wrap)
            for grand in child.winfo_children():
                _set_wraplength(grand, wrap)


def _set_wraplength(widget: tk.Misc, wrap: int) -> None:
    try:
        if "wraplength" not in widget.keys():
            return
        if int(widget.cget("wraplength") or 0) != wrap:
            widget.configure(wraplength=wrap)
    except tk.TclError:
        return


def _cancel_idle(widget: tk.Misc, slot: dict[str, object], key: str = "after_id") -> None:
    after_id = slot.get(key)
    if after_id is None:
        return
    slot[key] = None
    try:
        widget.after_cancel(after_id)  # type: ignore[arg-type]
    except (tk.TclError, ValueError):
        pass


def _schedule_idle(widget: tk.Misc, slot: dict[str, object], fn: Callable[[], None], key: str = "after_id") -> None:
    """Collapse bursts of <Configure> work into a single after_idle pass."""
    _cancel_idle(widget, slot, key)

    def run() -> None:
        slot[key] = None
        fn()

    try:
        slot[key] = widget.after_idle(run)
    except tk.TclError:
        fn()


# Scrollbar show/hide hysteresis (px): hide only when clearly fitting, show when clearly overflowing.
# Showing the bar narrows the canvas (taller wrapped text); hiding widens it (shorter text).
# Show slack must clear Tk's occasional 1–2px reqheight noise so short tools do not keep a
# stray bar under Hyprland/XWayland; hide slack still prevents show/hide oscillation.
_SCROLL_SHOW_SLACK = 4
_SCROLL_HIDE_SLACK = 20


def _inner_content_height(inner: tk.Misc) -> int:
    """Height of packed option hosts only — ignores stale Frame reqheight after tool switches."""
    total = 0
    try:
        slaves = list(inner.pack_slaves())  # type: ignore[attr-defined]
    except tk.TclError:
        return 1
    for child in slaves:
        try:
            total += int(child.winfo_reqheight()) + _pack_pady_total(child)
        except tk.TclError:
            continue
    return max(total, 1)


def bind_tree_row_sync(frame: tk.Misc, tree: ttk.Treeview) -> Callable[[], None]:
    """Keep Treeview ``height`` matched to the frame without re-entrant <Configure> loops.

    ttk.Treeview ignores vertical stretch for its row count, so a gray band appears unless
    ``height`` tracks the frame. Mutations must be idle-coalesced and equality-cached so
    ``tree.configure(height=...)`` cannot nest back into the same handler.
    """
    state: dict[str, object] = {"busy": False, "after_id": None, "rows": None}

    def apply() -> None:
        if state["busy"]:
            return
        state["busy"] = True
        try:
            avail = max(int(frame.winfo_height()), 1)
            row_h = 20
            try:
                kids = tree.get_children("")
                bbox = tree.bbox(kids[0]) if kids else None
                if bbox and int(bbox[3]) > 0:
                    row_h = max(int(bbox[3]), 12)
            except tk.TclError:
                pass
            rows = max(8, avail // row_h)
            if state["rows"] == rows:
                return
            try:
                if int(tree.cget("height")) != rows:
                    tree.configure(height=rows)
            except tk.TclError:
                return
            state["rows"] = rows
        finally:
            state["busy"] = False

    def on_configure(_event: object = None) -> None:
        _schedule_idle(frame, state, apply)

    frame.bind("<Configure>", on_configure)
    return apply


def build_right_column(parent: tk.Misc) -> RightColumn:
    """Pack action buttons on the bottom edge; options expand and scroll above them."""
    buttons = tk.Frame(parent)
    buttons.pack(side="bottom", fill="x", pady=(8, 0))

    options = tk.Frame(parent)
    options.pack(side="top", fill="both", expand=True)
    tk.Label(options, text="Options", anchor="w").pack(anchor="w")
    summary = tk.Label(options, text="", wraplength=_RIGHT_COL_MIN - 12, justify="left", anchor="nw")
    summary.pack(fill="x", pady=(4, 4))

    host = tk.Frame(options)
    host.pack(fill="both", expand=True)
    host.grid_rowconfigure(0, weight=1)
    host.grid_columnconfigure(0, weight=1)
    canvas = tk.Canvas(host, highlightthickness=0, borderwidth=0)
    scroll = tk.Scrollbar(host, orient="vertical", command=canvas.yview)
    canvas.grid(row=0, column=0, sticky="nsew")
    canvas.configure(yscrollcommand=scroll.set)

    inner = tk.Frame(canvas)
    window_id = canvas.create_window((0, 0), window=inner, anchor="nw")
    fields_box = tk.Frame(inner)
    fields_box.pack(fill="x", anchor="nw")
    checks = tk.Frame(inner)
    checks.pack(fill="x", anchor="nw")

    column = RightColumn(
        summary=summary,
        fields_box=fields_box,
        checks=checks,
        buttons=buttons,
        canvas=canvas,
        scrollbar=scroll,
        host=host,
        refresh_scroll=lambda: None,
    )

    # Layout slot: re-entrancy guard + idle coalesce + last-applied fingerprint.
    layout: dict[str, object] = {
        "busy": False,
        "after_id": None,
        "last": None,
        "scroll_shown": False,
        "settle": 0,
    }
    wrap_slot: dict[str, object] = {"after_id": None}

    def apply_scroll_layout() -> None:
        if layout["busy"]:
            return
        layout["busy"] = True
        try:
            # Refresh geometry while busy=True. <Configure> handlers only schedule
            # after_idle work, so update_idletasks cannot re-enter this apply path
            # the way the old synchronous binding did on Hyprland/XWayland.
            try:
                canvas.update_idletasks()
                inner.update_idletasks()
            except tk.TclError:
                pass
            width = max(int(canvas.winfo_width()), 1)
            # Prefer packed-children height over inner.winfo_reqheight()/bbox: after a tall
            # tool, Tk can leave a stale reqheight that falsely keeps the scrollbar visible.
            content_h = _inner_content_height(inner)
            view_h = max(int(canvas.winfo_height()), 1)
            shown = bool(layout["scroll_shown"]) or bool(scroll.winfo_ismapped())
            if shown:
                want_scroll = content_h > max(view_h - _SCROLL_HIDE_SLACK, 1)
            else:
                want_scroll = content_h > view_h + _SCROLL_SHOW_SLACK
            wrap_basis = max(width, int(options.winfo_width()), 1)
            wrap = max(wrap_basis - 12, 100)
            fingerprint = (width, content_h, want_scroll, wrap, shown)
            if fingerprint == layout["last"]:
                return

            prev = layout["last"]
            prev_tuple = prev if isinstance(prev, tuple) else None
            if prev_tuple is None or prev_tuple[0] != width or prev_tuple[1] != content_h:
                # Size the embedded window to content height so short tools stay top-aligned
                # (a stale tall height would leave a vertical gap above the controls).
                canvas.itemconfigure(window_id, width=width, height=content_h)
            # scrollregion follows the sized window; do not max() with a stale tall bbox.
            canvas.configure(scrollregion=(0, 0, width, content_h))

            if want_scroll != shown:
                if want_scroll:
                    scroll.grid(row=0, column=1, sticky="ns")
                elif scroll.winfo_ismapped():
                    scroll.grid_remove()
            layout["scroll_shown"] = want_scroll

            sync_right_text_wrap(column, wrap_basis)
            layout["last"] = fingerprint

            # Wraplength can change content height; settle in a later idle pass (not nested).
            settled = int(layout["settle"] or 0)
            new_h = _inner_content_height(inner)
            if abs(new_h - content_h) > 1 and settled < 2:
                layout["settle"] = settled + 1
                layout["last"] = None
                _schedule_idle(host, layout, apply_scroll_layout)
            else:
                layout["settle"] = 0
        finally:
            layout["busy"] = False

    def on_scroll_configure(_event: object = None) -> None:
        _schedule_idle(host, layout, apply_scroll_layout)

    def on_options_configure(_event: object = None) -> None:
        def _wrap() -> None:
            sync_right_text_wrap(column)
            _schedule_idle(host, layout, apply_scroll_layout)

        _schedule_idle(options, wrap_slot, _wrap)

    column.refresh_scroll = apply_scroll_layout
    inner.bind("<Configure>", on_scroll_configure)
    canvas.bind("<Configure>", on_scroll_configure)
    host.bind("<Configure>", on_scroll_configure)
    options.bind("<Configure>", on_options_configure)

    def _on_mousewheel(event: tk.Event) -> str | None:
        delta = getattr(event, "delta", 0)
        if delta:
            canvas.yview_scroll(int(-delta / 120), "units")
        elif getattr(event, "num", None) == 4:
            canvas.yview_scroll(-1, "units")
        elif getattr(event, "num", None) == 5:
            canvas.yview_scroll(1, "units")
        return "break"

    for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        canvas.bind(sequence, _on_mousewheel)
        inner.bind(sequence, _on_mousewheel)

    return column


_open_launcher: tk.Misc | None = None


def launcher_minimize_addresses(clients: object, *, pid: int, title: str) -> set[str]:
    """Addresses of this launcher that Omarchy has already sent to the dock."""
    found: set[str] = set()
    if not isinstance(clients, list):
        return found
    for client in clients:
        if not isinstance(client, dict) or client.get("pid") != pid or client.get("title") != title:
            continue
        address = str(client.get("address") or "")
        if address and _client_is_minimized(client):
            found.add(address)
    return found


def launcher_minimize_requested(clients: object, *, pid: int, title: str, ignore: set[str]) -> bool:
    """True when the title-bar minimize button just parked this launcher in the dock."""
    if not isinstance(clients, list):
        return False
    for client in clients:
        if not isinstance(client, dict) or client.get("pid") != pid or client.get("title") != title:
            continue
        address = str(client.get("address") or "")
        if address and address not in ignore and _client_is_minimized(client):
            return True
    return False


def _client_is_minimized(client: dict) -> bool:
    tags = client.get("tags") or []
    if any(str(tag).startswith("omarchy-minimized-from-") for tag in tags):
        return True
    workspace = client.get("workspace") or {}
    return isinstance(workspace, dict) and workspace.get("name") == "special:minimized"


def _hypr_clients() -> list:
    signature = os.environ.get("HYPRLAND_INSTANCE_SIGNATURE")
    if not signature:
        return []
    runtime = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    path = Path(runtime) / "hypr" / signature / ".socket.sock"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            sock.connect(str(path))
            sock.sendall(b"j/clients")
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        parsed = json.loads(b"".join(chunks).decode())
    except (OSError, json.JSONDecodeError, UnicodeError):
        return []
    return parsed if isinstance(parsed, list) else []


def hide_when_minimized(win: tk.Misc) -> None:
    """Omarchy's minimize button parks a window in the dock. Hide the launcher instead."""

    def on_unmap(event: tk.Event) -> None:
        if event.widget is not win:
            return
        try:
            if win.winfo_exists() and win.state() == "iconic":
                win.destroy()
        except tk.TclError:
            return

    win.bind("<Unmap>", on_unmap, add="+")
    if not os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
        return
    title = win.title()
    ignore = launcher_minimize_addresses(_hypr_clients(), pid=os.getpid(), title=title)

    def check() -> None:
        try:
            if not win.winfo_exists():
                return
            if launcher_minimize_requested(_hypr_clients(), pid=os.getpid(), title=title, ignore=ignore):
                win.destroy()
                return
            win.after(200, check)
        except tk.TclError:
            return

    win.after(200, check)


def hide_open_launcher() -> bool:
    """Close the tool launcher if it is up. The same chord opens it and hides it."""
    win = _open_launcher
    if win is None:
        return False
    try:
        if not win.winfo_exists():
            return False
    except tk.TclError:
        return False

    def close() -> None:
        try:
            if win.winfo_exists():
                win.destroy()
        except tk.TclError:
            pass

    try:
        win.after(0, close)
    except tk.TclError:
        return False
    return True


def reload_catalog(tools: list[ScTool], path: Path) -> str | None:
    """Replace tools with a fresh read of ScToolLauncher.ahk. An error leaves the list as it was."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return f"Could not reload {path.name}: {exc}"
    fresh = parse_catalog(text)
    if not fresh:
        return f"No tools were found in {path.name}."
    tools[:] = fresh
    return None


def pick_tool(
    root: tk.Misc,
    tools: list[ScTool],
    display: str | None,
    xauthority: str | None,
    catalog: Path | None = None,
) -> ToolChoice | None:
    """Searchable picker. Scan copies a no-change snippet. Apply copies the change snippet."""
    from .dialogs import _new_dialog, _place_on_active_monitor

    global _open_launcher
    win = _new_dialog(root, "SC Tool Launcher")
    hide_when_minimized(win)
    win.withdraw()
    _open_launcher = win
    scheme = desktop_color_scheme()
    result: dict[str, ToolChoice | None] = {"choice": None}

    format_var = tk.StringVar(value=load_output_format())
    heading = tk.Label(
        win,
        text=output_format_heading(format_var.get()),
        anchor="w",
        justify="left",
        wraplength=_LEFT_COL_MIN + _RIGHT_COL_MIN,
    )
    heading.pack(anchor="w", fill="x", padx=10, pady=(10, 2))
    format_row = tk.Frame(win)
    format_row.pack(anchor="w", fill="x", padx=10, pady=(0, 4))
    tk.Label(format_row, text="Paste format", anchor="w").pack(anchor="w")
    radios = tk.Frame(format_row)
    radios.pack(anchor="w", fill="x")

    def sync_format_chrome(*_args: object) -> None:
        fmt = normalize_output_format(format_var.get())
        if format_var.get() != fmt:
            format_var.set(fmt)
        heading.config(text=output_format_heading(fmt))
        save_output_format(fmt)

    for value, label in output_format_radio_specs():
        tk.Radiobutton(
            radios,
            text=label,
            value=value,
            variable=format_var,
            anchor="w",
            command=sync_format_chrome,
        ).pack(anchor="w")
    format_var.trace_add("write", sync_format_chrome)

    body = tk.Frame(win)
    body.pack(fill="both", expand=True, padx=10, pady=(0, 10))
    # Grid: left stays bounded; right takes leftover width so Options/buttons do not clip.
    body.grid_columnconfigure(0, weight=0, minsize=_LEFT_COL_MIN)
    body.grid_columnconfigure(1, weight=1, minsize=_RIGHT_COL_MIN)
    body.grid_rowconfigure(0, weight=1)
    left = tk.Frame(body)
    left.grid(row=0, column=0, sticky="nsew")
    right = tk.Frame(body)
    right.grid(row=0, column=1, sticky="nsew", padx=(12, 0))

    tk.Label(left, text="Tool (expand a category)", anchor="w").pack(anchor="w")
    query = tk.StringVar()
    tk.Entry(left, textvariable=query, width=_SEARCH_ENTRY_CHARS).pack(fill="x", pady=(4, 0))

    frame = tk.Frame(left)
    frame.pack(fill="both", expand=True, pady=(6, 0))
    scroll = tk.Scrollbar(frame)
    scroll.pack(side="right", fill="y")
    tree = ttk.Treeview(frame, height=18, show="tree", selectmode="browse", yscrollcommand=scroll.set)
    tree.column("#0", width=_TREE_COL_WIDTH, minwidth=_TREE_COL_MIN, stretch=True)
    tree.pack(side="left", fill="both", expand=True)
    scroll.config(command=tree.yview)

    column = build_right_column(right)
    summary = column.summary
    fields_box = column.fields_box
    checks = column.checks
    buttons = column.buttons
    opt_vars: dict[str, tk.BooleanVar] = {}
    field_vars: dict[str, tk.StringVar] = {}
    field_checks: dict[str, tk.BooleanVar] = {}
    field_texts: dict[str, tk.Text] = {}

    def selected() -> ScTool | None:
        picked = tree.selection()
        if not picked or not str(picked[0]).startswith("tool:"):
            return None
        return tools[int(str(picked[0]).split(":", 1)[1])]

    def checked_options() -> frozenset[str]:
        return frozenset(key for key, var in opt_vars.items() if var.get())

    def choose(scan: bool) -> None:
        tool = selected()
        if tool is None:
            return
        options = checked_options()
        values = {key: var.get().strip() for key, var in field_vars.items()}
        values.update({key: "1" if var.get() else "0" for key, var in field_checks.items()})
        values.update({key: widget.get("1.0", "end").strip() for key, widget in field_texts.items()})
        fmt = normalize_output_format(format_var.get())
        save_output_format(fmt)
        result["choice"] = ToolChoice(
            tool,
            scan,
            force="Force" in options,
            include_browsers="IncludeBrowsers" in options,
            options=options,
            fields=values,
            output_format=fmt,
        )
        win.destroy()

    btn_scan = tk.Button(buttons, command=lambda: choose(True))
    btn_apply = tk.Button(buttons, command=lambda: choose(False))
    btn_cancel = tk.Button(buttons, text="Cancel", command=win.destroy)
    btn_reload = tk.Button(buttons, command=lambda: reload_script())

    def show_button(button: tk.Button, label: str) -> None:
        button.config(
            text=fit_button_label(label),
            width=_BUTTON_CHARS,
            anchor="w",
            justify="left",
        )
        button.pack(fill="x", pady=2)

    def show_selection(_event: object = None, tool: ScTool | None = None) -> None:
        for child in checks.winfo_children():
            child.destroy()
        for child in fields_box.winfo_children():
            child.destroy()
        opt_vars.clear()
        field_vars.clear()
        field_checks.clear()
        field_texts.clear()
        btn_scan.pack_forget()
        btn_apply.pack_forget()
        btn_cancel.pack_forget()
        btn_reload.pack_forget()
        if _event is not None or tool is None and tree.selection():
            tool = selected()
        if tool is None and query.get().strip() and not tree.get_children():
            summary.config(text="No matching tools")
        else:
            summary.config(text=tool.summary if tool else "Expand a category and select a tool.")
        if tool is None:
            show_button(btn_cancel, "Cancel")
            show_button(btn_reload, "Reload")
            sync_option_host_packing(column)
            sync_right_text_wrap(column)
            column.refresh_scroll()
            return
        scan_label, apply_label = mode_labels(tool)
        if scan_label:
            show_button(btn_scan, scan_label)
        if apply_label:
            show_button(btn_apply, apply_label)
        show_button(btn_cancel, "Cancel")
        show_button(btn_reload, "Reload")
        _build_fields(tool, fields_box, field_vars, field_checks, field_texts, summary, win)
        for key, label in option_specs(tool):
            var = tk.BooleanVar(value=key == "SkipIfRunning")
            opt_vars[key] = var

            def toggle(changed: str = key) -> None:
                if "HuntressInstall" not in tool.flags:
                    return
                if changed == "Force" and opt_vars["Force"].get() and "AutoReboot" in opt_vars:
                    opt_vars["AutoReboot"].set(False)
                elif changed == "AutoReboot" and opt_vars["AutoReboot"].get() and "Force" in opt_vars:
                    opt_vars["Force"].set(False)

            tk.Checkbutton(
                checks,
                text=fit_button_label(label),
                width=_BUTTON_CHARS,
                anchor="w",
                justify="left",
                variable=var,
                command=toggle,
            ).pack(anchor="w", fill="x")
        sync_option_host_packing(column)
        sync_right_text_wrap(column)
        column.refresh_scroll()
        apply_color_scheme(win, scheme)

    def refill(*_args: object, paint: bool = True) -> None:
        first_tool = populate_tool_tree(tree, tools, query.get())
        if first_tool:
            tree.selection_set(first_tool)
            tree.focus(first_tool)
            tree.see(first_tool)
        if paint:
            show_selection()

    def select_named(name: str) -> None:
        for index, tool in enumerate(tools):
            item = f"tool:{index}"
            if tool.name != name or not tree.exists(item):
                continue
            parent = tree.parent(item)
            while parent:
                tree.item(parent, open=True)
                parent = tree.parent(parent)
            tree.selection_set(item)
            tree.focus(item)
            tree.see(item)
            return

    def reload_script() -> None:
        if catalog is None:
            summary.config(text="This list has no script to reload.")
            apply_color_scheme(win, scheme)
            return
        current = selected()
        name = current.name if current is not None else ""
        error = reload_catalog(tools, catalog)
        if error:
            summary.config(text=error)
            apply_color_scheme(win, scheme)
            return
        refill(paint=False)
        if name:
            select_named(name)
        show_selection()

    def lock_right_column() -> None:
        # Size to the tallest tool so options rarely need a scrollbar on open,
        # while keeping action buttons pinned and the canvas as a shrink fallback.
        # Width is locked so the column does not collapse (default frame width is 0).
        right.pack_propagate(True)
        tallest = 0
        for tool in tools:
            show_selection(tool=tool)
            win.update_idletasks()
            tallest = max(tallest, needed_right_column_height(column))
        show_selection()
        win.update_idletasks()
        tallest = max(tallest, needed_right_column_height(column))
        peer = max(left.winfo_reqheight(), left.winfo_height(), 1)
        overhead = max(win.winfo_reqheight() - max(right.winfo_reqheight(), 1), 0)
        max_h = max(120, win.winfo_screenheight() - 80 - overhead)
        lock_right_column_size(
            right,
            column,
            content_height=tallest,
            peer_height=peer,
            max_height=max_h,
        )

    # ttk.Treeview keeps a fixed row count; grow/shrink it so the white list fills
    # the left pane. Idle-coalesced + equality-cached so height mutations cannot
    # re-enter <Configure> (Hyprland/XWayland RecursionError).
    sync_tree_rows = bind_tree_row_sync(frame, tree)
    fill_slot: dict[str, object] = {"busy": False, "after_id": None, "last_h": None}

    def sync_column_fill() -> None:
        # Keep the locked right pane matched to the body so left/right share a bottom
        # edge after window resize, and the options canvas always meets the buttons.
        # Horizontal split is owned by body grid (left weight 0, right weight 1).
        if fill_slot["busy"]:
            return
        fill_slot["busy"] = True
        try:
            body_h = max(int(body.winfo_height()), 1)
            if body_h > 1 and fill_slot["last_h"] != body_h and int(right.winfo_height()) != body_h:
                right.configure(height=body_h)
                fill_slot["last_h"] = body_h
            sync_right_text_wrap(column, max(int(right.winfo_width()), 1))
            sync_tree_rows()
            column.refresh_scroll()
        finally:
            fill_slot["busy"] = False

    def on_body_configure(_event: object = None) -> None:
        _schedule_idle(body, fill_slot, sync_column_fill)

    refill()
    query.trace_add("write", refill)
    tree.bind("<<TreeviewSelect>>", show_selection)
    tree.bind("<Double-Button-1>", lambda _event: choose(btn_scan.winfo_ismapped()) if selected() else None)
    win.protocol("WM_DELETE_WINDOW", win.destroy)
    win.bind("<Escape>", lambda _event: win.destroy())
    body.bind("<Configure>", on_body_configure)
    tree.focus_set()
    lock_right_column()
    win.minsize(_LEFT_COL_MIN + _RIGHT_COL_MIN + 48, 360)
    _place_on_active_monitor(win, display, xauthority)
    apply_color_scheme(win, scheme)
    win.update_idletasks()
    sync_column_fill()
    column.refresh_scroll()
    win.deiconify()
    win.focus_force()
    win.after_idle(sync_column_fill)
    try:
        win.wait_window()
    finally:
        if _open_launcher is win:
            _open_launcher = None
    return result["choice"]


def _tool_url(tool: ScTool) -> str:
    owner = tool.owner or DEFAULT_OWNER
    repo = tool.repo or DEFAULT_REPO
    url = tool.url
    if not url:
        if tool.fetch == "Raw":
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/main/{tool.script}"
        else:
            prefix = f"{tool.path}/{tool.script}" if tool.path else tool.script
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/{DEFAULT_REF}/{prefix}"
    if "CacheBust" in tool.flags:
        url += f"?v={tool.ua_ver}"
    return url


def _stage_dir_name(tool: ScTool) -> str:
    """ASCII ProgramData folder for DownloadFile staging (Automate / NemesIIS)."""
    if tool.path == "NemesIIS":
        return "NemesIIS-Repair"
    raw = tool.path or tool.ua_prefix or tool.repo or "ScToolLauncher"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-")
    return cleaned or "ScToolLauncher"


def _download_body(tool: ScTool, *, include_ps5: bool = True) -> str:
    url = _tool_url(tool)
    ps5 = _PS5 if include_ps5 else ""
    # NemesIIS short #1 bootstrap matching NemesIIS/ScreenConnect-Commands.ps1
    # DownloadFile + 64-bit -File (avoids 32-bit Defender Commando.B!ml on
    # scriptblock::Create(DownloadString) under SysWOW64\\powershell.exe).
    if tool.path == "NemesIIS":
        script_name = tool.script
        return (
            "[Net.ServicePointManager]::SecurityProtocol="
            "[Net.ServicePointManager]::SecurityProtocol -bor 3072; "
            "$d=Join-Path $env:ProgramData 'NemesIIS-Repair'; "
            "New-Item -ItemType Directory -Force -Path $d|Out-Null; "
            f"$f=Join-Path $d '{script_name}'; "
            f"(New-Object Net.WebClient).DownloadFile('{url}',$f); "
            "$ps=Join-Path $env:windir 'SysNative\\WindowsPowerShell\\v1.0\\powershell.exe'; "
            "if(-not(Test-Path -LiteralPath $ps))"
            "{$ps=Join-Path $env:windir 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'}; "
            "& $ps -NoProfile -ExecutionPolicy Bypass -File $f"
        )
    if tool.fetch == "IrmOutFile":
        temp = tool.temp_name or tool.script
        return (
            f"{ps5}Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force; {_TLS}; "
            f"$ProgressPreference='SilentlyContinue'; $out=Join-Path $env:TEMP '{temp}'; "
            f"Invoke-RestMethod -Uri '{url}' -OutFile $out; & $out"
        )
    if tool.fetch == "Raw":
        return (
            f"{ps5}{_TLS}; $url='{url}'; $script=(Invoke-WebRequest -Uri $url -UseBasicParsing).Content; "
            "& ([ScriptBlock]::Create($script))"
        )
    ua_prefix = tool.ua_prefix or tool.repo or DEFAULT_REPO
    ua = f"{ua_prefix}/{tool.ua_ver}"
    return (
        f"{ps5}$ProgressPreference='SilentlyContinue'; {_TLS}; $wc=New-Object Net.WebClient; "
        f"$wc.Encoding=[Text.Encoding]::UTF8; "
        f"$wc.Headers.Add('User-Agent','{ua}'); $wc.Headers.Add('Accept','application/vnd.github.raw'); "
        f"$script=$wc.DownloadString('{url}'); "
        "if ($script -match '(?i)<html|github.com/login|&redirect') { throw 'Download returned HTML, not a script.' }; "
        "& ([scriptblock]::Create($script))"
    )


def _switch_tokens(switches: str) -> list[str]:
    """Split a leading-space switch string into PowerShell argument tokens."""
    text = switches.strip()
    if not text:
        return []
    tokens: list[str] = []
    i = 0
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        if text[i] == "'":
            i += 1
            chars: list[str] = []
            while i < len(text):
                if text[i] == "'" and i + 1 < len(text) and text[i + 1] == "'":
                    chars.append("'")
                    i += 2
                    continue
                if text[i] == "'":
                    i += 1
                    break
                chars.append(text[i])
                i += 1
            tokens.append("'" + "".join(chars).replace("'", "''") + "'")
            continue
        start = i
        while i < len(text) and not text[i].isspace():
            i += 1
        tokens.append(text[start:i])
    return tokens


def _ps_single_quoted(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _automate_download_body(tool: ScTool, switches: str) -> str:
    """Multi-line Automate Execute Script body: DownloadFile + 64-bit -File + exit.

    Matches NemesIIS/Automate-Commands.ps1, generalized to every Contents/Raw/Irm tool.
    Never uses DownloadString|iex (Defender Trojan:Win32/Commando.B!ml).
    """
    url = _tool_url(tool)
    stage = _stage_dir_name(tool)
    script_name = tool.script or tool.temp_name or "tool.ps1"
    if not script_name.lower().endswith(".ps1"):
        script_name = f"{script_name}.ps1"
    tokens = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "$f"]
    for tok in _switch_tokens(switches):
        tokens.append(tok if tok.startswith("'") else tok)
    # $f must stay unquoted in the argList source; other tokens are literals.
    rendered: list[str] = []
    for tok in tokens:
        if tok == "$f":
            rendered.append("$f")
        elif tok.startswith("'"):
            rendered.append(tok)
        else:
            rendered.append(_ps_single_quoted(tok))
    arg_list = ",".join(rendered)
    return "\n".join(
        [
            "[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072",
            f"$d=Join-Path $env:ProgramData '{stage}'",
            "New-Item -ItemType Directory -Force -Path $d|Out-Null",
            f"$f=Join-Path $d '{script_name}'",
            f"(New-Object Net.WebClient).DownloadFile('{url}',$f)",
            "$ps=Join-Path $env:windir 'SysNative\\WindowsPowerShell\\v1.0\\powershell.exe'",
            "if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'}",
            f"$argList=@({arg_list})",
            "& $ps @argList",
            "exit $LASTEXITCODE",
        ]
    )


def _switches(
    tool: ScTool,
    *,
    scan: bool,
    force: bool,
    include_browsers: bool,
    options: frozenset[str] | None = None,
    fields: dict[str, str] | None = None,
    output_format: str = "screenconnect",
) -> str:
    flags = tool.flags
    fmt = normalize_output_format(output_format)
    chosen = set(options or ())
    if force:
        chosen.add("Force")
    if include_browsers:
        chosen.add("IncludeBrowsers")
    if "PositionalDry" in flags:
        return " dry" if scan else " 1"
    parts: list[str] = []
    if "CheckOnly" in flags and scan:
        parts.append("-CheckOnly")
    if "PupBlock" in flags:
        parts.append("-CheckOnly" if scan else "-Enable")
    if "EolAudit" in flags:
        parts.append("-Action Measure" if scan else "-Action Watch")
    if "Remediate" in flags and not scan:
        parts.append("-Remediate")
    if "Reinstall" in flags and not scan:
        parts.append("-Reinstall")
    if "Detailed" in chosen and "Detailed" in flags:
        parts.append("-Detailed")
    if "IncludeSummary" in chosen and "IncludeSummary" in flags:
        parts.append("-IncludeSummary")
    if "SaveEvidence" in chosen and "SaveEvidence" in flags:
        parts.append("-SaveEvidence")
    if "IgnoreExchange" in chosen and "IgnoreExchange" in flags:
        parts.append("-IgnoreExchange")
    if "InterimMitigate" in chosen and "InterimMitigate" in flags:
        parts.append("-InterimMitigate")
    if "ConvertExplicitKeys" in chosen and "ConvertExplicitKeys" in flags:
        parts.append("-ConvertExplicitKeysToAutoGen")
    if "Delete" in flags and not scan:
        parts.append("-Delete")
    if "BackupsOnlyDefault" in flags:
        parts.append("-BackupsOnly")
        if "ClearAllBackupContent" in chosen:
            parts.append("-ClearAllBackupContent")
    if "Force" in chosen and "Force" in flags:
        parts.append("-Force")
    if "ForceAppShutdown" in chosen and "ForceAppShutdown" in flags:
        parts.append("-ForceAppShutdown")
    if "IncludeBrowsers" in chosen and "IncludeBrowsers" in flags:
        parts.append("-IncludeBrowsers")
    if "Uninstall" in chosen and "Uninstall" in flags:
        parts.append("-Uninstall")
    if "BlockReinstall" in chosen and "BlockReinstall" in flags:
        parts.append("-BlockReinstall")
    if "RemoveSupportAssistant" in chosen and "RemoveSupportAssistant" in flags:
        parts.append("-RemoveSupportAssistant")
    if "SkipIfRunning" in chosen and "SkipIfRunning" in flags:
        parts.append("-SkipIfRunning")
    if "ResetPlatform" in chosen and "ResetPlatform" in flags and not scan:
        parts.append("-ResetPlatform")
    if "AutoReboot" in chosen and "AutoReboot" in flags and not scan:
        parts.append("-Reboot")
    if "AllowServer" in chosen and "AllowServer" in flags:
        parts.append("-AllowServer")
    if "SkipHosting" in chosen and "SkipHosting" in flags:
        parts.append("-SkipHosting")
    from .scfields import append_field_switches

    append_field_switches(flags, parts, fields or {}, scan=scan, product_list=tool.product_list)
    if tool.default_args:
        parts.append(tool.default_args)
    if "SkipFido" in chosen and "SkipFido" in flags:
        parts = [part.replace("-IsoFallbackUrl", "-IsoUrl") for part in parts]
    # Repair-NemesIIS.ps1 re-fetches helpers using -GitHubRef when not on main.
    if tool.script == "Repair-NemesIIS.ps1" and DEFAULT_REF != "main":
        parts.append(f"-GitHubRef {DEFAULT_REF}")
    # Match Windows BuildSwitches: ScreenConnect/Automate use -Exit; plain PS
    # uses -NoExit only when the tool opts in via the NoExit flag.
    if tool.fetch == "Contents" and "BackstageOnly" not in flags:
        if fmt in ("screenconnect", "automate"):
            parts.append("-Exit")
        elif "NoExit" in flags:
            parts.append("-NoExit")
    if not parts:
        return ""
    return " " + " ".join(parts)


def _reformat_prewrapped(body: str, output_format: str) -> str:
    """Strip ScreenConnect #! headers from special_body snippets for other targets."""
    fmt = normalize_output_format(output_format)
    if fmt == "screenconnect":
        return body
    lines = body.splitlines()
    i = 0
    if lines and lines[0].startswith("#!"):
        i = 1
        while i < len(lines) and (
            lines[i].startswith("#timeout=") or lines[i].startswith("#maxlength=")
        ):
            i += 1
    text = "\n".join(lines[i:]).lstrip("\n")
    if fmt == "automate" and text and "exit $LASTEXITCODE" not in text:
        text = text.rstrip() + "\nexit $LASTEXITCODE"
    return text


def _finalize_snippet(
    tool: ScTool,
    body: str,
    *,
    scan: bool,
    output_format: str,
    body_complete: bool = False,
) -> str:
    """Apply the paste-target wrapper. ScreenConnect output stays byte-identical."""
    fmt = normalize_output_format(output_format)
    if "BackstageOnly" in tool.flags:
        return body
    if fmt == "automate":
        text = body if body_complete else body
        if not body_complete and "exit $LASTEXITCODE" not in text:
            text = text.rstrip() + "\nexit $LASTEXITCODE"
        return text
    if fmt == "powershell":
        return body
    timeout = tool.timeout_scan if scan else tool.timeout_update
    text = f"#!ps\n#timeout={timeout}\n#maxlength={MAX_LENGTH}\n{body}"
    note = tool.clipboard_note
    if note and ("AlwaysNote" in tool.flags or ("RebootAdvisory" in tool.flags and not scan)):
        text += f"\n# {note}"
    return text


def _wrap(tool: ScTool, body: str, *, scan: bool) -> str:
    """ScreenConnect Commands wrapper (kept for older call sites / tests)."""
    return _finalize_snippet(tool, body, scan=scan, output_format="screenconnect")


def _timeout(value: object) -> int:
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return 300000


def _map_bodies(text: str) -> list[str]:
    start = text.find("Tools := [")
    if start < 0:
        return []
    i = text.find("[", start) + 1
    depth = 1
    bodies: list[str] = []
    in_str = False
    quote = ""
    while i < len(text) and depth:
        if in_str:
            i = _skip_string(text, i, quote)
            in_str = False
            continue
        ch = text[i]
        if ch in "\"'":
            in_str = True
            quote = ch
            i += 1
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        elif depth == 1 and text.startswith("Map(", i):
            body, i = _read_map(text, i)
            bodies.append(body)
            continue
        i += 1
    return bodies


def _read_map(text: str, i: int) -> tuple[str, int]:
    i = text.find("(", i)
    start = i + 1
    depth = 1
    i += 1
    in_str = False
    quote = ""
    while i < len(text) and depth:
        if in_str:
            i = _skip_string(text, i, quote)
            in_str = False
            continue
        ch = text[i]
        if ch in "\"'":
            in_str = True
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:i], i + 1
        i += 1
    return text[start:], i


def _skip_string(text: str, i: int, quote: str) -> int:
    """i is the first character inside the quote that text[i-1] opened."""
    while i < len(text):
        ch = text[i]
        if ch == "`" and i + 1 < len(text):
            i += 2
            continue
        if ch == quote:
            if i + 1 < len(text) and text[i + 1] == quote:
                i += 2
                continue
            return i + 1
        i += 1
    return i


def _pairs(body: str) -> dict[str, str | int]:
    pairs: dict[str, str | int] = {}
    i = 0
    while i < len(body):
        if body[i] != '"':
            i += 1
            continue
        key, i = _read_quoted(body, i)
        while i < len(body) and body[i] in " \t\r\n":
            i += 1
        if i >= len(body) or body[i] != ",":
            continue
        i += 1
        while i < len(body) and body[i] in " \t\r\n":
            i += 1
        if i < len(body) and body[i] in "\"'":
            value, i = _read_quoted(body, i)
            pairs[key] = value
        elif i < len(body) and body[i].isdigit():
            end = i + 1
            while end < len(body) and body[end].isdigit():
                end += 1
            pairs[key] = int(body[i:end])
            i = end
    return pairs


def _read_quoted(text: str, i: int) -> tuple[str, int]:
    quote = text[i]
    i += 1
    chars: list[str] = []
    while i < len(text):
        ch = text[i]
        if ch == "`" and i + 1 < len(text):
            chars.append({"n": "\n", "r": "\r", "t": "\t"}.get(text[i + 1], text[i + 1]))
            i += 2
            continue
        if ch == quote:
            if i + 1 < len(text) and text[i + 1] == quote:
                chars.append(quote)
                i += 2
                continue
            return "".join(chars), i + 1
        chars.append(ch)
        i += 1
    return "".join(chars), i
