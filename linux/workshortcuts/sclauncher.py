"""Native SC Tool Launcher for Linux.

The tool list stays in mytools ScToolLauncher.ahk. This reads that catalog and
copies the same ScreenConnect ``#!ps`` bootstrap the Windows picker copies.
Windows does not use this module; ScToolLauncher.ahk already owns the chord.
"""

from __future__ import annotations

import tkinter as tk
from dataclasses import dataclass
from pathlib import Path

DEFAULT_OWNER = "monobrau"
DEFAULT_REPO = "mytools"
DEFAULT_REF = "main"
MAX_LENGTH = "200000"

# These snippets are filled from values typed in the Windows window.
_NEEDS_TYPED_VALUES = frozenset(
    {
        "HuntressInstall",
        "SentinelOneInstall",
        "SentinelOneUnload",
        "ConnectSecure",
        "RemoteOpsEnroll",
        "RemoteOpsRemove",
        "AutomateGpo",
        "ScreenConnectGpo",
        "WebrootUninstallGpo",
        "EolAuditGpo",
        "AdReview",
    }
)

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


@dataclass(frozen=True)
class ToolChoice:
    tool: ScTool
    scan: bool
    force: bool
    include_browsers: bool


def sc_tool_launcher_script(configured: str = "") -> Path | None:
    """The ScToolLauncher script, from config or the mytools checkout next to this repo."""
    from .paths import REPO_ROOT

    candidates = [Path(configured)] if configured else []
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
            )
        )
    return tools


def tool_label(tool: ScTool) -> str:
    group = tool.folder or tool.client
    if group:
        return f"{tool.category} — {group} — {tool.name}"
    return f"{tool.category} — {tool.name}"


def tool_matches(tool: ScTool, query: str) -> bool:
    """Every word must appear in the name, summary, category, folder, or script."""
    hay = "\n".join(
        (tool.name, tool.summary, tool.category, tool.folder, tool.client, tool.path, tool.script)
    ).casefold()
    return all(token.casefold() in hay for token in query.split() if token.strip())


def build_snippet(
    tool: ScTool,
    *,
    scan: bool,
    force: bool = False,
    include_browsers: bool = False,
) -> str:
    """A ScreenConnect Commands snippet. Paste it on the Commands tab."""
    missing = tool.flags & _NEEDS_TYPED_VALUES
    if missing or tool.path == "PhpUse":
        raise UnsupportedTool(
            f"{tool.name} needs a token or other value that stays in the Windows launcher. Nothing was copied."
        )
    if tool.fetch == "Inline":
        if not tool.body:
            raise UnsupportedTool(
                f"{tool.name} is assembled in the Windows launcher. Nothing was copied."
            )
        body = tool.body
    elif tool.fetch == "DownloadExe":
        if not tool.url:
            raise UnsupportedTool(f"{tool.name} has no download URL.")
        body = (
            f"{_PS5}$ProgressPreference='SilentlyContinue'; {_TLS}; $url='{tool.url}'; "
            f"$out='{tool.out_file}'; Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing; "
            f"Start-Process -FilePath $out -ArgumentList {tool.exe_args} -Wait"
        )
    else:
        switches = _switches(tool, scan=scan, force=force, include_browsers=include_browsers)
        body = _download_body(tool) + switches
    return _wrap(tool, body, scan=scan)


def pick_tool(root: tk.Misc, tools: list[ScTool], display: str | None, xauthority: str | None) -> ToolChoice | None:
    """Searchable picker. Scan copies a no-change snippet. Apply copies the change snippet."""
    from .dialogs import _new_dialog, _place_on_active_monitor

    win = _new_dialog(root, "SC Tool Launcher")
    result: dict[str, ToolChoice | None] = {"choice": None}
    shown: list[ScTool] = []

    tk.Label(win, text="Find a tool, then copy a ScreenConnect Commands snippet.").pack(anchor="w", padx=10, pady=(10, 4))
    query = tk.StringVar()
    tk.Entry(win, textvariable=query, width=72).pack(fill="x", padx=10)

    frame = tk.Frame(win)
    frame.pack(fill="both", expand=True, padx=10, pady=6)
    scroll = tk.Scrollbar(frame)
    scroll.pack(side="right", fill="y")
    box = tk.Listbox(frame, height=16, width=72, yscrollcommand=scroll.set)
    box.pack(side="left", fill="both", expand=True)
    scroll.config(command=box.yview)

    summary = tk.Label(win, text="", wraplength=520, justify="left", anchor="w")
    summary.pack(fill="x", padx=10)
    force = tk.BooleanVar(value=False)
    browsers = tk.BooleanVar(value=False)
    checks = tk.Frame(win)
    checks.pack(anchor="w", padx=10, pady=4)
    tk.Checkbutton(checks, text="Force", variable=force).pack(side="left")
    tk.Checkbutton(checks, text="Include browsers", variable=browsers).pack(side="left", padx=12)

    def selected() -> ScTool | None:
        picked = box.curselection()
        if not picked or picked[0] >= len(shown):
            return None
        return shown[picked[0]]

    def refill(*_args: object) -> None:
        shown.clear()
        box.delete(0, "end")
        for tool in tools:
            if tool_matches(tool, query.get()):
                shown.append(tool)
                box.insert("end", tool_label(tool))
        if shown:
            box.selection_set(0)
            box.activate(0)
            show_summary()

    def show_summary(_event: object = None) -> None:
        tool = selected()
        summary.config(text=tool.summary if tool else "No matching tools")

    def choose(scan: bool) -> None:
        tool = selected()
        if tool is None:
            return
        result["choice"] = ToolChoice(tool, scan, force.get(), browsers.get())
        win.destroy()

    refill()
    query.trace_add("write", refill)
    box.bind("<<ListboxSelect>>", show_summary)
    box.bind("<Double-Button-1>", lambda _event: choose(True))

    buttons = tk.Frame(win)
    buttons.pack(pady=(4, 10))
    tk.Button(buttons, text="Copy scan", command=lambda: choose(True), width=14).pack(side="left", padx=6)
    tk.Button(buttons, text="Copy apply", command=lambda: choose(False), width=14).pack(side="left", padx=6)
    tk.Button(buttons, text="Cancel", command=win.destroy, width=14).pack(side="left", padx=6)
    win.protocol("WM_DELETE_WINDOW", win.destroy)
    win.bind("<Escape>", lambda _event: win.destroy())
    box.focus_set()
    _place_on_active_monitor(win, display, xauthority)
    win.focus_force()
    win.wait_window()
    return result["choice"]


def _download_body(tool: ScTool) -> str:
    owner = tool.owner or DEFAULT_OWNER
    repo = tool.repo or DEFAULT_REPO
    url = tool.url
    if not url:
        if tool.fetch == "Raw":
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/main/{tool.script}"
        else:
            prefix = f"{tool.path}/{tool.script}" if tool.path else tool.script
            url = f"https://api.github.com/repos/{owner}/{repo}/contents/{prefix}?ref={DEFAULT_REF}"
    if "CacheBust" in tool.flags:
        url += f"?v={tool.ua_ver}"
    if tool.fetch == "IrmOutFile":
        temp = tool.temp_name or tool.script
        return (
            f"{_PS5}Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force; {_TLS}; "
            f"$ProgressPreference='SilentlyContinue'; $out=Join-Path $env:TEMP '{temp}'; "
            f"Invoke-RestMethod -Uri '{url}' -OutFile $out; & $out"
        )
    if tool.fetch == "Raw":
        return (
            f"{_PS5}{_TLS}; $url='{url}'; $script=(Invoke-WebRequest -Uri $url -UseBasicParsing).Content; "
            "& ([ScriptBlock]::Create($script))"
        )
    ua_prefix = tool.ua_prefix or tool.repo or DEFAULT_REPO
    ua = f"{ua_prefix}/{tool.ua_ver}"
    return (
        f"{_PS5}$ProgressPreference='SilentlyContinue'; {_TLS}; $wc=New-Object Net.WebClient; "
        f"$wc.Headers.Add('User-Agent','{ua}'); $wc.Headers.Add('Accept','application/vnd.github.raw'); "
        f"$script=$wc.DownloadString('{url}'); "
        "if ($script -match '(?i)<html|github.com/login|&redirect') { throw 'Download returned HTML, not a script.' }; "
        "& ([scriptblock]::Create($script))"
    )


def _switches(tool: ScTool, *, scan: bool, force: bool, include_browsers: bool) -> str:
    flags = tool.flags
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
    if "Delete" in flags and not scan:
        parts.append("-Delete")
    if "BackupsOnlyDefault" in flags:
        parts.append("-BackupsOnly")
    if force and "Force" in flags:
        parts.append("-Force")
    if include_browsers and "IncludeBrowsers" in flags:
        parts.append("-IncludeBrowsers")
    if "Vendor" in flags and not scan and "-Force" not in parts:
        parts.append("-Force")
    if "SkipIfRunning" in flags:
        parts.append("-SkipIfRunning")
    if "StaleAge" in flags:
        parts.append("-Months 2")
    if tool.default_args:
        parts.append(tool.default_args)
    if tool.fetch == "Contents":
        parts.append("-Exit")
    if not parts:
        return ""
    return " " + " ".join(parts)


def _wrap(tool: ScTool, body: str, *, scan: bool) -> str:
    timeout = tool.timeout_scan if scan else tool.timeout_update
    text = f"#!ps\n#timeout={timeout}\n#maxlength={MAX_LENGTH}\n{body}"
    note = tool.clipboard_note
    if note and ("AlwaysNote" in tool.flags or ("RebootAdvisory" in tool.flags and not scan)):
        text += f"\n# {note}"
    return text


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
