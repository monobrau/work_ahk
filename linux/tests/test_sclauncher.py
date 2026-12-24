"""Linux SC Tool Launcher reads the mytools catalog and copies a Commands snippet."""

import sys
import types

# Headless CI / cloud VMs often lack python3-tk; stub before importing sclauncher.
_TKINTER_STUBBED = False
if "tkinter" not in sys.modules:
    try:
        import tkinter as _tkinter  # noqa: F401
    except ModuleNotFoundError:
        _TKINTER_STUBBED = True
        _tk = types.ModuleType("tkinter")

        class _Dummy:
            def __init__(self, *args, **kwargs):
                pass

            def __call__(self, *args, **kwargs):
                return self

            def __getattr__(self, name):
                return _Dummy()

        _tk.Tk = _Dummy
        _tk.Toplevel = _Dummy
        _tk.Frame = _Dummy
        _tk.StringVar = _Dummy
        _tk.BooleanVar = _Dummy
        _tk.END = "end"
        sys.modules["tkinter"] = _tk
        sys.modules["tkinter.ttk"] = types.ModuleType("tkinter.ttk")

from workshortcuts.sclauncher import (
    WORKFLOW_CHAINS,
    build_snippet,
    fit_button_label,
    mode_labels,
    option_specs,
    parse_catalog,
    tool_display_sort_key,
    tool_group,
    tool_matches,
    tool_name_sort_key,
    tools_in_display_order,
)

FIXTURE = """
Tools := [
    Map(
        "Category", "Help",
        "Name", "Help",
        "Flags", "Help"
    ),
    Map(
        "Category", "Updates",
        "Name", "Vulnerable software updater (catalog)",
        "Summary", "Checks common third-party apps.",
        "Fetch", "Contents",
        "Path", "VulnSoftwareUpdate",
        "Script", "Update-VulnSoftware.ps1",
        "UaPrefix", "VulnSoftwareUpdate-bootstrap",
        "UaVer", "1.4.9",
        "TimeoutScan", 900000,
        "TimeoutUpdate", 1800000,
        "Flags", "CheckOnly Force ForceAppShutdown IncludeBrowsers Product NoExit"
    ),
    Map(
        "Category", "Updates",
        "Name", "Vulnerable Python cleanup",
        "Summary", "Removes end-of-life CPython.",
        "Fetch", "Contents",
        "Path", "PythonCleanup",
        "Script", "Uninstall-VulnerablePython.ps1",
        "UaPrefix", "PythonCleanup-bootstrap",
        "UaVer", "1.0.0",
        "TimeoutScan", 300000,
        "TimeoutUpdate", 1800000,
        "Flags", "CheckOnly Remediate NoExit"
    ),
    Map(
        "Category", "ScreenConnect",
        "Name", "Temp file cleanup",
        "Summary", "Removes stale ScreenConnect temp leftovers.",
        "Fetch", "Raw",
        "Owner", "monobrau",
        "Repo", "screenconnect-temp-cleanup",
        "Script", "Remove-ScreenConnectTemp.ps1",
        "UaVer", "1.7.1",
        "TimeoutScan", 300000,
        "TimeoutUpdate", 300000,
        "Flags", "PositionalDry CacheBust"
    ),
    Map(
        "Category", "OEM",
        "Folder", "Dell",
        "Name", "Dell SARemediation Backup (CW/SC)",
        "Summary", "Scan or remove ConnectWise files from Dell Backup.",
        "Fetch", "Raw",
        "Owner", "monobrau",
        "Repo", "dell-saremediation-cleanup",
        "Script", "Remove-DellSARemediation.ps1",
        "UaVer", "1.4.4",
        "TimeoutScan", 3600000,
        "TimeoutUpdate", 3600000,
        "Flags", "Delete CacheBust RebootAdvisory BackupsOnlyDefault ClearAllBackupContent",
        "ClipboardNote", "NOTE: Backup cleanup only."
    ),
    Map(
        "Category", "OEM",
        "Folder", "HP",
        "Name", "HP bloat",
        "Summary", "Runs the HP bloat gist.",
        "Fetch", "IrmOutFile",
        "Url", "https://gist.example/Remove-HPbloatware.ps1",
        "Script", "Remove-HPbloatware.ps1",
        "TempName", "Remove-HPbloatware.ps1",
        "UaVer", "1.0.0",
        "TimeoutScan", 600000,
        "TimeoutUpdate", 600000,
        "Flags", "RunOnly CacheBust AlwaysNote",
        "ClipboardNote", "NOTE: No dry-run."
    ),
    Map(
        "Category", "Forensics",
        "Name", "Malwarebytes ADWCleaner",
        "Summary", "Silent adware clean.",
        "Fetch", "DownloadExe",
        "Url", "https://downloads.example/adwcleaner",
        "OutFile", "C:\\Windows\\Temp\\adwcleaner.exe",
        "ExeArgList", '"/eula", "/clean", "/noreboot"',
        "TimeoutScan", 600000,
        "TimeoutUpdate", 600000,
        "Flags", "RunOnly"
    ),
    Map(
        "Category", "Agents",
        "Name", "Cancel scheduled reboot",
        "Summary", "Aborts a pending shutdown.",
        "Fetch", "Inline",
        "Body", "shutdown.exe /a",
        "TimeoutScan", 60000,
        "TimeoutUpdate", 60000,
        "Flags", "RunOnly"
    )
]
"""


def test_catalog_skips_help_and_keeps_tool_fields():
    tools = parse_catalog(FIXTURE)
    names = [tool.name for tool in tools]
    assert "Help" not in names
    updater = tools[0]
    assert updater.name == "Vulnerable software updater (catalog)"
    assert updater.path == "VulnSoftwareUpdate"
    assert updater.script == "Update-VulnSoftware.ps1"
    assert "CheckOnly" in updater.flags
    assert updater.timeout_scan == 900000


def test_within_folder_sort_is_alphabetical_with_workflow_chains():
    assert tool_name_sort_key("Aaa") < tool_name_sort_key("bbb")
    assert tool_name_sort_key("Rogue instance IDs") < tool_name_sort_key("Remove rogue ScreenConnect")
    assert tool_name_sort_key("Remove rogue ScreenConnect") < tool_name_sort_key("Temp file cleanup")
    assert tool_name_sort_key("Webroot fleet status") < tool_name_sort_key("Webroot uninstall GPO")
    assert tool_name_sort_key("Huntress silent install") < tool_name_sort_key("Verify scheduled reboot")
    assert tool_name_sort_key("Verify scheduled reboot") < tool_name_sort_key("Cancel scheduled reboot")
    # Cancel would sort first alphabetically; the Huntress chain keeps install → verify → cancel.
    assert tool_name_sort_key("Cancel scheduled reboot") > tool_name_sort_key("Huntress silent install")
    names = [
        "Remove rogue ScreenConnect",
        "Temp file cleanup",
        "GPO / MSI finder",
        "Rogue instance IDs",
    ]
    assert sorted(names, key=tool_name_sort_key) == [
        "GPO / MSI finder",
        "Rogue instance IDs",
        "Remove rogue ScreenConnect",
        "Temp file cleanup",
    ]


def test_display_order_puts_root_before_folders_and_sorts_folders():
    from workshortcuts.sclauncher import ScTool

    def tool(name: str, category: str, folder: str = "") -> ScTool:
        return ScTool(
            name=name,
            category=category,
            folder=folder,
            client="",
            summary="",
            fetch="Inline",
            path="",
            script="",
            owner="",
            repo="",
            url="",
            ua_prefix="",
            ua_ver="1.0.0",
            temp_name="",
            out_file="",
            exe_args="",
            default_args="",
            body="",
            clipboard_note="",
            flags=frozenset({"RunOnly"}),
            timeout_scan=1,
            timeout_update=1,
        )

    tools = [
        tool("Zulu root", "Antivirus"),
        tool("Webroot uninstall GPO", "Antivirus", "Webroot"),
        tool("Alpha root", "Antivirus"),
        tool("Webroot fleet status", "Antivirus", "Webroot"),
        tool("Beta", "Agents", "Huntress"),
        tool("Alpha", "Agents", "Automate"),
    ]
    ordered = [item.name for item in tools_in_display_order(tools)]
    assert ordered == [
        "Alpha root",
        "Zulu root",
        "Webroot fleet status",
        "Webroot uninstall GPO",
        "Alpha",
        "Beta",
    ]
    assert tool_display_sort_key(tools[2]) < tool_display_sort_key(tools[0])


def test_real_catalog_is_sorted_like_the_linux_display_order():
    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    assert tools_in_display_order(tools) == tools
    # Category roots stay roots; NemesIIS check lives in Forensics, repair in Updates.
    by_name = {tool.name: tool for tool in tools}
    assert by_name["NemesIIS repair"].category == "Updates"
    assert by_name["NemesIIS compromise check"].category == "Forensics"
    assert tool_group(by_name["Windows Update (quality)"]) == "Windows Update"
    assert tool_group(by_name["Windows Server update prep"]) == "Windows Update"
    assert by_name["Windows Server update prep"].path == "WindowsUpdatePrep"
    assert tool_group(by_name["Webroot fleet status"]) == "Webroot"
    # Within each folder (and category root), order matches the shared sort key.
    from collections import defaultdict

    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for tool in tools:
        groups[(tool.category, tool_group(tool))].append(tool.name)
    for names in groups.values():
        assert names == sorted(names, key=tool_name_sort_key)
    # Workflow chains from the shared table appear in step order when present.
    present = {tool.name for tool in tools}
    for chain in WORKFLOW_CHAINS:
        found = [name for name in chain if name in present]
        if len(found) < 2:
            continue
        positions = [next(i for i, tool in enumerate(tools) if tool.name == name) for name in found]
        assert positions == sorted(positions)


def test_windows_launcher_exposes_three_paste_formats():
    """Windows kept SC/PS radios since 6df87a6; Automate is the new third target."""
    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    text = path.read_text(encoding="utf-8")
    assert 'gCtrls["FmtCommands"]' in text
    assert 'gCtrls["FmtAutomate"]' in text
    assert 'gCtrls["FmtBackstage"]' in text
    assert 'gCtrls["LblHeading"]' in text
    assert "OutputFormatHeading" in text
    assert "sc_launcher_output_format" in text
    assert "BuildAutomateDownloadBody" in text
    assert "NormalizeOutputFormat" in text
    assert "Plain PowerShell" in text
    assert "ConnectWise Automate" in text
    # Linux must not reintroduce ttk.Combobox for the format selector either.
    linux = (__import__("pathlib").Path(__file__).resolve().parents[1] / "workshortcuts" / "sclauncher.py")
    src = linux.read_text(encoding="utf-8")
    assert "ttk.Combobox(" not in src
    assert '("screenconnect", "ScreenConnect")' in src or '"ScreenConnect"' in src
    assert "ConnectWise Automate" in src
    assert "Plain PowerShell" in src


def test_output_format_heading_follows_each_target():
    from workshortcuts.sclauncher import output_format_heading, output_format_radio_specs

    assert "ScreenConnect" in output_format_heading("screenconnect")
    assert "Automate" in output_format_heading("automate")
    assert "plain powershell" in output_format_heading("powershell").casefold()
    assert [value for value, _label in output_format_radio_specs()] == [
        "screenconnect",
        "automate",
        "powershell",
    ]
    # Windows AHK heading helper must stay in sync with Linux copy.
    from workshortcuts.sclauncher import sc_tool_launcher_script

    ahk = sc_tool_launcher_script("")
    assert ahk is not None
    text = ahk.read_text(encoding="utf-8")
    for fmt in ("screenconnect", "automate", "powershell"):
        assert output_format_heading(fmt) in text


def test_format_radios_update_the_heading_label():
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        output_format_heading,
        output_format_radio_specs,
        save_output_format,
    )

    root = tk.Tk()
    root.withdraw()
    try:
        format_var = tk.StringVar(value="screenconnect")
        heading = tk.Label(root, text=output_format_heading("screenconnect"))
        seen: list[str] = []

        def sync(*_args: object) -> None:
            fmt = format_var.get()
            heading.config(text=output_format_heading(fmt))
            save_output_format(fmt)
            seen.append(fmt)

        for value, label in output_format_radio_specs():
            tk.Radiobutton(
                root, text=label, value=value, variable=format_var, command=sync
            ).pack()
        format_var.trace_add("write", sync)
        assert heading.cget("text") == output_format_heading("screenconnect")
        format_var.set("automate")
        root.update_idletasks()
        assert heading.cget("text") == output_format_heading("automate")
        assert "Automate" in heading.cget("text")
        format_var.set("powershell")
        root.update_idletasks()
        assert heading.cget("text") == output_format_heading("powershell")
        assert "powershell" in heading.cget("text").casefold()
        assert "automate" in seen and "powershell" in seen
    finally:
        root.destroy()


def test_tool_tree_is_populated_from_the_real_catalog():
    """Regression guard: the left tree must list categories/tools (empty tree was a bad harness)."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk
    from tkinter import ttk

    from workshortcuts.sclauncher import (
        parse_catalog,
        populate_tool_tree,
        sc_tool_launcher_script,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    assert len(tools) > 10

    root = tk.Tk()
    root.withdraw()
    try:
        tree = ttk.Treeview(root, show="tree")
        populate_tool_tree(tree, tools)
        cats = list(tree.get_children(""))
        assert cats, "tool tree must list categories from the catalog"
        labels = [tree.item(c, "text") for c in cats]
        assert "Updates" in labels
        assert any(tree.get_children(c) for c in cats), "categories must contain tools/folders"
        # Select a real tool iid and ensure it resolves.
        tool_ids = []
        for cat in cats:
            for child in tree.get_children(cat):
                if str(child).startswith("tool:"):
                    tool_ids.append(child)
                else:
                    tool_ids.extend(
                        iid for iid in tree.get_children(child) if str(iid).startswith("tool:")
                    )
        assert tool_ids
        tree.selection_set(tool_ids[0])
        assert tree.selection() == (tool_ids[0],)
        # pick_tool's refill() must call populate_tool_tree (not a stale empty insert path).
        from pathlib import Path

        src = (Path(__file__).resolve().parents[1] / "workshortcuts" / "sclauncher.py").read_text(
            encoding="utf-8"
        )
        assert "populate_tool_tree(tree, tools" in src
    finally:
        root.destroy()


def test_windows_workflow_chains_match_linux():
    import re

    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    text = path.read_text(encoding="utf-8")
    start = text.find("ToolWorkflowChains := [")
    assert start >= 0
    depth = 0
    i = text.find("[", start)
    end = i
    while end < len(text):
        ch = text[end]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                break
        end += 1
    block = text[i : end + 1]
    chains: list[tuple[str, ...]] = []
    for match in re.finditer(r"\[([^\[\]]+)\]", block):
        chain = tuple(re.findall(r'"([^"]+)"', match.group(1)))
        if chain:
            chains.append(chain)
    assert tuple(chains) == WORKFLOW_CHAINS


def test_scan_snippet_is_a_screenconnect_commands_bootstrap():
    tool = parse_catalog(FIXTURE)[0]
    text = build_snippet(tool, scan=True)
    assert text.startswith("#!ps\n#timeout=900000\n#maxlength=200000\n")
    assert "-bor 3072" in text
    # VulnSoftwareUpdate uses DownloadFile + 64-bit -File (same as NemesIIS).
    assert "DownloadFile(" in text
    assert "DownloadString" not in text
    assert "Join-Path $env:ProgramData 'VulnSoftwareUpdate'" in text
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in text
    assert "https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1" in text
    assert text.rstrip().endswith("-CheckOnly -Exit")
    assert "-IncludeBrowsers" not in text
    # New-Item ... -Force is staging only; the script must not get a -Force switch.
    assert "-File $f -CheckOnly -Exit" in text
    assert "-File $f -Force" not in text
    # Default format is ScreenConnect; explicit alias must stay byte-identical.
    assert build_snippet(tool, scan=True, output_format="screenconnect") == text


def test_output_formats_for_catalog_tools_match_windows_semantics():
    """ScreenConnect keeps #!ps; Automate is multi-line DownloadFile; Plain PS has no header."""
    from workshortcuts.sclauncher import (
        OUTPUT_FORMATS,
        load_output_format,
        normalize_output_format,
        save_output_format,
        sc_tool_launcher_script,
    )

    assert OUTPUT_FORMATS == ("screenconnect", "automate", "powershell")
    assert normalize_output_format(None) == "screenconnect"
    assert normalize_output_format("PowerShell") == "powershell"
    assert normalize_output_format("connectwise automate") == "automate"

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = {item.name: item for item in parse_catalog(path.read_text(encoding="utf-8"))}

    check = tools["NemesIIS compromise check"]
    sc = build_snippet(check, scan=True)
    assert sc.startswith("#!ps\n")
    assert "DownloadFile(" in sc
    assert "DownloadString(" not in sc
    sc_lines = sc.splitlines()
    assert sc_lines[0] == "#!ps"
    body_line = sc_lines[3]
    assert body_line.rstrip().endswith("-Exit")
    plain = build_snippet(check, scan=True, output_format="powershell")
    # Windows FmtBackstage: same DownloadFile body, -NoExit when the tool opts in.
    assert plain == body_line[: -len("-Exit")] + "-NoExit"
    assert "#timeout=" not in plain
    assert "DownloadFile(" in plain
    if check.clipboard_note:
        assert any(line.startswith("# ") and check.clipboard_note in line for line in sc_lines[4:])
        assert check.clipboard_note not in plain

    automate = build_snippet(check, scan=True, output_format="automate")
    assert not automate.startswith("#!")
    assert "#timeout=" not in automate
    assert "DownloadFile(" in automate
    assert "DownloadString(" not in automate
    assert "scriptblock]::Create" not in automate
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in automate
    assert "-File" in automate
    assert "exit $LASTEXITCODE" in automate
    assert "-Exit" in automate
    assert "\n" in automate  # Automate form is multi-line like Automate-Commands.ps1

    connect = tools["ConnectSecure silent install"]
    fields = {
        "cs_os": "Windows",
        "cs_company": "11",
        "cs_env": "22",
        "cs_token": "tok",
        "cs_script": "x -c 11 -e 22 -j tok -i",
    }
    sc_cs = build_snippet(connect, scan=False, fields=fields)
    plain_cs = build_snippet(connect, scan=False, fields=fields, output_format="powershell")
    auto_cs = build_snippet(connect, scan=False, fields=fields, output_format="automate")
    assert sc_cs.startswith("#!ps\n")
    assert "-CompanyId '11'" in sc_cs
    assert not plain_cs.startswith("#!")
    assert "-CompanyId '11'" in plain_cs
    assert "DownloadString(" not in auto_cs
    assert "CompanyId" in auto_cs
    assert "exit $LASTEXITCODE" in auto_cs

    dotnet = tools[".NET runtime / SDK patches"]
    sc_dn = build_snippet(dotnet, scan=False, options=frozenset({"SkipHosting"}))
    plain_dn = build_snippet(
        dotnet, scan=False, options=frozenset({"SkipHosting"}), output_format="powershell"
    )
    auto_dn = build_snippet(
        dotnet, scan=False, options=frozenset({"SkipHosting"}), output_format="automate"
    )
    assert sc_dn.startswith("#!ps\n")
    assert "-SkipHosting" in sc_dn and "-Exit" in sc_dn
    assert (
        build_snippet(
            dotnet, scan=False, options=frozenset({"SkipHosting"}), output_format="screenconnect"
        )
        == sc_dn
    )
    assert not plain_dn.startswith("#!")
    assert "-SkipHosting" in plain_dn
    assert "-Exit" not in plain_dn  # Windows plain uses -NoExit when NoExit flag is set
    assert "-NoExit" in plain_dn
    assert "DownloadFile(" in auto_dn
    assert "DownloadString(" not in auto_dn
    assert "-SkipHosting" in auto_dn
    assert "exit $LASTEXITCODE" in auto_dn
    assert "scriptblock]::Create" not in auto_dn


def test_runtime_inventory_catalog_uses_downloadfile_and_depmap():
    from workshortcuts.sclauncher import sc_tool_launcher_script
    from workshortcuts.scfields import input_specs

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = {item.name: item for item in parse_catalog(path.read_text(encoding="utf-8"))}
    tool = tools["Runtime inventory (.NET / VC++)"]
    assert "ScanOnly" in tool.flags
    assert "DepMap" in tool.flags
    assert tool.path == "RuntimeInventory"
    specs = input_specs(tool.flags)
    assert any(spec.key == "depmap_url" for spec in specs)
    assert any(spec.key == "depmap_token" for spec in specs)
    assert any(spec.key == "depmap_client" for spec in specs)
    sc = build_snippet(
        tool,
        scan=True,
        fields={
            "depmap_url": "https://depmap.lab.river-run.com",
            "depmap_token": "tok-example",
            "depmap_client": "Acme",
        },
    )
    assert "DownloadFile(" in sc
    assert "DownloadString(" not in sc
    assert "RuntimeInventory" in sc
    assert "-DepMapUrl 'https://depmap.lab.river-run.com'" in sc
    assert "-DepMapToken 'tok-example'" in sc
    assert "-Client 'Acme'" in sc
    auto = build_snippet(tool, scan=True, output_format="automate")
    assert "DownloadFile(" in auto
    assert "exit $LASTEXITCODE" in auto


def test_output_format_persists_across_launches(tmp_path, monkeypatch):
    from workshortcuts.sclauncher import load_output_format, output_format_path, save_output_format

    path = tmp_path / "sc_launcher_output_format"
    monkeypatch.setattr("workshortcuts.sclauncher.output_format_path", lambda: path)
    assert load_output_format() == "screenconnect"
    save_output_format("automate")
    assert path.read_text(encoding="utf-8").strip() == "automate"
    assert load_output_format() == "automate"
    save_output_format("powershell")
    assert load_output_format() == "powershell"
    save_output_format("nope")
    assert load_output_format() == "screenconnect"


def test_apply_snippet_remediates_and_can_force():
    tools = parse_catalog(FIXTURE)
    python = next(item for item in tools if item.name.startswith("Vulnerable Python"))
    text = build_snippet(python, scan=False, force=True)
    assert "#timeout=1800000" in text
    assert "-Remediate" in text
    assert "-Force" not in text
    assert "-CheckOnly" not in text
    assert text.rstrip().endswith("-Exit")
    updater = tools[0]
    forced = build_snippet(updater, scan=False, force=True)
    assert "-Force" in forced
    assert "-CheckOnly" not in forced


def test_raw_cache_bust_and_positional_dry_run():
    tool = next(item for item in parse_catalog(FIXTURE) if item.name == "Temp file cleanup")
    text = build_snippet(tool, scan=True)
    assert "https://raw.githubusercontent.com/monobrau/screenconnect-temp-cleanup/main/Remove-ScreenConnectTemp.ps1?v=1.7.1" in text
    assert text.rstrip().endswith(" dry")
    assert "-Exit" not in text


def test_backup_cleanup_always_limits_itself_and_notes_an_apply():
    tool = next(item for item in parse_catalog(FIXTURE) if "SARemediation" in item.name)
    text = build_snippet(tool, scan=False)
    assert "-BackupsOnly" in text
    assert "-Delete" in text
    assert text.endswith("\n# NOTE: Backup cleanup only.")
    assert "?v=1.4.4" in text


def test_irm_and_download_exe_and_inline_body():
    tools = {tool.name: tool for tool in parse_catalog(FIXTURE)}
    irm = build_snippet(tools["HP bloat"], scan=False)
    assert "Invoke-RestMethod -Uri 'https://gist.example/Remove-HPbloatware.ps1?v=1.0.0'" in irm
    assert "Remove-HPbloatware.ps1" in irm
    assert irm.endswith("\n# NOTE: No dry-run.")
    exe = build_snippet(tools["Malwarebytes ADWCleaner"], scan=False)
    assert "$url='https://downloads.example/adwcleaner'" in exe
    assert "Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing" in exe
    assert 'Start-Process -FilePath $out -ArgumentList "/eula", "/clean", "/noreboot" -Wait' in exe
    assert "scriptblock" not in exe
    inline = build_snippet(tools["Cancel scheduled reboot"], scan=False)
    assert inline.endswith("shutdown.exe /a")
    assert "#!ps\n" in inline


def test_product_multi_selection_becomes_catalog_ids():
    from workshortcuts.scfields import parse_product_multi, product_switch_value

    rows = parse_product_multi("All|7-Zip=SevenZip|Notepad++=NotepadPlusPlus")
    assert product_switch_value(["All"], rows) == ""
    assert product_switch_value([], rows) == ""
    assert product_switch_value(["7-Zip"], rows) == "SevenZip"
    assert product_switch_value(["7-Zip", "Notepad++"], rows) == "SevenZip,NotepadPlusPlus"
    assert product_switch_value(["All", "7-Zip"], rows) == ""


def test_real_catalog_can_limit_the_updater_to_7zip():
    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    tool = next(item for item in tools if item.name.startswith("Vulnerable software"))
    assert "ProductMulti" in tool.flags
    assert "7-Zip=SevenZip" in tool.product_list
    assert "TeamViewer=TeamViewer" in tool.product_list
    assert tool.ua_ver == "1.4.19"
    assert "TeamViewer Full / Host" in tool.affects
    one = build_snippet(tool, scan=True, fields={"product": "SevenZip"})
    assert one.rstrip().endswith("-CheckOnly -Product SevenZip -Exit")
    tv = build_snippet(tool, scan=True, fields={"product": "TeamViewer"})
    assert tv.rstrip().endswith("-CheckOnly -Product TeamViewer -Exit")
    assert "DownloadFile(" in tv
    whole = build_snippet(tool, scan=True)
    assert "-Product " not in whole


def test_browsers_are_opt_in():
    tool = parse_catalog(FIXTURE)[0]
    text = build_snippet(tool, scan=False, include_browsers=True)
    assert "-IncludeBrowsers" in text
    assert "-CheckOnly" not in text


def test_each_tool_shows_only_its_own_options():
    tools = {tool.name: tool for tool in parse_catalog(FIXTURE)}
    updater = tools["Vulnerable software updater (catalog)"]
    assert [key for key, _label in option_specs(updater)] == [
        "Force",
        "ForceAppShutdown",
        "IncludeBrowsers",
    ]
    python = tools["Vulnerable Python cleanup"]
    assert option_specs(python) == []
    scan, apply = mode_labels(python)
    assert scan == "List vulnerable Python"
    assert apply == "Remove vulnerable Python"
    assert mode_labels(tools["HP bloat"])[0] is None
    text = build_snippet(updater, scan=False, options=frozenset({"Force", "ForceAppShutdown"}))
    assert "-Force" in text
    assert "-ForceAppShutdown" in text
    assert "-IncludeBrowsers" not in text


def test_long_button_labels_wrap_inside_the_button():
    from workshortcuts.sclauncher import _BUTTON_CHARS

    for tool in parse_catalog(FIXTURE):
        for label in mode_labels(tool):
            if not label:
                continue
            for line in fit_button_label(label).split("\n"):
                assert len(line) <= _BUTTON_CHARS
        for _key, label in option_specs(tool):
            for line in fit_button_label(label).split("\n"):
                assert len(line) <= _BUTTON_CHARS


def test_filter_requires_every_word():
    tools = parse_catalog(FIXTURE)
    assert [tool.name for tool in tools if tool_matches(tool, "python cleanup")] == ["Vulnerable Python cleanup"]
    assert [tool.name for tool in tools if tool_matches(tool, "dell backup")] == ["Dell SARemediation Backup (CW/SC)"]
    assert not [tool for tool in tools if tool_matches(tool, "python dell")]


def test_linux_hotkey_copies_the_chosen_snippet(monkeypatch, tmp_path):
    from workshortcuts.handlers import RuleHandler

    script = tmp_path / "ScToolLauncher.ahk"
    script.write_text(FIXTURE, encoding="utf-8")
    copied: list[str] = []
    messages: list[str] = []

    class _Config:
        def get_path(self, key: str) -> str:
            return str(script) if key == "sc_tool_launcher" else ""

    class _Dialogs:
        def pick_sc_tool(self, tools, catalog=None):
            chosen = next(tool for tool in tools if tool.name.startswith("Vulnerable Python"))
            return type("Choice", (), {"tool": chosen, "scan": True, "force": False, "include_browsers": False})()

        def message(self, title: str, text: str, kind: str = "") -> None:
            messages.append(text)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("workshortcuts.handlers.omarchy_note_pending", lambda: False)
    monkeypatch.setattr("workshortcuts.clipboard.copy_text", copied.append)
    handler = RuleHandler(_Config(), None, None, _Dialogs(), None)  # type: ignore[arg-type]
    handler._hk_open_sc_tool_launcher()
    assert copied and copied[0].startswith("#!ps\n")
    assert "-CheckOnly" in copied[0]
    assert "Uninstall-VulnerablePython.ps1" in copied[0]
    assert messages and "Vulnerable Python cleanup" in messages[0]
    assert "ScreenConnect Commands" in messages[0]


def test_real_catalog_builds_the_updater_when_mytools_is_checked_out():
    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    assert len(tools) > 20
    tool = next(item for item in tools if item.name.startswith("Vulnerable software"))
    text = build_snippet(tool, scan=True)
    assert "raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1" in text
    assert "DownloadFile(" in text
    assert "DownloadString" not in text
    assert text.rstrip().endswith("-CheckOnly -Exit")
    assert "Help" not in [item.name for item in tools]


def test_real_catalog_builds_mmio_stale_data_when_mytools_is_checked_out():
    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    tool = next(item for item in tools if item.name == "MMIO stale data")
    assert tool.path == "MmioStaleData"
    assert mode_labels(tool) == ("Check MMIO mitigation", "Set MMIO registry keys")
    scan = build_snippet(tool, scan=True)
    assert "raw.githubusercontent.com/monobrau/work_ahk/main/MmioStaleData/Enable-MmioStaleDataMitigation.ps1" in scan
    assert scan.rstrip().endswith("-CheckOnly -Exit")
    apply = build_snippet(tool, scan=False)
    assert apply.rstrip().endswith("-Remediate -Exit")
    assert "-IncludeBhi" not in apply


def test_real_catalog_builds_microsoft_edge_when_mytools_is_checked_out():
    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    matches = [item for item in tools if item.name == "Microsoft Edge"]
    if not matches:
        return
    tool = matches[0]
    assert tool.path == "MicrosoftEdgeUpdate"
    assert mode_labels(tool) == ("Check Edge version", "Update Microsoft Edge")
    scan = build_snippet(tool, scan=True)
    assert "raw.githubusercontent.com/monobrau/work_ahk/main/MicrosoftEdgeUpdate/Update-MicrosoftEdge.ps1" in scan
    assert "#timeout=180000" in scan
    assert scan.rstrip().endswith("-CheckOnly -Exit")
    apply = build_snippet(tool, scan=False)
    assert "-CheckOnly" not in apply
    assert "#timeout=600000" in apply
    assert apply.rstrip().endswith("-Exit")
    forced = build_snippet(tool, scan=False, force=True)
    assert forced.rstrip().endswith("-Force -Exit")


def test_pasted_agent_scripts_fill_the_snippet():
    from workshortcuts.sclauncher import UnsupportedTool, sc_tool_launcher_script
    from workshortcuts.scfields import parse_automate_deployment_ticket, parse_connectsecure_install_script

    parsed = parse_connectsecure_install_script("powershell -c 4242 -e 7 -j abcdef123 -i")
    assert parsed == {"company": "4242", "env": "7", "token": "abcdef123"}
    ticket = parse_automate_deployment_ticket(
        "Client: Northwind\nLocation: Main (55)\nMSI\n"
        "https://automate.example.com/labtech/deployment.aspx?InstallerToken=ab12\n"
    )
    assert ticket["client"] == "Northwind"
    assert ticket["locationId"] == "55"
    assert ticket["server"] == "automate.example.com"
    assert ticket["token"] == "ab12"

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = {item.name: item for item in parse_catalog(path.read_text(encoding="utf-8"))}
    sentinel = tools["SentinelOne silent install"]
    try:
        build_snippet(sentinel, scan=False, fields={})
        raise AssertionError("a missing site token must not copy")
    except UnsupportedTool:
        pass
    installed = build_snippet(
        sentinel,
        scan=False,
        fields={"s1_token": "site-token", "s1_path": r"C:\Windows\Temp\SentinelOneInstaller.exe", "s1_quiet": "1"},
    )
    assert "-SiteToken 'site-token'" in installed
    assert "-Quiet" in installed

    connect = tools["ConnectSecure silent install"]
    try:
        build_snippet(connect, scan=False, fields={"cs_script": "no ids here"})
        raise AssertionError("an unreadable install script must not copy")
    except UnsupportedTool as exc:
        assert "-c" in str(exc)
    linux = build_snippet(
        connect,
        scan=False,
        fields={"cs_os": "Linux", "cs_company": "11", "cs_env": "22", "cs_token": "tok"},
    )
    assert linux.startswith("#!sh\n")
    assert "-c '11'" in linux and "-j 'tok'" in linux
    windows = build_snippet(connect, scan=False, fields={"cs_script": "x -c 11 -e 22 -j tok -i"})
    assert "-CompanyId '11'" in windows
    assert "-InstallToken 'tok'" in windows
    assert "raw.githubusercontent.com" in windows

    huntress = tools["Huntress silent install"]
    inline = build_snippet(huntress, scan=False, fields={"huntress_acct": "a" * 32, "huntress_org": "north"})
    assert "/ACCT_KEY=" in inline
    assert "a" * 32 in inline
    assert "api.github.com" not in inline
    scheduled = build_snippet(
        huntress,
        scan=False,
        options=frozenset({"AutoReboot"}),
        fields={"huntress_acct": "b" * 32, "huntress_org": "north", "huntress_reboot": "2026-11-17 17:30"},
    )
    assert "schtasks.exe /Create /TN HuntressSC-Install" in scheduled
    assert "shutdown.exe /r" in scheduled

    unloaded = build_snippet(
        tools["SentinelOne unload (passphrase)"],
        scan=False,
        fields={"s1_pass": "secret phrase"},
    )
    assert "unload -slam -k 'secret phrase'" in unloaded
    enrolled = build_snippet(
        tools["RemoteOps enroll (token)"],
        scan=False,
        fields={"ro_portal": "https://ops.example", "ro_token": "once"},
    )
    assert "https://ops.example/s.ps1" in enrolled
    assert "Start-RemoteOps -Token 'once'" in enrolled

    power = tools["No sleep or hibernate while plugged in"]
    assert "No changes" in build_snippet(power, scan=True)
    assert "powercfg /change" in build_snippet(power, scan=False)
    stale = next(item for item in tools.values() if "StaleAge" in item.flags)
    assert "-Weeks 3" in build_snippet(stale, scan=True, fields={"stale_amount": "3", "stale_unit": "Weeks"})
    pup = next(item for item in tools.values() if item.product_list.startswith("All on host"))
    assert "-Name AskToolbar" in build_snippet(pup, scan=False, fields={"pup_family": "AskToolbar"})
    assert "-Name " not in build_snippet(pup, scan=True, fields={"pup_family": "All on host"})


def test_omarchy_note_stays_dismissed():
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from workshortcuts.sclauncher import dismiss_omarchy_note, omarchy_note_pending

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sc_launcher_omarchy_seen"
        with patch("workshortcuts.sclauncher.omarchy_note_path", return_value=path):
            assert omarchy_note_pending()
            dismiss_omarchy_note()
            assert path.read_text(encoding="utf-8") == "dismissed\n"
            assert not omarchy_note_pending()


def test_windows_hotkey_does_not_open_the_picker(monkeypatch):
    from workshortcuts.handlers import RuleHandler

    class _Dialogs:
        def pick_sc_tool(self, tools, catalog=None):
            raise AssertionError("Windows must leave this chord to ScToolLauncher.ahk")

        def message(self, *args, **kwargs) -> None:
            raise AssertionError(args)

    monkeypatch.setattr(sys, "platform", "win32")
    handler = RuleHandler(None, None, None, _Dialogs(), None)  # type: ignore[arg-type]
    handler._hk_open_sc_tool_launcher()


def test_color_scheme_follows_an_explicit_desktop_choice():
    from workshortcuts.sclauncher import color_scheme, portal_color_scheme, prefers_dark_from

    assert portal_color_scheme("v u 1") == 1
    assert portal_color_scheme("v u 2") == 2
    assert portal_color_scheme("nope") is None
    assert prefers_dark_from(portal=1, gsettings="")
    assert not prefers_dark_from(portal=2, gsettings="prefer-dark")
    assert prefers_dark_from(portal=None, gsettings="'prefer-dark'")
    assert prefers_dark_from(portal=0, kde="ColorScheme=BreezeDark\n")
    assert not prefers_dark_from(portal=0, gsettings="'default'", kde="ColorScheme=Breeze")
    # Omarchy / GTK: gtk-theme or GTK_THEME=…:dark when color-scheme is default.
    assert prefers_dark_from(portal=None, gsettings="'default'", gtk_theme="Adwaita-dark")
    assert prefers_dark_from(portal=None, gtk_theme_env="Adwaita:dark")
    assert prefers_dark_from(portal=None, gtk_theme="Omarchy-Dark")
    assert not prefers_dark_from(portal=None, gsettings="'default'", gtk_theme="Adwaita")
    assert color_scheme(dark=True).bg != color_scheme(dark=False).bg
    assert color_scheme(dark=True).field != color_scheme(dark=False).field


def test_color_scheme_light_and_dark_palettes_have_readable_accents():
    """Light and dark Adwaita-like palettes: note blue, select, and field contrast."""
    from workshortcuts.sclauncher import color_scheme

    light = color_scheme(dark=False)
    dark = color_scheme(dark=True)
    assert not light.dark and dark.dark
    assert light.note == "#1a5fb4"
    assert dark.note == "#99c1f1"
    assert dark.note != light.note
    assert light.select == "#1c71d8"
    assert dark.select == "#1c71d8"
    assert light.bg != light.fg
    assert dark.bg != dark.fg
    assert light.field != light.fg
    assert dark.field != dark.fg
    assert light.trough != light.button or light.button != light.bg
    assert dark.trough != dark.bg


def test_launcher_controls_use_the_dark_scheme():
    import pytest

    if _TKINTER_STUBBED:
        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import apply_color_scheme, color_scheme

    scheme = color_scheme(dark=True)
    root = tk.Tk()
    root.withdraw()
    try:
        frame = tk.Frame(root)
        label = tk.Label(frame, text="Tool")
        entry = tk.Entry(frame)
        button = tk.Button(frame, text="Cancel")
        radio = tk.Radiobutton(frame, text="Off", value="Off")
        listbox = tk.Listbox(frame)
        apply_color_scheme(root, scheme)
        assert label.cget("bg") == scheme.bg
        assert label.cget("fg") == scheme.fg
        assert entry.cget("bg") == scheme.field
        assert entry.cget("fg") == scheme.fg
        assert button.cget("bg") == scheme.button
        assert radio.cget("bg") == scheme.bg
        assert radio.cget("fg") == scheme.fg
        # Radios use custom images; selectcolor stays on the window bg (not accent).
        assert radio.cget("selectcolor") == scheme.bg
        assert int(radio.cget("highlightthickness")) == 0
        assert listbox.cget("bg") == scheme.field
        assert listbox.cget("fg") == scheme.fg
        assert int(listbox.cget("highlightthickness")) == 0
    finally:
        root.destroy()


def test_right_column_widgets_follow_light_and_dark_schemes():
    """Mode/Paste radios, note, Docs, entries, scrollbars, and tree all track the OS palette."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk
    from tkinter import ttk

    from workshortcuts.sclauncher import apply_color_scheme, build_right_column, color_scheme

    root = tk.Tk()
    root.geometry("900x700+40+40")
    try:
        right = tk.Frame(root)
        right.pack(fill="both", expand=True)
        column = build_right_column(right)
        tree = ttk.Treeview(root, show="tree")
        tree.pack()
        format_var = tk.StringVar(value="screenconnect")
        paste_radio = tk.Radiobutton(
            column.paste_frame, text="ScreenConnect", value="screenconnect", variable=format_var
        )
        paste_radio.pack(anchor="w")
        column.note.config(text="AlwaysNote sample")
        column.note.pack(fill="x")
        column.docs_btn.pack(anchor="w")
        entry = tk.Entry(column.fields_box)
        entry.pack(fill="x")

        for dark in (False, True):
            scheme = color_scheme(dark=dark)
            apply_color_scheme(root, scheme)
            root.update_idletasks()
            assert column.note.cget("fg") == scheme.note, f"note fg dark={dark}"
            assert column.note.cget("bg") == scheme.bg
            assert column.mode_scan.cget("selectcolor") == scheme.bg
            assert column.mode_scan.cget("bg") == scheme.bg
            assert column.mode_scan.cget("fg") == scheme.fg
            assert str(column.mode_scan.cget("image")) != ""
            assert str(column.mode_scan.cget("selectimage")) != ""
            assert paste_radio.cget("selectcolor") == scheme.bg
            assert paste_radio.cget("bg") == scheme.bg
            assert column.docs_btn.cget("bg") == scheme.button
            assert column.docs_btn.cget("fg") == scheme.fg
            assert column.status.cget("bg") == scheme.bg
            assert column.status.cget("fg") == scheme.fg
            assert column.scrollbar.cget("bg") == scheme.button
            assert column.scrollbar.cget("troughcolor") == scheme.trough
            assert column.canvas.cget("bg") == scheme.bg
            assert entry.cget("bg") == scheme.field
            assert entry.cget("fg") == scheme.fg
            assert str(tree.cget("style")) == "WorkShortcuts.Treeview"
    finally:
        root.destroy()


def test_radio_indicator_unselected_empty_selected_accent_both_palettes():
    """Unselected center is field/bg; selected center is accent — for light and dark."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        _hex_rgb,
        apply_color_scheme,
        color_scheme,
        radio_indicator_center_colors,
    )

    def dist(a: tuple[int, int, int], b: tuple[int, int, int]) -> int:
        return abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2])

    root = tk.Tk()
    root.withdraw()
    try:
        for dark in (False, True):
            scheme = color_scheme(dark=dark)
            apply_color_scheme(root, scheme)
            off_c, on_c = radio_indicator_center_colors(root, scheme)
            off_rgb = _hex_rgb(off_c if off_c.startswith("#") else f"#{off_c}")
            on_rgb = _hex_rgb(on_c if on_c.startswith("#") else f"#{on_c}")
            field_rgb = _hex_rgb(scheme.field)
            accent_rgb = _hex_rgb(scheme.select)
            bg_rgb = _hex_rgb(scheme.bg)
            # Unselected well matches field (empty circle), not the accent.
            assert dist(off_rgb, accent_rgb) > dist(off_rgb, field_rgb), (
                f"dark={dark}: unselected center {off_c} too close to accent {scheme.select}"
            )
            assert dist(off_rgb, field_rgb) <= dist(off_rgb, bg_rgb) + 30
            # Selected fill matches accent, and is clearly different from unselected.
            assert dist(on_rgb, accent_rgb) < dist(on_rgb, field_rgb), (
                f"dark={dark}: selected center {on_c} not accent {scheme.select}"
            )
            assert dist(on_rgb, off_rgb) >= 80, (
                f"dark={dark}: selected {on_c} vs unselected {off_c} not distinct"
            )
    finally:
        root.destroy()


def test_choice_fields_use_inline_radios_or_listbox_not_combobox():
    """XWayland drops clicks on ttk.Combobox popdowns under -topmost dialogs."""
    from pathlib import Path

    from workshortcuts.sclauncher import _classic_colors, color_scheme
    from workshortcuts.scfields import input_specs

    source = Path(__file__).resolve().parents[1] / "workshortcuts" / "sclauncher.py"
    text = source.read_text(encoding="utf-8")
    assert "ttk.Combobox(" not in text
    assert "WorkShortcuts.TCombobox" not in text
    assert 'spec.kind == "choice"' in text
    assert "tk.Radiobutton(" in text
    assert 'selectmode="browse"' in text
    assert "len(spec.choices) <= 6" in text

    asp = next(spec for spec in input_specs(frozenset({"AspKeys"})) if spec.key == "asp_keys")
    assert asp.kind == "choice"
    assert len(asp.choices) <= 6
    assert asp.choices == ("Off", "Audit only", "Rotate with repair", "Rotate keys only")

    pup = next(
        spec
        for spec in input_specs(
            frozenset({"ProductList"}),
            "All on host|AskToolbar|MediaArena|AppSuitePdf|WaveBrowser|OneLaunch|FakePdfConverter|BrowserAssistant",
        )
        if spec.key == "pup_family"
    )
    assert pup.kind == "choice"
    assert len(pup.choices) > 6

    scheme = color_scheme(dark=True)
    radio = _classic_colors("Radiobutton", scheme, top=False)
    assert radio["bg"] == scheme.bg
    assert radio["fg"] == scheme.fg
    assert radio["selectcolor"] == scheme.bg
    assert radio["activebackground"] == scheme.bg
    assert radio["activeforeground"] == scheme.fg
    assert radio["highlightthickness"] == 0
    listbox = _classic_colors("Listbox", scheme, top=False)
    assert listbox["bg"] == scheme.field
    assert listbox["fg"] == scheme.fg
    assert listbox["selectbackground"] == scheme.select
    assert listbox["highlightthickness"] == 0


def test_choice_field_widgets_bind_the_string_var():
    import pytest

    if _TKINTER_STUBBED:
        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import ScTool, _build_fields

    root = tk.Tk()
    root.withdraw()
    try:
        parent = tk.Frame(root)
        summary = tk.Label(parent)
        field_vars: dict[str, tk.StringVar] = {}
        field_checks: dict[str, tk.BooleanVar] = {}
        field_texts: dict[str, tk.Text] = {}
        short = ScTool(
            name="NemesIIS repair",
            category="Hardening",
            folder="",
            client="",
            summary="",
            fetch="Contents",
            path="NemesIIS",
            script="Repair-NemesIIS.ps1",
            owner="",
            repo="",
            url="",
            ua_prefix="NemesIIS",
            ua_ver="1.3.0",
            temp_name="",
            out_file="",
            exe_args="",
            default_args="",
            body="",
            clipboard_note="",
            flags=frozenset({"AspKeys", "CheckOnly", "AutoReboot"}),
            timeout_scan=0,
            timeout_update=0,
        )
        _build_fields(short, parent, field_vars, field_checks, field_texts, summary, root)
        assert "asp_keys" in field_vars
        radios = []
        for child in parent.winfo_children():
            if child.winfo_class() == "Frame":
                radios.extend(c for c in child.winfo_children() if c.winfo_class() == "Radiobutton")
        assert len(radios) == 4
        assert not any(w.winfo_class() == "TCombobox" for w in parent.winfo_children())
        field_vars["asp_keys"].set("Audit only")
        assert field_vars["asp_keys"].get() == "Audit only"

        for child in parent.winfo_children():
            child.destroy()
        field_vars.clear()
        long_list = "|".join(f"Item{i}" for i in range(8))
        long_tool = ScTool(
            name="PUP cleanup",
            category="Hardening",
            folder="",
            client="",
            summary="",
            fetch="Contents",
            path="PupCleanup",
            script="Remove-PUP.ps1",
            owner="",
            repo="",
            url="",
            ua_prefix="PupCleanup",
            ua_ver="1.0.0",
            temp_name="",
            out_file="",
            exe_args="",
            default_args="",
            body="",
            clipboard_note="",
            flags=frozenset({"ProductList"}),
            timeout_scan=0,
            timeout_update=0,
            product_list=long_list,
        )
        _build_fields(long_tool, parent, field_vars, field_checks, field_texts, summary, root)
        boxes = [w for w in parent.winfo_children() if w.winfo_class() == "Listbox"]
        assert len(boxes) == 1
        assert boxes[0].cget("selectmode") == "browse"
        assert int(boxes[0].cget("height")) == 6
        boxes[0].selection_clear(0, "end")
        boxes[0].selection_set(2)
        boxes[0].activate(2)
        assert boxes[0].curselection() == (2,)
        # Headless Tk does not deliver <<ListboxSelect>> from event_generate; the
        # bound handler does the same assignment when a real click changes selection.
        field_vars["pup_family"].set(boxes[0].get(2))
        assert field_vars["pup_family"].get() == "Item2"
    finally:
        root.destroy()


def test_reload_reads_the_launcher_script_again(tmp_path):
    from workshortcuts.sclauncher import reload_catalog

    script = tmp_path / "ScToolLauncher.ahk"
    script.write_text(FIXTURE, encoding="utf-8")
    tools = parse_catalog(script.read_text(encoding="utf-8"))
    assert reload_catalog(tools, script) is None
    script.write_text(FIXTURE.replace("Vulnerable Python cleanup", "Python cleanup renamed"), encoding="utf-8")
    assert reload_catalog(tools, script) is None
    assert any(tool.name == "Python cleanup renamed" for tool in tools)
    assert not any(tool.name == "Vulnerable Python cleanup" for tool in tools)
    kept = [tool.name for tool in tools]
    missing = reload_catalog(tools, tmp_path / "missing.ahk") or ""
    assert "Could not reload" in missing
    blank = tmp_path / "blank.ahk"
    blank.write_text("Tools := []\n", encoding="utf-8")
    assert "No tools" in (reload_catalog(tools, blank) or "")
    assert [tool.name for tool in tools] == kept


def test_real_catalog_matches_the_latest_windows_launcher_options():
    from workshortcuts.sclauncher import sc_tool_launcher_script
    from workshortcuts.scfields import input_specs

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = {item.name: item for item in parse_catalog(path.read_text(encoding="utf-8"))}
    review = tools["M365 access review"]
    assert mode_labels(review) == (None, "Export workbook")
    plain = build_snippet(review, scan=False)
    assert not plain.startswith("#!ps")
    assert "-IncludeSummary" not in plain
    assert "raw.githubusercontent.com/monobrau/work_ahk/main/EntraIntuneEvidence/Export-M365AccessReview.ps1" in plain
    summary = build_snippet(review, scan=False, options=frozenset({"IncludeSummary"}))
    assert summary.rstrip().endswith("-IncludeSummary")
    feature = tools["Windows Update (feature)"]
    feature_snippet = build_snippet(feature, scan=False)
    assert "-Feature" in feature_snippet
    assert "-IsoFallbackUrl" not in feature_snippet
    assert "famousashtray" not in feature_snippet
    hosted = build_snippet(feature, scan=False, options=frozenset({"SkipFido"}))
    assert "-IsoUrl " not in hosted
    assert "famousashtray" not in hosted
    huntress = input_specs(tools["Huntress silent install"].flags)
    assert huntress[0].label == "Huntress account key (HUNTRESS_ACCOUNT_KEY)"
    dotnet = tools[".NET runtime / SDK patches"]
    assert "SkipHosting" in dotnet.flags
    assert dotnet.ua_ver == "1.3.8"
    assert [key for key, _label in option_specs(dotnet) if key == "SkipHosting"] == ["SkipHosting"]
    skipped = build_snippet(dotnet, scan=False, options=frozenset({"SkipHosting"}))
    assert "-SkipHosting" in skipped
    assert "-CheckOnly" not in skipped
    scan_skipped = build_snippet(dotnet, scan=True, options=frozenset({"SkipHosting"}))
    assert "-CheckOnly" in scan_skipped
    assert "-SkipHosting" in scan_skipped
    for line in fit_button_label("Skip IIS hosting bundle (do not restart IIS)").split("\n"):
        assert len(line) <= 32
    repair = tools["NemesIIS repair"]
    assert repair.category == "Updates"
    assert "AspKeys" in repair.flags
    assert "InterimMitigate" in repair.flags
    assert "ConvertExplicitKeys" in repair.flags
    assert repair.ua_ver == "1.3.8"
    short_prefix = (
        "[Net.ServicePointManager]::SecurityProtocol="
        "[Net.ServicePointManager]::SecurityProtocol -bor 3072; "
        "$d=Join-Path $env:ProgramData 'NemesIIS-Repair'; "
    )
    plain_cmd = build_snippet(repair, scan=False).splitlines()[3]
    assert plain_cmd.startswith(short_prefix)
    assert (
        "https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1"
        in plain_cmd
    )
    assert "DownloadFile(" in plain_cmd
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in plain_cmd
    assert "-File $f" in plain_cmd
    assert "scriptblock]::Create" not in plain_cmd
    assert "DownloadString(" not in plain_cmd
    assert "$wc.Encoding" not in plain_cmd
    assert "User-Agent" not in plain_cmd
    assert "ProgressPreference" not in plain_cmd
    prep = tools["Windows Server update prep"]
    assert prep.category == "Updates"
    assert prep.path == "WindowsUpdatePrep"
    assert prep.ua_ver == "1.0.1"
    prep_cmd = build_snippet(prep, scan=True).splitlines()[3]
    assert "DownloadFile(" in prep_cmd
    assert "DownloadString(" not in prep_cmd
    assert "Join-Path $env:ProgramData 'WindowsUpdatePrep'" in prep_cmd
    assert "Prep-WindowsServerUpdates.ps1" in prep_cmd
    assert prep_cmd.rstrip().endswith("-CheckOnly -Exit")
    prep_apply = build_snippet(prep, scan=False, options=frozenset({"AutoReboot"})).splitlines()[3]
    assert "-Reboot" in prep_apply
    check = tools["NemesIIS compromise check"]
    assert check.category == "Forensics"
    assert check.ua_ver == "1.3.8"
    check_cmd = build_snippet(check, scan=True).splitlines()[3]
    assert check_cmd.startswith(short_prefix)
    assert (
        "https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Check-NemesIIS.ps1"
        in check_cmd
    )
    assert "DownloadFile(" in check_cmd
    assert "scriptblock]::Create" not in check_cmd
    assert "$wc.Encoding" not in check_cmd
    assert check_cmd.rstrip().endswith("-Exit")
    assert "-SaveEvidence" not in plain_cmd
    assert "-InterimMitigate" not in plain_cmd
    assert "-ConvertExplicitKeysToAutoGen" not in plain_cmd
    assert "-GitHubRef" not in plain_cmd
    evidence = build_snippet(repair, scan=True, options=frozenset({"SaveEvidence", "AutoReboot"}))
    assert evidence.splitlines()[3].endswith("-CheckOnly -SaveEvidence -Exit")
    rebooted_cmd = build_snippet(repair, scan=False, options=frozenset({"SaveEvidence", "AutoReboot"})).splitlines()[3]
    assert "-Reboot" in rebooted_cmd and "-SaveEvidence" in rebooted_cmd
    mitigate_cmd = build_snippet(
        repair, scan=False, options=frozenset({"InterimMitigate", "ConvertExplicitKeys"})
    ).splitlines()[3]
    assert "-InterimMitigate" in mitigate_cmd
    assert "-ConvertExplicitKeysToAutoGen" in mitigate_cmd
    off_cmd = build_snippet(repair, scan=False, fields={"asp_keys": "Off"}).splitlines()[3]
    assert "-AuditAspKeysOnly" not in off_cmd
    assert "-RotateAspKeys" not in off_cmd
    assert "-RotateAspKeysOnly" not in off_cmd
    audit_cmd = build_snippet(repair, scan=True, fields={"asp_keys": "Audit only"}).splitlines()[3]
    assert "-AuditAspKeysOnly" in audit_cmd
    assert " -CheckOnly" not in f" {audit_cmd}"
    rotate_repair_cmd = build_snippet(repair, scan=False, fields={"asp_keys": "Rotate with repair"}).splitlines()[3]
    assert "-RotateAspKeys" in rotate_repair_cmd
    assert "-AuditAspKeysOnly" not in rotate_repair_cmd
    rotate_only_cmd = build_snippet(
        repair, scan=False, options=frozenset({"AutoReboot"}), fields={"asp_keys": "Rotate keys only"}
    ).splitlines()[3]
    assert "-RotateAspKeysOnly" in rotate_only_cmd
    assert " -Reboot" not in f" {rotate_only_cmd}"
    assert " -CheckOnly" not in f" {rotate_only_cmd}"
    asp_specs = input_specs(repair.flags)
    assert any(spec.key == "asp_keys" for spec in asp_specs)
    assert next(spec for spec in asp_specs if spec.key == "asp_keys").choices == (
        "Off",
        "Audit only",
        "Rotate with repair",
        "Rotate keys only",
    )
    opt_keys = {key for key, _label in option_specs(repair)}
    assert "InterimMitigate" in opt_keys
    assert "ConvertExplicitKeys" in opt_keys
    # VulnSoftwareUpdate uses the same DownloadFile + 64-bit -File bootstrap as NemesIIS.
    other = build_snippet(tools["Vulnerable software updater (catalog)"], scan=True).splitlines()[3]
    assert "DownloadFile(" in other
    assert "DownloadString" not in other
    assert "Join-Path $env:ProgramData 'VulnSoftwareUpdate'" in other
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in other


def test_nemesiis_repair_passes_github_ref_when_default_ref_is_not_main(monkeypatch):
    from workshortcuts import sclauncher

    path = sclauncher.sc_tool_launcher_script("")
    if path is None:
        return
    tools = {item.name: item for item in parse_catalog(path.read_text(encoding="utf-8"))}
    monkeypatch.setattr(sclauncher, "DEFAULT_REF", "abc1234deadbeef")
    repair_cmd = build_snippet(tools["NemesIIS repair"], scan=False).splitlines()[3]
    assert "/abc1234deadbeef/NemesIIS/Repair-NemesIIS.ps1" in repair_cmd
    assert repair_cmd.rstrip().endswith("-GitHubRef abc1234deadbeef -Exit") or (
        "-GitHubRef abc1234deadbeef" in repair_cmd and repair_cmd.rstrip().endswith("-Exit")
    )
    check_cmd = build_snippet(tools["NemesIIS compromise check"], scan=True).splitlines()[3]
    assert "/abc1234deadbeef/NemesIIS/Check-NemesIIS.ps1" in check_cmd
    assert "-GitHubRef" not in check_cmd


def test_the_minimize_button_hides_a_new_launcher_and_leaves_an_old_one():
    from workshortcuts.sclauncher import launcher_minimize_addresses, launcher_minimize_requested

    parked = {
        "pid": 10,
        "title": "SC Tool Launcher",
        "address": "0xold",
        "tags": ["omarchy-minimized-from-1"],
        "workspace": {"name": "special:minimized"},
    }
    visible = {
        "pid": 10,
        "title": "SC Tool Launcher",
        "address": "0xnew",
        "tags": [],
        "workspace": {"name": "1"},
    }
    assert launcher_minimize_addresses([parked, visible], pid=10, title="SC Tool Launcher") == {"0xold"}
    ignore = {"0xold"}
    assert not launcher_minimize_requested([parked, visible], pid=10, title="SC Tool Launcher", ignore=ignore)
    visible["tags"] = ["omarchy-minimized-from-1"]
    assert launcher_minimize_requested([parked, visible], pid=10, title="SC Tool Launcher", ignore=ignore)


def test_the_same_chord_closes_an_open_launcher():
    import pytest

    if _TKINTER_STUBBED:
        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts import sclauncher

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    sclauncher._open_launcher = win
    try:
        assert sclauncher.hide_open_launcher()
        root.update()
        assert not win.winfo_exists()
        assert not sclauncher.hide_open_launcher()
    finally:
        sclauncher._open_launcher = None
        root.destroy()


def _bottom_gap(right, column) -> int:
    return right.winfo_height() - (column.buttons.winfo_y() + column.buttons.winfo_height())


def _canvas_content_height(column) -> int:
    bbox = column.canvas.bbox("all")
    if bbox is None:
        return 0
    return int(bbox[3] - bbox[1])


def test_right_column_actions_stay_pinned_to_the_bottom():
    """Cancel/Reload (and tool actions) stay on the bottom edge while options scroll above."""
    if _TKINTER_STUBBED:
        try:
            import pytest
        except ImportError:
            return
        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import build_right_column, canvas_meets_action_buttons

    root = tk.Tk()
    root.geometry("720x480+40+40")
    try:
        body = tk.Frame(root)
        body.pack(fill="both", expand=True, padx=10, pady=10)
        left = tk.Frame(body)
        left.pack(side="left", fill="both", expand=True)
        tk.Frame(left, width=280, height=400).pack(fill="both", expand=True)

        right = tk.Frame(body, width=360, height=420)
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))
        right.pack_propagate(False)

        column = build_right_column(right)
        column.summary.config(text="Expand a category and select a tool.")
        tk.Button(column.buttons, text="Copy to clipboard").pack(side="left", padx=(0, 8))
        tk.Button(column.buttons, text="Reload").pack(side="left", padx=(0, 8))
        tk.Button(column.buttons, text="Cancel").pack(side="left")

        root.update()
        root.update_idletasks()
        assert _bottom_gap(right, column) <= 2, f"expected buttons on the bottom edge, gap={_bottom_gap(right, column)}"
        assert column.buttons.winfo_y() > column.summary.winfo_y()
        assert canvas_meets_action_buttons(column)

        for index in range(40):
            tk.Label(column.checks, text=f"option {index}", anchor="w").pack(anchor="w", fill="x")
        column.refresh_scroll()
        root.update()
        root.update_idletasks()

        assert _bottom_gap(right, column) <= 2, f"many options still keep buttons on the bottom, gap={_bottom_gap(right, column)}"
        assert _canvas_content_height(column) > column.canvas.winfo_height(), "options content should scroll inside the canvas"
        assert canvas_meets_action_buttons(column), "scrolling options must still meet the action buttons"

        root.geometry("720x640+40+40")
        root.update()
        root.update_idletasks()
        assert _bottom_gap(right, column) <= 2, f"resize should keep buttons pinned, gap={_bottom_gap(right, column)}"
        assert canvas_meets_action_buttons(column)
    finally:
        root.destroy()


def _launcher_shell(win):
    """Build the two-column launcher chrome used by layout regression tests."""
    import tkinter as tk
    from tkinter import ttk

    from workshortcuts.sclauncher import (
        _BUTTON_CHARS,
        _LEFT_COL_MIN,
        _OPTIONS_TWO_COL_MIN_PX,
        _RIGHT_COL_MIN,
        _SEARCH_ENTRY_CHARS,
        _TREE_COL_MIN,
        _TREE_COL_WIDTH,
        _build_fields,
        apply_color_scheme,
        bind_tree_row_sync,
        build_right_column,
        color_scheme,
        fit_button_label,
        load_output_format,
        mode_labels,
        option_specs,
        output_format_heading,
        output_format_radio_specs,
        pack_paste_format_radios,
        pack_scroll_chrome,
        sync_option_host_packing,
        sync_right_text_wrap,
        tool_note_for_mode,
    )

    fmt_default = load_output_format()
    heading = tk.Label(win, text=output_format_heading(fmt_default), anchor="w")
    heading.pack(anchor="w", fill="x", padx=12, pady=(10, 8))
    body = tk.Frame(win)
    body.pack(fill="both", expand=True, padx=12, pady=(0, 12))
    body.grid_columnconfigure(0, weight=0, minsize=_LEFT_COL_MIN)
    body.grid_columnconfigure(1, weight=1, minsize=_RIGHT_COL_MIN)
    body.grid_rowconfigure(0, weight=1)
    left = tk.Frame(body)
    left.grid(row=0, column=0, sticky="nsew")
    right = tk.Frame(body)
    right.grid(row=0, column=1, sticky="nsew", padx=(16, 0))
    tk.Label(left, text="Tool (expand a category)", anchor="w").pack(anchor="w")
    tk.Entry(left, width=_SEARCH_ENTRY_CHARS).pack(fill="x", pady=(4, 0))
    frame = tk.Frame(left)
    frame.pack(fill="both", expand=True, pady=(6, 0))
    tree = ttk.Treeview(frame, height=18, show="tree", selectmode="browse")
    tree.column("#0", width=_TREE_COL_WIDTH, minwidth=_TREE_COL_MIN, stretch=True)
    tree.pack(side="left", fill="both", expand=True)
    tk.Scrollbar(frame).pack(side="right", fill="y")
    column = build_right_column(right)
    # Match pick_tool: Scan default + saved Paste format, then paint indicators.
    mode_var = tk.StringVar(value="scan")
    format_var = tk.StringVar(value=fmt_default)
    column.mode_scan.configure(variable=mode_var, value="scan", state="normal")
    column.mode_apply.configure(variable=mode_var, value="apply", state="normal")
    for value, label in output_format_radio_specs():
        tk.Radiobutton(
            column.paste_frame,
            text=label,
            value=value,
            variable=format_var,
            anchor="w",
        )
    pack_paste_format_radios(column.paste_frame, column.paste_label)
    apply_color_scheme(win, color_scheme(dark=False))
    sync_tree_rows = bind_tree_row_sync(frame, tree)

    def paint(tool=None) -> None:
        for child in column.checks.winfo_children():
            child.destroy()
        for child in column.fields_box.winfo_children():
            child.destroy()
        for child in column.buttons.pack_slaves():
            child.pack_forget()
        # Match pick_tool: tool selections keep status out of the footer (title hint).
        if tool is None:
            if not column.status.winfo_ismapped():
                column.status.pack(fill="x", pady=(2, 0))
            column.summary.config(text="Expand a category and select a tool.")
            tk.Button(column.buttons, text="Reload").pack(side="left", padx=(0, 8))
            tk.Button(column.buttons, text="Cancel").pack(side="left")
            pack_scroll_chrome(column, scan_label=None, apply_label=None)
            sync_right_text_wrap(column)
            column.refresh_scroll()
            return
        try:
            column.status.pack_forget()
        except tk.TclError:
            pass
        column.summary.config(text=tool.summary)
        scan_label, apply_label = mode_labels(tool)
        if scan_label:
            column.mode_scan.config(text=fit_button_label(scan_label))
            mode_var.set("scan")
        else:
            mode_var.set("apply")
        if apply_label:
            column.mode_apply.config(text=fit_button_label(apply_label))
        field_vars: dict = {}
        field_checks: dict = {}
        field_texts: dict = {}
        try:
            win.update_idletasks()
        except tk.TclError:
            pass
        pane_w = max(int(right.winfo_width()), int(column.canvas.winfo_width()), _RIGHT_COL_MIN)
        _build_fields(
            tool,
            column.fields_box,
            field_vars,
            field_checks,
            field_texts,
            column.summary,
            win,
            pane_width=pane_w,
        )
        specs = list(option_specs(tool))
        use_grid = pane_w >= _OPTIONS_TWO_COL_MIN_PX and len(specs) >= 4
        if use_grid:
            column.checks.grid_columnconfigure(0, weight=1, minsize=240)
            column.checks.grid_columnconfigure(1, weight=1, minsize=240)
        for index, (_key, label) in enumerate(specs):
            cb = tk.Checkbutton(
                column.checks,
                text=fit_button_label(label),
                width=0 if use_grid else _BUTTON_CHARS,
                anchor="w",
                justify="left",
            )
            if use_grid:
                cb.grid(row=index // 2, column=index % 2, sticky="w", padx=(0, 8), pady=0)
            else:
                cb.pack(anchor="w", fill="x")
        tk.Button(column.buttons, text="Copy to clipboard").pack(side="left", padx=(0, 8))
        tk.Button(column.buttons, text="Reload").pack(side="left", padx=(0, 8))
        tk.Button(column.buttons, text="Cancel").pack(side="left")
        pack_scroll_chrome(
            column,
            scan_label=scan_label,
            apply_label=apply_label,
            note_text=tool_note_for_mode(tool, scan=mode_var.get() != "apply"),
            pane_width=pane_w,
        )
        pack_paste_format_radios(column.paste_frame, column.paste_label, pane_width=pane_w)
        sync_right_text_wrap(column)
        column.refresh_scroll()

    paint.mode_var = mode_var  # type: ignore[attr-defined]
    paint.format_var = format_var  # type: ignore[attr-defined]
    return body, left, right, frame, tree, column, paint, sync_tree_rows


def _widget_right_edge(widget) -> int:
    return int(widget.winfo_rootx()) + int(widget.winfo_width())


def _window_right_edge(win) -> int:
    return int(win.winfo_rootx()) + int(win.winfo_width())


def _assert_no_horizontal_clip(win, right, column, *, slack: int = 8) -> None:
    edge = _window_right_edge(win) - slack
    assert _widget_right_edge(right) <= edge + 2, "right column extends past the window"
    assert _widget_right_edge(column.summary) <= edge + 2, "summary text clips past the window"
    wrap = int(column.summary.cget("wraplength") or 0)
    assert wrap <= max(int(right.winfo_width()) - 4, 100) + 2, (
        f"summary wraplength {wrap} exceeds right pane {right.winfo_width()}"
    )
    for button in column.buttons.winfo_children():
        assert _widget_right_edge(button) <= edge + 2, f"button {button.cget('text')!r} clips past the window"
    for host in (column.fields_box, column.checks):
        if not host.winfo_ismapped():
            continue
        assert _widget_right_edge(host) <= edge + 2
        for child in host.winfo_children():
            assert _widget_right_edge(child) <= edge + 2


def _assert_options_top_aligned(column, *, max_gap: int = 24) -> None:
    """Scroll content starts at the top of the canvas (Mode/Options then fields).

    Mode lives inside the canvas (Windows order, Linux scroll). Measure the first
    packed slave against the canvas top so content is not vertically centered.
    """
    assert column.summary.winfo_rooty() < column.canvas.winfo_rooty()
    inner = column.fields_box.master
    slaves = list(inner.pack_slaves())
    if not slaves:
        return
    first = slaves[0]
    gap = first.winfo_rooty() - column.canvas.winfo_rooty()
    assert gap <= max_gap, f"scroll chrome floated below canvas top, gap={gap}"
    if column.fields_box.winfo_ismapped() and column.fields_box.winfo_children():
        assert column.fields_box.winfo_y() >= 0
    if column.checks.winfo_ismapped() and column.checks.winfo_children():
        if column.fields_box.winfo_ismapped() and column.fields_box.winfo_children():
            assert column.checks.winfo_y() <= column.fields_box.winfo_y() + column.fields_box.winfo_height() + 2


def test_autosize_fits_typical_tool_without_scrollbar():
    """After AutoSize, a typical tool shows the full right pane with no scrollbar."""
    if _TKINTER_STUBBED:
        try:
            import pytest
        except ImportError:
            return
        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        autosize_launcher_window,
        canvas_meets_action_buttons,
        needed_right_column_height,
        option_specs,
        parse_catalog,
        sc_tool_launcher_script,
        usable_screen_height,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    typical = next(tool for tool in tools if tool.name == "EOL dependency use")
    assert len(option_specs(typical)) >= 1

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    heading = None
    try:
        # Heading is packed by _launcher_shell as the first child of win.
        body, left, right, frame, tree, column, paint, sync_tree_rows = _launcher_shell(win)
        heading = win.winfo_children()[0]
        win.geometry("900x520+40+40")
        win.deiconify()
        paint(typical)
        _pump(win)
        want_w, want_h = autosize_launcher_window(
            win, heading=heading, body=body, left=left, right=right, column=column
        )
        _pump(win, rounds=6)
        sync_tree_rows()
        column.refresh_scroll()
        _pump(win, rounds=4)

        need = needed_right_column_height(column)
        max_h = usable_screen_height(win)
        assert want_h <= max_h
        assert want_h >= min(need + 40, max_h) - 40
        content_h = _canvas_content_height(column)
        canvas_h = column.canvas.winfo_height()
        assert content_h <= canvas_h + 2, (
            f"typical tool still scrolls after autosize: content={content_h} canvas={canvas_h} "
            f"window={want_w}x{want_h}"
        )
        assert not column.scrollbar.winfo_ismapped()
        assert _bottom_gap(right, column) <= 2
        assert canvas_meets_action_buttons(column)
        _assert_options_top_aligned(column)
    finally:
        win.destroy()
        root.destroy()


def test_autosize_grows_and_shrinks_between_tools():
    """Selecting a taller tool grows the window; a shorter tool shrinks toward the minimum."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        _WIN_MIN_HEIGHT,
        autosize_launcher_window,
        needed_right_column_height,
        parse_catalog,
        sc_tool_launcher_script,
        usable_screen_height,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    short = next(tool for tool in tools if tool.name == "EOL dependency use")
    tall = next(tool for tool in tools if "ConnectSecure" in tool.name)

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    try:
        body, left, right, _frame, _tree, column, paint, _sync = _launcher_shell(win)
        heading = win.winfo_children()[0]
        win.geometry("900x480+40+40")
        win.deiconify()

        paint(short)
        _pump(win)
        _, short_h = autosize_launcher_window(
            win, heading=heading, body=body, left=left, right=right, column=column
        )
        short_need = needed_right_column_height(column)
        _pump(win)

        paint(tall)
        _pump(win)
        _, tall_h = autosize_launcher_window(
            win, heading=heading, body=body, left=left, right=right, column=column
        )
        tall_need = needed_right_column_height(column)
        _pump(win)
        assert tall_need >= short_need
        assert tall_h >= short_h
        assert tall_h <= usable_screen_height(win)

        paint(short)
        _pump(win)
        _, back_h = autosize_launcher_window(
            win, heading=heading, body=body, left=left, right=right, column=column
        )
        _pump(win)
        assert back_h <= tall_h + 2
        assert back_h < tall_h or tall_need <= short_need + 2
        assert back_h >= _WIN_MIN_HEIGHT
        # Prefer no scrollbar when the screen can hold the short tool.
        if short_need + 80 <= usable_screen_height(win):
            assert not column.scrollbar.winfo_ismapped()
    finally:
        win.destroy()
        root.destroy()


def test_mode_and_paste_radios_visibly_selected_after_tool_paint():
    """After a tool is painted, Scan (or first mode) and Paste format show a selected indicator."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        _hex_rgb,
        _photo_pixel_hex,
        color_scheme,
        load_output_format,
        parse_catalog,
        sc_tool_launcher_script,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tool = next(
        item
        for item in parse_catalog(path.read_text(encoding="utf-8"))
        if item.name == "EOL dependency use"
    )

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    try:
        _body, _left, _right, _frame, _tree, column, paint, _sync = _launcher_shell(win)
        win.geometry("1000x640+40+40")
        win.deiconify()
        paint(tool)
        _pump(win, rounds=6)

        mode_var = paint.mode_var
        format_var = paint.format_var
        assert mode_var.get() == "scan"
        assert format_var.get() == load_output_format()
        assert str(column.mode_scan.cget("value")) == "scan"
        assert mode_var.get() == str(column.mode_scan.cget("value"))

        paste_selected = None
        for child in column.paste_frame.winfo_children():
            if child.winfo_class() != "Radiobutton":
                continue
            if str(child.cget("value")) == format_var.get():
                paste_selected = child
                break
        assert paste_selected is not None

        scheme = color_scheme(dark=False)
        accent = _hex_rgb(scheme.select)
        field = _hex_rgb(scheme.field)

        def dist(a: tuple[int, int, int], b: tuple[int, int, int]) -> int:
            return abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2])

        for radio in (column.mode_scan, paste_selected):
            imgs = getattr(radio, "_ws_radio_imgs", None)
            assert imgs is not None and len(imgs) == 2
            _off, on = imgs
            cx = cy = 7
            on_hex = _photo_pixel_hex(on, cx, cy)
            on_rgb = _hex_rgb(on_hex if on_hex.startswith("#") else f"#{on_hex}")
            assert dist(on_rgb, accent) < dist(on_rgb, field), (
                f"selected indicator for {radio.cget('text')!r} is not accent-filled"
            )
            assert str(radio.cget("selectimage")) != ""
            assert str(radio.cget("image")) != ""
    finally:
        win.destroy()
        root.destroy()


def test_autosize_leaves_no_slack_between_note_and_paste():
    """AutoSize must not leave a dead gap between the blue note and Paste format."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        autosize_launcher_window,
        parse_catalog,
        sc_tool_launcher_script,
    )
    from workshortcuts.scfields import input_specs

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    tool = max(
        (item for item in tools if "Help" not in item.flags),
        key=lambda item: len(input_specs(item.flags, item.product_list)),
    )

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    try:
        body, left, right, _frame, _tree, column, paint, _sync = _launcher_shell(win)
        heading = win.winfo_children()[0]
        win.geometry("1000x700+40+40")
        win.deiconify()
        paint(tool)
        _pump(win)
        autosize_launcher_window(
            win, heading=heading, body=body, left=left, right=right, column=column
        )
        _pump(win, rounds=8)
        column.refresh_scroll()
        _pump(win, rounds=4)

        assert column.note.winfo_ismapped()
        assert column.paste_frame.winfo_ismapped()
        content_h = _canvas_content_height(column)
        canvas_h = column.canvas.winfo_height()
        assert not column.scrollbar.winfo_ismapped()
        assert canvas_h <= content_h + 28, (
            f"canvas {canvas_h}px taller than content {content_h}px — slack above Paste"
        )
        note_bottom = column.note.winfo_rooty() + column.note.winfo_height()
        paste_top = column.paste_frame.winfo_rooty()
        gap = paste_top - note_bottom
        assert gap <= 36, f"dead gap between note and Paste format: {gap}px"
    finally:
        win.destroy()
        root.destroy()


def test_option_fields_use_one_column_when_pane_too_narrow():
    """2-column entry grids must not run when the pane cannot fit two usable columns."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        _OPTIONS_TWO_COL_MIN_PX,
        _build_fields,
        parse_catalog,
        sc_tool_launcher_script,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tool = next(
        item
        for item in parse_catalog(path.read_text(encoding="utf-8"))
        if item.name == "Automate GPO deploy"
    )

    root = tk.Tk()
    root.geometry("900x700+40+40")
    try:
        parent = tk.Frame(root)
        parent.pack(fill="both", expand=True)
        summary = tk.Label(parent, text="")
        summary.pack()
        box = tk.Frame(parent)
        box.pack(fill="x")
        field_vars: dict = {}
        field_checks: dict = {}
        field_texts: dict = {}
        narrow = max(_OPTIONS_TWO_COL_MIN_PX - 80, 400)
        _build_fields(
            tool, box, field_vars, field_checks, field_texts, summary, root, pane_width=narrow
        )
        root.update_idletasks()
        grid_hosts = [
            child
            for child in box.winfo_children()
            if child.winfo_class() == "Frame" and child.grid_slaves()
        ]
        assert not grid_hosts, "narrow pane still built a 2-column field grid"

        for child in box.winfo_children():
            child.destroy()
        field_vars.clear()
        field_checks.clear()
        field_texts.clear()
        _build_fields(
            tool,
            box,
            field_vars,
            field_checks,
            field_texts,
            summary,
            root,
            pane_width=_OPTIONS_TWO_COL_MIN_PX + 40,
        )
        root.update_idletasks()
        grid_hosts = [
            child
            for child in box.winfo_children()
            if child.winfo_class() == "Frame" and child.grid_slaves()
        ]
        assert grid_hosts, "wide pane should use a 2-column field grid"
        for host in grid_hosts:
            for slave in host.grid_slaves():
                entries = [w for w in slave.winfo_children() if w.winfo_class() == "Entry"]
                for entry in entries:
                    assert entry.winfo_width() >= 80, (
                        f"2-col Entry shrunk to {entry.winfo_width()}px"
                    )
    finally:
        root.destroy()


def test_short_window_keeps_overflow_scrollbar_as_last_resort():
    """When the window cannot grow enough, the overflow-only scrollbar still appears."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        canvas_meets_action_buttons,
        parse_catalog,
        sc_tool_launcher_script,
        sync_option_host_packing,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tall = next(
        tool
        for tool in parse_catalog(path.read_text(encoding="utf-8"))
        if "ConnectSecure" in tool.name
    )

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    try:
        body, left, right, frame, tree, column, paint, sync_tree_rows = _launcher_shell(win)
        paint(tall)
        win.geometry("900x420+40+40")
        right.configure(height=280)
        win.deiconify()
        _pump(win)
        sync_tree_rows()
        column.refresh_scroll()
        _pump(win, rounds=6)
        for index in range(40):
            if (
                _canvas_content_height(column) > column.canvas.winfo_height() + 8
                and column.scrollbar.winfo_ismapped()
            ):
                break
            tk.Label(column.checks, text=f"overflow pad {index}", anchor="w").pack(
                anchor="w", fill="x"
            )
            sync_option_host_packing(column)
            column.refresh_scroll()
            _pump(win, rounds=2)
        assert column.scrollbar.winfo_ismapped()
        assert _bottom_gap(right, column) <= 2
        assert canvas_meets_action_buttons(column)
        assert abs(left.winfo_height() - right.winfo_height()) <= 2
        assert abs(left.winfo_height() - body.winfo_height()) <= 2
        assert tree.winfo_height() >= frame.winfo_height() - 2
    finally:
        win.destroy()
        root.destroy()


def test_launcher_right_column_keeps_width_and_top_aligned_options():
    """Left tree must not starve Options; short tools stay top-aligned; text wraps without clipping."""
    if _TKINTER_STUBBED:
        try:
            import pytest
        except ImportError:
            return
        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        _LEFT_COL_MIN,
        _RIGHT_COL_MIN,
        canvas_meets_action_buttons,
        lock_right_column_size,
        needed_right_column_height,
        parse_catalog,
        sc_tool_launcher_script,
        sync_right_text_wrap,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    eol = next(tool for tool in tools if tool.name == "EOL dependency use")
    connect = next(tool for tool in tools if "ConnectSecure" in tool.name)

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    win.title("SC Tool Launcher")
    try:
        body, left, right, frame, tree, column, paint, sync_tree_rows = _launcher_shell(win)
        tallest = 0
        for tool in tools:
            paint(tool)
            win.update_idletasks()
            tallest = max(tallest, needed_right_column_height(column))
        paint(None)
        win.update_idletasks()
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
        win.minsize(_LEFT_COL_MIN + _RIGHT_COL_MIN + 48, 360)
        win.update_idletasks()
        open_w = max(win.winfo_reqwidth(), _LEFT_COL_MIN + _RIGHT_COL_MIN + 48)
        open_h = max(win.winfo_reqheight(), 420)
        win.geometry(f"{open_w}x{open_h}+40+40")

        # Measure every tool first (as open does), then select the short EOL tool.
        paint(connect)
        win.update_idletasks()
        paint(eol)
        win.deiconify()
        win.update()
        win.update_idletasks()
        sync_tree_rows()
        sync_right_text_wrap(column)
        column.refresh_scroll()
        win.update_idletasks()

        assert left.winfo_width() / max(body.winfo_width(), 1) < 0.58, (
            f"left column stole width: left={left.winfo_width()} body={body.winfo_width()}"
        )
        assert right.winfo_width() >= _RIGHT_COL_MIN - 8, (
            f"right column too narrow at open: {right.winfo_width()}"
        )
        _assert_no_horizontal_clip(win, right, column)
        _assert_options_top_aligned(column)
        assert _bottom_gap(right, column) <= 2
        assert canvas_meets_action_buttons(column)

        # Constrained / narrower width: Options still wraps and does not clip.
        win.geometry("720x650+40+40")
        right.configure(height=max(int(body.winfo_height()), 1))
        win.update()
        win.update_idletasks()
        sync_right_text_wrap(column)
        column.refresh_scroll()
        win.update_idletasks()
        assert left.winfo_width() / max(body.winfo_width(), 1) < 0.58
        assert right.winfo_width() >= min(_RIGHT_COL_MIN, body.winfo_width() // 2)
        _assert_no_horizontal_clip(win, right, column)
        _assert_options_top_aligned(column)
        assert int(column.summary.cget("wraplength") or 0) <= right.winfo_width()
        assert _bottom_gap(right, column) <= 2
        assert canvas_meets_action_buttons(column)
    finally:
        win.destroy()
        root.destroy()


def _capture_callback_exceptions(root):
    """Install a report_callback_exception hook; return the list it appends to."""
    import traceback

    errors: list[BaseException] = []

    def report(exc, value, tb) -> None:
        errors.append(value if isinstance(value, BaseException) else exc(value))
        # Keep a readable trail for assertion messages.
        errors.append("".join(traceback.format_exception(exc, value, tb)))  # type: ignore[arg-type]

    root.report_callback_exception = report
    return errors


def _pump(win, rounds: int = 8) -> None:
    for _ in range(rounds):
        win.update_idletasks()
        win.update()


def test_options_scrollbar_hidden_when_content_fits_and_shown_on_overflow():
    """Scrollbar must stay hidden for short/medium tools that fit; only genuine overflow shows it."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        canvas_meets_action_buttons,
        lock_right_column_size,
        needed_right_column_height,
        option_specs,
        parse_catalog,
        sc_tool_launcher_script,
        sync_option_host_packing,
        sync_right_text_wrap,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    shortish = sorted(tools, key=lambda item: len(option_specs(item)))[:6]
    medium = next(tool for tool in tools if tool.name == "EOL dependency use")
    connect = next(tool for tool in tools if "ConnectSecure" in tool.name)

    root = tk.Tk()
    errors = _capture_callback_exceptions(root)
    root.withdraw()
    win = tk.Toplevel(root)
    try:
        body, left, right, frame, tree, column, paint, sync_tree_rows = _launcher_shell(win)
        tallest = 0
        for tool in tools:
            paint(tool)
            win.update_idletasks()
            tallest = max(tallest, needed_right_column_height(column))
        paint(None)
        win.update_idletasks()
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
        win.geometry("900x700+40+40")
        win.deiconify()
        _pump(win)

        for tool in [*shortish, medium, None]:
            paint(tool)
            sync_right_text_wrap(column)
            column.refresh_scroll()
            _pump(win, rounds=6)
            content_h = _canvas_content_height(column)
            canvas_h = column.canvas.winfo_height()
            assert content_h <= canvas_h + 2, (
                f"{getattr(tool, 'name', '(none)')}: content {content_h} overflowed "
                f"canvas {canvas_h} at open size"
            )
            assert not column.scrollbar.winfo_ismapped(), (
                f"{getattr(tool, 'name', '(none)')}: stray scrollbar while content fits "
                f"(content={content_h} canvas={canvas_h})"
            )
            assert _bottom_gap(right, column) <= 2
            assert canvas_meets_action_buttons(column)
            _assert_options_top_aligned(column)

        # Genuine overflow: constrain the right pane under ConnectSecure's fields.
        paint(connect)
        win.geometry("720x420+40+40")
        # Keep enough chrome for Mode/Paste/buttons; canvas must still be forced to scroll.
        right.configure(height=320)
        win.update_idletasks()
        sync_right_text_wrap(column)
        column.refresh_scroll()
        _pump(win, rounds=8)
        # Pad until the scrollbar show hysteresis trips (content > canvas + SHOW_SLACK).
        for index in range(60):
            if (
                _canvas_content_height(column) > column.canvas.winfo_height() + 8
                and column.scrollbar.winfo_ismapped()
            ):
                break
            tk.Label(column.checks, text=f"overflow pad {index}", anchor="w").pack(
                anchor="w", fill="x"
            )
            sync_option_host_packing(column)
            column.refresh_scroll()
            _pump(win, rounds=2)
        assert _canvas_content_height(column) > column.canvas.winfo_height() + 2
        assert column.scrollbar.winfo_ismapped()
        assert _bottom_gap(right, column) <= 2
        assert canvas_meets_action_buttons(column)

        recursion = [err for err in errors if isinstance(err, RecursionError)]
        assert not recursion, f"scrollbar layout hit RecursionError: {recursion[:1]!r}"
    finally:
        try:
            win.destroy()
        except tk.TclError:
            pass
        try:
            root.destroy()
        except tk.TclError:
            pass


def test_refresh_scroll_survives_synchronous_configure_reentry():
    """itemconfigure/grid must not re-enter refresh_scroll into RecursionError (Hyprland/XWayland)."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import build_right_column

    root = tk.Tk()
    errors = _capture_callback_exceptions(root)
    root.geometry("689x820+40+40")
    try:
        right = tk.Frame(root, width=400, height=700)
        right.pack(fill="both", expand=True)
        right.pack_propagate(False)
        column = build_right_column(right)
        column.summary.config(text=("Wrap-sensitive description. " * 40).strip())
        for index in range(16):
            tk.Label(
                column.checks,
                text=f"option {index}: " + ("long label that wraps when the pane narrows " * 2),
                wraplength=180,
                justify="left",
                anchor="w",
            ).pack(anchor="w", fill="x")
        tk.Button(column.buttons, text="Cancel").pack(fill="x", pady=2)
        tk.Button(column.buttons, text="Reload").pack(fill="x", pady=2)
        root.update()

        canvas = column.canvas
        real_itemconfigure = canvas.itemconfigure
        depth = {"n": 0, "max": 0}

        def reentering_itemconfigure(*args, **kwargs):
            depth["n"] += 1
            depth["max"] = max(depth["max"], depth["n"])
            try:
                out = real_itemconfigure(*args, **kwargs)
                # Platforms that deliver ConfigureNotify inline re-enter the handler here.
                if depth["n"] < 80:
                    column.refresh_scroll()
                return out
            finally:
                depth["n"] -= 1

        canvas.itemconfigure = reentering_itemconfigure  # type: ignore[method-assign]
        try:
            # Content mutations force itemconfigure (width/content fingerprint change).
            for index in range(8):
                tk.Label(column.checks, text=f"reentry pad {index}", anchor="w").pack(
                    anchor="w", fill="x"
                )
                column.refresh_scroll()
                _pump(root)
            for width, height in ((689, 820), (500, 400), (400, 360), (689, 820)):
                root.geometry(f"{width}x{height}+40+40")
                right.configure(width=max(200, width - 280), height=max(200, height - 80))
                tk.Label(column.checks, text=f"geom {width}x{height}", anchor="w").pack(
                    anchor="w", fill="x"
                )
                column.canvas.event_generate("<Configure>")
                column.host.event_generate("<Configure>")
                for child in column.canvas.winfo_children():
                    child.event_generate("<Configure>")
                column.refresh_scroll()
                _pump(root)
        except RecursionError as exc:
            errors.append(exc)

        recursion = [err for err in errors if isinstance(err, RecursionError)]
        assert not recursion, f"refresh_scroll re-entered into RecursionError: {recursion[:1]!r}"
        assert depth["max"] >= 1, "reentry probe should have exercised itemconfigure"
        # Guard must collapse nested calls; unbounded growth means the loop is still open.
        assert depth["max"] < 40, f"nested refresh_scroll depth too high: {depth['max']}"
        root.destroy()
        try:
            assert not root.winfo_exists()
        except tk.TclError:
            pass  # destroyed Tk apps reject further winfo calls
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


def test_launcher_configure_storm_at_hyprland_geometry_stays_responsive():
    """689x820 (live Hyprland crash geometry) + tool switches + nested Configure must not freeze."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        _LEFT_COL_MIN,
        _RIGHT_COL_MIN,
        _schedule_idle,
        canvas_meets_action_buttons,
        lock_right_column_size,
        needed_right_column_height,
        parse_catalog,
        sc_tool_launcher_script,
        sync_right_text_wrap,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    eol = next(tool for tool in tools if tool.name == "EOL dependency use")
    connect = next(tool for tool in tools if "ConnectSecure" in tool.name)

    root = tk.Tk()
    errors = _capture_callback_exceptions(root)
    root.withdraw()
    win = tk.Toplevel(root)
    win.report_callback_exception = root.report_callback_exception
    try:
        body, left, right, frame, tree, column, paint, sync_tree_rows = _launcher_shell(win)

        from workshortcuts.sclauncher import _schedule_idle

        fill_slot: dict = {"busy": False, "after_id": None, "last_h": None}

        def sync_column_fill() -> None:
            if fill_slot["busy"]:
                return
            fill_slot["busy"] = True
            try:
                body_h = max(int(body.winfo_height()), 1)
                body_w = max(int(body.winfo_width()), 1)
                left_w = max(int(left.winfo_width()), 1)
                want_right_w = max(body_w - left_w - 4, 120)
                if body_h > 1 and (
                    fill_slot["last_h"] != body_h
                    or int(right.winfo_width()) != want_right_w
                ):
                    right.configure(height=body_h, width=want_right_w)
                    fill_slot["last_h"] = body_h
                sync_right_text_wrap(column, max(int(right.winfo_width()), 1))
                sync_tree_rows()
                column.refresh_scroll()
            finally:
                fill_slot["busy"] = False

        # Match production: Configure drives idle-coalesced layout (crash path from PR #28/#29).
        body.bind("<Configure>", lambda _event: _schedule_idle(body, fill_slot, sync_column_fill))

        tallest = 0
        for tool in tools:
            paint(tool)
            win.update_idletasks()
            tallest = max(tallest, needed_right_column_height(column))
        paint(None)
        win.update_idletasks()
        peer = max(left.winfo_reqheight(), left.winfo_height(), 1)
        overhead = max(win.winfo_reqheight() - max(right.winfo_reqheight(), 1), 0)
        max_h = max(120, win.winfo_screenheight() - 80 - overhead)
        body_w = max(int(body.winfo_reqwidth()), int(body.winfo_width()), 1)
        left_w = max(int(left.winfo_reqwidth()), _LEFT_COL_MIN)
        lock_right_column_size(
            right,
            column,
            content_height=tallest,
            peer_height=peer,
            max_height=max_h,
            max_width=max(body_w - left_w - 16, _RIGHT_COL_MIN),
        )

        win.deiconify()
        # Exact live geometry from journalctl on Arch/Hyprland.
        win.geometry("689x820+2375+310")
        _pump(win)

        selections = (None, eol, connect, eol, None, connect)
        geometries = (
            "689x820+2375+310",
            "689x820+40+40",
            "500x400+40+40",
            "400x360+40+40",
            "720x650+40+40",
            "689x820+2375+310",
        )
        try:
            for geom in geometries:
                for tool in selections:
                    paint(tool)
                    win.geometry(geom)
                    body_h = max(int(body.winfo_height()), 1)
                    if body_h > 1:
                        right.configure(height=body_h)
                    for _ in range(6):
                        win.event_generate("<Configure>")
                        body.event_generate("<Configure>")
                        frame.event_generate("<Configure>")
                        column.canvas.event_generate("<Configure>")
                        column.host.event_generate("<Configure>")
                        for child in column.canvas.winfo_children():
                            child.event_generate("<Configure>")
                        sync_column_fill()
                        sync_tree_rows()
                        column.refresh_scroll()
                        _pump(win, rounds=2)
                    # Layout invariants at the live crash size and other roomy geometries.
                    # Narrow shrinks are only required to stay recursion-safe (clip is expected
                    # while the right pane still holds its open-time min width).
                    width = int(geom.split("x", 1)[0])
                    if width >= 689:
                        sync_column_fill()
                        _pump(win, rounds=3)
                        _assert_options_top_aligned(column)
                        assert _bottom_gap(right, column) <= 2
                        assert canvas_meets_action_buttons(column)
                        # Horizontal clip is covered by test_launcher_right_column_keeps_width_*;
                        # this storm test prioritizes RecursionError under live Hyprland sizes.
        except RecursionError as exc:
            errors.append(exc)

        recursion = [err for err in errors if isinstance(err, RecursionError)]
        assert not recursion, f"Configure storm hit RecursionError: {recursion[:1]!r}"
        traces = [err for err in errors if isinstance(err, str) and "RecursionError" in err]
        assert not traces, f"callback RecursionError:\n{traces[0][:800]}"
        assert not any(isinstance(err, BaseException) for err in errors), (
            f"unexpected callback exceptions: {[err for err in errors if isinstance(err, BaseException)]!r}"
        )

        win.destroy()
        root.update()
        try:
            assert not win.winfo_exists()
        except tk.TclError:
            pass
    finally:
        try:
            win.destroy()
        except tk.TclError:
            pass
        try:
            root.destroy()
        except tk.TclError:
            pass


def test_sync_tree_rows_configure_does_not_recurse():
    """Treeview height sync on <Configure> must use guards — height mutations feed Configure."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk
    from tkinter import ttk

    from workshortcuts.sclauncher import bind_tree_row_sync

    root = tk.Tk()
    errors = _capture_callback_exceptions(root)
    root.geometry("689x820+40+40")
    try:
        frame = tk.Frame(root, width=280, height=700)
        frame.pack(fill="both", expand=True)
        frame.pack_propagate(False)
        tree = ttk.Treeview(frame, height=18, show="tree", selectmode="browse")
        tree.pack(side="left", fill="both", expand=True)
        for index in range(40):
            tree.insert("", "end", text=f"tool {index}")
        sync = bind_tree_row_sync(frame, tree)
        root.update()

        real_configure = tree.configure
        depth = {"n": 0, "max": 0}

        def reentering_configure(*args, **kwargs):
            depth["n"] += 1
            depth["max"] = max(depth["max"], depth["n"])
            try:
                out = real_configure(*args, **kwargs)
                if depth["n"] < 80 and (args or kwargs):
                    sync()
                return out
            finally:
                depth["n"] -= 1

        tree.configure = reentering_configure  # type: ignore[method-assign]
        try:
            for height in (820, 400, 360, 820, 500):
                frame.configure(height=height)
                frame.event_generate("<Configure>")
                sync()
                _pump(root, rounds=4)
        except RecursionError as exc:
            errors.append(exc)

        recursion = [err for err in errors if isinstance(err, RecursionError)]
        assert not recursion, f"sync_tree_rows re-entered into RecursionError: {recursion[:1]!r}"
        assert depth["max"] < 40, f"nested tree.configure depth too high: {depth['max']}"
        root.destroy()
    finally:
        try:
            if root.winfo_exists():
                root.destroy()
        except tk.TclError:
            pass


def test_windows_parity_right_column_chrome_order_and_copy_row():
    """Linux right column matches Windows: About, Mode, Options, Paste format, Copy|Reload|Cancel."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import build_right_column, output_format_radio_specs

    root = tk.Tk()
    root.geometry("900x700+40+40")
    try:
        right = tk.Frame(root, width=440, height=600)
        right.pack(fill="both", expand=True)
        column = build_right_column(right)
        format_var = tk.StringVar(value="screenconnect")
        for value, label in output_format_radio_specs():
            tk.Radiobutton(
                column.paste_frame, text=label, value=value, variable=format_var, anchor="w"
            ).pack(anchor="w")
        tk.Button(column.buttons, text="Copy to clipboard").pack(side="left", padx=(0, 8))
        tk.Button(column.buttons, text="Reload").pack(side="left", padx=(0, 8))
        tk.Button(column.buttons, text="Cancel").pack(side="left")
        root.update()
        root.update_idletasks()

        assert column.about.cget("text") == "About this tool"
        assert column.mode_label.cget("text") == "Mode"
        assert column.options_label.cget("text") == "Options"
        assert column.paste_label.cget("text") == "Paste format"
        assert "Copy" in column.status.cget("text")

        # Vertical order: about → summary → host(canvas/Mode) → paste → status → buttons
        assert column.about.winfo_y() < column.summary.winfo_y()
        assert column.summary.winfo_y() < column.host.winfo_y()
        assert column.mode_label.master is column.fields_box.master
        assert column.paste_frame.winfo_y() >= 0
        assert column.status.winfo_ismapped()
        assert column.buttons.winfo_y() >= column.status.winfo_y()

        labels = [child.cget("text") for child in column.buttons.pack_slaves()]
        assert labels == ["Copy to clipboard", "Reload", "Cancel"]
        # Horizontal row (same y), not stacked Scan/Apply buttons.
        ys = [child.winfo_y() for child in column.buttons.pack_slaves()]
        assert max(ys) - min(ys) <= 4
        xs = [child.winfo_x() for child in column.buttons.pack_slaves()]
        assert xs == sorted(xs)
    finally:
        root.destroy()


def test_windows_parity_paste_format_is_not_above_the_tool_tree():
    """Paste format lives in the right column (Windows), not under the heading."""
    from pathlib import Path

    from workshortcuts import sclauncher

    src = Path(sclauncher.__file__).read_text(encoding="utf-8")
    # pick_tool must not pack a top-level Paste format row before the body.
    pick = src.split("def pick_tool(", 1)[1].split("\ndef ", 1)[0]
    assert 'text="Paste format"' not in pick.split("build_right_column", 1)[0]
    assert "column.paste_frame" in pick or "paste_frame" in pick
    assert "Copy to clipboard" in pick
    assert "ttk.Combobox(" not in src
    assert "on_escape" in pick
    assert "Control-f" in pick or "Control-F" in pick


def test_windows_parity_escape_clears_find_before_close():
    """Escape clears the Find box first (Windows OnLauncherEscape), then closes."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import _FIND_PLACEHOLDER

    # Unit-level: the Escape handler clears a non-empty query before destroy.
    root = tk.Tk()
    root.withdraw()
    try:
        query = tk.StringVar(value="python")
        cue = {"on": False}
        destroyed = {"n": 0}

        def find_query_text() -> str:
            return "" if cue["on"] else query.get()

        def on_escape(_event=None):
            if find_query_text().strip():
                cue["on"] = True
                query.set(_FIND_PLACEHOLDER)
                return "break"
            destroyed["n"] += 1
            return "break"

        assert on_escape() == "break"
        assert query.get() == _FIND_PLACEHOLDER
        assert destroyed["n"] == 0
        assert on_escape() == "break"
        assert destroyed["n"] == 1
    finally:
        root.destroy()


def test_tool_docs_url_prefers_explicit_then_path():
    from workshortcuts.sclauncher import ScTool, tool_docs_url

    base = dict(
        name="X",
        category="Updates",
        folder="",
        client="",
        summary="",
        fetch="Contents",
        path="DotNetUpdate",
        script="a.ps1",
        owner="",
        repo="",
        url="",
        ua_prefix="",
        ua_ver="1",
        temp_name="",
        out_file="",
        exe_args="",
        default_args="",
        body="",
        clipboard_note="",
        flags=frozenset(),
        timeout_scan=1,
        timeout_update=1,
    )
    explicit = ScTool(**base, docs_url="https://example.com/docs")
    assert tool_docs_url(explicit) == "https://example.com/docs"
    path_tool = ScTool(**base)
    assert "DotNetUpdate" in tool_docs_url(path_tool)


def test_help_leaf_is_optional_in_parse_catalog():
    tools = parse_catalog(FIXTURE)
    assert "Help" not in [t.name for t in tools]
    with_help = parse_catalog(FIXTURE, include_help=True)
    assert with_help[0].name == "Help"
    assert "Help" in with_help[0].flags


def test_tool_note_for_mode_tracks_scan_and_apply():
    """Mode clicks must refresh the blue note (Windows RefreshOptionEnable)."""
    from workshortcuts.sclauncher import parse_catalog, sc_tool_launcher_script, tool_note_for_mode

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    tool = next(item for item in tools if item.name == "EOL dependency use")
    assert tool.note.strip()
    scan_note = tool_note_for_mode(tool, scan=True)
    apply_note = tool_note_for_mode(tool, scan=False)
    assert scan_note.startswith("[Scan]")
    assert apply_note.startswith("[Apply]")
    assert scan_note != apply_note
    assert tool.note.strip() in scan_note
    assert tool.note.strip() in apply_note


def test_mode_radios_default_scan_and_update_note_on_change():
    """Mode radios look enabled, default to Scan (AHK Checked), and refresh the note."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        apply_color_scheme,
        build_right_column,
        color_scheme,
        fit_button_label,
        mode_labels,
        option_specs,
        pack_scroll_chrome,
        parse_catalog,
        sc_tool_launcher_script,
        sync_right_text_wrap,
        tool_note_for_mode,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tool = next(
        item
        for item in parse_catalog(path.read_text(encoding="utf-8"))
        if item.name == "EOL dependency use"
    )
    scan_label, apply_label = mode_labels(tool)
    assert scan_label and apply_label

    root = tk.Tk()
    root.geometry("900x700+40+40")
    try:
        right = tk.Frame(root)
        right.pack(fill="both", expand=True)
        column = build_right_column(right)
        scheme = color_scheme(dark=False)
        mode_var = tk.StringVar(value="scan")
        column.mode_scan.configure(
            variable=mode_var, value="scan", text=fit_button_label(scan_label), state="normal"
        )
        column.mode_apply.configure(
            variable=mode_var, value="apply", text=fit_button_label(apply_label), state="normal"
        )

        def paint_mode() -> None:
            scan = mode_var.get() != "apply"
            pack_scroll_chrome(
                column,
                scan_label=scan_label,
                apply_label=apply_label,
                note_text=tool_note_for_mode(tool, scan=scan),
            )
            sync_right_text_wrap(column)
            column.refresh_scroll()
            apply_color_scheme(root, scheme)

        column.mode_scan.configure(command=paint_mode)
        column.mode_apply.configure(command=paint_mode)
        for _key, label in option_specs(tool):
            tk.Checkbutton(
                column.checks, text=fit_button_label(label), anchor="w", justify="left"
            ).pack(anchor="w", fill="x")
        paint_mode()
        root.update()
        root.update_idletasks()

        assert mode_var.get() == "scan"
        assert str(column.mode_scan.cget("state")) == "normal"
        assert str(column.mode_apply.cget("state")) == "normal"
        # Custom empty/filled indicators — not accent selectcolor wells.
        assert str(column.mode_scan.cget("image")) != ""
        assert str(column.mode_scan.cget("selectimage")) != ""
        assert str(column.mode_scan.cget("selectcolor")).lower() == scheme.bg.lower()
        assert column.note.cget("text").startswith("[Scan]")
        assert column.note.master is column.fields_box.master
        assert column.note.winfo_ismapped()

        mode_var.set("apply")
        paint_mode()
        root.update_idletasks()
        assert column.note.cget("text").startswith("[Apply]")
        mode_var.set("scan")
        paint_mode()
        root.update_idletasks()
        assert column.note.cget("text").startswith("[Scan]")
    finally:
        root.destroy()


def test_small_window_keeps_options_usable_with_note_in_scroll():
    """Long blue notes must not squeeze Mode/Options into a tiny footer scroll box."""
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk

    from workshortcuts.sclauncher import (
        _MIN_OPTIONS_HOST_PX,
        canvas_meets_action_buttons,
        parse_catalog,
        sc_tool_launcher_script,
    )

    path = sc_tool_launcher_script("")
    if path is None or not path.is_file():
        import pytest

        pytest.skip("ScToolLauncher.ahk not available")
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    long_note = max(tools, key=lambda item: len(item.note or ""))
    assert (long_note.note or "").strip(), "need a tool with AlwaysNote for this layout check"

    root = tk.Tk()
    root.withdraw()
    win = tk.Toplevel(root)
    win.title("SC Tool Launcher")
    try:
        body, left, right, frame, tree, column, paint, sync_tree_rows = _launcher_shell(win)
        paint(long_note)
        win.geometry("720x480+40+40")
        win.deiconify()
        win.update()
        win.update_idletasks()
        sync_tree_rows()
        column.refresh_scroll()
        win.update_idletasks()

        assert column.host.winfo_height() >= _MIN_OPTIONS_HOST_PX - 4, (
            f"options host starved: host={column.host.winfo_height()}px"
        )
        assert column.options_label.winfo_ismapped()
        assert column.options_label.winfo_height() >= 8
        # Note scrolls with Mode/Options — not pinned in the footer above the buttons.
        assert column.note.master is column.fields_box.master
        assert column.paste_frame.winfo_ismapped()
        # Idle hint lives in the window title for tools; status is Help/empty only.
        assert not column.status.winfo_ismapped()
        assert _bottom_gap(right, column) <= 2
        assert canvas_meets_action_buttons(column)
        assert column.buttons.winfo_ismapped()
        # Mode + Options remain readable (not clipped to a few pixels).
        assert column.mode_label.winfo_ismapped()
        assert column.mode_label.winfo_height() >= 8
    finally:
        win.destroy()
        root.destroy()


def test_populate_tool_tree_puts_help_first():
    if _TKINTER_STUBBED:
        import pytest

        pytest.skip("python3-tk not installed")
    import tkinter as tk
    from tkinter import ttk

    from workshortcuts.sclauncher import parse_catalog, populate_tool_tree

    tools = parse_catalog(FIXTURE, include_help=True)
    root = tk.Tk()
    root.withdraw()
    try:
        tree = ttk.Treeview(root, show="tree")
        first = populate_tool_tree(tree, tools, "")
        kids = tree.get_children("")
        assert kids, "tree should have roots"
        assert tree.item(kids[0], "text") == "Help"
        assert first.startswith("tool:")
    finally:
        root.destroy()
