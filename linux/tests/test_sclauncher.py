"""Linux SC Tool Launcher reads the mytools catalog and copies a Commands snippet."""

import sys

from workshortcuts.sclauncher import build_snippet, parse_catalog, tool_matches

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


def test_scan_snippet_is_a_screenconnect_commands_bootstrap():
    tool = parse_catalog(FIXTURE)[0]
    text = build_snippet(tool, scan=True)
    assert text.startswith("#!ps\n#timeout=900000\n#maxlength=200000\n")
    assert "PSVersionTable.PSVersion.Major -lt 5" in text
    assert "-bor 3072" in text
    assert "User-Agent','VulnSoftwareUpdate-bootstrap/1.4.9'" in text
    assert "https://api.github.com/repos/monobrau/mytools/contents/VulnSoftwareUpdate/Update-VulnSoftware.ps1?ref=main" in text
    assert text.rstrip().endswith("-CheckOnly -Exit")
    assert "-IncludeBrowsers" not in text
    assert "-Force" not in text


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


def test_browsers_are_opt_in():
    tool = parse_catalog(FIXTURE)[0]
    text = build_snippet(tool, scan=False, include_browsers=True)
    assert "-IncludeBrowsers" in text
    assert "-CheckOnly" not in text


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
        def pick_sc_tool(self, tools):
            chosen = next(tool for tool in tools if tool.name.startswith("Vulnerable Python"))
            return type("Choice", (), {"tool": chosen, "scan": True, "force": False, "include_browsers": False})()

        def message(self, title: str, text: str, kind: str = "") -> None:
            messages.append(text)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("workshortcuts.clipboard.copy_text", copied.append)
    handler = RuleHandler(_Config(), None, None, _Dialogs(), None)  # type: ignore[arg-type]
    handler._hk_open_sc_tool_launcher()
    assert copied and copied[0].startswith("#!ps\n")
    assert "-CheckOnly" in copied[0]
    assert "Uninstall-VulnerablePython.ps1" in copied[0]
    assert messages and "Vulnerable Python cleanup" in messages[0]


def test_real_catalog_builds_the_updater_when_mytools_is_checked_out():
    from workshortcuts.sclauncher import sc_tool_launcher_script

    path = sc_tool_launcher_script("")
    if path is None:
        return
    tools = parse_catalog(path.read_text(encoding="utf-8"))
    assert len(tools) > 20
    tool = next(item for item in tools if item.name.startswith("Vulnerable software"))
    text = build_snippet(tool, scan=True)
    assert "Update-VulnSoftware.ps1?ref=main" in text
    assert text.rstrip().endswith("-CheckOnly -Exit")
    assert "Help" not in [item.name for item in tools]


def test_windows_hotkey_does_not_open_the_picker(monkeypatch):
    from workshortcuts.handlers import RuleHandler

    class _Dialogs:
        def pick_sc_tool(self, tools):
            raise AssertionError("Windows must leave this chord to ScToolLauncher.ahk")

        def message(self, *args, **kwargs) -> None:
            raise AssertionError(args)

    monkeypatch.setattr(sys, "platform", "win32")
    handler = RuleHandler(None, None, None, _Dialogs(), None)  # type: ignore[arg-type]
    handler._hk_open_sc_tool_launcher()
