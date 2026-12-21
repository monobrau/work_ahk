"""ConnectSecure repair/install scripts must stay 7-bit ASCII and wipe CyberCNS v2."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
REPAIR = REPO / "ConnectSecureAgentRepair"
INSTALL = REPO / "ConnectSecureInstall"
REPAIR_SCRIPT = REPAIR / "Repair-CyberCNSAgent.ps1"

# PowerShell 5.0/5.1-only surfaces that break Server 2012 R2 / PS 4.0 hosts.
_PS51_ONLY = re.compile(
    r"(?im)("
    r"\.StartType\b|"
    r"\bGet-ItemPropertyValue\b|"
    r"\bExpand-Archive\b|"
    r"\bCompress-Archive\b|"
    r"\bNew-TemporaryFile\b|"
    r"\bFormat-Hex\b|"
    r"\bGet-ChildItem\b[^\r\n]*\b-Depth\b|"
    r"\busing\s+namespace\b|"
    r"^\s*class\s+\w+"
    r")"
)


def _assert_ascii(path: Path) -> None:
    data = path.read_bytes()
    bad = [i for i, b in enumerate(data) if b > 0x7F]
    assert not bad, f"{path.name} has non-ASCII at byte offsets {bad[:10]}"


def test_connectsecure_ps1_files_are_strict_7bit_ascii():
    files = sorted(REPAIR.glob("*.ps1")) + sorted(INSTALL.glob("*.ps1"))
    assert files, "expected ConnectSecure*.ps1 files"
    for path in files:
        _assert_ascii(path)


def test_repair_script_requires_powershell_40():
    text = REPAIR_SCRIPT.read_text(encoding="ascii")
    assert re.search(r"(?im)^#Requires\s+-Version\s+4\.0\s*$", text)
    assert not re.search(r"(?im)^#Requires\s+-Version\s+5(\.1)?\s*$", text)


def test_repair_script_avoids_ps51_only_features():
    text = REPAIR_SCRIPT.read_text(encoding="ascii")
    hits = _PS51_ONLY.findall(text)
    assert not hits, f"PS 5.0/5.1-only feature(s) in Repair-CyberCNSAgent.ps1: {hits}"

    # Service start mode must come from WMI/CIM StartMode (or sc.exe), not Get-Service.StartType.
    assert "StartMode" in text
    assert "Win32_Service" in text


def test_repair_script_covers_legacy_v2_wipe():
    text = REPAIR_SCRIPT.read_text(encoding="ascii")

    # Must not revive the async portal uninstall race removed in PR #56.
    # Comments may mention the flag; live invocations must not.
    assert "Do NOT call" in text and "uninstallservice" in text
    live_uninstall = re.findall(
        r"(?im)^(?!\s*#).*internalAssetArgument\s+uninstallservice",
        text,
    )
    assert not live_uninstall, live_uninstall

    # Legacy v2 service names must be in the wipe path.
    for name in (
        "CyberCNSAgentV2",
        "CyberCNSAgentV2Monitor",
        "CyberCNSAgent",
        "CyberCNSAgentMonitor",
    ):
        assert name in text, f"missing service name {name}"

    # Disable auto-start / clear failure recovery before stop+kill (SCM respawn).
    assert "start=" in text and "disabled" in text
    assert re.search(r"failure.*reset=", text) or "actions=" in text

    # Force-kill must include the v2 agent binary (Run #19 failure mode).
    assert "cybercnsagentv2" in text.lower()

    # ProgramData + Program Files v2 folders.
    assert "ProgramData" in text
    assert "CyberCNSAgentV2" in text

    # MSI ARP uninstall with quiet flags; no NoNewWindow+WindowStyle pairing.
    assert "msiexec" in text.lower()
    assert "/qn" in text
    assert "Uninstall" in text
    assert not re.search(
        r"Start-Process[^\r\n]*-NoNewWindow[^\r\n]*-WindowStyle",
        text,
    )
    assert not re.search(
        r"Start-Process[^\r\n]*-WindowStyle[^\r\n]*-NoNewWindow",
        text,
    )

    # Machine-readable RESULT line for Automate / ScreenConnect truncation.
    # Log: must print before RESULT: so RESULT is the final stdout line.
    assert "RESULT:" in text
    write_result = text.split("function Write-RepairResult", 1)[1].split("function Complete-Repair", 1)[0]
    log_at = write_result.find('Write-Output ("Log:')
    result_at = write_result.find("Write-Output $line")
    assert log_at != -1 and result_at != -1 and log_at < result_at

    # Never assign $args; helpers defined before use is covered by parse tests.
    assert not re.search(r"(?m)^\s*\$args\s*=", text)


def test_repair_script_ast_parses():
    """PowerShell AST parse is the source of truth for scriptblock::Create failures."""
    if not shutil.which("pwsh"):
        pytest.skip("pwsh not installed")
    path_lit = str(REPAIR_SCRIPT).replace("'", "''")
    ps = f"""
$Path = '{path_lit}'
$tokens = $null
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errs)
if ($errs -and $errs.Count -gt 0) {{
    $first = ($errs | Select-Object -First 3 | ForEach-Object {{ $_.ToString() }}) -join '; '
    Write-Error ("ParseFile failed for {{0}}: {{1}} error(s). First: {{2}}" -f $Path, $errs.Count, $first)
    exit 1
}}
if (-not $ast) {{ Write-Error 'ParseFile returned null AST'; exit 1 }}
exit 0
"""
    result = subprocess.run(
        ["pwsh", "-NoProfile", "-Command", ps],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_repair_readme_mentions_v2_wipe_and_no_uninstallservice():
    readme = (REPAIR / "README.md").read_text(encoding="ascii")
    assert "CyberCNSAgentV2" in readme
    assert "uninstallservice" in readme
    assert "PowerShell 4.0" in readme


def test_sclauncher_catalog_matches_ahk_repair_entry():
    """Linux sclauncher parses ScToolLauncher.ahk; keep UaVer/Summary in sync there."""
    import sys
    import types

    linux = REPO / "linux"
    if str(linux) not in sys.path:
        sys.path.insert(0, str(linux))

    # Headless CI / cloud VMs often lack python3-tk; stub before importing sclauncher.
    if "tkinter" not in sys.modules:
        try:
            import tkinter  # noqa: F401
        except ModuleNotFoundError:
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

    from workshortcuts.sclauncher import parse_catalog, sc_tool_launcher_script

    ahk = sc_tool_launcher_script("")
    assert ahk is not None and ahk.is_file()
    tools = {t.name: t for t in parse_catalog(ahk.read_text(encoding="utf-8"))}
    repair = tools["ConnectSecure agent repair + reinstall"]
    assert repair.ua_ver == "1.0.11"
    assert repair.ua_prefix == "ConnectSecureAgentRepair-bootstrap"
    assert "v2+v4" in repair.summary
    assert "ARP/MSI" in repair.summary
    assert repair.path == "ConnectSecureAgentRepair"
    assert repair.script == "Repair-CyberCNSAgent.ps1"

    sc = (REPAIR / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "ConnectSecureAgentRepair-bootstrap/1.0.11" in sc
    assert "1.0.10" not in sc
