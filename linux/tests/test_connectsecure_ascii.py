"""ConnectSecure repair/install scripts must stay 7-bit ASCII, PS 3.0-safe, and wipe CyberCNS."""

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
INSTALL_SCRIPT = INSTALL / "Install-ConnectSecureAgent.ps1"

# PowerShell 4.0+ / 5.x-only surfaces that break PS 3.0 hosts
# (Windows 7 / Server 2008 R2 / 2012 with WMF 3.0).
_PS4_PLUS_ONLY = re.compile(
    r"(?im)("
    r"\.StartType\b|"
    r"\bGet-FileHash\b|"
    r"\bGet-ItemPropertyValue\b|"
    r"\bExpand-Archive\b|"
    r"\bCompress-Archive\b|"
    r"\bNew-TemporaryFile\b|"
    r"\bGet-Package\b|"
    r"\bFormat-Hex\b|"
    r"\bGet-NetTCPConnection\b|"
    r"\bTest-NetConnection\b|"
    r"-PipelineVariable\b|"
    r"\bGet-ChildItem\b[^\r\n]*\b-Depth\b|"
    r"\busing\s+namespace\b|"
    r"^\s*class\s+\w+|"
    r"^\s*enum\s+\w+|"
    r"\.Where\s*\(\s*\{|"
    r"\.ForEach\s*\(\s*\{|"
    r"\[Net\.SecurityProtocolType\]::Tls12"
    r")"
)


def _assert_ascii(path: Path) -> None:
    data = path.read_bytes()
    bad = [i for i, b in enumerate(data) if b > 0x7F]
    assert not bad, f"{path.name} has non-ASCII at byte offsets {bad[:10]}"


def _script_text(path: Path) -> str:
    return path.read_text(encoding="ascii")


def _assert_ps30_floor(path: Path) -> None:
    text = _script_text(path)
    assert re.search(r"(?im)^#Requires\s+-Version\s+3\.0\s*$", text), path.name
    assert not re.search(r"(?im)^#Requires\s+-Version\s+[45](\.\d+)?\s*$", text), path.name


def _assert_ps30_safe(path: Path) -> None:
    text = _script_text(path)
    hits = _PS4_PLUS_ONLY.findall(text)
    assert not hits, f"PS 4.0+/5.x-only feature(s) in {path.name}: {hits}"
    assert "3072" in text, f"{path.name} must enable TLS 1.2 via numeric 3072"
    assert not re.search(r"(?m)^\s*\$args\s*=", text)
    assert not re.search(
        r"Start-Process[^\r\n]*-NoNewWindow[^\r\n]*-WindowStyle",
        text,
    )
    assert not re.search(
        r"Start-Process[^\r\n]*-WindowStyle[^\r\n]*-NoNewWindow",
        text,
    )
    assert not re.search(r"@\(\s*New-Object\s+.*List\[object\]", text)


def _pwsh_parse(path: Path) -> None:
    """PowerShell AST parse is the source of truth for scriptblock::Create failures."""
    if not shutil.which("pwsh"):
        pytest.skip("pwsh not installed")
    path_lit = str(path).replace("'", "''")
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


def test_connectsecure_ps1_files_are_strict_7bit_ascii():
    files = sorted(REPAIR.glob("*.ps1")) + sorted(INSTALL.glob("*.ps1"))
    assert files, "expected ConnectSecure*.ps1 files"
    for path in files:
        _assert_ascii(path)


def test_repair_script_requires_powershell_30():
    _assert_ps30_floor(REPAIR_SCRIPT)


def test_install_script_requires_powershell_30():
    _assert_ps30_floor(INSTALL_SCRIPT)


def test_repair_script_avoids_ps4_plus_features():
    _assert_ps30_safe(REPAIR_SCRIPT)
    text = _script_text(REPAIR_SCRIPT)

    # Service start mode must come from WMI/CIM StartMode (or sc.exe), not Get-Service.StartType.
    assert "StartMode" in text
    assert "Win32_Service" in text


def test_install_script_avoids_ps4_plus_features():
    _assert_ps30_safe(INSTALL_SCRIPT)
    text = _script_text(INSTALL_SCRIPT)
    assert "Win32_Service" in text


def test_connectsecure_bootstraps_use_numeric_tls12():
    for folder, old_ver in (
        (REPAIR, "1.0.11"),
        (INSTALL, "1.0.8"),
    ):
        sc = (folder / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
        assert "3072" in sc
        assert "::Tls12" not in sc
        assert old_ver not in sc


def test_repair_script_covers_legacy_v2_wipe():
    text = _script_text(REPAIR_SCRIPT)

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
        "CyberCNS_DissolvableAgent",
    ):
        assert name in text, f"missing service name {name}"

    # Disable auto-start / clear failure recovery before stop+kill (SCM respawn).
    assert "start=" in text and "disabled" in text
    assert re.search(r"failure.*reset=", text) or "actions=" in text

    # Force-kill must include the v2 agent binary (Run #19 failure mode)
    # and the leftover dissolvable agent image.
    assert "cybercnsagentv2" in text.lower()
    assert "cybercns_dissolvableagent.exe" in text.lower()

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


def test_repair_full_wipe_targets_dissolvable_agent_by_name():
    """Full Repair must stop/delete leftover CyberCNS_DissolvableAgent even if CIM misses it."""
    text = _script_text(REPAIR_SCRIPT)
    known = text.split("$script:KnownServiceNames = @(", 1)[1].split(")", 1)[0]
    assert "CyberCNS_DissolvableAgent" in known
    wipe = text.split("function Invoke-CyberCnsUninstallBat", 1)[1].split(
        "function Ensure-CyberCnsServiceRunning", 1
    )[0]
    assert "Get-CyberCnsServiceNames" in wipe
    ghost = text.split("function Remove-CyberCnsGhostServices", 1)[1].split(
        "function Invoke-CyberCnsUninstallBat", 1
    )[0]
    assert "Get-CyberCnsServiceNames" in ghost
    assert "sc.exe" in text or "Invoke-Sc" in ghost


def test_repair_script_ast_parses():
    _pwsh_parse(REPAIR_SCRIPT)


def test_install_script_ast_parses():
    _pwsh_parse(INSTALL_SCRIPT)


def test_repair_readme_mentions_v2_wipe_and_no_uninstallservice():
    readme = (REPAIR / "README.md").read_text(encoding="ascii")
    assert "CyberCNSAgentV2" in readme
    assert "CyberCNS_DissolvableAgent" in readme
    assert "uninstallservice" in readme
    assert "PowerShell 3.0" in readme
    assert "PowerShell 4.0" not in readme


def test_install_script_covers_legacy_v2_wipe():
    text = _script_text(INSTALL_SCRIPT)

    # Must not revive the async portal uninstall race removed in PR #56.
    # Comments may mention the flag; live invocations must not.
    assert "Do NOT call" in text and "uninstallservice" in text
    live_uninstall = re.findall(
        r"(?im)^(?!\s*#).*internalAssetArgument\s+uninstallservice",
        text,
    )
    assert not live_uninstall, live_uninstall

    # Only v4 CyberCNSAgent Running is "already installed".
    assert "Test-CyberCnsLooksRunning" in text
    assert "CyberCNSAgent (v4) is already Running" in text
    assert "CyberCNS service already Running" not in text
    looks = text.split("function Test-CyberCnsLooksRunning", 1)[1].split(
        "function Get-CyberCnsProcesses", 1
    )[0]
    assert "Get-Service -Name 'CyberCNSAgent'" in looks
    assert "CyberCNSAgentV2" not in looks

    # Legacy v2 service names must be in the wipe path.
    for name in (
        "CyberCNSAgentV2",
        "CyberCNSAgentV2Monitor",
        "CyberCNSAgent",
        "CyberCNSAgentMonitor",
        "CyberCNS_DissolvableAgent",
    ):
        assert name in text, f"missing service name {name}"

    known = text.split("$script:KnownServiceNames = @(", 1)[1].split(")", 1)[0]
    assert "CyberCNS_DissolvableAgent" in known
    wipe = text.split("function Invoke-CyberCnsUninstallBat", 1)[1].split(
        "function Test-CyberCnsNeedsWipe", 1
    )[0]
    assert "Get-CyberCnsServiceNames" in wipe
    ghost = text.split("function Remove-CyberCnsGhostServices", 1)[1].split(
        "function Invoke-CyberCnsUninstallBat", 1
    )[0]
    assert "Get-CyberCnsServiceNames" in ghost

    # Disable auto-start / clear failure recovery before stop+kill (SCM respawn).
    assert "start=" in text and "disabled" in text
    assert re.search(r"failure.*reset=", text) or "actions=" in text

    # Force-kill must include the v2 agent binary and leftover dissolvable agent.
    assert "cybercnsagentv2" in text.lower()
    assert "cybercns_dissolvableagent.exe" in text.lower()

    # ProgramData + Program Files v2 folders.
    assert "ProgramData" in text
    assert "CyberCNSAgentV2" in text

    # MSI ARP uninstall with quiet flags; no NoNewWindow+WindowStyle pairing.
    assert "msiexec" in text.lower()
    assert "/qn" in text
    assert "Uninstall" in text
    assert "1072" in text
    assert not re.search(
        r"Start-Process[^\r\n]*-NoNewWindow[^\r\n]*-WindowStyle",
        text,
    )
    assert not re.search(
        r"Start-Process[^\r\n]*-WindowStyle[^\r\n]*-NoNewWindow",
        text,
    )


def test_install_readme_mentions_powershell_30():
    readme = (INSTALL / "README.md").read_text(encoding="ascii")
    assert "PowerShell" in readme
    assert "3.0" in readme
    assert "CyberCNSAgentV2" in readme
    assert "uninstallservice" in readme


def _parse_launcher_tools():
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
    return {t.name: t for t in parse_catalog(ahk.read_text(encoding="utf-8"))}


def test_sclauncher_catalog_matches_ahk_repair_entry():
    """Linux sclauncher parses ScToolLauncher.ahk; keep UaVer/Summary in sync there."""
    tools = _parse_launcher_tools()
    repair = tools["ConnectSecure agent repair + reinstall"]
    assert repair.ua_ver == "1.0.12"
    assert repair.ua_prefix == "ConnectSecureAgentRepair-bootstrap"
    assert "v2+v4" in repair.summary
    assert "ARP/MSI" in repair.summary
    assert repair.path == "ConnectSecureAgentRepair"
    assert repair.script == "Repair-CyberCNSAgent.ps1"

    sc = (REPAIR / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "ConnectSecureAgentRepair-bootstrap/1.0.12" in sc
    assert "1.0.11" not in sc


def test_sclauncher_catalog_matches_ahk_install_entry():
    tools = _parse_launcher_tools()
    install = tools["ConnectSecure silent install"]
    assert install.ua_ver == "1.0.9"
    assert install.ua_prefix == "ConnectSecureInstall-bootstrap"
    assert install.path == "ConnectSecureInstall"
    assert install.script == "Install-ConnectSecureAgent.ps1"

    sc = (INSTALL / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "ConnectSecureInstall-bootstrap/1.0.9" in sc
    assert "1.0.8" not in sc
