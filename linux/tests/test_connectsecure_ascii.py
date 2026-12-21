"""ConnectSecure repair/install scripts must stay 7-bit ASCII and wipe CyberCNS v2."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REPAIR = REPO / "ConnectSecureAgentRepair"
INSTALL = REPO / "ConnectSecureInstall"
REPAIR_SCRIPT = REPAIR / "Repair-CyberCNSAgent.ps1"


def _assert_ascii(path: Path) -> None:
    data = path.read_bytes()
    bad = [i for i, b in enumerate(data) if b > 0x7F]
    assert not bad, f"{path.name} has non-ASCII at byte offsets {bad[:10]}"


def test_connectsecure_ps1_files_are_strict_7bit_ascii():
    files = sorted(REPAIR.glob("*.ps1")) + sorted(INSTALL.glob("*.ps1"))
    assert files, "expected ConnectSecure*.ps1 files"
    for path in files:
        _assert_ascii(path)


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


def test_repair_readme_mentions_v2_wipe_and_no_uninstallservice():
    readme = (REPAIR / "README.md").read_text(encoding="ascii")
    assert "CyberCNSAgentV2" in readme
    assert "uninstallservice" in readme


def test_sclauncher_catalog_matches_ahk_repair_entry():
    """Linux sclauncher parses ScToolLauncher.ahk; keep UaVer/Summary in sync there."""
    import sys

    linux = REPO / "linux"
    if str(linux) not in sys.path:
        sys.path.insert(0, str(linux))
    from workshortcuts.sclauncher import parse_catalog, sc_tool_launcher_script

    ahk = sc_tool_launcher_script("")
    assert ahk is not None and ahk.is_file()
    tools = {t.name: t for t in parse_catalog(ahk.read_text(encoding="utf-8"))}
    repair = tools["ConnectSecure agent repair + reinstall"]
    assert repair.ua_ver == "1.0.10"
    assert repair.ua_prefix == "ConnectSecureAgentRepair-bootstrap"
    assert "v2+v4" in repair.summary
    assert "ARP/MSI" in repair.summary
    assert repair.path == "ConnectSecureAgentRepair"
    assert repair.script == "Repair-CyberCNSAgent.ps1"
