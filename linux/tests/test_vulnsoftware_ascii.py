"""VulnSoftwareUpdate scripts must stay 7-bit ASCII for PS 5.1 / WebClient hosts."""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VULN = REPO / "VulnSoftwareUpdate"


def _assert_ascii(path: Path) -> None:
    data = path.read_bytes()
    bad = [i for i, b in enumerate(data) if b > 0x7F]
    assert not bad, f"{path.name} has non-ASCII at byte offsets {bad[:10]}"


def test_vulnsoftwareupdate_ps1_files_are_strict_7bit_ascii():
    files = sorted(VULN.glob("*.ps1"))
    assert files, "expected VulnSoftwareUpdate/*.ps1"
    for path in files:
        _assert_ascii(path)


def test_update_vulnsoftware_mentions_teamviewer_and_cve():
    text = (VULN / "Update-VulnSoftware.ps1").read_text(encoding="ascii")
    assert "Id = 'TeamViewer'" in text
    assert "CVE-2026-125690" in text
    assert "TV-2026-1017" in text
    assert "$ScriptVersion = '1.4.19'" in text
    assert "$CatalogUpdated = '2026-12-14'" in text
    assert "Catalog last updated:" in text
    assert "RESULT:" in text
    sc = (VULN / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "DownloadFile" in sc
    assert ".DownloadString(" not in sc
    assert "$wc.DownloadString" not in sc


def test_vuln_response_guide_is_ascii_and_tier_organized():
    guide = REPO / "docs" / "VULN-RESPONSE.md"
    assert guide.is_file()
    _assert_ascii(guide)
    text = guide.read_text(encoding="ascii")
    assert "Update tiers" in text
    assert "Tier 1" in text
    assert "Tier 4" in text
    assert "$CatalogUpdated" in text
    assert "TeamViewer" in text
    assert "### Verifying in ConnectWise Automate" in text
    assert "Resend Software" in text
    assert "node-d" in text
    assert "pre-nemesiis" in text
    assert "TODO (Chris)" not in text


def test_read_vuln_catalog_updated_from_installed_script():
    from workshortcuts.sclauncher import (
        read_vuln_catalog_updated,
        vuln_catalog_updated_reminder,
    )

    script = VULN / "Update-VulnSoftware.ps1"
    assert read_vuln_catalog_updated(script) == "2026-12-14"
    reminder = vuln_catalog_updated_reminder(script_path=script)
    assert reminder.startswith("Catalog last updated: 2026-12-14.")
    assert "Update through Keeper Fill first" in reminder
    assert "(Keeper Fill tray > Check for updates now, then Update now when offered)" in reminder
    assert "Patching a specific vuln?" in reminder
    assert "Update launcher" not in reminder
    assert "(tray > Check for updates)" not in reminder
