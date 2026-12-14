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
    assert "$ScriptVersion = '1.4.13'" in text
    assert "RESULT:" in text
    sc = (VULN / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "DownloadFile" in sc
    assert ".DownloadString(" not in sc
    assert "$wc.DownloadString" not in sc
