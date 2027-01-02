"""Repo-wide guard: every shipped .ps1 must stay 7-bit ASCII.

Per-module ASCII tests already cover NemesIIS, ConnectSecure,
VulnSoftwareUpdate and WindowsUpdatePrep. This extends the same rule to the
whole repo so PS 5.1 Net.WebClient ANSI decode can never break parsing
(em-dash/arrow/BOM bytes decode as Windows-1252 and terminate strings).
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _all_ps1():
    return sorted(
        p for p in REPO_ROOT.rglob("*.ps1")
        if ".git" not in p.parts
    )


def test_repo_has_ps1_files():
    assert _all_ps1(), "expected .ps1 files in repo"


def test_every_ps1_is_strict_7bit_ascii():
    bad_files: list[str] = []
    for path in _all_ps1():
        data = path.read_bytes()
        bad = [i for i, b in enumerate(data) if b > 0x7F]
        if bad:
            bad_files.append(
                f"{path.relative_to(REPO_ROOT)}: {len(bad)} non-ASCII byte(s), "
                f"first at offsets {bad[:5]}"
            )
    assert not bad_files, (
        "Non-ASCII bytes found in .ps1 files (see skill "
        "screenconnect-powershell-remediation-script-standards rule 1):\n"
        + "\n".join(bad_files)
    )
