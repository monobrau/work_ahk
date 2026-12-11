"""NemesIIS scripts must stay 7-bit ASCII so PS 5.1 WebClient ANSI decode cannot break parsing."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
NEMESIIS = REPO_ROOT / "NemesIIS"
DOTNET_UPDATE = REPO_ROOT / "DotNetUpdate" / "Update-DotNetRuntimes.ps1"
PS1_FILES = sorted(NEMESIIS.glob("*.ps1"))
ASCII_PS1_FILES = PS1_FILES + ([DOTNET_UPDATE] if DOTNET_UPDATE.is_file() else [])
MAIN_SCRIPTS = (
    NEMESIIS / "Repair-NemesIIS.ps1",
    NEMESIIS / "Check-NemesIIS.ps1",
)


def test_every_nemesiis_ps1_is_strict_7bit_ascii():
    assert PS1_FILES, "expected NemesIIS/*.ps1 files"
    assert DOTNET_UPDATE.is_file(), "expected DotNetUpdate/Update-DotNetRuntimes.ps1"
    for path in ASCII_PS1_FILES:
        data = path.read_bytes()
        bad = [i for i, b in enumerate(data) if b > 0x7F]
        assert not bad, (
            f"{path.relative_to(REPO_ROOT)} has {len(bad)} non-ASCII byte(s); "
            "Windows PowerShell 5.1 Net.WebClient defaults to system ANSI and can turn "
            "UTF-8 em-dashes into curly quotes that terminate strings"
        )


@pytest.mark.parametrize("script", MAIN_SCRIPTS, ids=lambda p: p.name)
@pytest.mark.parametrize("encoding", ["utf-8", "windows-1252"])
def test_main_nemesiis_scripts_parse_under_utf8_and_windows1252(script: Path, encoding: str):
    """Mirror [Parser]::ParseInput after WebClient-style decode (UTF-8 file bytes / ANSI misread)."""
    assert script.is_file(), script
    # PowerShell's parser is the source of truth for scriptblock::Create failures.
    # Embed args in the -Command string so binding does not depend on argv after -Command.
    path_lit = str(script).replace("'", "''")
    enc_lit = encoding.replace("'", "''")
    ps = f"""
$Path = '{path_lit}'
$EncodingName = '{enc_lit}'
$bytes = [IO.File]::ReadAllBytes($Path)
$text = [Text.Encoding]::GetEncoding($EncodingName).GetString($bytes)
$tokens = $null
$errs = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
if ($errs -and $errs.Count -gt 0) {{
    $first = ($errs | Select-Object -First 3 | ForEach-Object {{ $_.ToString() }}) -join '; '
    Write-Error ("ParseInput failed for {{0}} as {{1}}: {{2}} error(s). First: {{3}}" -f $Path, $EncodingName, $errs.Count, $first)
    exit 1
}}
exit 0
"""
    result = subprocess.run(
        ["pwsh", "-NoProfile", "-Command", ps],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_install_windows_ps1_is_strict_7bit_ascii_when_present():
    path = REPO_ROOT / "install-windows.ps1"
    if not path.is_file():
        pytest.skip("install-windows.ps1 not present")
    data = path.read_bytes()
    bad = [i for i, b in enumerate(data) if b > 0x7F]
    assert not bad, f"install-windows.ps1 has {len(bad)} non-ASCII byte(s)"
