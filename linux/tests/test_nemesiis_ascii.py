"""NemesIIS scripts must stay 7-bit ASCII so PS 5.1 WebClient ANSI decode cannot break parsing."""

from __future__ import annotations

import re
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
START_PROCESS_SCAN_FILES = ASCII_PS1_FILES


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


def _start_process_calls_via_ast(path: Path) -> list[str]:
    """Return Extent.Text for every Start-Process CommandAst in a .ps1 file."""
    path_lit = str(path).replace("'", "''")
    ps = f"""
$Path = '{path_lit}'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errs)
$calls = $ast.FindAll({{
    $args[0] -is [System.Management.Automation.Language.CommandAst] -and
    $args[0].GetCommandName() -eq 'Start-Process'
}}, $true)
foreach ($c in $calls) {{
    Write-Output ('CALL<<' + $c.Extent.Text.Replace("`r"," ").Replace("`n"," ") + '>>CALL')
}}
"""
    result = subprocess.run(
        ["pwsh", "-NoProfile", "-Command", ps],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr or result.stdout
    return re.findall(r"CALL<<(.*?)>>CALL", result.stdout, flags=re.S)


@pytest.mark.parametrize("script", START_PROCESS_SCAN_FILES, ids=lambda p: p.name)
def test_start_process_never_combines_nonewwindow_and_windowstyle(script: Path):
    """PS 5.1 rejects -NoNewWindow combined with -WindowStyle (mutually exclusive sets)."""
    assert script.is_file(), script
    for call in _start_process_calls_via_ast(script):
        has_nonew = bool(re.search(r"(?i)-NoNewWindow\b", call))
        has_style = bool(re.search(r"(?i)-WindowStyle\b", call))
        assert not (has_nonew and has_style), (
            f"{script.relative_to(REPO_ROOT)} combines -NoNewWindow and -WindowStyle: {call}"
        )


def test_stock_iis_cache_modules_are_allowlisted():
    check = (NEMESIIS / "Check-NemesIIS.ps1").read_text(encoding="ascii")
    for name in (
        "UriCacheModule",
        "FileCacheModule",
        "TokenCacheModule",
        "HttpCacheModule",
        "RequestMonitorModule",
        "CertificateMappingAuthenticationModule",
    ):
        assert name in check, f"expected {name} in IIS native module allowlist"


def test_unpinned_systemweb_floor_never_clears_missing_kb():
    text = DOTNET_UPDATE.read_text(encoding="ascii")
    assert "V4FloorUnpinned" in text
    assert re.search(
        r"\$allPatched\s*=\s*if\s*\(\$v4FloorUnpinned\)\s*\{\s*\$false\s*\}",
        text,
    ), "unpinned floor must set AllRelevantPatched=$false"
    assert re.search(
        r"if\s*\(\$filePatched\s+-and\s+-not\s+\$fileCheck\.V4FloorUnpinned\s+-and\s+\$kbMissing\.Count\s+-gt\s+0\)",
        text,
    ), "missing-KB override must require a pinned floor"


def test_autogen_paths_use_tolist_toarray():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    assert "return @($paths.ToArray())" in repair
    assert not re.search(r"return @\(\$paths\)\s*$", repair, flags=re.M)


def test_suite_version_is_1_3_4():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    check = (NEMESIIS / "Check-NemesIIS.ps1").read_text(encoding="ascii")
    assert "$ScriptVersion = '1.3.4'" in repair
    assert "suite v1.3.4" in check
    assert "$ScriptVersion = '1.3.4'" in DOTNET_UPDATE.read_text(encoding="ascii")
