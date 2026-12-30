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


def test_suite_version_is_1_3_14():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    check = (NEMESIIS / "Check-NemesIIS.ps1").read_text(encoding="ascii")
    dotnet = DOTNET_UPDATE.read_text(encoding="ascii")
    assert "$ScriptVersion = '1.3.14'" in repair
    assert "suite v1.3.14" in check
    assert "$ScriptVersion = '1.4.1'" in dotnet


def test_screenconnect_bootstrap_uses_downloadfile_not_iex():
    sc = (NEMESIIS / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "DownloadFile(" in sc
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in sc
    assert "-File $f" in sc
    assert "scriptblock]::Create" not in sc
    assert "DownloadString(" not in sc


def test_automate_bootstrap_uses_downloadfile_not_iex():
    auto = (NEMESIIS / "Automate-Commands.ps1").read_text(encoding="ascii")
    doc = (NEMESIIS / "AUTOMATE.md").read_text(encoding="utf-8")
    assert "DownloadFile(" in auto
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in auto
    assert "exit $LASTEXITCODE" in auto
    assert "@ExtraSwitches@" in auto
    assert "DownloadString(" not in auto
    assert "|iex" not in auto
    assert "scriptblock]::Create" not in auto
    assert "NO_EVIDENCE_FOUND" in doc
    assert "STRONG_IOC" in doc
    assert "last-result.json" in doc


def test_automate_and_scripts_write_last_result_json():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    check = (NEMESIIS / "Check-NemesIIS.ps1").read_text(encoding="ascii")
    assert "Write-NrAutomateFooter" in repair
    assert "Write-CheckAutomateFooter" in check
    assert "last-result.json" in repair
    assert "last-result.json" in check
    assert "Get-NrAutomateArgTokens" in repair
    assert "Get-CheckAutomateArgTokens" in check


def test_check_relaunch_stages_under_programdata():
    check = (NEMESIIS / "Check-NemesIIS.ps1").read_text(encoding="ascii")
    assert "NemesIIS-Repair\\Staging" in check
    assert "NEMESIIS_CHECK_RELAUNCH_WRAPPER" in check
    assert "Get-ProcessCreationAuditingState" in check
    assert "existing-account password change; not flagged as REVIEW" in check
    assert "Test-IsWindowsSystemTaskRun" in check


def test_server_2019_ssu_prerequisite_present():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    assert "Test-NrServer2019Ssu" in repair
    assert "KB5005112" in repair or "5005112" in repair
    assert "17763.2108" in repair or "2108" in repair
    assert "Server2019SsuKb" in repair
    # SSU prerequisite logs must be OS-scoped (no n/a spam on other builds)
    assert re.search(
        r"if\s*\(\s*\[int\]\$os\.Build\s*-eq\s*14393\s*\)",
        repair,
    ), "Server 2016 SSU checks must only run on build 14393"
    assert re.search(
        r"if\s*\(\s*\[int\]\$os\.Build\s*-eq\s*17763\s*\)",
        repair,
    ), "Server 2019 SSU checks must only run on build 17763"


def test_pending_reboot_marker_and_dotnet_pending_restart():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    dotnet = DOTNET_UPDATE.read_text(encoding="ascii")
    assert "pending-reboot.json" in repair
    assert "Set-NrPendingRebootMarker" in repair or "Write-NrPendingRebootMarker" in repair
    assert "Test-NrPendingRebootMarker" in repair or "Get-NrPendingRebootMarker" in repair
    assert "Clear-NrStalePendingRebootMarker" in repair
    assert "PriorScriptPendingReboot" in repair
    assert "Test-NrTiWorkerIdleWaitingForReboot" in repair
    assert "Resolve-NrSystemWebReviewForSummary" in repair
    assert "idle-waiting for reboot" in repair
    # Pre-reboot DLL below floor must be PendingRestart (3), not NEEDS_REVIEW (2)
    assert re.search(
        r"PENDING.?REBOOT|PendingRestart|ResultCode=3",
        dotnet,
        flags=re.I,
    )
    assert "treating as PendingRestart" in dotnet or "PENDING REBOOT" in dotnet


def test_checkonly_skips_wu_when_dotnet_cve_patched():
    dotnet = DOTNET_UPDATE.read_text(encoding="ascii")
    assert re.search(
        r"Skipping Windows Update search in -CheckOnly",
        dotnet,
    ), "CheckOnly must skip live WU search when CVE already verified patched"


def test_summary_and_log_wording_fixes():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    # CheckOnly Missing (not Failed); reserve Failed for install failure
    assert "if ($CheckOnly) { 'Missing' }" in repair
    assert "else { 'Failed' }" in repair
    # Double [WARN] prefix removed from compromise REVIEW line
    assert '("[WARN] Compromise check returned REVIEW' not in repair
    assert "Compromise check returned REVIEW leads" in repair
    # 0x00000BC2 labeled as 3010 reboot required
    assert "(3010, reboot required)" in repair
    # iis2bleed staged / pending restart wording
    assert "staged (PendingRestart)" in repair


def test_v1312_hardening_contracts():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    check = (NEMESIIS / "Check-NemesIIS.ps1").read_text(encoding="ascii")
    assert "ForceRemediate" in repair
    assert "IgnoreCompromiseGate" in repair
    assert "0x80080005" in repair
    assert "Get-NrHttpString" in repair
    assert "Save-NrHttpFile" in repair
    assert "Install-NrDismPackage" in repair
    assert "Invoke-NrReboot" in repair
    assert "PHASE:" in repair
    assert "Package_for_RollupFix" in repair
    assert "requestRouter" in check or "Application Request Routing" in check
    assert "Test-CheckPrivateClientIp" in check
    assert "$wc.DownloadString(" not in repair
    assert "$wc.DownloadFile(" not in repair
    assert "BeginDownload" in repair
    assert "BeginInstall" in repair
    assert "Event ID" in repair
    assert "ProgressUrl" in repair
    assert "SC_BATCH_PROGRESS_TOKEN" in repair
    assert "SkipForensics" in repair


def test_eventlog_provider_filter_and_server2016_fast_path():
    repair = (NEMESIIS / "Repair-NemesIIS.ps1").read_text(encoding="ascii")
    check = (NEMESIIS / "Check-NemesIIS.ps1").read_text(encoding="ascii")
    assert "-ProviderName 'Microsoft-Windows-Eventlog'" in check
    assert "Test-IsEventLogClearedEvent" in check
    assert "-Id 104 -Start $Since -ProviderName 'Microsoft-Windows-Eventlog'" in check
    assert "-Id 1102 -Start $Since -ProviderName 'Microsoft-Windows-Eventlog'" in check
    assert "Select-NrWuOobInstallSet" in repair
    assert "Start-NrServer2016PatchFastPath" in repair
    assert "Stop-NrServer2016PatchFastPath" in repair
    assert "[switch]$PauseDefenderDuringPatch" in repair
    assert "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" in repair
    assert "Install-NrDismPackage" in repair
    assert "expand.exe" in repair
