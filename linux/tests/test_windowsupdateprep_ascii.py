"""WindowsUpdatePrep scripts must stay 7-bit ASCII so PS 5.1 WebClient ANSI decode cannot break parsing."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PREP = REPO_ROOT / "WindowsUpdatePrep"
PS1_FILES = sorted(PREP.glob("*.ps1"))
MAIN = PREP / "Prep-WindowsServerUpdates.ps1"
SC = PREP / "ScreenConnect-Commands.ps1"


def test_every_windowsupdateprep_ps1_is_strict_7bit_ascii():
    assert PS1_FILES, "expected WindowsUpdatePrep/**/*.ps1 files"
    for path in PS1_FILES:
        data = path.read_bytes()
        bad = [i for i, b in enumerate(data) if b > 0x7F]
        assert not bad, (
            f"{path.relative_to(REPO_ROOT)} has {len(bad)} non-ASCII byte(s); "
            "Windows PowerShell 5.1 Net.WebClient defaults to system ANSI and can turn "
            "UTF-8 punctuation into curly quotes that terminate strings"
        )


def test_prep_script_exposes_os_aware_contract():
    text = MAIN.read_text(encoding="ascii")
    assert "$ScriptVersion = '1.0.1'" in text
    assert "[string]$ProgressUrl = ''" in text
    assert "[string]$ProgressToken = ''" in text
    assert "SC_BATCH_PROGRESS_URL" in text
    assert "SC_BATCH_PROGRESS_TOKEN" in text
    assert "Authorization" in text
    assert "Bearer" in text
    assert "Send-WupProgressCallback" in text
    assert "$ProgressPreference = 'SilentlyContinue'" in text
    assert "PHASE:" in text
    assert "RESULT:" in text
    assert "GetTickCount64" in text
    assert "Invoke-CimMethod -ClassName Win32_Process -MethodName Create" in text
    assert "Package_for_ServicingStack" in text
    assert "0x80080005" in text
    assert "[switch]$CheckOnly" in text
    assert "[switch]$Reboot" in text
    assert "[switch]$CleanupWinSxS" in text
    assert "[switch]$StageMsu" in text
    assert "14393" in text
    assert "17763" in text
    assert "20348" in text
    assert "26100" in text
    assert "ReadWriteTimeout" in text
    assert "Get-AuthenticodeSignature" in text
    assert re.search(r"if\s*\(\s*\$os\.Profile\.SlowWorkarounds\s*\)", text)


def test_screenconnect_bootstrap_uses_downloadfile_not_iex():
    sc = SC.read_text(encoding="ascii")
    assert "DownloadFile(" in sc
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in sc
    assert "-File $f" in sc
    assert "scriptblock]::Create" not in sc
    assert "DownloadString(" not in sc


def test_start_process_never_combines_nonewwindow_and_windowstyle():
    for path in PS1_FILES:
        text = path.read_text(encoding="ascii")
        for match in re.finditer(r"Start-Process[^\n]+", text):
            call = match.group(0)
            has_nonew = bool(re.search(r"(?i)-NoNewWindow\b", call))
            has_style = bool(re.search(r"(?i)-WindowStyle\b", call))
            assert not (has_nonew and has_style), f"{path.name} combines -NoNewWindow and -WindowStyle: {call}"
