"""IISInventory scripts: 7-bit ASCII, Automate-safe (no at-sign), read-only contract."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
II = REPO_ROOT / "IISInventory"
PS1_FILES = sorted(II.glob("*.ps1"))


def test_iis_inventory_files_exist():
    names = {p.name for p in PS1_FILES}
    assert "Get-IISExposure.ps1" in names
    assert "ScreenConnect-Commands.ps1" in names
    assert (II / "README.md").is_file()


def test_every_iis_inventory_ps1_is_strict_7bit_ascii_and_has_no_at_sign():
    assert PS1_FILES
    for path in PS1_FILES:
        raw = path.read_bytes()
        bad = [i for i, b in enumerate(raw) if b > 0x7F]
        assert not bad, f"{path.name} has non-ASCII bytes"
        assert b"\x40" not in raw, f"{path.name} contains an at-sign (Automate replaces at-name-at)"


def test_get_iis_exposure_guards_and_contract():
    text = (II / "Get-IISExposure.ps1").read_text(encoding="ascii")
    assert "#Requires" not in text
    assert "DownloadString" not in text
    assert "-NoNewWindow" not in text
    assert "$args =" not in text and "$args=" not in text
    assert "RESULT: IIS not present" in text
    assert "RESULT: IIS exposure=" in text
    assert "payload_type'] = 'iis_exposure'" in text
    assert "/api/v1/inventory?kind=iis" in text
    assert "IISInventory" in text and "ProgramData" in text
    assert "SysNative" in text
    assert "api.ipify.org" in text and "Timeout = 5000" in text
    assert "KeyBackups-" in text
    assert "CreationTime" in text
    assert "Get-ShortHash" in text
    assert "4500" in text  # console summary cap (< 5000 chars)
    # never prints raw key attributes
    assert "Write-Host $vk" not in text and "Write-Log $vk" not in text
    # read-only: no IIS / registry / service writes
    for verb in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "Stop-Service",
                 "Restart-Service", "Set-Service", "Set-WebConfiguration", "appcmd set", "iisreset"):
        assert verb not in text, verb


def test_screenconnect_bootstrap_is_downloadfile_plus_file():
    sc = (II / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "DownloadFile(" in sc
    assert "DownloadString(" not in sc
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in sc
    assert "-ExecutionPolicy Bypass -File" in sc
    assert "IISInventory" in sc
    assert "%clientname%" in sc


def test_complete_run_sets_exitcode_and_exits_only_with_exit_switch():
    """Complete-Run must always set LASTEXITCODE but call exit only when -Exit is passed."""
    text = (II / "Get-IISExposure.ps1").read_text(encoding="ascii")
    start = text.index("function Complete-Run")
    end = text.index("\n}", start)
    body = text[start:end]
    assert "$global:LASTEXITCODE = $Code" in body
    assert "if ($Exit) { exit $Code }" in body
    # Must not exit unconditionally (would kill Backstage / interactive hosts).
    assert "\n    exit $Code\n" not in body
    assert "if ($NoExit)" not in body


def test_shared_config_follows_redirection_config_or_reports_unknown():
    """Shared Configuration must follow redirection.config; unreadable remote => unknown."""
    text = (II / "Get-IISExposure.ps1").read_text(encoding="ascii")
    assert "System32\\inetsrv\\config\\redirection.config" in text
    assert "configurationRedirection" in text
    assert "shared config unreadable" in text
    assert "$sharedConfigUnreadable" in text
    # Prefer remote applicationHost.config when redirection is enabled.
    assert "Join-Path $sharedConfigPath 'applicationHost.config'" in text
    # Unreadable shared config must not collapse to a false 'no' exposure verdict.
    assert "if ($sharedConfigUnreadable)" in text
    assert "$reason = 'shared config unreadable'" in text
    gate = text.index("if ($sharedConfigUnreadable)")
    no_branch = text.index("$verdict = 'no'; $reason = 'W3SVC is '")
    assert gate < no_branch
