"""RuntimeInventory scripts must stay 7-bit ASCII (PS 5.1 / WebClient-safe)."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RI = REPO_ROOT / "RuntimeInventory"
PS1_FILES = sorted(RI.glob("*.ps1"))


def test_runtime_inventory_ps1_files_exist():
    names = {p.name for p in PS1_FILES}
    assert "Invoke-RuntimeInventory.ps1" in names
    assert "ScreenConnect-Commands.ps1" in names


def test_every_runtime_inventory_ps1_is_strict_7bit_ascii():
    assert PS1_FILES, "expected RuntimeInventory/*.ps1"
    for path in PS1_FILES:
        raw = path.read_bytes()
        bad = [i for i, b in enumerate(raw) if b > 0x7F]
        assert not bad, (
            f"{path.relative_to(REPO_ROOT)} has {len(bad)} non-ASCII byte(s); "
            "keep 7-bit ASCII only"
        )


def test_invoke_runtime_inventory_guards_and_contract():
    text = (RI / "Invoke-RuntimeInventory.ps1").read_text(encoding="ascii")
    assert "DownloadString" not in text
    assert "-NoNewWindow" not in text
    assert "RESULT:" in text
    assert "/api/v1/inventory" in text
    assert "schema_version" in text
    assert "DepMapUrl" in text
    assert "DepMapToken" in text
    assert "DEPMAP_URL" in text
    assert "device_id" in text
    assert "MachineGuid" in text
    assert "Get-MachineGuid" in text
    assert "Fallback" in text
    assert "unknown-device" in text
    assert "Client is not set" in text
    assert "dotnet-framework" in text
    assert "deps-json" in text
    assert "pe-import" in text
    assert "app-local-dll" in text
    assert "Get-TokenFingerprint" in text or "tokenFingerprint" in text
    assert "New-Object System.Collections.Generic.List[object]" in text
    assert "return @(New-Object System.Collections.Generic.List[object])" not in text
    # Payloads / logs land under ProgramData\\DepMap
    assert "DepMap" in text
    assert "ProgramData" in text


def test_screenconnect_bootstrap_is_downloadfile_plus_file():
    sc = (RI / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "DownloadFile(" in sc
    assert "DownloadString(" not in sc
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in sc
    assert "-File" in sc
    assert "RuntimeInventory" in sc
