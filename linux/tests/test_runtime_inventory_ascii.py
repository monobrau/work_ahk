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
    # Import data directory (index 1), not Export (index 0)
    assert "+ 120" in text or "optStart + 120" in text
    assert "+ 104" in text or "optStart + 104" in text
    assert "Version=v" in text
    assert "Get-TokenFingerprint" in text or "tokenFingerprint" in text
    assert "New-Object System.Collections.Generic.List[object]" in text
    assert "return @(New-Object System.Collections.Generic.List[object])" not in text
    # Payloads / logs land under ProgramData\\DepMap
    assert "DepMap" in text
    assert "ProgramData" in text
    # Support phases current as of late 2026 (8/9 eol; 10/11 active)
    phase_fn = text[text.index("function Get-DotNetSupportPhaseLocal") : text.index("function Test-FrameworkIsEol")]
    assert "$_ -le 9" in phase_fn or "-le 9" in phase_fn
    assert "11 { return 'active' }" in phase_fn
    assert "8 { return 'active' }" not in phase_fn
    assert "9 { return 'active' }" not in phase_fn
    # 1.2 contract surface
    assert "$ScriptVersion = '1.2.0'" in text
    assert "MaxScanSeconds = 1500" in text
    assert "MaxFiles = 100000" in text
    assert "MaxPeFiles = 20000" in text
    assert "bundled_libraries" in text
    assert "SelfTest" in text
    assert "truncate_reason" in text
    assert "core_complete" in text
    assert "pe_truncated" in text
    assert "time_truncated" in text
    assert "pe_files_scanned" in text
    assert "pe_files_cap" in text
    assert "partial" in text
    assert "version_raw" in text
    assert "is_eol" in text
    assert "webview2" in text
    assert "log4j-core" in text
    assert "powershell2" in text
    assert "Get-AppRootHint" in text
    assert "Test-IsRuntimeOwnedPath" in text
    assert "Test-IsNonAppScanPath" in text
    assert "$Recycle.Bin" in text
    assert "DriverStore" in text


def test_payload_md_documents_1_2_scan_phase_fields():
    path = RI / "PAYLOAD.md"
    assert path.is_file()
    text = path.read_text(encoding="utf-8")
    assert "bundled_libraries" in text
    assert "truncate_reason" in text
    assert "version_raw" in text
    assert "is_eol" in text
    assert "webview2" in text
    assert "log4j" in text.lower()
    assert "1.2.0" in text
    assert "core_complete" in text
    assert "pe_truncated" in text
    assert "time_truncated" in text
    assert "pe_files_scanned" in text
    assert "pe_files_cap" in text
    assert "partial" in text
    assert "MaxPeFiles=20000" in text or "MaxPeFiles` = 20000" in text or "20000" in text
    assert "1500" in text


def test_screenconnect_bootstrap_is_downloadfile_plus_file():
    sc = (RI / "ScreenConnect-Commands.ps1").read_text(encoding="ascii")
    assert "DownloadFile(" in sc
    assert "DownloadString(" not in sc
    assert "SysNative\\WindowsPowerShell\\v1.0\\powershell.exe" in sc
    assert "-File" in sc
    assert "RuntimeInventory" in sc
