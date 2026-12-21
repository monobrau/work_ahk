"""ScreenConnect catalog scripts must keep stdout compact and end with RESULT:."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# work_ahk scripts launched by ScreenConnect / ScToolLauncher / sc-batch catalog.
CATALOG_SCRIPTS = [
    "DotNetUpdate/Update-DotNetRuntimes.ps1",
    "TeamsClassicRemnantCheck/Test-ClassicTeamsRemnants.ps1",
    "DellSupportAssistUpdate/Update-DellSupportAssist.ps1",
    "EolDependencyAudit/Invoke-EolDependencyAudit.ps1",
    "EolDependencyAudit/Install-EolDependencyAuditGpo.ps1",
    "HpImageAssistant/Invoke-HpImageAssistant.ps1",
    "HpSupportAssistantUpdate/Update-HpSupportAssistant.ps1",
    "LenovoSystemUpdate/Invoke-LenovoSystemUpdate.ps1",
    "M365AppsUpdate/Update-M365Apps.ps1",
    "MicrosoftEdgeUpdate/Update-MicrosoftEdge.ps1",
    "NemesIIS/Repair-NemesIIS.ps1",
    "NemesIIS/Check-NemesIIS.ps1",
    "RuntimeInventory/Invoke-RuntimeInventory.ps1",
    "VisualCppUpdate/Update-VisualCppRedistributables.ps1",
    "VulnSoftwareUpdate/Update-VulnSoftware.ps1",
    "PythonCleanup/Uninstall-VulnerablePython.ps1",
    "PythonCleanup/Remove-OldPython.ps1",
    "WindowsUpdate/Invoke-WindowsUpdate.ps1",
    "WindowsUpdate/Get-WindowsUpdateProgress.ps1",
    "ScreenConnectRogueHunt/Find-RogueScreenConnect.ps1",
    "DellTechHubCleanup/Remove-DellTechHub.ps1",
    "McAfeeRemnantCleanup/Remove-McAfeeRemnants.ps1",
    "WindowsDefenderRepair/Repair-WindowsDefender.ps1",
    "WebrootUninstallGpo/Get-WebrootFleetStatus.ps1",
    "WebrootUninstallGpo/New-WebrootUninstallGpo.ps1",
    "PowerShellV2Disable/Disable-PowerShellV2.ps1",
    "MmioStaleData/Enable-MmioStaleDataMitigation.ps1",
    "SpeculativeStoreBypass/Enable-SpeculativeStoreBypass.ps1",
    "WinVerifyTrustPadding/Enable-WinVerifyTrustPaddingCheck.ps1",
    "SentinelOneInstall/Install-SentinelOneAgent.ps1",
    "AutomateUninstall/Uninstall-AutomateAgent.ps1",
    "ConnectSecureInstall/Install-ConnectSecureAgent.ps1",
    "ConnectSecureAgentRepair/Repair-CyberCNSAgent.ps1",
    "HuntressInstall/Install-HuntressAgent.ps1",
    "ForensicInvestigator/Invoke-ForensicAnalysis.ps1",
    "PupRemnantCleanup/Invoke-PupRemnantCleanup.ps1",
    "PupRemnantCleanup/Install-PupInstallBlock.ps1",
    "EntraIntuneEvidence/Get-EntraIntuneEvidence.ps1",
    "EntraIntuneEvidence/Export-M365AccessReview.ps1",
    "InkyTransportRuleCleanup/Remove-InkyTransportRules.ps1",
    "EntraVendorAppRemoval/Remove-VendorEnterpriseApps.ps1",
    "PaleMoonPortable/Install-PaleMoonPortable.ps1",
    "PaleMoonPortable/Start-PaleMoonPortable.ps1",
    "AutomateGpoDeploy/Install-AutomateGPO.ps1",
    "ScreenConnectGpoDeploy/Install-ScreenConnectGPO.ps1",
    "PhpUse/Get-PhpUse.ps1",
    "RemovableIds/Get-RemovableIds.ps1",
    "UnquotedServicePath/Get-UnquotedServicePath.ps1",
    "ActiveDirectoryReview/Invoke-ADReview.ps1",
    "ClientSpecific/AcrobatXiRemoval/Remove-AcrobatXi.ps1",
    "OutlookDisableCache/Disable-OutlookLocalCache.ps1",
    "StaleUserProfile/Remove-StaleUserProfile.ps1",
    "PowerSettings/Disable-AcSleepAndHibernate.ps1",
    "PowerSettings/Disable-FastStartup.ps1",
]

WRAPPER_RESULT = "RESULT: REMNANTS_PRESENT pup-cleanup mode=scan exit=2"


def _script(rel: str) -> Path:
    return REPO / rel


def test_catalog_scripts_are_7bit_ascii():
    for rel in CATALOG_SCRIPTS:
        path = _script(rel)
        assert path.is_file(), rel
        data = path.read_bytes()
        bad = [i for i, b in enumerate(data) if b > 0x7F]
        assert not bad, f"{rel} has non-ASCII at {bad[:8]}"


def test_catalog_scripts_emit_result_and_avoid_wide_tables():
    for rel in CATALOG_SCRIPTS:
        text = _script(rel).read_text(encoding="ascii")
        assert "RESULT:" in text, f"{rel} missing RESULT:"
        assert "Format-Table" not in text, f"{rel} still uses Format-Table"
        assert "Format-List" not in text, f"{rel} still uses Format-List"


def test_catalog_scripts_keep_full_details_in_programdata_logs():
    for rel in CATALOG_SCRIPTS:
        text = _script(rel).read_text(encoding="ascii")
        assert "ProgramData" in text, f"{rel} missing ProgramData log path"
        assert "Logs" in text or "LogDir" in text or "LogFile" in text or "logPath" in text, (
            f"{rel} missing log folder wiring"
        )


def test_hardened_summaries_leave_room_for_wrapper_tail():
    checks = {
        "DotNetUpdate/Update-DotNetRuntimes.ps1": "[int]$MaxChars = 3200",
        "VulnSoftwareUpdate/Update-VulnSoftware.ps1": "[int]$MaxChars = 3200",
        "RuntimeInventory/Invoke-RuntimeInventory.ps1": "$script:ConsoleBudget = 3200",
        "PupRemnantCleanup/Invoke-PupRemnantCleanup.ps1": "$script:ConsoleBudget = 3200",
        "PupRemnantCleanup/Install-PupInstallBlock.ps1": "$script:ConsoleBudget = 3200",
    }
    for rel, needle in checks.items():
        text = _script(rel).read_text(encoding="ascii")
        assert needle in text, f"{rel} missing {needle}"
        assert "5000" not in text or "MaxChars = 5000" not in text


def test_requires_stays_before_script_body():
    for rel in CATALOG_SCRIPTS:
        lines = _script(rel).read_text(encoding="ascii").splitlines()
        req = [i for i, line in enumerate(lines) if line.startswith("#Requires")]
        if not req:
            continue
        assert req[0] < 80, f"{rel} has #Requires too late at line {req[0] + 1}"
        body = next(
            (i for i, line in enumerate(lines) if line.startswith("function ") or line.startswith("$script:Sc")),
            None,
        )
        if body is not None:
            assert req[0] < body, f"{rel} has #Requires after script body started"


def test_runtime_inventory_does_not_truncate_result_line():
    text = _script("RuntimeInventory/Invoke-RuntimeInventory.ps1").read_text(encoding="ascii")
    complete = text.split("function Complete-Ri", 1)[1].split("function ", 1)[0]
    assert "Write-Host $ResultLine" in complete
    assert "Write-RiHost $ResultLine" not in complete


def test_pup_cleanup_list_fits_screenconnect_and_wrapper_tail():
    if not shutil.which("pwsh"):
        raise AssertionError("pwsh is required to run the PUP list smoke check")
    env = os.environ.copy()
    env["ProgramData"] = "/tmp/pup-programdata-test"
    Path(env["ProgramData"]).mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-File",
            str(_script("PupRemnantCleanup/Invoke-PupRemnantCleanup.ps1")),
            "-List",
            "-Exit",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    stdout = proc.stdout.replace("\r\n", "\n")
    assert len(stdout) < 5000, len(stdout)
    lines = [ln for ln in stdout.split("\n") if ln != ""]
    assert lines, "expected stdout"
    assert lines[-1].startswith("RESULT:"), lines[-1]
    assert "LIST" in lines[-1]
    for line in lines:
        assert len(line) <= 120, line
    tail = "\n".join(lines[-40:])
    wrapper = tail + "\n" + WRAPPER_RESULT + "\n"
    assert len(wrapper) < 5000, len(wrapper)
    # Wide Format-Table padding was the Run 47 failure mode.
    assert "Format-Table" not in stdout


def test_pup_install_block_check_fits_wrapper_tail():
    if not shutil.which("pwsh"):
        raise AssertionError("pwsh is required to run the PUP install-block smoke check")
    env = os.environ.copy()
    env["ProgramData"] = "/tmp/pup-programdata-test"
    Path(env["ProgramData"]).mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-File",
            str(_script("PupRemnantCleanup/Install-PupInstallBlock.ps1")),
            "-CheckOnly",
            "-Exit",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    stdout = proc.stdout.replace("\r\n", "\n")
    assert len(stdout) < 5000, len(stdout)
    lines = [ln for ln in stdout.split("\n") if ln != ""]
    assert lines, proc.stderr or "expected stdout"
    assert lines[-1].startswith("RESULT:"), lines[-1]
    for line in lines:
        assert len(line) <= 120, line
    tail = "\n".join(lines[-40:])
    wrapper = tail + "\nRESULT: CHECK pup-install-block mode=scan exit=0\n"
    assert len(wrapper) < 5000, len(wrapper)


def test_connectsecure_install_keeps_skip_marker_and_result():
    text = _script("ConnectSecureInstall/Install-ConnectSecureAgent.ps1").read_text(encoding="ascii")
    assert "-SkipIfRunning: no install" in text
    assert "RESULT:" in text
    assert "Format-Table" not in text
