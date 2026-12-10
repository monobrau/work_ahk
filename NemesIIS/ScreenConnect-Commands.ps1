# NemesIIS (CVE-2026-142748) compromise check for IIS servers. Read-only. Script by JV.
# Exit 0 clean, 1 review, 2 incomplete or not elevated. CSV in C:\Users\Public\NemesIIS-Check.

# Scan
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Check-NemesIIS.ps1'); if([string]::IsNullOrWhiteSpace($script)){Write-Host 'Failed to fetch script from GitHub' -ForegroundColor Red; exit 2}; & ([scriptblock]::Create($script)) -Exit

# Repair (EMERGENCY PATCHING - reboots confirmed public-facing IIS servers)
#!ps
#timeout=7200000
#maxlength=500000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1'); if([string]::IsNullOrWhiteSpace($script)){Write-Host 'Failed to fetch script from GitHub' -ForegroundColor Red; exit 2}; & ([scriptblock]::Create($script)) -Exit

# Repair - Check Only
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1'); if([string]::IsNullOrWhiteSpace($script)){Write-Host 'Failed to fetch script from GitHub' -ForegroundColor Red; exit 2}; & ([scriptblock]::Create($script)) -CheckOnly -Exit

# Repair - Patch Only (no reboot)
#!ps
#timeout=7200000
#maxlength=500000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1'); if([string]::IsNullOrWhiteSpace($script)){Write-Host 'Failed to fetch script from GitHub' -ForegroundColor Red; exit 2}; & ([scriptblock]::Create($script)) -PatchOnly -Exit
