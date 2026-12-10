# NemesIIS (CVE-2026-142748) compromise check for IIS servers. Read-only. Script by JV.
# Exit 0 clean, 1 review, 2 incomplete or not elevated. CSV in C:\Users\Public\NemesIIS-Check.

# Scan
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Check-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Exit

# NemesIIS repair: installs the CVE-2026-105519 out-of-band Windows update and the CVE-2026-142748
# .NET Framework update on any Windows PC or server. -Reboot restarts only public-facing IIS machines.
# Exit 0 patched, 3 patched but restart needed, 2 fix missing or not published for this Windows, 1 error.
# Add -SaveEvidence to any command below to save a snapshot and a compromise check report to
# %ProgramData%\NemesIIS-Repair before patching. Add -PublicFacing or -Internal to skip the IIS log check.

# Repair: check only
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.1.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -CheckOnly -Exit -GitHubRef $ref

# Repair: patch, no restart
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.1.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Exit -GitHubRef $ref

# Repair: patch, restart only public-facing IIS machines
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.1.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Reboot -Exit -GitHubRef $ref
