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
# ASP.NET keys (v1.2.0): -AuditAspKeys / -RotateAspKeys / -AspKeysOnly / -AuditAspKeysOnly / -RotateAspKeysOnly.
# Never prints raw key material. Rotation is skipped on Exchange/SharePoint/RDS/Cluster unless
# -IgnoreExchange / -IgnoreSharePoint / -IgnoreRds / -IgnoreCluster. Add -SaveEvidence for a snapshot
# to %ProgramData%\NemesIIS-Repair before changes. Exit 0 patched (or keys-only ok), 3 restart needed,
# 2 fix missing or not published for this Windows, 1 error.

# Repair: check only (includes ASP.NET key audit when IIS is present)
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -CheckOnly -Exit -GitHubRef $ref

# Repair: ASP.NET key audit only (skips Windows Update / .NET patching)
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -AuditAspKeysOnly -Exit -GitHubRef $ref

# Repair: patch, no restart
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Exit -GitHubRef $ref

# Repair: patch + rotate ASP.NET keys after both patches are confirmed (no restart)
#!ps
#timeout=7200000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -RotateAspKeys -Exit -GitHubRef $ref

# Repair: rotate ASP.NET keys only (skips patching; recycles IIS app pools)
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -RotateAspKeysOnly -Exit -GitHubRef $ref

# Repair: patch, restart only public-facing IIS machines
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Reboot -Exit -GitHubRef $ref
