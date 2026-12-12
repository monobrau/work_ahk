# NemesIIS (CVE-2026-142748) compromise check for IIS servers. Read-only. Script by JV.
# Exit 0 no evidence found, 1 review, 2 incomplete or not elevated. CSV in C:\Users\Public\NemesIIS-Check.
# Status wording uses NO_EVIDENCE_FOUND (not bare CLEAN). Also reports CVE-2026-145705 (iis2bleed).

# Scan
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Check-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Exit

# NemesIIS repair v1.3.4: installs the CVE-2026-105519 out-of-band Windows update and the
# CVE-2026-142748 .NET Framework update on any Windows PC or server. Verifies System.Web.dll
# file versions; auto-preserves evidence on strong IOCs and prints ISOLATE AND REBUILD (skips
# auto-reboot/key rotation). Ends with a RESULT: line for RMM.
# -Reboot restarts only public-facing IIS machines.
# ASP.NET keys: -AuditAspKeys / -RotateAspKeys / -AspKeysOnly / -AuditAspKeysOnly /
# -RotateAspKeysOnly. Never prints raw key material. Rotation is skipped on
# Exchange/SharePoint/RDS/Cluster unless -IgnoreExchange / -IgnoreSharePoint / -IgnoreRds /
# -IgnoreCluster (role-specific next steps are printed instead of a silent skip).
# Opt-in: -InterimMitigate (disable HTTP/2+3 for iis2bleed CVE-2026-145705 until patch/reboot);
# -ConvertExplicitKeysToAutoGen (single-server only; converts explicit machineKey to AutoGen).
# Add -SaveEvidence for a full snapshot to %ProgramData%\NemesIIS-Repair before changes.
# Exit 0 patched (or keys-only ok), 3 restart needed, 2 fix missing or not published for this
# Windows, 1 error.

# Repair: check only (includes ASP.NET key audit when IIS is present)
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -CheckOnly -Exit -GitHubRef $ref

# Repair: ASP.NET key audit only (skips Windows Update / .NET patching)
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -AuditAspKeysOnly -Exit -GitHubRef $ref

# Repair: patch, no restart
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Exit -GitHubRef $ref

# Repair: patch + rotate ASP.NET keys after both patches are confirmed (no restart)
#!ps
#timeout=7200000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -RotateAspKeys -Exit -GitHubRef $ref

# Repair: rotate ASP.NET keys only (skips patching; recycles IIS app pools)
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -RotateAspKeysOnly -Exit -GitHubRef $ref

# Repair: patch, restart only public-facing IIS machines
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA for immutability: replace 'main' with full SHA (e.g. 'a1b2c3d4e5f6...')
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Reboot -Exit -GitHubRef $ref

# Repair: interim iis2bleed mitigate only (disable HTTP/2+3; prefer cumulative update when possible)
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -InterimMitigate -Exit -GitHubRef $ref

# Repair: convert explicit web.config machineKey to AutoGen (single-server IIS only)
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.3.4'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -ConvertExplicitKeysToAutoGen -Exit -GitHubRef $ref

# Optional one-liners (append to any repair body above):
#   ... -Exit -GitHubRef $ref -InterimMitigate
#   ... -Exit -GitHubRef $ref -ConvertExplicitKeysToAutoGen
#   ... -Exit -GitHubRef $ref -SaveEvidence -InterimMitigate
