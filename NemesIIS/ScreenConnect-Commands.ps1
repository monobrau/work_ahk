# NemesIIS (CVE-2026-142748) compromise check for IIS servers. Read-only. Script by JV.
# Exit 0 no evidence found, 1 review, 2 incomplete or not elevated. CSV in C:\Users\Public\NemesIIS-Check.
# Status wording uses NO_EVIDENCE_FOUND (not bare CLEAN). Also reports CVE-2026-145705 (iis2bleed).
# Bootstrap: DownloadFile + 64-bit -File (avoids 32-bit Defender Trojan:Win32/Commando.B!ml on
# scriptblock::Create(DownloadString) under SysWOW64\powershell.exe).

# Scan
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Check-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Check-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Exit

# NemesIIS repair v1.3.12: installs the CVE-2026-105519 out-of-band Windows update and the
# CVE-2026-142748 .NET Framework update on any Windows PC or server. Verifies System.Web.dll
# file versions; auto-preserves evidence on strong IOCs and prints ISOLATE AND REBUILD (skips
# auto-reboot/key rotation). Ends with a RESULT: line for RMM.
# Never installs Windows feature updates / OS version upgrades from Windows Update.
# -Reboot restarts only public-facing IIS machines.
# ASP.NET keys: -AuditAspKeys / -RotateAspKeys / -AspKeysOnly / -AuditAspKeysOnly /
# -RotateAspKeysOnly. Never prints raw key material. Rotation is skipped on
# Exchange/SharePoint/RDS/Cluster unless -IgnoreExchange / -IgnoreSharePoint / -IgnoreRds /
# -IgnoreCluster (role-specific next steps are printed instead of a silent skip).
# On non-IIS machines, -InterimMitigate and ASP.NET key steps are skipped (n/a).
# Opt-in: -InterimMitigate (disable HTTP/2+3 for iis2bleed CVE-2026-145705 until patch/reboot);
# -ConvertExplicitKeysToAutoGen (single-server only; converts explicit machineKey to AutoGen).
# Add -SaveEvidence for a full snapshot to %ProgramData%\NemesIIS-Repair before changes.
# Exit 0 patched (or keys-only ok), 3 restart needed, 2 fix missing or not published for this
# Windows, 1 error.

# Repair: check only (includes ASP.NET key audit when IIS is present)
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/, and append -GitHubRef <commit-sha>.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -CheckOnly -Exit

# Repair: ASP.NET key audit only (skips Windows Update / .NET patching)
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -AuditAspKeysOnly -Exit

# Repair: patch, no restart
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/, and append -GitHubRef <commit-sha>.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Exit

# Repair: patch + rotate ASP.NET keys after both patches are confirmed (no restart)
#!ps
#timeout=7200000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -RotateAspKeys -Exit

# Repair: rotate ASP.NET keys only (skips patching; recycles IIS app pools)
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -RotateAspKeysOnly -Exit

# Repair: patch, restart only public-facing IIS machines
#!ps
#timeout=7200000
#maxlength=200000
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/, and append -GitHubRef <commit-sha>.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Reboot -Exit

# Repair: interim iis2bleed mitigate only (disable HTTP/2+3; prefer cumulative update when possible)
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -InterimMitigate -Exit

# Repair: convert explicit web.config machineKey to AutoGen (single-server IIS only)
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -ConvertExplicitKeysToAutoGen -Exit

# Optional one-liners (append to any repair body above):
#   ... -Exit -InterimMitigate
#   ... -Exit -ConvertExplicitKeysToAutoGen
