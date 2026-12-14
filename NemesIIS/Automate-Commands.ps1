# ConnectWise Automate (LabTech) bootstrap for NemesIIS suite v1.3.11
# Same DownloadFile + 64-bit -File pattern as ScreenConnect (avoids Trojan:Win32/Commando.B!ml).
# Paste into Automate Execute Script -> PowerShell (or Shell calling 64-bit powershell.exe).
# Always ends with: exit $LASTEXITCODE  so Automate IF / %shellresult% sees the script exit code.
#
# Script variables (optional):
#   @GitHubRef@      = main  (or a commit SHA)
#   @ExtraSwitches@  = space-separated switches, e.g. -Reboot -SaveEvidence
#                     Leave blank / unset; leftover @ExtraSwitches@ tokens are ignored.
#
# Full RESULT / exit-code branching: see AUTOMATE.md

# -----------------------------------------------------------------------------
# 1) Compromise check (Check-NemesIIS.ps1)
# Exit 0=NO_EVIDENCE_FOUND  1=REVIEW  2=INCOMPLETE/not elevated
# -----------------------------------------------------------------------------
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072
$d=Join-Path $env:ProgramData 'NemesIIS-Repair'
New-Item -ItemType Directory -Force -Path $d|Out-Null
$f=Join-Path $d 'Check-NemesIIS.ps1'
$ref='@GitHubRef@'; if([string]::IsNullOrWhiteSpace($ref) -or $ref -match '^@[^@]+@$'){$ref='main'}
(New-Object Net.WebClient).DownloadFile(("https://raw.githubusercontent.com/monobrau/work_ahk/{0}/NemesIIS/Check-NemesIIS.ps1" -f $ref),$f)
$ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}
$argList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$f,'-Exit')
foreach($tok in ('@ExtraSwitches@' -split '\s+')){ if($tok -and $tok -notmatch '^@[^@]+@$'){ $argList+=$tok } }
& $ps @argList
exit $LASTEXITCODE

# -----------------------------------------------------------------------------
# 2) Repair check-only (no install / no reboot)
# Exit 0=patched  1=error or STRONG_IOC  2=missing/needs review  3=PendingRestart
# -----------------------------------------------------------------------------
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072
$d=Join-Path $env:ProgramData 'NemesIIS-Repair'
New-Item -ItemType Directory -Force -Path $d|Out-Null
$f=Join-Path $d 'Repair-NemesIIS.ps1'
$ref='@GitHubRef@'; if([string]::IsNullOrWhiteSpace($ref) -or $ref -match '^@[^@]+@$'){$ref='main'}
(New-Object Net.WebClient).DownloadFile(("https://raw.githubusercontent.com/monobrau/work_ahk/{0}/NemesIIS/Repair-NemesIIS.ps1" -f $ref),$f)
$ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}
$argList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$f,'-CheckOnly','-Exit')
if($ref -ne 'main'){ $argList+='-GitHubRef'; $argList+=$ref }
foreach($tok in ('@ExtraSwitches@' -split '\s+')){ if($tok -and $tok -notmatch '^@[^@]+@$'){ $argList+=$tok } }
& $ps @argList
exit $LASTEXITCODE

# -----------------------------------------------------------------------------
# 3) Repair apply (patch; no reboot unless @ExtraSwitches@ includes -Reboot)
# Suggested ExtraSwitches examples: -Reboot   or   -SaveEvidence   or   -Reboot -SaveEvidence
# -----------------------------------------------------------------------------
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072
$d=Join-Path $env:ProgramData 'NemesIIS-Repair'
New-Item -ItemType Directory -Force -Path $d|Out-Null
$f=Join-Path $d 'Repair-NemesIIS.ps1'
$ref='@GitHubRef@'; if([string]::IsNullOrWhiteSpace($ref) -or $ref -match '^@[^@]+@$'){$ref='main'}
(New-Object Net.WebClient).DownloadFile(("https://raw.githubusercontent.com/monobrau/work_ahk/{0}/NemesIIS/Repair-NemesIIS.ps1" -f $ref),$f)
$ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}
$argList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$f,'-Exit')
if($ref -ne 'main'){ $argList+='-GitHubRef'; $argList+=$ref }
foreach($tok in ('@ExtraSwitches@' -split '\s+')){ if($tok -and $tok -notmatch '^@[^@]+@$'){ $argList+=$tok } }
& $ps @argList
exit $LASTEXITCODE
