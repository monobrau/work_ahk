# ConnectWise Automate Execute Script -> PowerShell helpers for VulnSoftwareUpdate.
# Same DownloadFile + 64-bit -File pattern as NemesIIS (avoids Trojan:Win32/Commando.B!ml).
# Never use DownloadString | iex / scriptblock::Create of remote text under SysWOW64.

# =============================================================================
# CHECK ONLY (all non-browser catalog products)
# =============================================================================
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072
$d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'
New-Item -ItemType Directory -Force -Path $d|Out-Null
$f=Join-Path $d 'Update-VulnSoftware.ps1'
(New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f)
$ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}
$argList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$f,'-CheckOnly','-Exit')
& $ps @argList
exit $LASTEXITCODE

# =============================================================================
# UPDATE INSTALLED / OUTDATED (excludes browsers)
# =============================================================================
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072
$d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'
New-Item -ItemType Directory -Force -Path $d|Out-Null
$f=Join-Path $d 'Update-VulnSoftware.ps1'
(New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f)
$ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}
$argList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$f,'-Exit')
& $ps @argList
exit $LASTEXITCODE

# =============================================================================
# TEAMVIEWER ONLY - CHECK (CVE-2026-125690 / TV-2026-1017)
# =============================================================================
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072
$d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'
New-Item -ItemType Directory -Force -Path $d|Out-Null
$f=Join-Path $d 'Update-VulnSoftware.ps1'
(New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f)
$ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}
$argList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$f,'-Product','TeamViewer','-CheckOnly','-Exit')
& $ps @argList
exit $LASTEXITCODE

# =============================================================================
# TEAMVIEWER ONLY - UPDATE
# NOTE: drops active TeamViewer sessions. In-place /S keeps assignment and config.
# =============================================================================
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072
$d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'
New-Item -ItemType Directory -Force -Path $d|Out-Null
$f=Join-Path $d 'Update-VulnSoftware.ps1'
(New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f)
$ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}
$argList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$f,'-Product','TeamViewer','-Exit')
& $ps @argList
exit $LASTEXITCODE
