# ScreenConnect paste helpers for VulnSoftwareUpdate.
# BACKSTAGE paste is unreliable on some hosts - prefer Commands tab #!ps.
# DownloadFile + 64-bit -File (avoids 32-bit Defender Commando.B!ml on
# in-memory scriptblock bootstrap under SysWOW64\powershell.exe).
# Default: check installed catalog products and silently update those that are behind.

# =============================================================================
# COMMANDS tab - CHECK ONLY (#!ps)
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -CheckOnly -Exit

# =============================================================================
# COMMANDS tab - UPDATE INSTALLED / OUTDATED (#!ps)
# =============================================================================
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Exit

# =============================================================================
# COMMANDS tab - LIST CATALOG (#!ps)
# =============================================================================
#!ps
#timeout=120000
#maxlength=100000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -List -Exit

# =============================================================================
# COMMANDS tab - TEAMVIEWER ONLY check (CVE-2026-125690 / TV-2026-1017) (#!ps)
# =============================================================================
#!ps
#timeout=600000
#maxlength=100000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Product TeamViewer -CheckOnly -Exit

# =============================================================================
# COMMANDS tab - TEAMVIEWER ONLY update (#!ps)
# NOTE: drops active TeamViewer sessions. In-place /S keeps assignment and config.
# =============================================================================
#!ps
#timeout=900000
#maxlength=100000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Product TeamViewer -Exit

# =============================================================================
# COMMANDS tab - SINGLE PRODUCT (example: ShareX check) (#!ps)
# =============================================================================
#!ps
#timeout=600000
#maxlength=100000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Product ShareX -CheckOnly -Exit

# =============================================================================
# COMMANDS tab - M365 ONLY update (non-disruptive C2R) (#!ps)
# =============================================================================
#!ps
#timeout=600000
#maxlength=100000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Product M365Apps -Exit

# =============================================================================
# COMMANDS tab - DOTNET ONLY check (#!ps)
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Product DotNet -CheckOnly -Exit

# =============================================================================
# COMMANDS tab - VC++ 2005-2013 ONLY check (#!ps)
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Product VcRedistLegacy -CheckOnly -Exit

# =============================================================================
# COMMANDS tab - BROWSERS check (opt-in) (#!ps)
# NOTE: not in default run; -IncludeBrowsers required (or -Product Chrome,Edge,Firefox).
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -IncludeBrowsers -CheckOnly -Exit

# =============================================================================
# COMMANDS tab - BROWSERS update (opt-in) (#!ps) - may close open browser sessions
# =============================================================================
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -IncludeBrowsers -Exit
