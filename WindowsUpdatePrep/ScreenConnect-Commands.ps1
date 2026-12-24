# Windows Server update prep. OS-aware hygiene before normal patching.
# Server 2016 gets the full path (SSU, WU reset, cache, WinSxS). 2019/2022/2025
# skip the 2016-only slow workarounds. Default does not reboot.
# Bootstrap: DownloadFile + 64-bit -File (avoids 32-bit Defender Commando.B!ml on
# scriptblock::Create(DownloadString) under SysWOW64\powershell.exe).
# Exit 0 ready, 3 reboot needed, 2 attention / unsupported, 1 error.

# Check only
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'WindowsUpdatePrep'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Prep-WindowsServerUpdates.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/WindowsUpdatePrep/Prep-WindowsServerUpdates.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -CheckOnly -Exit

# Prep (no reboot)
#!ps
#timeout=7200000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'WindowsUpdatePrep'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Prep-WindowsServerUpdates.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/WindowsUpdatePrep/Prep-WindowsServerUpdates.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Exit

# Prep + WinSxS cleanup + MSU pre-stage (no reboot)
#!ps
#timeout=7200000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'WindowsUpdatePrep'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Prep-WindowsServerUpdates.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/WindowsUpdatePrep/Prep-WindowsServerUpdates.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -CleanupWinSxS -StageMsu -Exit

# Prep + reboot when needed
#!ps
#timeout=7200000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'WindowsUpdatePrep'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Prep-WindowsServerUpdates.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/WindowsUpdatePrep/Prep-WindowsServerUpdates.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Reboot -Exit
