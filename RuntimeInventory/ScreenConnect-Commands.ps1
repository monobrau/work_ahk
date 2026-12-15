# RuntimeInventory: read-only .NET / VC++ inventory check-in for DepMap.
# Bootstrap: DownloadFile + 64-bit -File (never DownloadString|iex).
# Optional: append -DepMapUrl / -DepMapToken / -Client (or use %ProgramData%\DepMap\config.json).

# Scan and post inventory
#!ps
#timeout=1800000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'RuntimeInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Invoke-RuntimeInventory.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/RuntimeInventory/Invoke-RuntimeInventory.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Exit
