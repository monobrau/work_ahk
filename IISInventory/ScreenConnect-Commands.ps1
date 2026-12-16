# IISInventory: read-only public-facing IIS inventory for DepMap (Public IIS page).
# Bootstrap: DownloadFile + 64-bit -File (never DownloadString|iex). Changes nothing on the server.
# Replace 79bcc0861e5e5c27f41f347d5e3c2c44d47a12d7 with the pinned commit, <write-token> with the DepMap ingest token, and the client name.
# Workstations exit at once; servers without IIS print "RESULT: IIS not present".

# ScreenConnect (Commands / Backstage PowerShell)
#!ps
#timeout=600000
#maxlength=20000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'IISInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-IISExposure.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/79bcc0861e5e5c27f41f347d5e3c2c44d47a12d7/IISInventory/Get-IISExposure.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -DepMapUrl 'https://depmap.lab.river-run.com' -DepMapToken '<write-token>' -Client 'Acme' -Exit

# ConnectWise Automate (Execute Script, PowerShell Bypass, Local Agent; store output in a variable)
# Same line with -Client '%clientname%' (Automate replaces it). Keep the script text free of the at-sign.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'IISInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-IISExposure.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/79bcc0861e5e5c27f41f347d5e3c2c44d47a12d7/IISInventory/Get-IISExposure.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -DepMapUrl 'https://depmap.lab.river-run.com' -DepMapToken '<write-token>' -Client '%clientname%' -Exit

# Collect only (no post), e.g. for a quick look on one server
#!ps
#timeout=600000
#maxlength=20000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'IISInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-IISExposure.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/79bcc0861e5e5c27f41f347d5e3c2c44d47a12d7/IISInventory/Get-IISExposure.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -NoPost -Exit
