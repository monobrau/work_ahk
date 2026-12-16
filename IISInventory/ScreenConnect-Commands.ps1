# IISInventory: read-only public-facing IIS inventory for DepMap (Public IIS page).
# Bootstrap: DownloadFile + 64-bit -File (never DownloadString|iex). Changes nothing on the server.
# Pinned commit a31fc4e8d1aa231faf7d31483e54aa81ffa2628f (Get-IISExposure.ps1 sha256 2c85186d77c6e7a2a3eb454a96bde1bbb1b6ad425e6fef20abe19aeb8b710f69). Replace <write-token> with the DepMap ingest token, and the client name.
# Workstations exit at once; servers without IIS print "RESULT: IIS not present".

# ScreenConnect (Commands / Backstage PowerShell)
#!ps
#timeout=600000
#maxlength=20000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'IISInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-IISExposure.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/a31fc4e8d1aa231faf7d31483e54aa81ffa2628f/IISInventory/Get-IISExposure.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -DepMapUrl 'https://depmap.lab.river-run.com' -DepMapToken '<write-token>' -Client 'Acme' -Exit

# ConnectWise Automate (Execute Script, PowerShell Bypass, Local Agent; store output in a variable)
# Same line with -Client '%clientname%' (Automate replaces it). Keep the script text free of the at-sign.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'IISInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-IISExposure.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/a31fc4e8d1aa231faf7d31483e54aa81ffa2628f/IISInventory/Get-IISExposure.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -DepMapUrl 'https://depmap.lab.river-run.com' -DepMapToken '<write-token>' -Client '%clientname%' -Exit

# Collect only (no post), e.g. for a quick look on one server
#!ps
#timeout=600000
#maxlength=20000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'IISInventory'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Get-IISExposure.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/a31fc4e8d1aa231faf7d31483e54aa81ffa2628f/IISInventory/Get-IISExposure.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -NoPost -Exit
