# USB/SD removable storage device IDs for whitelisting. Read-only. Exports CSV to %TEMP%.

# Scan
#!ps
#timeout=180000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','RemovableIds-bootstrap/1.1.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/RemovableIds/Get-RemovableIds.ps1?ref=main'); & ([scriptblock]::Create($script)) -Exit
