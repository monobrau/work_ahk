# NemesIIS (CVE-2026-142748) compromise check for IIS servers. Read-only. Script by JV.
# Exit 0 clean, 1 review, 2 incomplete or not elevated. CSV in C:\Users\Public\NemesIIS-Check.

# Scan
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/NemesIIS/Check-NemesIIS.ps1?ref=main'); & ([scriptblock]::Create($script)) -Exit
