# ScreenConnect paste helpers for Lenovo system update.
# BACKSTAGE: one line only. Commands tab: the #!ps block.
# Non-Lenovo PCs exit 0. Apply installs updates that do not force a reboot.

# =============================================================================
# BACKSTAGE -- INSTALL QUIET (no reboot)
# =============================================================================
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','LenovoSystemUpdate-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/LenovoSystemUpdate/Invoke-LenovoSystemUpdate.ps1'); Write-Host ('Downloaded '+$script.Length+' chars'); & ([scriptblock]::Create($script))

# =============================================================================
# BACKSTAGE -- CHECK ONLY
# =============================================================================
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','LenovoSystemUpdate-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/LenovoSystemUpdate/Invoke-LenovoSystemUpdate.ps1'); Write-Host ('Downloaded '+$script.Length+' chars'); & ([scriptblock]::Create($script)) -CheckOnly

# =============================================================================
# COMMANDS tab -- INSTALL QUIET (#!ps, no reboot)
# =============================================================================
#!ps
#timeout=7200000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','LenovoSystemUpdate-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/LenovoSystemUpdate/Invoke-LenovoSystemUpdate.ps1'); & ([scriptblock]::Create($script)) -Exit

# =============================================================================
# COMMANDS tab -- CHECK ONLY (#!ps)
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','LenovoSystemUpdate-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/LenovoSystemUpdate/Invoke-LenovoSystemUpdate.ps1'); & ([scriptblock]::Create($script)) -CheckOnly -Exit

# =============================================================================
# COMMANDS tab -- INSTALL + REBOOT WHEN A PACKAGE INSTALLED (#!ps)
# =============================================================================
#!ps
#timeout=7200000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','LenovoSystemUpdate-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/LenovoSystemUpdate/Invoke-LenovoSystemUpdate.ps1'); & ([scriptblock]::Create($script)) -Reboot -Exit
