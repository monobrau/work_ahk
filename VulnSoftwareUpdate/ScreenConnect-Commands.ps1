# ScreenConnect paste helpers for VulnSoftwareUpdate.
# BACKSTAGE paste is unreliable on some hosts - prefer Commands tab #!ps.
# Default: check installed catalog products and silently update those that are behind.

# =============================================================================
# COMMANDS tab — CHECK ONLY (#!ps)
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -CheckOnly -Exit

# =============================================================================
# COMMANDS tab — UPDATE INSTALLED / OUTDATED (#!ps)
# =============================================================================
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -Exit

# =============================================================================
# COMMANDS tab — LIST CATALOG (#!ps)
# =============================================================================
#!ps
#timeout=120000
#maxlength=100000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -List -Exit

# =============================================================================
# COMMANDS tab — SINGLE PRODUCT (example: ShareX check) (#!ps)
# =============================================================================
#!ps
#timeout=600000
#maxlength=100000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -Product ShareX -CheckOnly -Exit

# =============================================================================
# COMMANDS tab — M365 ONLY update (non-disruptive C2R) (#!ps)
# =============================================================================
#!ps
#timeout=600000
#maxlength=100000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -Product M365Apps -Exit

# =============================================================================
# COMMANDS tab — DOTNET ONLY check (#!ps)
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -Product DotNet -CheckOnly -Exit

# =============================================================================
# COMMANDS tab — VC++ 2005-2013 ONLY check (#!ps)
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -Product VcRedistLegacy -CheckOnly -Exit

# =============================================================================
# COMMANDS tab — BROWSERS check (opt-in) (#!ps)
# NOTE: not in default run; -IncludeBrowsers required (or -Product Chrome,Edge,Firefox).
# =============================================================================
#!ps
#timeout=900000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -IncludeBrowsers -CheckOnly -Exit

# =============================================================================
# COMMANDS tab — BROWSERS update (opt-in) (#!ps) — may close open browser sessions
# =============================================================================
#!ps
#timeout=1800000
#maxlength=200000
$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','VulnSoftwareUpdate-bootstrap/1.4.12'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1'); & ([scriptblock]::Create($script)) -IncludeBrowsers -Exit
