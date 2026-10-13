; =============================================================================
; System Tools & Hotkeys Module
; =============================================================================
; System commands, hotkeys, and utility shortcuts
; =============================================================================

; =============================================================================
; SYSTEM COMMANDS & SHORTCUTS
; =============================================================================

:*::sfc::{
    SendText("sfc /scannow")
}

:*::dism::{
    SendText("DISM /Online /Cleanup-Image /RestoreHealth")
}

:*::chkscan::{
    SendText("chkdsk c:`nDISM /Online /Cleanup-Image /RestoreHealth`nsfc /scannow")
}

:*::psone::{
    SendText("powershell.exe -noprofile -executionpolicy bypass")
}

; =============================================================================
; SCREENCONNECT COMMAND CONSOLE SCRIPTS
; =============================================================================

:*::hptpdel::{
    Send("{Backspace 8}")  ; Remove the colon and trigger text (":hptpdel")
    ; Non-dry-run (-Delete) from https://github.com/monobrau/hp-touchpointanalytics-cleanup
    PasteScScript("#!ps`n#timeout=120000`n#maxlength=100000`n[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`n$repo = 'monobrau/hp-touchpointanalytics-cleanup'`n$url = `"https://raw.githubusercontent.com/$repo/main/Remove-HPTouchpointAnalytics.ps1?v=1.2.0`"`n$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content`n& ([ScriptBlock]::Create($script)) -Delete")
}

:*::sctempdel::{
    Send("{Backspace 10}")  ; Remove the colon and trigger text (":sctempdel")
    ; Non-dry-run (-Delete) from https://github.com/monobrau/screenconnect-temp-cleanup
    PasteScScript("#!ps`n#timeout=120000`n#maxlength=100000`n[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`n$repo = 'monobrau/screenconnect-temp-cleanup'`n$url = `"https://raw.githubusercontent.com/$repo/main/Remove-ScreenConnectTempCopies.ps1?v=1.6.0`"`n$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content`n& ([ScriptBlock]::Create($script)) -Delete")
}

:*::scgporun::{
    Send("{Backspace 9}")  ; Remove the colon and trigger text (":scgporun")
    ; Standard download-then-run from https://github.com/monobrau/screenconnect-gpo-msi-finder
    PasteScScript("powershell -NoProfile -ExecutionPolicy Bypass -Command `"$p=Join-Path $env:TEMP 'Find-ScreenConnectGPO.ps1'; Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/monobrau/screenconnect-gpo-msi-finder/main/Find-ScreenConnectGPO.ps1' -OutFile $p -UseBasicParsing; $f=@(Get-Content $p -TotalCount 15 | Where-Object { $_.Trim() })[0]; if ($f -match '^\s*(<!DOCTYPE|<html\b|<head\b)') { Write-Error ('Download looks like HTML, not the script (proxy, TLS inspection, or web filter). Path: ' + $p); exit 1 }; & $p`"")
}

; =============================================================================
; PRODUCT NAMES & REFERENCES
; =============================================================================

:*::s1::{
    SendText("SentinelOne")
}

:*::xdr::{
    SendText("Barracuda XDR")
}

; =============================================================================
; DATE & TIME FUNCTIONS
; =============================================================================

:*::date::{
    SendText(FormatTime(, "M/d/yyyy h:mm tt"))
}

:*:@iso::{
    SendText(FormatTime(, "yyyy-MM-dd"))
}

; =============================================================================
; NETWORK UTILITIES
; =============================================================================

:*::ip::{
    ipAddress := FetchIP()
    if InStr(ipAddress, "Error:") {
        ShowToolTip(ipAddress, Config.Settings["tooltip_long"])
    } else {
        SendText(ipAddress)
    }
}

; =============================================================================
; NTP CONFIGURATION
; =============================================================================

:*:ntpconfig::{
    SendText('# Stop W32Time Service`nStop-Service w32time`n`n# Configure NTP Peers (using pool.ntp.org)`nw32tm /config /syncfromflags:manual /manualpeerlist:"0.pool.ntp.org,0x8 1.pool.ntp.org,0x8 2.pool.ntp.org,0x8 3.pool.ntp.org,0x8" /reliable:yes /update`n`n# Enable the NTP Server component`nSet-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpServer" -Name Enabled -Value 1`n`n# Start W32Time Service`nStart-Service w32time`n`nWrite-Host "NTP Server configuration applied. Allow a moment for the service to sync."`nWrite-Host "Run optional check commands manually if needed."')
}

; =============================================================================
; HOTKEYS - QUICK ACCESS
; =============================================================================

; Ctrl+Shift+S: Open SOC ticket
^+s::{
    result := InputBox("Please enter the SOC ticket number (leave blank to go to main dashboard):", "Enter Barracuda XDR Ticket #")
    if (result.Result != "Cancel") {
        if (result.Value != "") {
            url := Config.GetURL("soc_ticket_base") . UrlEncode(result.Value)
        } else {
            url := Config.GetURL("soc_dashboard")
        }

        try {
            Run(url)
        } catch Error as err {
            MsgBox("Failed to open URL: " . err.Message, "Browser Error", "Icon!")
        }
    }
}

; Ctrl+Shift+C: Open ConnectWise ticket
^+c::{
    result := InputBox("Please enter the ConnectWise ticket number:", "Enter Manage Ticket #")
    if (result.Result != "Cancel" && result.Value != "") {
        url := Config.GetURL("connectwise_base") . UrlEncode(result.Value)

        try {
            Run(url)
        } catch Error as err {
            MsgBox("Failed to open URL: " . err.Message, "Browser Error", "Icon!")
        }
    }
}

; Ctrl+Shift+I: IP lookup
^+i::{
    result := InputBox("Please enter the IP address:", "Enter IP")
    if (result.Result != "Cancel" && result.Value != "") {
        url := Config.GetURL("abuseipdb_base") . UrlEncode(result.Value)

        try {
            Run(url)
        } catch Error as err {
            MsgBox("Failed to open URL: " . err.Message, "Browser Error", "Icon!")
        }
    }
}

; Ctrl+Shift+`: CVE search
^+`::{
    result := InputBox("Enter CVE:", "CVE Search")
    if (result.Result != "Cancel" && result.Value != "") {
        url := Config.GetURL("nvd_cve_base") . UrlEncode(result.Value)

        try {
            Run(url)
        } catch Error as err {
            MsgBox("Failed to open URL: " . err.Message, "Browser Error", "Icon!")
        }
    }
}

; Ctrl+Alt+Shift+G: Open General folder
^!+g::{
    generalPath := Config.GetPath("general_folder")

    ; Try primary path and fallbacks
    fallbackPaths := [
        A_MyDocuments "\OneDrive - Your Company\General",
        EnvGet("USERPROFILE") "\OneDrive - Your Company\General",
        EnvGet("USERPROFILE") "\OneDrive\General"
    ]

    if !OpenPathWithFallback(generalPath, fallbackPaths) {
        MsgBox("Could not find General folder. Please check your configuration.", "Folder Not Found", "Icon!")
    }
}

; Ctrl+Alt+Shift+A: Open AutoHotkey folder
^!+a::{
    ahkPath := Config.GetPath("ahk_folder")

    ; Try primary path and fallbacks
    fallbackPaths := [
        A_MyDocuments "\OneDrive - Your Company\Documents\AutoHotkey",
        EnvGet("USERPROFILE") "\OneDrive - Your Company\Documents\AutoHotkey",
        EnvGet("USERPROFILE") "\Documents\AutoHotkey",
        A_MyDocuments "\AutoHotkey"
    ]

    if !OpenPathWithFallback(ahkPath, fallbackPaths) {
        MsgBox("Could not find AutoHotkey folder. Please check your configuration.", "Folder Not Found", "Icon!")
    }
}
