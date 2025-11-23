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

:*:@date::{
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
; TEAMS INTEGRATION (IMPROVED WITH WINDOW DETECTION)
; =============================================================================

:*::mirror::{
    ; Check if Teams is running
    if !WinExist("ahk_exe Teams.exe") && !WinExist("ahk_exe ms-teams.exe") {
        MsgBox("Microsoft Teams is not running. Please open Teams first.", "Teams Not Found", "Icon!")
        return
    }

    try {
        ; Activate Teams window
        if WinExist("ahk_exe Teams.exe") {
            WinActivate("ahk_exe Teams.exe")
        } else if WinExist("ahk_exe ms-teams.exe") {
            WinActivate("ahk_exe ms-teams.exe")
        }

        Sleep(SLEEP_MEDIUM)

        ; Use Teams native GIF search
        ShowToolTip("Opening Teams GIF search...")
        Send("^+g")
        Sleep(SLEEP_LONG)

        ; Type "mirror" to search
        Send("mirror")
        Sleep(SLEEP_MEDIUM)

        ; Select first result
        Send("{Enter}")

        ShowToolTip("Mirror GIF selected from Teams search!")

    } catch Error as err {
        MsgBox("Error: " . err.Message, "Teams GIF Error", "Icon!")
        ; Fallback to typing "mirror" manually
        Send("mirror")
        ShowToolTip("Fallback: typed 'mirror'")
    }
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

; Ctrl+Alt+E: Connect to Exchange Online
<^<!e::{
    try {
        Run('PowerShell.exe -NoExit -ExecutionPolicy Bypass -Command "Connect-ExchangeOnline"')
    } catch Error as err {
        MsgBox("Failed to launch PowerShell: " . err.Message, "PowerShell Error", "Icon!")
    }
}

; Ctrl+Alt+Shift+G: Open General folder
^!+g::{
    generalPath := Config.GetPath("general_folder")

    ; Try primary path and fallbacks
    fallbackPaths := [
        A_MyDocuments "\OneDrive - River Run Computers, Inc\General",
        EnvGet("USERPROFILE") "\OneDrive - River Run Computers, Inc\General",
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
        A_MyDocuments "\OneDrive - River Run Computers, Inc\Documents\AutoHotkey",
        EnvGet("USERPROFILE") "\OneDrive - River Run Computers, Inc\Documents\AutoHotkey",
        EnvGet("USERPROFILE") "\Documents\AutoHotkey",
        A_MyDocuments "\AutoHotkey"
    ]

    if !OpenPathWithFallback(ahkPath, fallbackPaths) {
        MsgBox("Could not find AutoHotkey folder. Please check your configuration.", "Folder Not Found", "Icon!")
    }
}
