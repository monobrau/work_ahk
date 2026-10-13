; =============================================================================
; System Tools & Hotkeys Module
; =============================================================================
; Quick-access hotkeys. The command, script and date hotstrings are in the
; shared hotstring list (lib\hotstrings.ahk, edited in the web config GUI).
; =============================================================================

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
