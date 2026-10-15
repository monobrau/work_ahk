; =============================================================================
; System Tools & Hotkeys Module
; =============================================================================
; The hotkeys themselves are registered from hotkeys.json (lib\hotkeys.ahk),
; the same list Linux uses and the web config GUI edits. The functions here
; are what those actions do on Windows.
; =============================================================================

OpenSocTicket(*) {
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

OpenCwTicket(*) {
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

OpenIpLookup(*) {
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

OpenCveSearch(*) {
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

OpenGeneralFolder(*) {
    generalPath := Config.GetPath("general_folder")

    fallbackPaths := [
        A_MyDocuments "\OneDrive - Your Company\General",
        EnvGet("USERPROFILE") "\OneDrive - Your Company\General",
        EnvGet("USERPROFILE") "\OneDrive\General"
    ]

    if !OpenPathWithFallback(generalPath, fallbackPaths) {
        MsgBox("Could not find General folder. Please check your configuration.", "Folder Not Found", "Icon!")
    }
}

OpenAhkFolder(*) {
    ahkPath := Config.GetPath("ahk_folder")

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

LaunchExchangeOnline(*) {
    try Run("powershell.exe -NoExit -Command Connect-ExchangeOnline")
    catch Error as err
        MsgBox("Could not start PowerShell: " . err.Message, "Exchange Online", "Icon!")
}
