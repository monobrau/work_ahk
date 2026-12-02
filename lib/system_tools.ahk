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

CcChoices() {
    choices := []
    raw := Config.GetEmail("cc_choices")
    for part in StrSplit(raw, ";") {
        for item in StrSplit(part, ",") {
            item := Trim(item)
            if (item != "")
                choices.Push(item)
        }
    }
    if (choices.Length = 0)
        choices.Push("")
    return choices
}

OpenVirusTotal(*) {
    clip := Trim(A_Clipboard)
    if (clip = "") {
        MsgBox("Clipboard is empty. Please copy a file hash first.", "VirusTotal", "Icon!")
        return
    }
    base := Config.GetURL("virustotal_file_base")
    if (base = "")
        base := "https://www.virustotal.com/gui/file/"
    try Run(base . UrlEncode(clip))
    catch Error as err
        MsgBox("Failed to open URL: " . err.Message, "Browser Error", "Icon!")
}

VulnFollowupEmail(*) {
    win := Gui("+AlwaysOnTop", "Vulnerability scan follow-up")
    win.SetFont("s10")
    win.Add("Text", "xm w420", "Client name:")
    name := win.Add("Edit", "xm w420")
    win.Add("Text", "xm w420", "Client email:")
    email := win.Add("Edit", "xm w420")
    win.Add("Text", "xm w420", "CC email:")
    cc := win.Add("DropDownList", "xm w420", CcChoices())
    win.Add("Text", "xm w420", "Executive Summary URL:")
    exec := win.Add("Edit", "xm w420")
    win.Add("Text", "xm w420", "Internal Vulnerability Scan URL:")
    internal := win.Add("Edit", "xm w420")
    win.Add("Text", "xm w420", "External Vulnerability Scan URL:")
    external := win.Add("Edit", "xm w420")
    win.Add("Text", "xm w420", "Total hours:")
    hours := win.Add("Edit", "xm w120")
    send(*) {
        clientName := Trim(name.Value)
        clientEmail := Trim(email.Value)
        totalHours := Trim(hours.Value)
        if (clientName = "" or clientEmail = "" or totalHours = "") {
            MsgBox("Please fill in Client Name, Client Email, and Total Hours.", "Vulnerability scan follow-up", "Icon!")
            return
        }
        ccEmail := cc.Text
        execSummary := exec.Value
        internalScan := internal.Value
        externalScan := external.Value
        win.Destroy()
        SendVulnFollowup(clientName, clientEmail, ccEmail, execSummary, internalScan, externalScan, totalHours)
    }
    win.Add("Button", "xm w100 Default", "OK").OnEvent("Click", send)
    win.Add("Button", "x+10 w100", "Cancel").OnEvent("Click", (*) => win.Destroy())
    win.OnEvent("Close", (*) => win.Destroy())
    win.OnEvent("Escape", (*) => win.Destroy())
    win.Show()
}

SendVulnFollowup(clientName, clientEmail, ccEmail, execSummary, internalScan, externalScan, totalHours) {
    currentDate := FormatTime(A_Now, "MM/dd/yyyy")
    hour := Integer(FormatTime(A_Now, "HH"))
    if (hour < 12)
        greeting := "Good morning"
    else if (hour < 18)
        greeting := "Good afternoon"
    else
        greeting := "Good evening"

    emailBody := "<html><body>"
    emailBody .= "<p>" . greeting . " " . clientName . ",</p>"
    emailBody .= "<p>Below is a summary of the vulnerabilities discussed and the corresponding decisions made regarding remediation efforts.</p>"
    emailBody .= "<p><b>**Paste Your Summary Here**</b></p>"
    emailBody .= "<p>We appreciate your commitment to security. If you have any further questions or if additional clarification is needed, please feel free to reach out.</p>"
    emailBody .= "<p>Here are the reports that I was using today:</p><ul>"
    if (execSummary != "")
        emailBody .= "<li><a href='" . execSummary . "'>Executive Summary</a></li>"
    if (internalScan != "")
        emailBody .= "<li><a href='" . internalScan . "'>Internal Vulnerability Scan</a></li>"
    if (externalScan != "")
        emailBody .= "<li><a href='" . externalScan . "'>External Vulnerability Scan</a></li>"
    emailBody .= "</ul>"
    emailBody .= "<p>I will submit this for quoting with starting labor at " . totalHours . " hours. If quoted time is exceeded, a PCO (project change order) will be submitted.</p>"
    emailBody .= "<p>If you find yourself in need of answers and/or assistance, please let us know.</p>"
    emailBody .= "<p>Best regards,<br>" . Config.GetUserName() . "</p>"
    emailBody .= "</body></html>"

    try {
        outlook := ComObject("Outlook.Application")
        message := outlook.CreateItem(0)
        message.To := clientEmail
        message.CC := ccEmail
        message.Subject := "Vulnerability Scan Follow-up - " . currentDate
        message.HTMLBody := emailBody
        message.Display()
    } catch Error as err {
        MsgBox("Could not create the Outlook email: " . err.Message, "Vulnerability scan follow-up", "Icon!")
    }
}
