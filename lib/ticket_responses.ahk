; =============================================================================
; Ticket Response & Automation Module
; =============================================================================
; Automated ticket responses, generators, and workflows
; =============================================================================

; =============================================================================
; QUICK TICKET SHORTCUTS
; =============================================================================

:*::rdcanc::{
    SendText('"Cancelled per standing directive on this ticket type.{Enter}{Enter}-' . Config.GetFirstName() . '"')
}

:*::vsgood::{
    SendText("External vulnerability scan is compliant. No action is required.")
}

:*::vshand::{
    SendText("Vulnerability Scan Remediation CSL Handoff")
}

:*::vsopp::{
    SendText("Vulnerability Scan Remediation")
}

:*::bold::{
    SendText("Bold=Covered by RMIT+")
}

:*::hr::{
    SendText("I've reported him to my good friend Carol in HR. I expect he'll be fired soon.")
}

; =============================================================================
; COMPLEX AUTOMATED RESPONSES
; =============================================================================

:*::365secret::{
    tasks := [
        "Logged into Barracuda XDR portal`nReviewed Microsoft Office 365 integration`nIntegration reported that the Entra application secret had expired`nLogged into Microsoft Entra`nReviewed the secret and confirmed it had expired`nGenerated new secret with description SKOUT`nImplemented new secret in Barracuda XDR portal`nWaited until change propagated`nTested new secret`nTest was successful`nSaved secret in the portal`nAll tasks complete",
        "Accessed Barracuda XDR portal`nChecked Microsoft Office 365 integration status`nFound that the Entra application secret had expired`nSigned into Microsoft Entra admin center`nConfirmed the expiration of the existing secret`nCreated new secret with SKOUT description`nUpdated the secret in Barracuda XDR portal`nAllowed time for changes to propagate`nVerified new secret functionality`nConfirmed successful operation`nSaved configuration changes`nProcess completed successfully"
    ]

    task := tasks[Random(1, tasks.Length)]
    SendText(task)
}

:*::vsdone::{
    summaries := [
        "-Compiled information for an opportunity`n-Generated Opportunity`n-Compiled remediation items for opportunity`n-All scan tasks complete`n-Next Step: Remediation (new ticket)`n-Closing this ticket",
        "-Gathered data for opportunity creation`n-Created new opportunity record`n-Assembled remediation task list`n-Vulnerability scanning completed`n-Next Step: Remediation work (separate ticket)`n-Ticket closure proceeding",
        "-Collected opportunity information`n-Opportunity has been generated`n-Remediation items documented`n-Scanning phase completed`n-Next Step: Remediation implementation (new ticket)`n-This ticket is now being closed"
    ]

    summary := summaries[Random(1, summaries.Length)]
    SendText(summary)
}

:*::soffline::{
    conclusions := [
        "it appears that this workstation has been offline for over " . Config.Settings["offline_threshold"] . " days, which triggered this ticket.",
        "I can see this workstation has been offline for more than " . Config.Settings["offline_threshold"] . " days, causing this alert.",
        "this machine appears to have been offline for over three weeks, which is what caused this alert."
    ]

    actions := [
        "I have extended the logging degradation threshold in the Barracuda XDR portal and noted that this is not a sign of malicious activity.",
        "I've adjusted the logging threshold in Barracuda XDR and documented that this is normal offline behavior, not malicious activity.",
        "I've updated the logging degradation settings in the portal and confirmed this is just extended offline time, not a security concern."
    ]

    followups := [
        "I will let Barracuda XDR know this as well.",
        "I'll also update the SOC team about this finding.",
        "I'll make sure the SOC team is aware of this resolution."
    ]

    greeting := GetTimeGreeting()
    review := GetRandomPhrase("review")
    conclusion := conclusions[Random(1, conclusions.Length)]
    action := actions[Random(1, actions.Length)]
    followup := followups[Random(1, followups.Length)]
    signoff := GetRandomPhrase("signoff")

    message := Format("{1},`n`n{2} After checking in ScreenConnect and RMM, {3}`n`n{4} {5}`n`n{6}`n`n{7}",
        greeting, review, conclusion, action, followup, signoff, Config.GetUserName())

    SendText(message)
}

:*::sec::{
    responses := [
        "I've reviewed the Barracuda XDR ticket and subsequent IP address provided and this traffic is from a well-known internet security firm. This traffic is non-malicious and I will have it whitelisted to stop future alerting.",
        "After reviewing the Barracuda XDR alert and investigating the IP address, I can confirm this traffic originates from a reputable security company. This is benign activity and I'll add it to the whitelist to prevent future alerts.",
        "I've analyzed the Barracuda XDR ticket and traced the IP address to a legitimate internet security organization. This traffic poses no threat and I'll whitelist it to avoid additional alerts."
    ]

    response := responses[Random(1, responses.Length)] . "`n`n"
    SendText(response)
}

; =============================================================================
; INTELLIGENT SOC RESPONSES
; =============================================================================

:*::sa::{
    SendSOCResponse("authorized")
}

:*::st::{
    SendSOCResponse("true_positive")
}

:*::sf::{
    SendSOCResponse("false_positive")
}

SendSOCResponse(messageType) {
    additionalNotes := InputBox("Enter Additional Notes (optional):", "Additional Notes", "h120 w300")

    if (!IsObject(additionalNotes)) {
        Return
    }

    greeting := GetTimeGreeting()
    review := GetRandomPhrase("review")
    investigation := GetRandomPhrase("investigation")
    action := GetRandomPhrase(messageType)
    signoff := GetRandomPhrase("signoff")

    ; More natural message construction
    message := Format("{1} SOC Team,`n`n{2} {3}", greeting, review, investigation)

    if (additionalNotes.Result == "OK" && Trim(additionalNotes.Value) != "") {
        message .= "`n`n" . additionalNotes.Value
    }

    message .= Format("`n`n{1}`n`n{2}`n`n{3}", action, signoff, Config.GetUserName())

    A_Clipboard := message
    Send("^v")
}

; =============================================================================
; DISK SCAN AUTOMATION
; =============================================================================

:*::scan::{
    results := ShowScanDialog()

    statuses := [
        results[1] ? "CHKDSK Status: Passed" : "CHKDSK Status: Failed",
        results[2] ? "SFC /scannow Status: Passed" : "SFC /scannow Status: Failed",
        results[3] ? "DISM Status: Passed" : "DISM Status: Failed"
    ]

    greeting := GetTimeGreeting()
    signoff := GetRandomPhrase("signoff")
    weekendWish := (A_WDay == 6) ? GetRandomPhrase("weekend") : ""
    reviewPhrase := GetRandomPhrase("review_rmm")
    diskIntro := GetRandomPhrase("disk_intro")
    taskCompletion := GetRandomPhrase("task_completion")

    output := Format("{1},`n`n{2}`n`n{3}`n`nchkdsk c:`nscreenshot`n{4}`n`nsfc /scannow`nscreenshot`n{5}`n`nDISM /Online /Cleanup-Image /RestoreHealth`nscreenshot`n{6}`n`n{7}`n{8}`n{9}`n{10}",
        greeting, reviewPhrase, diskIntro, statuses[1], statuses[2], statuses[3], taskCompletion, weekendWish, signoff, Config.GetUserName())

    A_Clipboard := output
    Send("^v")
}

ShowScanDialog() {
    gui := Gui(, "Disk Scan Results")
    gui.SetFont("s10")
    gui.Add("Text", "x10 y10", "Results of disk scans:")
    chkdsk := gui.Add("Checkbox", "x10 y40", "Did chkdsk pass?")
    sfc := gui.Add("Checkbox", "x10 y70", "Did sfc /scannow pass?")
    dism := gui.Add("Checkbox", "x10 y100", "Did DISM complete successfully?")
    submitBtn := gui.Add("Button", "x10 y130 w100 Default", "Submit")

    submitBtn.OnEvent("Click", (*) => gui.Destroy())
    gui.Show()
    WinWaitClose(gui)

    return [chkdsk.Value, sfc.Value, dism.Value]
}

; =============================================================================
; TICKET GENERATOR
; =============================================================================

:*::tick::{
    tickGui := Gui(, "Ticket Generator")
    tickGui.SetFont("s10")

    ; Ticket Type Selection
    tickGui.Add("Text", "x10 y10 w200", "Select Ticket Type:")
    ticketType := tickGui.Add("Radio", "x10 y35 w180 vTicketType Checked", "SOC Alert")
    tickGui.Add("Radio", "x10 y55 w180", "Vulnerability Scan")
    tickGui.Add("Radio", "x10 y75 w180", "RMM Alert")
    tickGui.Add("Radio", "x10 y95 w180", "Disk Health Check")
    tickGui.Add("Radio", "x10 y115 w180", "Security Incident")

    ; Result Selection
    tickGui.Add("Text", "x10 y150 w200", "Select Result:")
    resultType := tickGui.Add("Radio", "x10 y175 w180 vResultType Checked", "False Positive")
    tickGui.Add("Radio", "x10 y195 w180", "True Positive")
    tickGui.Add("Radio", "x10 y215 w180", "Authorized Activity")
    tickGui.Add("Radio", "x10 y235 w180", "Resolved")

    ; Additional Notes
    tickGui.Add("Text", "x10 y270 w200", "Additional Notes (optional):")
    notes := tickGui.Add("Edit", "x10 y295 w300 h80 vNotes", "")

    ; Buttons
    submitBtn := tickGui.Add("Button", "x10 y385 w100 h30 Default", "Generate Ticket")
    cancelBtn := tickGui.Add("Button", "x120 y385 w100 h30", "Cancel")

    submitBtn.OnEvent("Click", (*) => SubmitTicket(tickGui, ticketType, resultType, notes))
    cancelBtn.OnEvent("Click", (*) => tickGui.Destroy())

    tickGui.Show()
}

SubmitTicket(gui, ticketType, resultType, notes) {
    try {
        ticketText := GenerateTicketText(ticketType.Value, resultType.Value, notes.Text)
        A_Clipboard := ticketText
        gui.Destroy()
        Send("^v")
        ShowToolTip("Ticket text generated and copied to clipboard!")
    } catch Error as err {
        MsgBox("Error generating ticket text: " . err.Message, "Error", "Icon!")
    }
}

GenerateTicketText(ticketType, resultType, notes := "") {
    ; Validate inputs
    if !ValidateArrayIndex([1,2,3,4,5], ticketType) {
        return "Error: Invalid ticket type"
    }
    if !ValidateArrayIndex([1,2,3,4], resultType) {
        return "Error: Invalid result type"
    }

    ; Get base components
    greeting := GetTimeGreeting()
    review := GetRandomPhrase("review")
    investigation := GetRandomPhrase("investigation")
    signoff := GetRandomPhrase("signoff")

    ticketText := ""

    ; Build the ticket text based on type and result
    switch ticketType {
        case TICKET_TYPE_SOC:
            ticketText := Format("{1} SOC Team,`n`n{2} {3}", greeting, review, investigation)

            switch resultType {
                case RESULT_FALSE_POSITIVE:
                    ticketText .= " " . GetRandomPhrase("false_positive")
                case RESULT_TRUE_POSITIVE:
                    ticketText .= " " . GetRandomPhrase("true_positive")
                case RESULT_AUTHORIZED:
                    ticketText .= " " . GetRandomPhrase("authorized")
                case RESULT_RESOLVED:
                    ticketText .= " this security alert has been successfully resolved. All necessary remediation steps have been completed."
            }

        case TICKET_TYPE_VULN_SCAN:
            ticketText := Format("{1},`n`n{2} vulnerability scan results for this system.", greeting, review)

            switch resultType {
                case RESULT_FALSE_POSITIVE:
                    ticketText .= " The scan identified several items that appear to be false positives after investigation."
                case RESULT_TRUE_POSITIVE:
                    ticketText .= " The scan revealed legitimate security vulnerabilities that require attention."
                case RESULT_AUTHORIZED:
                    ticketText .= " The scan results indicate normal, authorized system activity."
                case RESULT_RESOLVED:
                    ticketText .= " All identified vulnerabilities have been addressed and resolved."
            }

        case TICKET_TYPE_RMM:
            ticketText := Format("{1},`n`n{2} monitoring alert for this machine.", greeting, review)

            switch resultType {
                case RESULT_FALSE_POSITIVE:
                    ticketText .= " This appears to be a false positive alert that doesn't require action."
                case RESULT_TRUE_POSITIVE:
                    ticketText .= " This alert identified a legitimate issue that has been resolved."
                case RESULT_AUTHORIZED:
                    ticketText .= " This represents normal, authorized system activity."
                case RESULT_RESOLVED:
                    ticketText .= " The issue has been resolved and the system is functioning normally."
            }

        case TICKET_TYPE_DISK_HEALTH:
            ticketText := Format("{1},`n`n{2} disk health check for this system.", greeting, review)

            switch resultType {
                case RESULT_FALSE_POSITIVE:
                    ticketText .= " The disk health indicators suggest normal wear and tear, not actual failure."
                case RESULT_TRUE_POSITIVE:
                    ticketText .= " The disk health check revealed legitimate issues that have been addressed."
                case RESULT_AUTHORIZED:
                    ticketText .= " The disk health is within normal parameters for authorized usage."
                case RESULT_RESOLVED:
                    ticketText .= " All disk health issues have been resolved and the system is stable."
            }

        case TICKET_TYPE_SECURITY:
            ticketText := Format("{1} Security Team,`n`n{2} security incident investigation.", greeting, review)

            switch resultType {
                case RESULT_FALSE_POSITIVE:
                    ticketText .= " This incident appears to be a false positive after thorough investigation."
                case RESULT_TRUE_POSITIVE:
                    ticketText .= " This was a legitimate security incident that has been contained and resolved."
                case RESULT_AUTHORIZED:
                    ticketText .= " This activity has been confirmed as legitimate and authorized."
                case RESULT_RESOLVED:
                    ticketText .= " The security incident has been fully resolved with all threats neutralized."
            }
    }

    ; Add additional notes if provided
    if (notes != "") {
        ticketText .= "`n`n" . notes
    }

    ; Add signoff
    ticketText .= Format("`n`n{1}`n`n{2}", signoff, Config.GetUserName())

    return ticketText
}

; =============================================================================
; SCHEDULING FORM
; =============================================================================

:*::sched::{
    fields := [
        "Urgency of this request (update ticket priority):",
        "How many hours to schedule (note if unknown):",
        "Remote or onsite (note if unknown):",
        "Recommended level of engineer (or specific skill set needed):",
        "Note specific participants needed if appropriate:",
        "Should scheduling confirm with client or have you already confirmed? (YES/NO):",
        "Downtime involved? YES/NO. If YES, how much, and when? (note if unknown):"
    ]

    schedGui := Gui(, "Schedule Request Form")
    schedGui.SetFont("s10")

    controls := []
    for index, field in fields {
        schedGui.Add("Text", "w400 y+" (index == 1 ? 10 : 5), field)
        controls.Push(schedGui.Add("Edit", "w400 vField" index))
    }

    schedGui.Add("Text", "w400 y+10", "To-Do:")
    todoControl := schedGui.Add("Edit", "w400 r4 vToDo")

    submitBtn := schedGui.Add("Button", "w100 x150 y+10 Default", "Submit")
    submitBtn.OnEvent("Click", (*) => SubmitSchedule(schedGui, fields, controls, todoControl))

    schedGui.Add("Button", "w100 x+10", "Cancel").OnEvent("Click", (*) => schedGui.Destroy())
    schedGui.Show()
}

SubmitSchedule(gui, fields, controls, todoControl) {
    result := "Scheduling`n`n"
    for index, field in fields {
        result .= field "`n" controls[index].Text "`n`n"
    }
    result .= "To-Do:`n" todoControl.Text

    A_Clipboard := result
    gui.Destroy()
    Send("^v")
    ShowToolTip("Schedule request copied to clipboard!")
}
