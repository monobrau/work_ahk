; =============================================================================
; Ticket Response & Automation Module
; =============================================================================
; Automated ticket responses, generators, and workflows
; =============================================================================

; =============================================================================
; COMPLEX AUTOMATED RESPONSES
; =============================================================================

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

:*::pwlist::{
    Send("{Backspace 7}")  ; Remove the colon and trigger text (":pwlist")
    reviews := [
        "I've reviewed the Huntress alert regarding potential unsecured credentials on this endpoint.",
        "I've looked into the Huntress EDR notification about files that may contain passwords on this system.",
        "I've reviewed the Huntress incident report for unsecured credential files detected on this host."
    ]

    findings := [
        "Huntress identified one or more files on this endpoint (or a network location accessed from it) that appear to store passwords in plain text. This is a security best-practice concern rather than confirmation of active compromise.",
        "The alert indicates that password-related content may be stored in local or shared files (for example, documents on a file server). Storing credentials this way makes them easy for users to find, but also easy for an attacker to exploit if they gain access to the machine or share.",
        "Huntress flagged files that likely contain credentials based on naming and access patterns. They did not extract or verify the contents, but the risk is that exposed password files can be used for follow-on attacks or lateral movement."
    ]

    recommendations := [
        "We recommend working with the affected user(s) to move any needed credentials into an approved password manager and remove plain-text password files from workstations and shared drives. Before deleting anything, make sure required passwords are captured in a secure, encrypted location.",
        "Please ask the user(s) involved to stop storing passwords in documents or spreadsheets and migrate to your organization's approved password management solution. Any legacy password files should be removed once the data is safely transferred.",
        "The remediation here is to eliminate insecure password storage: relocate credentials to a password manager, delete or archive the local files securely, and confirm nothing sensitive remains on open shares."
    ]

    notes := [
        "This is a low-severity advisory, but it is worth addressing promptly since unsecured credential files are commonly targeted during post-compromise activity.",
        "Huntress will not be able to verify that these files have been removed, so please confirm cleanup with your team once complete.",
        "If helpful, consider brief user awareness on why password managers are safer than shared documents or desktop files."
    ]

    greeting := GetTimeGreeting()
    review := reviews[Random(1, reviews.Length)]
    finding := findings[Random(1, findings.Length)]
    recommendation := recommendations[Random(1, recommendations.Length)]
    note := notes[Random(1, notes.Length)]
    signoff := GetRandomPhrase("signoff")

    message := Format("{1},`n`n{2}`n`n{3}`n`n{4}`n`n{5}`n`n{6}`n`n{7}",
        greeting, review, finding, recommendation, note, signoff, Config.GetUserName())

    SendText(message)
}

; =============================================================================
; INTELLIGENT SOC RESPONSES
; =============================================================================

:*::sa::{
    Send("{Backspace 3}")  ; Remove the colon and trigger text (":sa")
    SendSOCResponse("authorized")
}

:*::st::{
    Send("{Backspace 3}")  ; Remove the colon and trigger text (":st")
    SendSOCResponse("true_positive")
}

:*::sf::{
    Send("{Backspace 3}")  ; Remove the colon and trigger text (":sf")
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

    ; Construct message: greeting, review + investigation, action
    message := Format("{1} SOC Team,`n`n{2} {3}`n`n{4}", greeting, review, investigation, action)

    ; Add user notes after generated text with blank line
    if (additionalNotes.Result == "OK" && Trim(additionalNotes.Value) != "") {
        message .= "`n`n" . additionalNotes.Value
    }

    ; Add signoff
    message .= Format("`n`n{1}`n`n{2}", signoff, Config.GetUserName())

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
