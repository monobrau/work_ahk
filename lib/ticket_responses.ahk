; =============================================================================
; Ticket Response & Automation Module
; =============================================================================
; Automated ticket responses, generators, and workflows
; =============================================================================

; =============================================================================
; QUICK TICKET NOTES
; =============================================================================

:*::rdcanc::{
    SendText('"Cancelled per standing directive on this ticket type.`n`n-' . Config.GetFirstName() . '"')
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

:*::whrip::{
    intros := [
        "Attention Gemini Team Member,",
        "Hello Gemini Team,",
        "Hi Gemini Team Member,"
    ]

    requests := [
        "Please log into the firewall and review the SSL-VPN logs. Find the source IP address for this activity, then verify the appropriate RR-Blocking group is included in the negated allow list for SSL-VPN. After that, request the IP address be blocked by R-TIF.",
        "Could you please check the firewall SSL-VPN logs, locate the source IP for this activity, confirm the RR-Blocking group is properly configured in the negated allow list, and then submit a request to R-TIF for IP blocking?",
        "Please access the firewall to review SSL-VPN logs, identify the source IP address for this activity, verify the RR-Blocking group configuration in the negated allow list, and coordinate with R-TIF for IP blocking."
    ]

    signoffs := [
        "Thank you,`n" . Config.GetFirstName(),
        "Thanks,`n" . Config.GetFirstName(),
        "Appreciate your help,`n" . Config.GetFirstName()
    ]

    intro := intros[Random(1, intros.Length)]
    request := requests[Random(1, requests.Length)]
    signoff := signoffs[Random(1, signoffs.Length)]

    message := intro . "`n`n" . request . "`n`nhttps://teams.microsoft.com/l/entity/26bc2873-6023-480c-a11b-76b66605ce8c/_djb2_msteams_prefix_2195833552?context=%7B%22channelId%22%3A%2219%3Aeead4c22c0574783b3f790e87f55f6c6%40thread.tacv2%22%7D&tenantId=6517c609-65ce-4f8f-90d4-f382b3c12727`n`n" . signoff

    SendText(message)
}

:*::hptpnote::{
    Send("{Backspace 9}")  ; Remove the colon and trigger text (":hptpnote")
    findings := [
        "This is a false positive detection of HP Touchpoint Analytics service.",
        "This alert is a false positive for HP Touchpoint Analytics.",
        "This is a false positive for the HP Touchpoint Analytics service.",
        "I've confirmed this is a false positive detection related to HP Touchpoint Analytics.",
        "The activity flagged here is HP Touchpoint Analytics and is a false positive."
    ]

    valueNotes := [
        "This is an optional HP telemetry/analytics component and is not required for day-to-day work or core device functionality.",
        "HP Touchpoint Analytics is optional vendor telemetry and does not provide meaningful value for most clients or end users.",
        "This software is not needed for normal productivity and can be safely removed without impacting business use of the machine.",
        "It is an HP analytics/telemetry service rather than a business application, so removing it should not affect end-user work."
    ]

    actions := [
        "I've run a script against the tenant in an attempt to reduce such false positives in the future.",
        "I've run a cleanup script against the tenant to help reduce these false positives going forward.",
        "I've executed a tenant cleanup script to reduce future false positives of this type.",
        "I've applied a cleanup script at the tenant level to help cut down on repeat false positives.",
        "I ran a script against the tenant to remove HP Touchpoint Analytics where present and reduce future noise."
    ]

    deployNotes := [
        "This was deployed via the ScreenConnect command console.",
        "I ran this through the ScreenConnect command console.",
        "For reference, this was executed from the ScreenConnect command console.",
        "Deployment method: ScreenConnect command console."
    ]

    socNotes := [
        "I've also reported this as a false positive to the SOC.",
        "I've reported this to the SOC as a false positive as well.",
        "This has also been reported to the SOC as a false positive.",
        "I flagged this with the SOC as a false positive."
    ]

    refs := [
        "Script reference: https://github.com/monobrau/hp-touchpointanalytics-cleanup`nRaw script: https://raw.githubusercontent.com/monobrau/hp-touchpointanalytics-cleanup/main/Remove-HPTouchpointAnalytics.ps1?v=1.2.0",
        "Cleanup script: https://github.com/monobrau/hp-touchpointanalytics-cleanup`nDirect script URL: https://raw.githubusercontent.com/monobrau/hp-touchpointanalytics-cleanup/main/Remove-HPTouchpointAnalytics.ps1?v=1.2.0"
    ]

    greeting := GetTimeGreeting()
    finding := findings[Random(1, findings.Length)]
    valueNote := valueNotes[Random(1, valueNotes.Length)]
    action := actions[Random(1, actions.Length)]
    deployNote := deployNotes[Random(1, deployNotes.Length)]
    socNote := socNotes[Random(1, socNotes.Length)]
    ref := refs[Random(1, refs.Length)]
    signoff := GetRandomPhrase("signoff")

    message := Format("{1},`n`n{2} {3} {4} {5} {6}`n`n{7}`n`n{8}`n`n{9}",
        greeting, finding, valueNote, action, deployNote, socNote, ref, signoff, Config.GetUserName())

    SendText(message)
}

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

:*::condacc::{
    intros := [
        "Can you please confirm this was legitimate and authorized activity?",
        "I need to verify if this sign-in attempt was authorized.",
        "Could you help me confirm whether this was a legitimate login attempt?"
    ]

    conclusions := [
        "If you want this user to be able to sign in from this location I could change your conditional access policy.",
        "I can adjust the conditional access policy if this location should be allowed.",
        "Let me know if you'd like me to modify the policy to allow this location."
    ]

    intro := intros[Random(1, intros.Length)]
    conclusion := conclusions[Random(1, conclusions.Length)]

    oldClip := A_Clipboard
    SendText(intro . "`n`nThis user tried to sign in from the country: `n")
    Sleep(100)
    Send("^v")
    SendText("`n`nYour conditional access policy blocked this user from signing in from this location.`n`n" . conclusion . "`n`nHowever if this is not legitimate I would recommend changing this users password immediately.`n`nThank you,`n" . Config.GetUserName())
    A_Clipboard := oldClip
}

:*::sctempnote::{
    Send("{Backspace 11}")  ; Remove the colon and trigger text (":sctempnote")
    purposes := [
        "I ran a ScreenConnect temp cleanup on this endpoint to remove leftover ScreenConnect temp folders and old installer files.",
        "I cleaned stale ScreenConnect temp folders and outdated installer copies from this machine.",
        "I executed a ScreenConnect temp cleanup to clear leftover session temp folders, old installers, and related package-cache clutter.",
        "I ran cleanup for leftover ScreenConnect temporary files and superseded installer copies on this endpoint."
    ]

    details := [
        "This does not remove the currently installed ScreenConnect client; it targets stale temp/cache copies and older installers only.",
        "The active ScreenConnect client instance is preserved; only stale temp folders and older installer files are targeted.",
        "The installed ScreenConnect client remains in place. This only removes leftover temp folders and older installer files that are no longer needed."
    ]

    deployNotes := [
        "This was deployed via the ScreenConnect command console.",
        "I ran this through the ScreenConnect command console.",
        "For reference, this was executed from the ScreenConnect command console.",
        "Deployment method: ScreenConnect command console."
    ]

    refs := [
        "Script reference: https://github.com/monobrau/screenconnect-temp-cleanup`nRaw script: https://raw.githubusercontent.com/monobrau/screenconnect-temp-cleanup/main/Remove-ScreenConnectTempCopies.ps1?v=1.6.0",
        "Cleanup script: https://github.com/monobrau/screenconnect-temp-cleanup`nDirect script URL: https://raw.githubusercontent.com/monobrau/screenconnect-temp-cleanup/main/Remove-ScreenConnectTempCopies.ps1?v=1.6.0"
    ]

    greeting := GetTimeGreeting()
    purpose := purposes[Random(1, purposes.Length)]
    detail := details[Random(1, details.Length)]
    deployNote := deployNotes[Random(1, deployNotes.Length)]
    ref := refs[Random(1, refs.Length)]
    signoff := GetRandomPhrase("signoff")

    message := Format("{1},`n`n{2} {3} {4}`n`n{5}`n`n{6}`n`n{7}",
        greeting, purpose, detail, deployNote, ref, signoff, Config.GetUserName())

    SendText(message)
}

:*::scgponote::{
    Send("{Backspace 10}")  ; Remove the colon and trigger text (":scgponote")
    purposes := [
        "I ran a ScreenConnect GPO MSI finder against this environment to identify Group Policy objects that deploy ScreenConnect/Control and related install scripts.",
        "I checked Active Directory GPOs for ScreenConnect/Control software installation packages and scripts that may install ScreenConnect or CW Automate.",
        "I ran a GPO discovery script to locate ScreenConnect/Control MSI deployments and any GPO scripts that appear to install ScreenConnect or Automate RMM.",
        "I searched GPOs for ScreenConnect/Control software installation entries and related logon/startup scripts that may deploy remote access or RMM components."
    ]

    details := [
        "This is a discovery/reporting script only; it does not modify GPOs or remove software.",
        "No changes were made by this script. It only reports matching GPOs, MSI paths, and related scripts.",
        "This was used for inventory/investigation only and does not remediate or uninstall anything by itself."
    ]

    deployNotes := [
        "This was deployed via the ScreenConnect command console.",
        "I ran this through the ScreenConnect command console.",
        "For reference, this was executed from the ScreenConnect command console.",
        "Deployment method: ScreenConnect command console."
    ]

    refs := [
        "Script reference: https://github.com/monobrau/screenconnect-gpo-msi-finder`nRaw script: https://raw.githubusercontent.com/monobrau/screenconnect-gpo-msi-finder/main/Find-ScreenConnectGPO.ps1",
        "GPO finder script: https://github.com/monobrau/screenconnect-gpo-msi-finder`nDirect script URL: https://raw.githubusercontent.com/monobrau/screenconnect-gpo-msi-finder/main/Find-ScreenConnectGPO.ps1"
    ]

    greeting := GetTimeGreeting()
    purpose := purposes[Random(1, purposes.Length)]
    detail := details[Random(1, details.Length)]
    deployNote := deployNotes[Random(1, deployNotes.Length)]
    ref := refs[Random(1, refs.Length)]
    signoff := GetRandomPhrase("signoff")

    message := Format("{1},`n`n{2} {3} {4}`n`n{5}`n`n{6}`n`n{7}",
        greeting, purpose, detail, deployNote, ref, signoff, Config.GetUserName())

    SendText(message)
}

:*::cwcert::{
    Send("{Backspace 7}")  ; Remove the colon and trigger text (":cwcert")
    findings := [
        "This is a false positive related to ConnectWise ScreenConnect and the revoked code-signing certificate situation.",
        "This alert is a false positive triggered by ConnectWise/ScreenConnect binaries associated with the revoked signing certificate.",
        "I've confirmed this is a false positive tied to ConnectWise ScreenConnect certificate revocation detections, not active compromise.",
        "The detection here matches known false positives from ConnectWise ScreenConnect after the code-signing certificate revocation."
    ]

    details := [
        "ConnectWise rotated/revoked shared code-signing certificates used by ScreenConnect; security tools often flag older or residual signed binaries even when the activity is legitimate managed remote access.",
        "EDR/AV commonly flags leftover or older ScreenConnect installers and related binaries after the ConnectWise certificate revocation, which produces false positives in managed environments.",
        "This is expected noise from ConnectWise certificate changes affecting ScreenConnect signatures, not evidence of malicious remote-access malware on this host."
    ]

    actions := [
        "I've reviewed the host, confirmed this is managed ScreenConnect activity/residuals, and cleaned leftover ScreenConnect installer/temp artifacts where appropriate.",
        "I verified this against our ScreenConnect deployment and removed leftover installer/temp copies that commonly trigger these false positives.",
        "I cleaned residual ScreenConnect installer/temp files on the endpoint to reduce repeat false positives from revoked-certificate detections."
    ]

    deployNotes := [
        "Cleanup was deployed via the ScreenConnect command console.",
        "I ran cleanup through the ScreenConnect command console.",
        "For reference, remediation was executed from the ScreenConnect command console.",
        "Deployment method: ScreenConnect command console."
    ]

    socNotes := [
        "I've reported this to the SOC as a false positive.",
        "This has been reported to the SOC as a false positive.",
        "I flagged this with the SOC as a false positive.",
        "I've also marked this as a false positive with the SOC."
    ]

    refs := [
        "Related cleanup script: https://github.com/monobrau/screenconnect-temp-cleanup`nRaw script: https://raw.githubusercontent.com/monobrau/screenconnect-temp-cleanup/main/Remove-ScreenConnectTempCopies.ps1?v=1.6.0",
        "ScreenConnect cleanup reference: https://github.com/monobrau/screenconnect-temp-cleanup"
    ]

    greeting := GetTimeGreeting()
    finding := findings[Random(1, findings.Length)]
    detail := details[Random(1, details.Length)]
    action := actions[Random(1, actions.Length)]
    deployNote := deployNotes[Random(1, deployNotes.Length)]
    socNote := socNotes[Random(1, socNotes.Length)]
    ref := refs[Random(1, refs.Length)]
    signoff := GetRandomPhrase("signoff")

    message := Format("{1},`n`n{2} {3} {4} {5} {6}`n`n{7}`n`n{8}`n`n{9}",
        greeting, finding, detail, action, deployNote, socNote, ref, signoff, Config.GetUserName())

    SendText(message)
}

:*::dellrem::{
    Send("{Backspace 8}")  ; Remove the colon and trigger text (":dellrem")
    findings := [
        "This is a false positive related to Dell SupportAssist Remediation / SARemediation backup activity.",
        "This alert is a false positive for Dell SupportAssist Remediation backup behavior on this endpoint.",
        "I've confirmed this is a false positive tied to Dell SARemediation system-repair/backup components, not malicious activity.",
        "The detection here matches Dell SupportAssist Remediation backup activity, which we treat as a false positive in these cases."
    ]

    details := [
        "Dell SupportAssist Remediation can create large local system-repair/backup data under ProgramData and generate noisy process/file activity that security tools flag.",
        "SARemediation backup/system-repair components are Dell OEM software. They often provide little operational value for managed clients and can trigger unnecessary security alerts.",
        "This is Dell SupportAssist Remediation backup activity rather than attacker tooling. The local remediation/backup data is not required for normal business use of the machine."
    ]

    actions := [
        "I've cleaned up Dell SupportAssist Remediation / SARemediation backup components on this endpoint to reduce disk use and repeat false positives.",
        "I removed Dell SARemediation backup/remediation residuals from the host and will treat matching alerts as false positives going forward.",
        "I remediated the Dell SupportAssist Remediation backup data/components on this machine to clear the alert and prevent recurrence where possible."
    ]

    deployNotes := [
        "This was deployed via the ScreenConnect command console.",
        "I ran this through the ScreenConnect command console.",
        "For reference, this was executed from the ScreenConnect command console.",
        "Deployment method: ScreenConnect command console."
    ]

    socNotes := [
        "I've reported this to the SOC as a false positive.",
        "This has been reported to the SOC as a false positive.",
        "I flagged this with the SOC as a false positive.",
        "I've also marked this as a false positive with the SOC."
    ]

    greeting := GetTimeGreeting()
    finding := findings[Random(1, findings.Length)]
    detail := details[Random(1, details.Length)]
    action := actions[Random(1, actions.Length)]
    deployNote := deployNotes[Random(1, deployNotes.Length)]
    socNote := socNotes[Random(1, socNotes.Length)]
    signoff := GetRandomPhrase("signoff")

    message := Format("{1},`n`n{2} {3} {4} {5} {6}`n`n{7}`n`n{8}",
        greeting, finding, detail, action, deployNote, socNote, signoff, Config.GetUserName())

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

:*::outlookmsg::{
    Send("{Backspace 11}")  ; Remove the colon and trigger text (":outlookmsg") — avoids :*::soc suffix clash
    try {
        outlook := ComObject("Outlook.Application")
        mail := outlook.CreateItem(0)
        mail.Subject := "SOC Alert - Investigation Required"
        mail.To := Config.GetEmail("soc")
        mail.Body := "SOC Team,`n`n" . GetTimeGreeting() . "`n`n" . GetRandomPhrase("review") . " " . GetRandomPhrase("investigation") . "`n`nPlease review and respond accordingly.`n`n" . Config.GetUserName()
        mail.Display()
        ToolTip("SOC email created in Outlook!")
        SetTimer(() => ToolTip(), -3000)
    } catch Error as err {
        MsgBox("Error: " . err.Message)
    }
}

; =============================================================================
; DISK SCAN AUTOMATION
; =============================================================================

:*::dscan::{
    Send("{Backspace 6}")  ; Remove the colon and trigger text (":dscan") — avoids :*::sa prefix clash with "scan"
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
