#Requires AutoHotkey v2.0

; =============================================================================
; EMAIL ADDRESSES & SHORTCUTS
; =============================================================================
:*::soc::soc@barracuda.com
:*::ckr::cknospe@river-run.com
:*::ckg::cknospe@gmail.com
:*::ckk::chris@knospe.org
:*::sup::support@river-run.com
:*::lic::licensing@river-run.com
:*::cscc::coworker1@example.com;coworker2@example.com;coworker3@example.com;coworker4@example.com,cknospe@river-run.com;

; =============================================================================
; COMMANDS & SHORTCUTS
; =============================================================================
:*::sfc::sfc /scannow
:*::dism::DISM /Online /Cleanup-Image /RestoreHealth
:*::chkscan::chkdsk c:`nDISM /Online /Cleanup-Image /RestoreHealth`nsfc /scannow
:*::psone::powershell.exe -noprofile -executionpolicy bypass

; =============================================================================
; NAMES & REFERENCES
; =============================================================================
:*::s1::SentinelOne
:*::xdr::Barracuda XDR

; Gribble - paste Khan image from URL
:*::gribble::
{
    url := "https://www.famousashtray.com/stuff/khan.jpg"
    tempPath := A_Temp "\gribble_khan.jpg"
    try {
        if !FileExist(tempPath) || (FileGetTime(tempPath, "M") < DateAdd(A_Now, -7, "days")) {
            Download(url, tempPath)
        }
        psScript := "Add-Type -AssemblyName System.Windows.Forms; $img = [System.Drawing.Image]::FromFile('" . tempPath . "'); [System.Windows.Forms.Clipboard]::SetImage($img); $img.Dispose()"
        RunWait('powershell.exe -NoProfile -Command "' . psScript . '"', , "Hide")
        Send("^v")
    } catch Error as err {
        TrayTip("Gribble Error", err.Message, "Icon!")
    }
}

; Cloud - paste Cloud Team image from URL
:*::cloud::
{
    url := "https://www.famousashtray.com/stuff/cloud.png"
    tempPath := A_Temp "\cloud.png"
    try {
        if !FileExist(tempPath) || (FileGetTime(tempPath, "M") < DateAdd(A_Now, -7, "days")) {
            Download(url, tempPath)
        }
        psScript := "Add-Type -AssemblyName System.Windows.Forms; $img = [System.Drawing.Image]::FromFile('" . tempPath . "'); [System.Windows.Forms.Clipboard]::SetImage($img); $img.Dispose()"
        RunWait('powershell.exe -NoProfile -Command "' . psScript . '"', , "Hide")
        Send("^v")
    } catch Error as err {
        TrayTip("Cloud Error", err.Message, "Icon!")
    }
}

; Mirror GIF hotstring - Uses Teams native GIF search for better animation support
:*::mirror::
{
    try {
        ; Use Teams native GIF search (Ctrl+Shift+G) - this preserves animation better than clipboard
        ToolTip("Opening Teams GIF search...")
        Send("^+g")  ; Open Teams GIF search
        Sleep(500)

        ; Type "mirror" to search for the GIF
        Send("mirror")
        Sleep(300)

        ; Press Enter to select the first result
        Send("{Enter}")

        ToolTip("Mirror GIF selected from Teams search!")
        SetTimer(() => ToolTip(), -3000)

    } catch Error as err {
        MsgBox("Error: " . err.Message)
        ; Fallback to typing "mirror" manually
        Send("mirror")
        ToolTip("Fallback: typed 'mirror'")
        SetTimer(() => ToolTip(), -2000)
    }
}

; =============================================================================
; COMMON RESPONSES
; =============================================================================
:*::ty::Thank you,`nChris Knospe
:*::rdcanc::"Cancelled per standing directive on this ticket type.{Enter}{Enter}-Chris"
:*::vsgood::External vulnerability scan is compliant. No action is required.
:*::vshand::Vulnerability Scan Remediation CSL Handoff
:*::vsopp::Vulnerability Scan Remediation
:*::bold::Bold=Covered by RMIT+

; Enhanced predefined message blocks with variations
:*::whrip::
{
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
        "Thank you,`nChris",
        "Thanks,`nChris",
        "Appreciate your help,`nChris"
    ]

    intro := intros[Random(1, intros.Length)]
    request := requests[Random(1, requests.Length)]
    signoff := signoffs[Random(1, signoffs.Length)]

    message := intro . "`n`n" . request . "`n`nhttps://teams.microsoft.com/l/entity/26bc2873-6023-480c-a11b-76b66605ce8c/_djb2_msteams_prefix_2195833552?context=%7B%22channelId%22%3A%2219%3Aeead4c22c0574783b3f790e87f55f6c6%40thread.tacv2%22%7D&tenantId=6517c609-65ce-4f8f-90d4-f382b3c12727`n`n" . signoff

    SendText(message)
}

:*::mobilegeo::
{
    explanations := [
        "Mobile ISPs often assign IP addresses from centralized network gateways that serve large regions, rather than from the specific cell tower your device is connected to. Therefore, geo-IP databases frequently pinpoint your location based on this distant gateway equipment, resulting in inaccuracies compared to your actual physical position.",
        "Mobile carriers typically route traffic through centralized gateway servers that cover wide geographic areas, not your immediate cell tower location. This means geo-IP services often show the location of these gateway hubs rather than where you actually are, leading to significant location discrepancies.",
        "When you're on mobile data, your IP address comes from your carrier's regional gateway infrastructure rather than your precise location. Geo-IP databases track these gateway locations, which can be hundreds of miles from where you're actually located, causing apparent location mismatches."
    ]

    explanation := explanations[Random(1, explanations.Length)]
    SendText(explanation)
}

:*::sw::
{
    intros := [
        "I have correlated this IP to the user's authorized workstation, please add this to the allow list for the user two weeks:",
        "I've verified this IP belongs to the user's legitimate workstation, please whitelist this for the user for two weeks:",
        "This IP has been confirmed as the user's authorized device, please add to the allow list for two weeks:"
    ]

    intro := intros[Random(1, intros.Length)]
    SendText(intro)
}

:*::sg::
{
    responses := [
        "This is inaccurate geo-IP data and thus a false positive detection. Please add this to the allow list for this user for two weeks:",
        "This appears to be a geo-IP accuracy issue resulting in a false positive. Please whitelist this for the user for two weeks:",
        "This looks like incorrect geo-location data causing a false alert. Please add this to the allow list for this user for two weeks:"
    ]

    response := responses[Random(1, responses.Length)]
    SendText(response)
}

:*::hr::I've reported him to my good friend Carol in HR. I expect he'll be fired soon.

; =============================================================================
; COMPLEX AUTOMATED RESPONSES
; =============================================================================
:*::365secret::
{
    tasks := [
        "Logged into Barracuda XDR portal`nReviewed Microsoft Office 365 integration`nIntegration reported that the Entra application secret had expired`nLogged into Microsoft Entra`nReviewed the secret and confirmed it had expired`nGenerated new secret with description SKOUT`nImplemented new secret in Barracuda XDR portal`nWaited until change propagated`nTested new secret`nTest was successful`nSaved secret in the portal`nAll tasks complete",
        "Accessed Barracuda XDR portal`nChecked Microsoft Office 365 integration status`nFound that the Entra application secret had expired`nSigned into Microsoft Entra admin center`nConfirmed the expiration of the existing secret`nCreated new secret with SKOUT description`nUpdated the secret in Barracuda XDR portal`nAllowed time for changes to propagate`nVerified new secret functionality`nConfirmed successful operation`nSaved configuration changes`nProcess completed successfully"
    ]

    task := tasks[Random(1, tasks.Length)]
    SendText(task)
}

:*::vsdone::
{
    summaries := [
        "-Compiled information for an opportunity`n-Generated Opportunity`n-Compiled remediation items for opportunity`n-All scan tasks complete`n-Next Step: Remediation (new ticket)`n-Closing this ticket",
        "-Gathered data for opportunity creation`n-Created new opportunity record`n-Assembled remediation task list`n-Vulnerability scanning completed`n-Next Step: Remediation work (separate ticket)`n-Ticket closure proceeding",
        "-Collected opportunity information`n-Opportunity has been generated`n-Remediation items documented`n-Scanning phase completed`n-Next Step: Remediation implementation (new ticket)`n-This ticket is now being closed"
    ]

    summary := summaries[Random(1, summaries.Length)]
    SendText(summary)
}

:*::soffline::
{
    conclusions := [
        "it appears that this workstation has been offline for over 21 days, which triggered this ticket.",
        "I can see this workstation has been offline for more than 21 days, causing this alert.",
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

    message := Format("{1},`n`n{2} After checking in ScreenConnect and RMM, {3}`n`n{4} {5}`n`n{6}`n`nChris Knospe",
        greeting, review, conclusion, action, followup, signoff)

    SendText(message)
}

:*::sec::
{
    responses := [
        "I've reviewed the Barracuda XDR ticket and subsequent IP address provided and this traffic is from a well-known internet security firm. This traffic is non-malicious and I will have it whitelisted to stop future alerting.",
        "After reviewing the Barracuda XDR alert and investigating the IP address, I can confirm this traffic originates from a reputable security company. This is benign activity and I'll add it to the whitelist to prevent future alerts.",
        "I've analyzed the Barracuda XDR ticket and traced the IP address to a legitimate internet security organization. This traffic poses no threat and I'll whitelist it to avoid additional alerts."
    ]

    response := responses[Random(1, responses.Length)] . "`n`n"
    SendText(response)
}

:*::pwlist::
{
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

    message := Format("{1},`n`n{2}`n`n{3}`n`n{4}`n`n{5}`n`n{6}`n`nChris Knospe",
        greeting, review, finding, recommendation, note, signoff)

    SendText(message)
}

; =============================================================================
; ENHANCED CONDITIONAL ACCESS RESPONSE
; =============================================================================
:*::condacc::
{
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
    SendText("`n`nYour conditional access policy blocked this user from signing in from this location.`n`n" . conclusion . "`n`nHowever if this is not legitimate I would recommend changing this users password immediately.`n`nThank you,`nChris Knospe")
    A_Clipboard := oldClip
}

; =============================================================================
; INTELLIGENT RESPONSES (SOC TICKETS)
; =============================================================================
:*::sa:: {
    Send("{Backspace 3}")  ; Remove the colon and trigger text (":sa")
    SendSOCResponse("authorized")
}
:*::st:: {
    Send("{Backspace 3}")  ; Remove the colon and trigger text (":st")
    SendSOCResponse("true_positive")
}
:*::sf:: {
    Send("{Backspace 3}")  ; Remove the colon and trigger text (":sf")
    SendSOCResponse("false_positive")
}

; Enhanced SOC email with Outlook integration
:*::outlooksoc::
{
    try {
        outlook := ComObject("Outlook.Application")
        mail := outlook.CreateItem(0)
        mail.Subject := "SOC Alert - Investigation Required"
        mail.To := "soc@barracuda.com"
        mail.Body := "SOC Team,`n`n" . GetTimeGreeting() . "`n`n" . GetRandomPhrase("review") . " " . GetRandomPhrase("investigation") . "`n`nPlease review and respond accordingly.`n`nChris Knospe"
        mail.Display()

        ToolTip("SOC email created in Outlook!")
        SetTimer(() => ToolTip(), -3000)

    } catch Error as err {
        MsgBox("Error: " . err.Message)
    }
}

; Ticket Generator - Interactive popup for ticket type and result selection
:*::tick::
{
    ; Create the ticket selection GUI using the same pattern as :sched:
    tickGui := Gui(, "Ticket Generator")
    tickGui.SetFont("s10")

    ; Ticket Type Selection
    tickGui.Add("Text", "x10 y10 w200", "Select Ticket Type:")
    ticketType := tickGui.Add("Radio", "x10 y35 w180 vTicketType", "SOC Alert")
    tickGui.Add("Radio", "x10 y55 w180", "Vulnerability Scan")
    tickGui.Add("Radio", "x10 y75 w180", "RMM Alert")
    tickGui.Add("Radio", "x10 y95 w180", "Disk Health Check")
    tickGui.Add("Radio", "x10 y115 w180", "Security Incident")

    ; Result Selection
    tickGui.Add("Text", "x10 y150 w200", "Select Result:")
    resultType := tickGui.Add("Radio", "x10 y175 w180 vResultType", "False Positive")
    tickGui.Add("Radio", "x10 y195 w180", "True Positive")
    tickGui.Add("Radio", "x10 y215 w180", "Authorized Activity")
    tickGui.Add("Radio", "x10 y235 w180", "Resolved")

    ; Additional Notes
    tickGui.Add("Text", "x10 y270 w200", "Additional Notes (optional):")
    notes := tickGui.Add("Edit", "x10 y295 w300 h80 vNotes", "")

    ; Buttons
    submitBtn := tickGui.Add("Button", "x10 y385 w100 h30", "Generate Ticket")
    cancelBtn := tickGui.Add("Button", "x120 y385 w100 h30", "Cancel")

    ; Set default selections
    ticketType.Value := 1
    resultType.Value := 1

    ; Event handlers using the same pattern as :sched:
    submitBtn.OnEvent("Click", (*) => SubmitTicket(tickGui, ticketType, resultType, notes))
    cancelBtn.OnEvent("Click", (*) => tickGui.Destroy())

    ; Show the GUI
    tickGui.Show()
}

SubmitTicket(gui, ticketType, resultType, notes) {
    try {
        ; Use AI to generate ticket text
        ticketText := GenerateAITicketText(ticketType.Value, resultType.Value, notes.Text)
        if (ticketText && ticketText != "Error: Failed to generate AI ticket text.") {
            A_Clipboard := ticketText
            gui.Destroy()
            Send("^v")
        } else {
            MsgBox("Error generating AI ticket text. Please try again.")
        }
    } catch {
        MsgBox("Error generating AI ticket text")
    }
}

GenerateAITicketText(ticketType, resultType, notes := "") {
    ; Get ticket type name
    ticketTypeNames := ["", "SOC Alert", "Vulnerability Scan", "RMM Alert", "Disk Health Check", "Security Incident"]
    ticketTypeName := ticketTypeNames[ticketType]

    ; Get result type name
    resultTypeNames := ["", "False Positive", "True Positive", "Authorized Activity", "Resolved"]
    resultTypeName := resultTypeNames[resultType]

    ; Build the AI prompt for Cursor
    prompt := "Generate a professional IT support ticket response for the following scenario:`n`n"
    prompt .= "Ticket Type: " . ticketTypeName . "`n"
    prompt .= "Result: " . resultTypeName . "`n"
    if (notes && notes != "") {
        prompt .= "Additional Notes: " . notes . "`n"
    }
    prompt .= "`nRequirements:`n"
    prompt .= "- Use a professional, technical tone appropriate for IT support`n"
    prompt .= "- Include an appropriate greeting based on time of day`n"
    prompt .= "- Explain the investigation and findings in detail`n"
    prompt .= "- End with professional signoff including 'Chris Knospe'`n"
    prompt .= "- Keep it concise but informative (2-4 sentences)`n"
    prompt .= "- Format for easy reading with proper line breaks`n"
    prompt .= "- Make it sound natural and conversational, not robotic`n"
    prompt .= "- Vary the language and structure each time`n"

    ; Try to call Cursor AI API
    try {
        ; Use Cursor's API endpoint (you may need to adjust this URL)
        cursorResponse := CallCursorAI(prompt)
        if (cursorResponse && cursorResponse != "") {
            return cursorResponse
        }
    } catch {
        ; Fallback to template if Cursor API fails
    }

    ; Fallback template-based response
    greeting := GetTimeGreeting()
    context := GenerateFallbackResponse(ticketType, resultType)

    ticketText := greeting . " " . ticketTypeName . " Team,`n`n" . context

    if (notes && notes != "") {
        ticketText .= "`n`nAdditional Notes: " . notes
    }

    ticketText .= "`n`nChris Knospe"
    return ticketText
}

CallCursorAI(prompt) {
    try {
        ; Create HTTP request to Cursor AI API
        whr := ComObject("WinHttp.WinHttpRequest.5.1")
        whr.Open("POST", "https://api.cursor.sh/v1/chat/completions", true)
        whr.SetRequestHeader("Content-Type", "application/json")
        whr.SetRequestHeader("Authorization", "Bearer YOUR_CURSOR_API_KEY")  ; You'll need to add your API key

        ; Build the request payload
        payload := '{"model": "gpt-4", "messages": [{"role": "user", "content": "' . prompt . '"}], "max_tokens": 300, "temperature": 0.8}'
        whr.Send(payload)
        whr.WaitForResponse()

        if (whr.Status = 200) {
            ; Parse the response (simplified - you may want to add proper JSON parsing)
            response := whr.ResponseText
            ; Extract the generated text from the response
            ; This is a simplified approach - you may need to parse the JSON properly
            return response
        }
    } catch Error as err {
        ; Return empty string to trigger fallback
        return ""
    }

    return ""
}

GenerateFallbackResponse(ticketType, resultType) {
    ; Simple fallback responses if Cursor AI is unavailable
    switch ticketType {
        case 1: ; SOC Alert
            return "I've reviewed the Barracuda XDR ticket and associated activity. " . GetResultContext(resultType)
        case 2: ; Vulnerability Scan
            return "I've analyzed the vulnerability scan results for this system. " . GetResultContext(resultType)
        case 3: ; RMM Alert
            return "I've investigated the RMM monitoring alert for this machine. " . GetResultContext(resultType)
        case 4: ; Disk Health Check
            return "I've completed a disk health check for this system. " . GetResultContext(resultType)
        case 5: ; Security Incident
            return "I've investigated the security incident. " . GetResultContext(resultType)
    }
}

GetResultContext(resultType) {
    switch resultType {
        case 1: ; False Positive
            return "After investigation, this appears to be a false positive that doesn't require action."
        case 2: ; True Positive
            return "This alert identified legitimate activity that has been investigated and contained."
        case 3: ; Authorized Activity
            return "This represents normal, authorized system activity that doesn't require intervention."
        case 4: ; Resolved
            return "This issue has been successfully resolved with all necessary remediation completed."
    }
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

    message .= Format("`n`n{1}`n`n{2}`n`nChris Knospe", action, signoff)

    A_Clipboard := message
    Send("^v")
}

; =============================================================================
; ENHANCED DISK SCAN AUTOMATION
; =============================================================================
:*::scan::
{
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

    output := Format("{1},`n`n{2}`n`n{3}`n`nchkdsk c:`nscreenshot`n{4}`n`nsfc /scannow`nscreenshot`n{5}`n`nDISM /Online /Cleanup-Image /RestoreHealth`nscreenshot`n{6}`n`n{7}`n{8}`n{9}`nChris Knospe",
        greeting, reviewPhrase, diskIntro, statuses[1], statuses[2], statuses[3], taskCompletion, weekendWish, signoff)

    A_Clipboard := output
    Send("^v")
}

ShowScanDialog() {
    gui := Gui(, "Disk Scan Results")
    gui.Add("Text", "x10 y10", "Results of disk scans:")
    chkdsk := gui.Add("Checkbox", "x10 y40", "Did chkdsk pass?")
    sfc := gui.Add("Checkbox", "x10 y70", "Did sfc /scannow pass?")
    dism := gui.Add("Checkbox", "x10 y100", "Did DISM complete successfully?")
    submitBtn := gui.Add("Button", "x10 y130 w100", "Submit")

    submitBtn.OnEvent("Click", (*) => gui.Destroy())
    gui.Show()
    WinWaitClose(gui)

    return [chkdsk.Value, sfc.Value, dism.Value]
}

GenerateTicketText(ticketType, resultType, notes := "") {
    ; Get base components
    greeting := GetTimeGreeting()
    review := GetRandomPhrase("review")
    investigation := GetRandomPhrase("investigation")
    signoff := GetRandomPhrase("signoff")

    ; Validate that all components were retrieved successfully
    if (!greeting || !review || !investigation || !signoff) {
        return "Error: Failed to generate required components for ticket text."
    }

    ; Initialize ticketText variable
    ticketText := ""

    ; Build the ticket text based on type and result
    switch ticketType {
        case 1: ; SOC Alert
            try {
                ticketText := Format("{1} SOC Team,`n`n{2} {3}", greeting, review, investigation)
            } catch Error as err {
                return "Error formatting SOC Alert text: " . err.Message
            }

            switch resultType {
                case 1: ; False Positive
                    ticketText .= " " . GetRandomPhrase("false_positive")
                case 2: ; True Positive
                    ticketText .= " " . GetRandomPhrase("true_positive")
                case 3: ; Authorized Activity
                    ticketText .= " " . GetRandomPhrase("authorized")
                case 4: ; Resolved
                    ticketText .= " this security alert has been successfully resolved. All necessary remediation steps have been completed."
            }

        case 2: ; Vulnerability Scan
            ticketText := Format("{1},`n`n{2} vulnerability scan results for this system.", greeting, review)

            switch resultType {
                case 1: ; False Positive
                    ticketText .= " The scan identified several items that appear to be false positives after investigation."
                case 2: ; True Positive
                    ticketText .= " The scan revealed legitimate security vulnerabilities that require attention."
                case 3: ; Authorized Activity
                    ticketText .= " The scan results indicate normal, authorized system activity."
                case 4: ; Resolved
                    ticketText .= " All identified vulnerabilities have been addressed and resolved."
            }

        case 3: ; RMM Alert
            ticketText := Format("{1},`n`n{2} monitoring alert for this machine.", greeting, review)

            switch resultType {
                case 1: ; False Positive
                    ticketText .= " This appears to be a false positive alert that doesn't require action."
                case 2: ; True Positive
                    ticketText .= " This alert identified a legitimate issue that has been resolved."
                case 3: ; Authorized Activity
                    ticketText .= " This represents normal, authorized system activity."
                case 4: ; Resolved
                    ticketText .= " The issue has been resolved and the system is functioning normally."
            }

        case 4: ; Disk Health Check
            ticketText := Format("{1},`n`n{2} disk health check for this system.", greeting, review)

            switch resultType {
                case 1: ; False Positive
                    ticketText .= " The disk health indicators suggest normal wear and tear, not actual failure."
                case 2: ; True Positive
                    ticketText .= " The disk health check revealed legitimate issues that have been addressed."
                case 3: ; Authorized Activity
                    ticketText .= " The disk health is within normal parameters for authorized usage."
                case 4: ; Resolved
                    ticketText .= " All disk health issues have been resolved and the system is stable."
            }

        case 5: ; Security Incident
            ticketText := Format("{1} Security Team,`n`n{2} security incident investigation.", greeting, review)

            switch resultType {
                case 1: ; False Positive
                    ticketText .= " This incident appears to be a false positive after thorough investigation."
                case 2: ; True Positive
                    ticketText .= " This was a legitimate security incident that has been contained and resolved."
                case 3: ; Authorized Activity
                    ticketText .= " This activity has been confirmed as legitimate and authorized."
                case 4: ; Resolved
                    ticketText .= " The security incident has been fully resolved with all threats neutralized."
            }
    }

    ; Add additional notes if provided
    if (notes != "") {
        ticketText .= "`n`n" . notes
    }

    ; Add signoff
    ticketText .= Format("`n`n{1}`n`nChris Knospe", signoff)

    return ticketText
}

; =============================================================================
; SCHEDULING FORM
; =============================================================================
:*::sched::
{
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

    submitBtn := schedGui.Add("Button", "w100 x150 y+10", "Submit")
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
}

; =============================================================================
; ENHANCED DYNAMIC GREETINGS & RESPONSES
; =============================================================================
:*::hi::
{
    SendText(GetTimeGreeting() . ",`n`n")
}

:*::bye::
{
    closing := GetRandomPhrase("signoff")

    if (A_WDay == 6) {
        weekend_wish := GetRandomPhrase("weekend")
        A_Clipboard := weekend_wish "`n`n" closing "`n`nChris Knospe"
    } else {
        A_Clipboard := closing "`n`nChris Knospe"
    }

    Send("^v")
}

; =============================================================================
; DATE & TIME FUNCTIONS
; =============================================================================
:*::date:: { SendText(FormatTime(, "M/d/yyyy h:mm tt")) }
:*:@date:: { SendText(FormatTime(, "yyyy-MM-dd")) }

; =============================================================================
; ENHANCED UTILITY FUNCTIONS
; =============================================================================
SendText(str) {
    SendInput("{Text}" . str)
}

GetTimeGreeting() {
    hour := Integer(FormatTime(, "HH"))

    morningGreetings := ["Good morning", "Morning", "Hope you're having a great morning"]
    afternoonGreetings := ["Good afternoon", "Afternoon", "Hope your afternoon is going well"]
    eveningGreetings := ["Good evening", "Evening", "Hope you're having a nice evening"]

    if (hour >= 5 && hour < 12) {
        return morningGreetings[Random(1, morningGreetings.Length)]
    } else if (hour >= 12 && hour < 18) {
        return afternoonGreetings[Random(1, afternoonGreetings.Length)]
    } else {
        return eveningGreetings[Random(1, eveningGreetings.Length)]
    }
}

GetRandomPhrase(type) {
    phrases := Map(
        "review", [
            "I've reviewed the Barracuda XDR ticket and associated activity.",
            "I've carefully reviewed the Barracuda XDR ticket.",
            "I've analyzed the Barracuda XDR ticket and corresponding actions.",
            "I have examined the Barracuda XDR ticket and related events.",
            "After reviewing the Barracuda XDR alert, I can see what happened.",
            "I've taken a look at this Barracuda XDR ticket and the related activity.",
            "Following my investigation of the Barracuda XDR ticket,",
            "I've gone through the details of this Barracuda XDR alert."
        ],
        "review_rmm", [
            "I've reviewed the RMM alert for this machine, which indicated a possible disk error.",
            "Upon examining the RMM alert, I noticed a potential disk issue on this device.",
            "The RMM system flagged this machine for a possible disk problem, which I've investigated.",
            "I checked the RMM alert that came in for this workstation regarding disk health.",
            "Looking at the RMM monitoring data, there appears to be a disk-related concern.",
            "The RMM platform detected what looks like a disk issue on this machine.",
            "I've been reviewing the RMM alert that triggered for potential disk problems."
        ],
        "investigation", [
            "After digging into this further, I found that",
            "Upon closer examination,",
            "Following my investigation,",
            "After looking into the details,",
            "Based on my analysis,",
            "Having investigated this thoroughly,",
            "After reviewing the available evidence,"
        ],
        "conclusion", [
            "Everything appears to be functioning normally.",
            "The system looks healthy at this point.",
            "No further action is needed at this time.",
            "All systems are operating as expected.",
            "This doesn't appear to require any additional intervention.",
            "The issue seems to have resolved itself.",
            "No ongoing concerns were identified."
        ],
        "signoff", [
            "Best regards,",
            "Thank you,",
            "Sincerely,",
            "Regards,",
            "All the best,",
            "Respectfully,",
            "Kind regards,",
            "Warm regards,"
        ],
        "weekend", [
            "Hope you have a great weekend!",
            "Enjoy your weekend!",
            "Have a fantastic weekend!",
            "Wishing you a wonderful weekend!",
            "Have a relaxing weekend!",
            "Hope your weekend is amazing!",
            "Enjoy some well-deserved downtime this weekend!"
        ],
        "authorized", [
            "I can confirm this is authorized activity.",
            "This appears to be legitimate, authorized activity.",
            "After investigation, this is authorized activity.",
            "I can verify this is authorized activity.",
            "This is confirmed as authorized activity.",
            "Based on my review, this is authorized activity.",
            "I can confirm this activity is legitimate and authorized.",
            "This represents normal, authorized activity.",
            "After thorough review, this is authorized activity.",
            "I can verify this as legitimate, authorized activity."
        ],
        "true_positive", [
            "this represents a legitimate security concern that required remediation. Appropriate steps have been taken to address the issue. Please mark this as a true positive.",
            "this was indeed a valid security alert. I have implemented the necessary remediation measures. Kindly categorize this as a true positive.",
            "this constitutes a genuine security threat that has been properly addressed. Please flag this as a true positive.",
            "this was a legitimate security incident. All necessary corrective actions have been completed. This should be marked as a true positive.",
            "this represents an actual security risk that required intervention. The threat has been successfully mitigated. Please categorize this as a true positive."
        ],
        "false_positive", [
            "this appears to be benign activity that triggered an incorrect alert. After thorough investigation, I can confirm this is a false positive.",
            "this represents normal, legitimate activity that was incorrectly flagged. Based on my analysis, this is a false positive.",
            "this is standard user behavior that was misidentified as suspicious. I can confirm this is a false positive.",
            "this appears to be routine activity that generated an erroneous alert. After investigation, this is clearly a false positive.",
            "this represents legitimate user activity that was incorrectly detected as malicious. This is a false positive.",
            "this is normal business activity that was mistakenly flagged as suspicious. I can verify this is a false positive."
        ],
        "disk_intro", [
            "I ran the standard disk diagnostic tools to check system health.",
            "I performed comprehensive disk scans to verify system integrity.",
            "I executed the full suite of disk health checks.",
            "I ran through our standard disk diagnostic procedures.",
            "I completed the typical disk scanning process.",
            "I performed our routine disk health verification steps."
        ],
        "task_completion", [
            "All tasks have been completed successfully.",
            "Everything has been taken care of.",
            "All diagnostic procedures are now complete.",
            "I've finished all the necessary steps.",
            "All requested tasks are done.",
            "The work has been completed as requested."
        ]
    )

    if phrases.Has(type) {
        arr := phrases[type]
        if IsObject(arr) && arr.Length > 0 {
            return arr[Random(1, arr.Length)]
        }
    }
    ; Return a default message if the type doesn't exist or array is empty
    return "Message not found for type: " . type
}

; =============================================================================
; NETWORK & SYSTEM UTILITIES
; =============================================================================
:*::ip::
{
    try {
        whr := ComObject("WinHttp.WinHttpRequest.5.1")
        whr.Open("GET", "https://api.ipify.org", true)
        whr.Send()
        whr.WaitForResponse()
        SendText(whr.ResponseText)
    } catch Error as err {
        MsgBox("Failed to get IP: " . err.Message)
    }
}

; =============================================================================
; HOTKEYS
; =============================================================================
; Ctrl+Shift+S: Open SOC ticket (FIXED - works with or without input)
^+s::
{
    result := InputBox("Please enter the SOC ticket number (leave blank to go to main dashboard):", "Enter Barracuda XDR Ticket #")
    if (result.Result != "Cancel") {
        if (result.Value != "") {
            ; User entered a ticket number - go to specific ticket
            url := "https://dashboard.skoutsecure.com/react-view-ticket/" . UrlEncode(result.Value)
        } else {
            ; User left it blank - go to main dashboard
            url := "https://dashboard.skoutsecure.com"
        }
        Run(url)
    }
}

; Ctrl+Shift+C: Open Connectwise ticket
^+c::
{
    result := InputBox("Please enter the Connectwise ticket number:", "Enter Manage Ticket #")
    if (result.Result != "Cancel" && result.Value != "") {
        url := "https://api-na.myconnectwise.net/v4_6_release/services/system_io/router/openrecord.rails?locale=en_US&recordType=ServiceFv&companyName=riverrun&recid=" . UrlEncode(result.Value)
        Run(url)
    }
}

; Ctrl+Shift+I: IP lookup
^+i::
{
    result := InputBox("Please enter the IP address:", "Enter IP")
    if (result.Result != "Cancel" && result.Value != "") {
        url := "https://www.abuseipdb.com/check/" . UrlEncode(result.Value)
        Run(url)
    }
}

; Ctrl+Shift+`: CVE search
^+`::
{
    result := InputBox("Enter CVE:", "CVE Search")
    if (result.Result != "Cancel" && result.Value != "") {
        url := "https://nvd.nist.gov/vuln/detail/" . UrlEncode(result.Value)
        Run(url)
    }
}

; Ctrl+Alt+E: Connect to Exchange Online
<^<!e::
{
    Run('PowerShell.exe -NoExit -ExecutionPolicy Bypass -Command "Connect-ExchangeOnline"')
}

; Ctrl+Alt+Shift+G: Open General folder
^!+g::
{
    generalPath := "H:\OneDrive - River Run Computers, Inc\General"
    if DirExist(generalPath)
        Run(generalPath)
    else
        MsgBox("Directory not found: " . generalPath)
}

; Ctrl+Alt+Shift+A: Open AutoHotkey folder
^!+a::
{
    ahkPath := "H:\OneDrive - River Run Computers, Inc\Documents\AutoHotkey"
    if DirExist(ahkPath)
        Run(ahkPath)
    else
        MsgBox("Directory not found: " . ahkPath)
}

; =============================================================================
; NTP CONFIGURATION
; =============================================================================
:*:ntpconfig::
{
    SendText('# Stop W32Time Service`nStop-Service w32time`n`n# Configure NTP Peers (using pool.ntp.org)`nw32tm /config /syncfromflags:manual /manualpeerlist:"0.pool.ntp.org,0x8 1.pool.ntp.org,0x8 2.pool.ntp.org,0x8 3.pool.ntp.org,0x8" /reliable:yes /update`n`n# Enable the NTP Server component`nSet-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpServer" -Name Enabled -Value 1`n`n# Start W32Time Service`nStart-Service w32time`n`nWrite-Host "NTP Server configuration applied. Allow a moment for the service to sync."`nWrite-Host "Run optional check commands manually if needed."')
}

; =============================================================================
; ENHANCED PHISHING EDUCATION
; =============================================================================
:*::phish::
{
    intros := [
        "Cybercriminals use phishing emails to steal personal data, login credentials, or infect systems with malware. Here are the most common tactics:",
        "Phishing attacks are designed to trick you into revealing sensitive information or installing malware. Watch out for these red flags:",
        "Here's what to look for to protect yourself from phishing attempts that try to steal your data or compromise your systems:"
    ]

    intro := intros[Random(1, intros.Length)]

    SendText(intro . "`n`n- Suspicious Sender Address`n🚨 Tactic: Attackers spoof legitimate emails, using slight variations`n`n- Fake Links (Hover Before Clicking!)`n🚨 Tactic: The email contains a malicious link disguised as a legitimate one`n`n- Urgent or Threatening Language`n🚨 Tactic: Phishing emails create urgency to trick you into acting quickly`n`n- Unexpected Attachments`n🚨 Tactic: Phishing emails may include malicious attachments containing malware`n`n- Impersonation of Trusted Brands (Brand Spoofing)`n🚨 Tactic: Attackers mimic official emails from banks, government agencies, or tech companies`n`nSafety Tips:`n✔ Check the sender's email address for typos`n✔ Hover over links before clicking`n✔ Look for urgent or threatening language—be skeptical`n✔ Avoid opening unexpected attachments`n✔ Enable two-factor authentication (2FA) for added security")
}

; =============================================================================
; UTILITY FUNCTIONS
; =============================================================================
UrlEncode(str) {
    ; Basic URL encoding for common characters
    encoded := StrReplace(str, " ", "%20")
    encoded := StrReplace(encoded, "!", "%21")
    encoded := StrReplace(encoded, "*", "%2A")
    encoded := StrReplace(encoded, "'", "%27")
    encoded := StrReplace(encoded, "(", "%28")
    encoded := StrReplace(encoded, ")", "%29")
    encoded := StrReplace(encoded, ";", "%3B")
    encoded := StrReplace(encoded, "@", "%40")
    encoded := StrReplace(encoded, "&", "%26")
    encoded := StrReplace(encoded, "=", "%3D")
    encoded := StrReplace(encoded, "+", "%2B")
    encoded := StrReplace(encoded, "$", "%24")
    encoded := StrReplace(encoded, ",", "%2C")
    encoded := StrReplace(encoded, "/", "%2F")
    encoded := StrReplace(encoded, "?", "%3F")
    encoded := StrReplace(encoded, "#", "%23")
    encoded := StrReplace(encoded, "[", "%5B")
    encoded := StrReplace(encoded, "]", "%5D")
    return encoded
}
