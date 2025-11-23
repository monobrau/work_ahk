; =============================================================================
; Email Addresses & Quick Responses Module
; =============================================================================
; Email shortcuts and common response templates
; =============================================================================

; =============================================================================
; EMAIL ADDRESS SHORTCUTS
; =============================================================================

:*::soc::{
    SendText(Config.GetEmail("soc"))
}

:*::ckr::{
    SendText(Config.GetEmail("personal_riverrun"))
}

:*::ckg::{
    SendText(Config.GetEmail("personal_gmail"))
}

:*::ckk::{
    SendText(Config.GetEmail("personal_knospe"))
}

:*::sup::{
    SendText(Config.GetEmail("support"))
}

:*::lic::{
    SendText(Config.GetEmail("licensing"))
}

:*::cscc::{
    SendText(Config.GetEmail("cscc"))
}

; =============================================================================
; COMMON EMAIL RESPONSES
; =============================================================================

:*::ty::{
    SendText("Thank you,`n" . Config.GetUserName())
}

:*::hi::{
    SendText(GetTimeGreeting() . ",`n`n")
}

:*::bye::{
    closing := GetRandomPhrase("signoff")

    if (A_WDay == 6) {
        weekend_wish := GetRandomPhrase("weekend")
        A_Clipboard := weekend_wish . "`n`n" . closing . "`n`n" . Config.GetUserName()
    } else {
        A_Clipboard := closing . "`n`n" . Config.GetUserName()
    }

    Send("^v")
}

; =============================================================================
; PREDEFINED MESSAGE TEMPLATES
; =============================================================================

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

    teamsUrl := Config.GetURL("teams_channel_url")
    message := intro . "`n`n" . request . "`n`n" . teamsUrl . "`n`n" . signoff

    SendText(message)
}

:*::mobilegeo::{
    explanations := [
        "Mobile ISPs often assign IP addresses from centralized network gateways that serve large regions, rather than from the specific cell tower your device is connected to. Therefore, geo-IP databases frequently pinpoint your location based on this distant gateway equipment, resulting in inaccuracies compared to your actual physical position.",
        "Mobile carriers typically route traffic through centralized gateway servers that cover wide geographic areas, not your immediate cell tower location. This means geo-IP services often show the location of these gateway hubs rather than where you actually are, leading to significant location discrepancies.",
        "When you're on mobile data, your IP address comes from your carrier's regional gateway infrastructure rather than your precise location. Geo-IP databases track these gateway locations, which can be hundreds of miles from where you're actually located, causing apparent location mismatches."
    ]

    explanation := explanations[Random(1, explanations.Length)]
    SendText(explanation)
}

:*::sw::{
    intros := [
        "I have correlated this IP to the user's authorized workstation, please add this to the allow list for the user two weeks:",
        "I've verified this IP belongs to the user's legitimate workstation, please whitelist this for the user for two weeks:",
        "This IP has been confirmed as the user's authorized device, please add to the allow list for two weeks:"
    ]

    intro := intros[Random(1, intros.Length)]
    SendText(intro)
}

:*::sg::{
    responses := [
        "This is inaccurate geo-IP data and thus a false positive detection. Please add this to the allow list for this user for two weeks:",
        "This appears to be a geo-IP accuracy issue resulting in a false positive. Please whitelist this for the user for two weeks:",
        "This looks like incorrect geo-location data causing a false alert. Please add this to the allow list for this user for two weeks:"
    ]

    response := responses[Random(1, responses.Length)]
    SendText(response)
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
    Sleep(SLEEP_SHORT)
    Send("^v")
    SendText("`n`nYour conditional access policy blocked this user from signing in from this location.`n`n" . conclusion . "`n`nHowever if this is not legitimate I would recommend changing this users password immediately.`n`nThank you,`n" . Config.GetUserName())
    A_Clipboard := oldClip
}

; =============================================================================
; OUTLOOK INTEGRATION
; =============================================================================

:*::outlooksoc::{
    try {
        outlook := ComObject("Outlook.Application")
        mail := outlook.CreateItem(0)
        mail.Subject := "SOC Alert - Investigation Required"
        mail.To := Config.GetEmail("soc")
        mail.Body := "SOC Team,`n`n" . GetTimeGreeting() . "`n`n" . GetRandomPhrase("review") . " " . GetRandomPhrase("investigation") . "`n`nPlease review and respond accordingly.`n`n" . Config.GetUserName()
        mail.Display()

        ShowToolTip("SOC email created in Outlook!")

    } catch Error as err {
        MsgBox("Error creating Outlook email: " . err.Message, "Outlook Error", "Icon!")
    }
}

; =============================================================================
; PHISHING EDUCATION
; =============================================================================

:*::phish::{
    intros := [
        "Cybercriminals use phishing emails to steal personal data, login credentials, or infect systems with malware. Here are the most common tactics:",
        "Phishing attacks are designed to trick you into revealing sensitive information or installing malware. Watch out for these red flags:",
        "Here's what to look for to protect yourself from phishing attempts that try to steal your data or compromise your systems:"
    ]

    intro := intros[Random(1, intros.Length)]

    SendText(intro . "`n`n- Suspicious Sender Address`n🚨 Tactic: Attackers spoof legitimate emails, using slight variations`n`n- Fake Links (Hover Before Clicking!)`n🚨 Tactic: The email contains a malicious link disguised as a legitimate one`n`n- Urgent or Threatening Language`n🚨 Tactic: Phishing emails create urgency to trick you into acting quickly`n`n- Unexpected Attachments`n🚨 Tactic: Phishing emails may include malicious attachments containing malware`n`n- Impersonation of Trusted Brands (Brand Spoofing)`n🚨 Tactic: Attackers mimic official emails from banks, government agencies, or tech companies`n`nSafety Tips:`n✔ Check the sender's email address for typos`n✔ Hover over links before clicking`n✔ Look for urgent or threatening language—be skeptical`n✔ Avoid opening unexpected attachments`n✔ Enable two-factor authentication (2FA) for added security")
}
