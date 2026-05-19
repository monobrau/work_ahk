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

:*::hi::{
    ; Formal general greetings
    generalGreetings := [
        "Hello",
        "Greetings"
    ]

    ; Time-specific greetings (using GetTimeGreeting)
    timeGreetings := [
        GetTimeGreeting()
    ]

    ; Combine both types - 70% time-specific, 30% general
    if (Random(1, 10) <= 7) {
        greeting := timeGreetings[1]
    } else {
        greeting := generalGreetings[Random(1, generalGreetings.Length)]
    }

    ; Always include comma for professional formatting
    punctuation := ","

    ; Randomize spacing - usually double line break, sometimes single
    spacing := (Random(1, 10) <= 8) ? "`n`n" : "`n"

    SendText(greeting . punctuation . spacing)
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

; =============================================================================
; IMAGE PASTE HOTSTRINGS
; =============================================================================

:*::gribble::{
    PasteImageFromUrl("https://www.famousashtray.com/stuff/khan.jpg", "gribble_khan.jpg", "Gribble Error")
}

:*::cloud::{
    PasteImageFromUrl("https://www.famousashtray.com/stuff/cloud.png", "cloud.png", "Cloud Error")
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
