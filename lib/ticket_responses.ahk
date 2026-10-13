; =============================================================================
; Ticket Response & Automation Module
; =============================================================================
; The ticket notes, SOC replies and forms are in the shared hotstring list
; (lib\hotstrings.ahk, edited in the web config GUI). Only ones that need
; AutoHotkey code stay here.
; =============================================================================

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
