; =============================================================================
; Email Addresses & Quick Responses Module
; =============================================================================
; The email, greeting and response hotstrings are in the shared hotstring list
; (lib\hotstrings.ahk, edited in the web config GUI). Only ones that need
; AutoHotkey code stay here.
; =============================================================================

; Teams' own GIF search (Ctrl+Shift+G) keeps the animation, which a clipboard paste loses
:*::mirror::{
    try {
        ToolTip("Opening Teams GIF search...")
        Send("^+g")
        Sleep(500)
        Send("mirror")
        Sleep(300)
        Send("{Enter}")
        ToolTip("Mirror GIF selected from Teams search!")
        SetTimer(() => ToolTip(), -3000)
    } catch Error as err {
        MsgBox("Error: " . err.Message)
        Send("mirror")
        ToolTip("Fallback: typed 'mirror'")
        SetTimer(() => ToolTip(), -2000)
    }
}
