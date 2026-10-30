#Requires AutoHotkey v2.0
#SingleInstance Force
#NoTrayIcon
; Keeper Fill. The gold-shield tray belongs to the Python daemon this starts.
; Work Shortcuts (main.ahk) does not start Keeper and does not own these keys.
; Keep the chords in step with linux\workshortcuts\keeper_hotkeys.py.

SetWorkingDir(A_ScriptDir)
try {
    #Include lib/config.ahk
    #Include lib/utilities.ahk
    #Include lib/keeper_fill.ahk
} catch Error as err {
    MsgBox("Keeper Fill could not start:`n`n" . err.Message, "Keeper Fill", "Icon!")
    ExitApp()
}

Hotkey("^!+k", (*) => KeeperFill.Command("search", "Keeper Fill — search"))
Hotkey("^!+m", (*) => KeeperFill.Command("open"))
Hotkey("^!+l", (*) => KeeperFill.Command("username"))
Hotkey("^!+c", (*) => KeeperFill.Command("copypassword"))
Hotkey("^!+p", (*) => KeeperFill.Command("password"))
Hotkey("^!+t", (*) => KeeperFill.Command("totp"))
Hotkey("^!+w", (*) => KeeperFill.Command("url"))
Hotkey("^!+Space", (*) => KeeperFill.Command("paste"))
Hotkey("^!+h", (*) => KeeperFill.Command("toggle", "Keeper Fill"))
Hotkey("^!+d", (*) => KeeperFill.Command("ctrlaltdel"))

if (A_Args.Length && A_Args[1] = "show")
    SetTimer(() => KeeperFill.Command("show", "Keeper Fill — search"), -800)
