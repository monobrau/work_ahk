#Requires AutoHotkey v2.0

; =============================================================================
; Work Shortcuts - Main Loader
; =============================================================================
; Version: 2.0.0
; Last Updated: 2025-11-23
; Author: 
; Description: IT Support automation and productivity shortcuts
; =============================================================================
;
; This is the main entry point for the Work Shortcuts application.
; It loads all configuration and modules in the correct order.
;
; USAGE:
;   1. Copy config.ini.example to config.ini
;   2. Edit config.ini with your personal information
;   3. Run this script (main.ahk)
;
; MODULES:
;   - config.ahk: Configuration management
;   - utilities.ahk: Helper functions and utilities
;   - hotstrings.ahk: Shared hotstrings (JSON, edited in the web config GUI)
;   - email_shortcuts.ahk, ticket_responses.ahk: Hotstrings that need AHK code
;   - system_tools.ahk: What the shared hotkeys do on Windows
;   - hotkeys.ahk: Registers hotkeys.json (same list as Linux)
;   - subnet_calc.ahk: CIDR / IP+mask calculator (Ctrl+Alt+S)
;
; =============================================================================

; =============================================================================
; INITIALIZATION
; =============================================================================

; Set script properties
#SingleInstance Force
SetWorkingDir(A_ScriptDir)
SendMode("Input")
SetTitleMatchMode(2)

; Display startup notification
TrayTip("Work Shortcuts Loading...", "Initializing modules", 1)

; =============================================================================
; LOAD MODULES (ORDER MATTERS!)
; =============================================================================

try {
    ; 1. Load configuration first (required by all other modules)
    #Include lib/config.ahk

    ; 2. Load utilities (provides helper functions)
    #Include lib/utilities.ahk

    ; 3. Load feature modules (can be loaded in any order)
    #Include lib/email_shortcuts.ahk
    #Include lib/ticket_responses.ahk
    #Include lib/system_tools.ahk
    #Include lib/subnet_calc.ahk
    #Include lib/keeper_fill.ahk
    #Include lib/hotstrings.ahk
    #Include lib/hotkeys.ahk

    ; Startup complete
    TrayTip("Work Shortcuts Ready!", "All modules loaded successfully", 1)
    SetTimer(() => TrayTip(), -3000)

} catch Error as err {
    MsgBox("Failed to load modules:`n`n" . err.Message . "`n`nFile: " . err.File . "`nLine: " . err.Line, "Startup Error", "Icon! T30")
    ExitApp()
}

; =============================================================================
; TRAY MENU CUSTOMIZATION
; =============================================================================

A_TrayMenu.Delete()
A_TrayMenu.Add("Work Shortcuts v2.0.0", (*) => ShowAbout())
A_TrayMenu.Default := "Work Shortcuts v2.0.0"
A_TrayMenu.Add()
A_TrayMenu.Add("Shortcuts Reference`tCtrl+Shift+H", (*) => ShowShortcutsReference())
A_TrayMenu.Add("Edit Hotstrings…", (*) => SharedHotstrings.OpenEditor())
A_TrayMenu.Add("Open Config File", (*) => EditConfig())
A_TrayMenu.Add("Open Script Folder", (*) => Run(A_ScriptDir))
A_TrayMenu.Add("View README", (*) => ViewReadme())
A_TrayMenu.Add("Keeper Fill Setup", (*) => KeeperSetup.Show())
A_TrayMenu.Add()
A_TrayMenu.Add("Restart", (*) => RestartWorkShortcuts())
A_TrayMenu.Add("Reload Script", (*) => Reload())
A_TrayMenu.Add("Quit", (*) => QuitWorkShortcuts())

; =============================================================================
; TRAY MENU FUNCTIONS
; =============================================================================

RestartWorkShortcuts(*) {
    ; Keeper Fill and the hotstring editor are separate processes. A plain reload leaves them
    ; running on the old code, and the new script's start then skips them.
    StopBackground(true)
    Reload()
}

QuitWorkShortcuts(*) {
    StopBackground(true)
    ExitApp()
}

StopBackground(includeEditor) {
    try {
        wmi := ComObject("WbemScripting.SWbemLocator").ConnectServer()
        for proc in wmi.ExecQuery("SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name = 'python.exe' OR Name = 'pythonw.exe'") {
            cmd := proc.CommandLine
            keeper := InStr(cmd, "workshortcuts.keeper_")
            editor := includeEditor && (InStr(cmd, "gui\launch.py") || InStr(cmd, "gui/launch.py"))
            if (keeper || editor)
                try ProcessClose(proc.ProcessId)
        }
    }
}

ShowAbout() {
    aboutText := "
    (
    Work Shortcuts v2.0.0

    IT Support Automation & Productivity Tool

    Features:
    • Email address shortcuts
    • Automated ticket responses
    • System diagnostic tools
    • Quick access hotkeys
    • Intelligent response generation

    Author: 
    Last Updated: 2025-11-23

    Press Ctrl+Shift+H (or tray menu) for the shortcuts reference
    )"

    MsgBox(aboutText, "About Work Shortcuts", "Icon i")
}

EditConfig() {
    configPath := A_ScriptDir "\config.ini"
    if FileExist(configPath) {
        Run(configPath)
    } else {
        result := MsgBox("config.ini not found. Would you like to create it from the example file?", "Config File Missing", "YesNo Icon?")
        if (result == "Yes") {
            try {
                FileCopy(A_ScriptDir "\config.ini.example", configPath)
                Run(configPath)
            } catch Error as err {
                MsgBox("Failed to create config file: " . err.Message, "Error", "Icon!")
            }
        }
    }
}

ViewReadme() {
    readmePath := A_ScriptDir "\README.md"
    if FileExist(readmePath) {
        Run(readmePath)
    } else {
        MsgBox("README.md not found in script directory.", "File Not Found", "Icon!")
    }
}

; =============================================================================
; SHORTCUTS REFERENCE (help hotkey or tray menu)
; =============================================================================
; The help hotkey comes from hotkeys.json. When that key is Ctrl+Shift+H or
; Ctrl+Shift+/, the other one opens this window too. Slash is unreliable on
; some layouts, so the shared default is Ctrl+Shift+H.

ShowShortcutsReference(*) {
    static helpGui := 0

    if helpGui {
        try {
            helpGui.Show()
            WinActivate("ahk_id " helpGui.Hwnd)
            return
        } catch {
            helpGui := 0
        }
    }

    catalog := GetShortcutsCatalog()

    helpGui := Gui("+Resize", "Work Shortcuts Reference")
    helpGui.SetFont("s10")
    helpGui.Add("Text", "w700", "A trigger that starts with : is typed with that character, or with the one character set under Config → Hotstrings → trigger. @iso and ntpconfig are not changed.")
    helpGui.Add("Text", , "Filter:")
    searchEdit := helpGui.Add("Edit", "w640 vSearchFilter")
    lv := helpGui.Add("ListView", "w700 h480 vShortcutList", ["Category", "Shortcut", "Description"])
    lv.ModifyCol(1, 130)
    lv.ModifyCol(2, 160)
    lv.ModifyCol(3, 390)

    statusText := helpGui.Add("Text", "w520 vStatusText", "")
    copyBtn := helpGui.Add("Button", "x+10 w80", "Copy")
    closeBtn := helpGui.Add("Button", "x+10 w80 Default", "Close")

    PopulateShortcutsList(lv, catalog, "")
    statusText.Value := catalog.Length " shortcuts — double-click or Copy to clipboard"

    searchEdit.OnEvent("Change", (*) => (
        PopulateShortcutsList(lv, catalog, searchEdit.Value),
        statusText.Value := lv.GetCount() " match(es) — double-click or Copy to clipboard"
    ))
    copyBtn.OnEvent("Click", (*) => CopySelectedShortcut(lv))
    lv.OnEvent("DoubleClick", (*) => CopySelectedShortcut(lv))
    closeBtn.OnEvent("Click", (*) => helpGui.Destroy())
    helpGui.OnEvent("Close", (*) => helpGui := 0)
    helpGui.OnEvent("Escape", (*) => helpGui.Destroy())
    helpGui.OnEvent("Size", (*) => ResizeShortcutsGui(helpGui, searchEdit, lv, statusText, copyBtn, closeBtn))

    helpGui.Show()
    searchEdit.Focus()
}

GetShortcutsCatalog() {
    ; Hotkeys come from hotkeys.json. Subnet calc and the two code hotstrings do not.
    catalog := SharedHotkeys.CatalogRows()
    catalog.Push(["Hotkey", "Ctrl+Alt+S", "Subnet calculator (CIDR or IP + mask)"])
    catalog.Push(["AHK code", ":mirror", "Teams mirror GIF (Teams GIF search)"])
    catalog.Push(["AHK code", ":outlookmsg", "New SOC email in Outlook"])
    for row in SharedHotstrings.CatalogRows()
        catalog.Push(row)
    return catalog
}

PopulateShortcutsList(lv, catalog, filterText) {
    lv.Delete()
    needle := StrLower(Trim(filterText))
    for row in catalog {
        haystack := StrLower(row[1] " " row[2] " " row[3])
        if (needle = "" || InStr(haystack, needle))
            lv.Add(, row[1], row[2], row[3])
    }
}

CopySelectedShortcut(lv) {
    row := lv.GetNext()
    if !row {
        ShowToolTip("Select a shortcut first")
        return
    }
    A_Clipboard := lv.GetText(row, 2)
    ShowToolTip("Copied: " A_Clipboard)
}

ResizeShortcutsGui(gui, searchEdit, lv, statusText, copyBtn, closeBtn) {
    gui.GetClientPos(, , &w, &h)
    if (w < 400 || h < 300)
        return
    searchEdit.Move(, , w - 70)
    lv.Move(, , w - 20, h - 130)
    statusText.Move(, h - 35, w - 200)
    copyBtn.Move(w - 180, h - 38)
    closeBtn.Move(w - 90, h - 38)
}

; =============================================================================
; SCRIPT END
; =============================================================================
