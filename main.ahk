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
;   - email_shortcuts.ahk: Email addresses and responses
;   - ticket_responses.ahk: Ticket automation and generators
;   - system_tools.ahk: System commands and hotkeys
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
A_TrayMenu.Add("Open Config File", (*) => EditConfig())
A_TrayMenu.Add("Open Script Folder", (*) => Run(A_ScriptDir))
A_TrayMenu.Add("View README", (*) => ViewReadme())
A_TrayMenu.Add("Keeper Fill Setup", (*) => KeeperSetup.Show())
A_TrayMenu.Add()
A_TrayMenu.Add("Reload Script", (*) => Reload())
A_TrayMenu.Add("Exit", (*) => ExitApp())

; =============================================================================
; TRAY MENU FUNCTIONS
; =============================================================================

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
; SHORTCUTS REFERENCE (Ctrl+Shift+H or tray menu)
; =============================================================================
; Prefer Ctrl+Shift+H — Ctrl+Shift+? / Ctrl+Shift+/ are unreliable on some layouts.

^+h::ShowShortcutsReference()
^+/::ShowShortcutsReference()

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
    ; [Category, Shortcut, Description]
    return [
        ["Hotkey", "Ctrl+Shift+S", "Open SOC ticket (Barracuda XDR)"],
        ["Hotkey", "Ctrl+Shift+C", "Open ConnectWise ticket"],
        ["Hotkey", "Ctrl+Shift+I", "IP address lookup (AbuseIPDB)"],
        ["Hotkey", "Ctrl+Shift+``", "CVE vulnerability search"],
        ["Hotkey", "Ctrl+Alt+S", "Subnet calculator (CIDR or IP + mask)"],
        ["Hotkey", "Ctrl+Alt+Shift+G", "Open General folder"],
        ["Hotkey", "Ctrl+Alt+Shift+A", "Open AutoHotkey folder"],
        ["Hotkey", "Ctrl+Shift+H", "Open this shortcuts reference"],
        ["Hotkey", "Ctrl+Shift+/", "Open this shortcuts reference (alternate)"],

        ["Email", "::soc", "SOC email address"],
        ["Email", "::ckr", "Personal work email"],
        ["Email", "::ckg", "Personal Gmail"],
        ["Email", "::alt", "Personal Knospe.org email"],
        ["Email", "::sup", "Support email"],
        ["Email", "::lic", "Licensing email"],
        ["Response", "::hi", "Time-based greeting"],
        ["Response", "::bye", "Sign-off with weekend wish (Fridays)"],
        ["Response", "::mobilegeo", "Mobile ISP geo-IP inaccuracy explanation"],
        ["Response", "::sw", "SOC whitelist request for authorized workstation IP"],
        ["Response", "::sg", "SOC geo-IP false positive whitelist request"],
        ["Response", "::phshnote", "Phishing education note"],

        ["Ticket", "::sched", "Open scheduling form"],
        ["Ticket", "::dscan", "Disk scan results formatter"],
        ["Ticket", "::sa", "SOC authorized activity response"],
        ["Ticket", "::st", "SOC true positive response"],
        ["Ticket", "::sf", "SOC false positive response"],
        ["Ticket", "::soffline", "SOC offline workstation response"],
        ["Ticket", "::sec", "SOC security firm / whitelist response"],
        ["Ticket", "::pwlist", "Huntress unsecured password file response"],
        ["Ticket", "::hptpnote", "HP Touchpoint Analytics false positive note"],
        ["Ticket", "::cwcert", "ConnectWise revoked cert / ScreenConnect FP note"],
        ["Ticket", "::dellrem", "Dell SA Remediation backup FP note"],
        ["Ticket", "::sctempnote", "ScreenConnect temp cleanup ticket note"],
        ["Ticket", "::scgponote", "ScreenConnect GPO MSI finder ticket note"],

        ["SC Console", "::hptpdel", "HP Touchpoint cleanup (-Delete)"],
        ["SC Console", "::sctempdel", "Temp cleanup (-Delete)"],
        ["SC Console", "::scgporun", "GPO MSI finder run"],

        ["System", "::sfc", "System file checker command"],
        ["System", "::dism", "DISM repair command"],
        ["System", "::chkscan", "Complete disk check sequence"],
        ["System", "::psone", "PowerShell bypass execution"],
        ["System", "::ntpconfig", "NTP server configuration script"],
        ["System", "::s1", "Insert SentinelOne"],
        ["System", "::xdr", "Insert Barracuda XDR"],

        ["Utility", "::ip", "Display public IP address"],
        ["Utility", "::date", "Insert current date/time"],
        ["Utility", "@iso", "Insert ISO date format"],
        ["Utility", "::gribble", "Paste gribble image"],
        ["Utility", "::cloud", "Paste cloud image"],
        ["Utility", "::patsignal", "Paste Pat Signal image"]
    ]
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
    lv.Move(, , w - 20, h - 90)
    statusText.Move(, h - 35, w - 200)
    copyBtn.Move(w - 180, h - 38)
    closeBtn.Move(w - 90, h - 38)
}

; =============================================================================
; SCRIPT END
; =============================================================================
