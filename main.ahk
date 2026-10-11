#Requires AutoHotkey v2.0

; =============================================================================
; Work Shortcuts - Main Loader
; =============================================================================
; Version: 2.0.0
; Last Updated: 2025-11-23
; Author: Chris Knospe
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

    Author: Chris Knospe
    Last Updated: 2025-11-23

    Press Ctrl+Shift+? for keyboard shortcuts help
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
; HELP HOTKEY
; =============================================================================

^+?::{
    helpText := "
    (
    ═══════════════════════════════════════════════════════════════
    WORK SHORTCUTS - KEYBOARD SHORTCUTS REFERENCE
    ═══════════════════════════════════════════════════════════════

    HOTKEYS (Ctrl+Shift combinations):
    ─────────────────────────────────────────────────────────────
    Ctrl+Shift+S ........ Open SOC ticket (Barracuda XDR)
    Ctrl+Shift+C ........ Open ConnectWise ticket
    Ctrl+Shift+I ........ IP address lookup (AbuseIPDB)
    Ctrl+Shift+` ........ CVE vulnerability search
    Ctrl+Alt+E .......... Connect to Exchange Online (PowerShell)
    Ctrl+Alt+S .......... Subnet calculator (CIDR or IP + mask)
    Ctrl+Alt+Shift+G .... Open General folder
    Ctrl+Alt+Shift+A .... Open AutoHotkey folder

    EMAIL SHORTCUTS:
    ─────────────────────────────────────────────────────────────
    ::soc ............... SOC email address
    ::ckr ............... Personal River Run email
    ::ckg ............... Personal Gmail
    ::ckk ............... Personal Knospe.org email
    ::sup ............... Support email
    ::lic ............... Licensing email
    ::cscc .............. CSCC distribution list

    QUICK RESPONSES:
    ─────────────────────────────────────────────────────────────
    ::hi ................ Time-based greeting
    ::bye ............... Sign-off with weekend wish (Fridays)

    TICKET AUTOMATION:
    ─────────────────────────────────────────────────────────────
    ::sched ............. Open scheduling form
    ::scan .............. Disk scan results formatter
    ::sa ................ SOC authorized activity response
    ::st ................ SOC true positive response
    ::sf ................ SOC false positive response
    ::pwlist ............ Huntress unsecured password file response

    SYSTEM COMMANDS:
    ─────────────────────────────────────────────────────────────
    ::sfc ............... System file checker command
    ::dism .............. DISM repair command
    ::chkscan ........... Complete disk check sequence
    ::psone ............. PowerShell bypass execution
    ::ntpconfig ......... NTP server configuration script

    UTILITIES:
    ─────────────────────────────────────────────────────────────
    ::ip ................ Display public IP address
    ::date .............. Insert current date/time
    @date ............... Insert ISO date format

    For more information, see README.md
    ═══════════════════════════════════════════════════════════════
    )"

    MsgBox(helpText, "Keyboard Shortcuts Reference", "Icon i")
}

; =============================================================================
; SCRIPT END
; =============================================================================
