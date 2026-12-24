; =============================================================================
; Keeper Fill hotkeys (Windows)
; =============================================================================
; The Keeper vault, the fill panel and the typing run in a Python daemon
; (linux\workshortcuts\keeper_win.py). These hotkeys only tell it what to do, so
; passwords never pass through AutoHotkey.
;
; keeper.ahk registers the hotkeys and starts this daemon. Work Shortcuts does not.
; Ctrl+Alt+Shift+K search, M fill, L username, C copy password, P password, T code,
; W website address, Space paste, H hide, D Ctrl+Alt+Del.
;
; Needs Python 3 and: pip install keepercommander keepersdk PySide6
; The Keeper Fill Setup window installs these and signs in; it opens
; by itself at startup until setup is done.
; config.ini [Keeper] python=  overrides the launcher ("pyw -3" by default).
; config.ini [Keeper] email=   the Keeper login for the first sign-in.
; =============================================================================

class KeeperFill {
    static Python := ""
    static Folder := A_ScriptDir "\linux"

    static Init() {
        this.Python := this.FindPython()
        this.DaemonTries := 0
        SetTimer(() => this.EnsureDaemon(), -500)  ; after the script is up, and again if the first start loses the pipe
        SetTimer(() => KeeperSetup.CheckAtStartup(), -3000)
    }

    ; The tray icon belongs to the daemon. Bring it back whenever that process is gone.
    static EnsureDaemon() {
        if !this.DaemonUp()
            this.StartDaemon(true)
        SetTimer(() => this.EnsureDaemon(), -15000)
    }

    static DaemonUp() {
        try {
            wmi := ComObject("WbemScripting.SWbemLocator").ConnectServer()
            for proc in wmi.ExecQuery("SELECT CommandLine FROM Win32_Process WHERE Name = 'python.exe' OR Name = 'pythonw.exe'") {
                cmd := proc.CommandLine
                if InStr(cmd, "workshortcuts.keeper_win") && !InStr(cmd, " send ")
                    return true
            }
        }
        return false
    }

    ; Right after Python is installed this script's PATH is out of date, so the
    ; launcher is also looked for where the Python installer puts it.
    static FindPython() {
        configured := Config.Read("Keeper", "python", "")
        if (configured != "")
            return configured
        for dir in StrSplit(EnvGet("PATH"), ";")
            if (dir != "" && FileExist(RTrim(dir, "\") "\pyw.exe"))
                return "pyw -3"
        for path in [EnvGet("LOCALAPPDATA") "\Programs\Python\Launcher\pyw.exe", A_WinDir "\pyw.exe"]
            if FileExist(path)
                return '"' path '" -3'
        return "pyw -3"
    }

    ; The same Python with a console window, for installs whose progress should show.
    static ConsolePython() => StrReplace(StrReplace(this.Python, "pythonw", "python"), "pyw", "py")

    ; A second daemon exits straight away, so this is safe to call again.
    static StartDaemon(quiet := false) {
        try Run(this.Python " -m workshortcuts.keeper_win", this.Folder, "Hide")
        catch as err {
            if !quiet
                TrayTip(err.Message, "Keeper Fill could not start", 3)
        }
    }

    static Command(name, focusTitle := "", waitForWindow := 2) {
        code := ""
        ; The active-window lookup must not throw when nothing is focused
        ; (focus change, desktop, taskbar). 0 means the daemon has no chord window.
        hwnd := WinExist("A")
        try code := RunWait(this.Python " -m workshortcuts.keeper_win send " name " " hwnd, this.Folder, "Hide")
        catch as err {
            TrayTip(err.Message, "Keeper Fill", 3)
            return
        }
        if (code != 0) {
            if this.DaemonUp()
                TrayTip("Keeper Fill is still starting. Try again in a few seconds.", "Keeper Fill", 3)
            else {
                this.DaemonTries := 0
                this.EnsureDaemon()
                TrayTip("Keeper Fill was not running. It is starting now; try again in a few seconds.", "Keeper Fill", 3)
            }
        } else if (focusTitle != "") {
            ; Exact title, so "Keeper Fill" does not also match "Keeper Fill — search".
            ; Windows stops the background Keeper window taking focus itself; AutoHotkey just had the keypress, so it can.
            saved := A_TitleMatchMode
            SetTitleMatchMode 3
            try {
                if WinWait(focusTitle, , waitForWindow)
                    try WinActivate(focusTitle)
            } finally {
                SetTitleMatchMode saved
            }
        }
    }
}

; First-run setup: Python, the Keeper packages, the Keeper email, and a sign-in.
; Each step's status comes from `python -m workshortcuts.keeper_setup status`.
class KeeperSetup {
    static Win := ""
    static Ctl := Map()
    static StatusFile := A_Temp "\workshortcuts-keeper-status.ini"
    static WaitingForSignIn := 0
    static Watcher := ""

    static CheckAtStartup() {
        if (Config.Read("Keeper", "setup_prompt", "1") = "0")
            return
        if !this.Check().ready
            this.Show()
    }

    static Show(*) {
        if !this.Win
            this.Build()
        this.Refresh()
        this.Win.Show()
    }

    static Check() {
        state := {python: false, missing: "", email: "", signedIn: false, ready: false}
        try state.python := RunWait(KeeperFill.Python ' -c "import sys"', KeeperFill.Folder, "Hide") = 0
        if !state.python
            return state
        try FileDelete(this.StatusFile)
        try RunWait(KeeperFill.Python ' -m workshortcuts.keeper_setup status --out "' this.StatusFile '"', KeeperFill.Folder, "Hide")
        if !FileExist(this.StatusFile) {
            state.missing := "keepercommander keepersdk PySide6"
            return state
        }
        state.missing := IniRead(this.StatusFile, "status", "missing", "")
        state.email := IniRead(this.StatusFile, "status", "email", "")
        state.signedIn := IniRead(this.StatusFile, "status", "signed_in", "0") = "1"
        state.ready := IniRead(this.StatusFile, "status", "ready", "0") = "1"
        return state
    }

    static Build() {
        g := Gui(, "Keeper Fill Setup")
        g.SetFont("s10", "Segoe UI")
        g.Add("Text", "w560", "Keeper Fill types logins from your Keeper vault into any window (Ctrl+Alt+Shift+K). Do these steps in order. Each one turns green when it is done.")

        this.AddStep(g, "python", "1. Python 3", "Install Python", (*) => this.InstallPython())
        this.AddStep(g, "packages", "2. Keeper packages", "Install packages", (*) => this.InstallPackages())

        g.SetFont("bold")
        g.Add("Text", "xm y+16 w170", "3. Keeper email")
        g.SetFont("norm")
        this.Ctl["email"] := g.Add("Edit", "x+8 yp-3 w250")
        this.Ctl["emailBtn"] := g.Add("Button", "x+8 yp-1 w120", "Save email")
        this.Ctl["emailBtn"].OnEvent("Click", (*) => this.SaveEmail())

        this.AddStep(g, "signin", "4. Sign in to Keeper", "Sign in", (*) => this.SignIn())
        g.Add("Text", "xm y+8 w560 c606060", "Sign in opens your browser. Finish signing in, then click `"Copy login token`". Approve the Keeper push on your phone. If no push arrives, Keeper emails you an approval link after a minute. After this, Keeper stays signed in for 30 days.")

        this.Ctl["prompt"] := g.Add("Checkbox", "xm y+14", "Open this window at startup until setup is done")
        this.Ctl["prompt"].Value := Config.Read("Keeper", "setup_prompt", "1") != "0"
        this.Ctl["prompt"].OnEvent("Click", (ctl, *) => IniWrite(ctl.Value ? "1" : "0", Config.ConfigFile, "Keeper", "setup_prompt"))

        g.Add("Button", "xm y+14 w120", "Check again").OnEvent("Click", (*) => this.Refresh())
        g.Add("Button", "x+8 w120 Default", "Close").OnEvent("Click", (*) => g.Hide())
        g.OnEvent("Close", (*) => g.Hide())
        g.OnEvent("Escape", (*) => g.Hide())
        this.Win := g
    }

    static AddStep(g, name, label, buttonText, action) {
        g.SetFont("bold")
        g.Add("Text", "xm y+16 w170", label)
        g.SetFont("norm")
        this.Ctl[name] := g.Add("Text", "x+8 yp w250", "")
        this.Ctl[name "Btn"] := g.Add("Button", "x+8 yp-4 w120", buttonText)
        this.Ctl[name "Btn"].OnEvent("Click", action)
    }

    static Mark(name, done, doneText, neededText) {
        this.Ctl[name].Text := done ? doneText : neededText
        this.Ctl[name].SetFont(done ? "c008000" : "cB00000")
    }

    static Refresh(*) {
        state := this.Check()
        if !this.Win
            return state
        this.Mark("python", state.python, "Installed", "Not found")
        this.Ctl["pythonBtn"].Enabled := !state.python

        packagesOk := state.python && state.missing = ""
        this.Mark("packages", packagesOk, "Installed", state.python ? "Missing: " state.missing : "Needs Python first")
        this.Ctl["packagesBtn"].Enabled := state.python && !packagesOk

        if (this.Ctl["email"].Value = "")
            this.Ctl["email"].Value := state.email

        if this.WaitingForSignIn && !state.signedIn
            this.Mark("signin", false, "", "Signing in (see browser and phone)")
        else
            this.Mark("signin", state.signedIn, "Signed in", "Not signed in")
        ; Stays on when signed in: Keeper can end a saved session that still looks valid here.
        this.Ctl["signinBtn"].Enabled := packagesOk && state.email != "" && !this.WaitingForSignIn
        return state
    }

    static InstallPython() {
        try RunWait('winget --version', , "Hide")
        catch {
            MsgBox("winget is not available on this PC. Install Python 3 from python.org (check `"Add python.exe to PATH`"), then click Check again.", "Keeper Fill Setup", "Icon!")
            Run("https://www.python.org/downloads/windows/")
            return
        }
        this.Ctl["python"].Text := "Installing (see the console window)..."
        try RunWait('winget install -e --id Python.Python.3.13 --scope user --accept-package-agreements --accept-source-agreements')
        KeeperFill.Python := KeeperFill.FindPython()
        this.Refresh()
    }

    static InstallPackages() {
        this.Ctl["packages"].Text := "Installing (see the console window)..."
        try RunWait(KeeperFill.ConsolePython() ' -m pip install --user --upgrade -r "' KeeperFill.Folder '\requirements-windows.txt"', KeeperFill.Folder)
        catch as err
            MsgBox("Could not run pip: " err.Message, "Keeper Fill Setup", "Icon!")
        KeeperFill.StartDaemon(true)
        this.Refresh()
    }

    static SaveEmail() {
        email := Trim(this.Ctl["email"].Value)
        if !RegExMatch(email, "^[^@\s]+@[^@\s]+\.[^@\s]+$") {
            MsgBox("Enter the email you sign in to Keeper with.", "Keeper Fill Setup", "Icon!")
            return
        }
        IniWrite(email, Config.ConfigFile, "Keeper", "email")
        this.Refresh()
    }

    static SignIn() {
        ; The daemon runs the sign-in, so its tray icon shows each prompt. It may
        ; still be starting (for example right after the packages were installed).
        sent := false
        Loop 10 {
            code := 1
            try code := RunWait(KeeperFill.Python " -m workshortcuts.keeper_win send login", KeeperFill.Folder, "Hide")
            if (code = 0) {
                sent := true
                break
            }
            if (A_Index = 1)
                KeeperFill.StartDaemon()
            Sleep(1500)
        }
        if !sent {
            MsgBox("Keeper Fill did not start. Click Check again, or see %LOCALAPPDATA%\WorkShortcuts\keeper.log.", "Keeper Fill Setup", "Icon!")
            return
        }
        this.WaitingForSignIn := A_TickCount
        this.Refresh()
        if !this.Watcher
            this.Watcher := ObjBindMethod(this, "WatchSignIn")
        SetTimer(this.Watcher, 5000)
    }

    static WatchSignIn() {
        state := this.Refresh()
        if state.signedIn || A_TickCount - this.WaitingForSignIn > 10 * 60 * 1000 {
            SetTimer(this.Watcher, 0)
            this.WaitingForSignIn := 0
            this.Refresh()
            if state.signedIn
                TrayTip("Press Ctrl+Alt+Shift+K to search your vault.", "Keeper Fill is ready", 1)
        }
    }
}

KeeperFill.Init()
