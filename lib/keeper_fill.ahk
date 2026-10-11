; =============================================================================
; Keeper Fill hotkeys (Windows)
; =============================================================================
; The Keeper vault, the fill panel and the typing run in a Python daemon
; (linux\workshortcuts\keeper_win.py). These hotkeys only tell it what to do, so
; passwords never pass through AutoHotkey.
;
;   Ctrl+Alt+Shift+K  search the vault and open the fill panel
;   Ctrl+Alt+Shift+M  open the fill panel for the matching record
;   Ctrl+Alt+Shift+L  type the login          (from the open panel)
;   Ctrl+Alt+Shift+P  type the password
;   Ctrl+Alt+Shift+T  type the two-factor code
;
; Needs Python 3 and: pip install keepercommander keepersdk PySide6
; config.ini [Keeper] python=  overrides the launcher ("pyw -3" by default).
; =============================================================================

class KeeperFill {
    static Python := ""
    static Folder := A_ScriptDir "\linux"

    static Init() {
        this.Python := Config.Read("Keeper", "python", "pyw -3")
        this.StartDaemon()
    }

    ; A second daemon exits straight away, so this is safe to call again.
    static StartDaemon() {
        try Run(this.Python " -m workshortcuts.keeper_win", this.Folder, "Hide")
        catch as err
            TrayTip(err.Message, "Keeper Fill could not start", 3)
    }

    static Command(name) {
        code := ""
        try code := RunWait(this.Python " -m workshortcuts.keeper_win send " name, this.Folder, "Hide")
        catch as err {
            TrayTip(err.Message, "Keeper Fill", 3)
            return
        }
        if (code != 0) {
            this.StartDaemon()
            TrayTip("Keeper Fill was not running. It is starting now; try again in a few seconds.", "Keeper Fill", 3)
        }
    }
}

KeeperFill.Init()

^!+k::KeeperFill.Command("search")
^!+m::KeeperFill.Command("open")
^!+l::KeeperFill.Command("username")
^!+p::KeeperFill.Command("password")
^!+t::KeeperFill.Command("totp")
