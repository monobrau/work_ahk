; =============================================================================
; Shared hotkeys (Windows side)
; =============================================================================
; Linux reads this same list. Edit it in the web config GUI (tray menu >
; Edit Hotstrings, Hotkeys tab). This machine's copy is
; %LOCALAPPDATA%\WorkShortcuts\hotkeys.json; until that exists, the repo
; default in linux\data is used. A save is picked up within a couple of seconds.
;
; Ctrl+Alt+S (the subnet calculator) stays in lib\subnet_calc.ahk. It is not
; in the shared list.
; =============================================================================

class SharedHotkeys {
    static Folder := EnvGet("LOCALAPPDATA") "\WorkShortcuts"
    static Defaults := A_ScriptDir "\linux\data"
    static Bound := Map()
    static Stamp := ""
    static HelpAlternate := ""

    static Init() {
        this.Load()
        SetTimer(() => this.CheckForChanges(), 2000)
    }

    static FilePath() => FileExist(this.Folder "\hotkeys.json") ? this.Folder "\hotkeys.json" : this.Defaults "\hotkeys.json"

    static CheckForChanges() {
        stamp := this.CurrentStamp()
        if (stamp != this.Stamp)
            this.Load()
    }

    static CurrentStamp() {
        path := this.FilePath()
        return path "|" (FileExist(path) ? FileGetTime(path, "M") FileGetSize(path) : "")
    }

    static Load() {
        stamp := this.CurrentStamp()
        try rules := JsonParse(FileRead(this.FilePath(), "UTF-8"))["hotkeys"]
        catch as err {
            if (this.Stamp != "")
                TrayTip("Kept the hotkeys already loaded: " err.Message, "Hotkeys not reloaded", "Icon!")
            this.Stamp := stamp
            return
        }
        for combo, _ in this.Bound
            try Hotkey(combo, "Off")
        this.Bound := Map()
        this.HelpAlternate := ""
        helpCombo := ""
        err := ""
        rejected := []
        for rule in rules {
            if !(rule is Map) || !rule.Get("enabled", true)
                continue
            action := rule.Get("action", "")
            ahk := this.ToAhk(rule.Get("combo", ""))
            if (action = "" || ahk = "")
                continue
            if !this.Register(ahk, action, &err, false, rule)
                rejected.Push(rule.Get("combo", ahk) " (" err ")")
            else if (action = "show_help")
                helpCombo := ahk
        }
        ; Ctrl+Shift+/ is unreliable on some layouts, so the reference also
        ; opens on the other of these two when the saved help key is one of them.
        if (helpCombo = "^+h")
            this.Register("^+/", "show_help", &err, true)
        else if (helpCombo = "^+/")
            this.Register("^+h", "show_help", &err, true)
        if rejected.Length
            TrayTip("Not loaded: " StrJoin(rejected, ", "), "Some hotkeys were rejected", "Icon!")
        this.Stamp := stamp
    }

    static Register(ahk, action, &err := "", alternate := false, rule := "") {
        err := ""
        if this.Bound.Has(ahk)
            return true
        text := rule is Map ? rule.Get("template", "") : ""
        try Hotkey(ahk, this.Bind(action, text), "On")
        catch as caught {
            err := caught.Message
            return false
        }
        this.Bound[ahk] := action
        if alternate
            this.HelpAlternate := ahk
        return true
    }

    ; Each call gets its own copy of the action. A loop variable would be shared.
    static Bind(action, text := "") {
        act := action
        typed := text
        return (*) => SharedHotkeys.Fire(act, typed)
    }

    static Fire(action, text := "") {
        if (action = "paste_text") {
            SharedHotstrings.Output(text, "paste")
            return
        }
        switch action {
            case "open_soc_ticket": OpenSocTicket()
            case "open_cw_ticket": OpenCwTicket()
            case "open_ip_lookup": OpenIpLookup()
            case "open_cve_search": OpenCveSearch()
            case "open_virustotal": OpenVirusTotal()
            case "vuln_followup_email": VulnFollowupEmail()
            case "open_general_folder": OpenGeneralFolder()
            case "open_ahk_folder": OpenAhkFolder()
            case "launch_exchange": LaunchExchangeOnline()
            case "show_help": ShowShortcutsReference()
            case "keeper_fill_macro": KeeperFill.Command("open")
            case "keeper_search": KeeperFill.Command("search", "Keeper Fill — search")
            case "keeper_fill_username": KeeperFill.Command("username")
            case "keeper_fill_password": KeeperFill.Command("password")
            case "keeper_fill_totp": KeeperFill.Command("totp")
            case "keeper_fill_url": KeeperFill.Command("url")
            case "keeper_fill_paste": KeeperFill.Command("paste")
            case "keeper_toggle_panel": KeeperFill.Command("toggle", "Keeper Fill")
            case "keeper_ctrl_alt_del": KeeperFill.Command("ctrlaltdel")
            default: TrayTip(action, "This hotkey has no Windows action", "Icon!")
        }
    }

    static ToAhk(combo) {
        mods := ""
        key := ""
        for part in StrSplit(StrLower(Trim(combo)), "+") {
            switch part {
                case "ctrl", "control": mods .= "^"
                case "alt": mods .= "!"
                case "shift": mods .= "+"
                case "win", "super": mods .= "#"
                case "grave": key := "``"
                case "slash": key := "/"
                case "space": key := "Space"
                case "tab": key := "Tab"
                case "enter": key := "Enter"
                case "esc", "escape": key := "Escape"
                default: key := part
            }
        }
        return mods . key
    }

    static Pretty(combo) {
        labels := Map(
            "ctrl", "Ctrl", "control", "Ctrl", "alt", "Alt", "shift", "Shift",
            "win", "Win", "super", "Win", "grave", "``", "slash", "/", "space", "Space"
        )
        out := ""
        for part in StrSplit(StrLower(Trim(combo)), "+") {
            name := labels.Has(part) ? labels[part] : StrUpper(part)
            out .= (out = "" ? "" : "+") name
        }
        return out
    }

    static CatalogRows() {
        rows := []
        try rules := JsonParse(FileRead(this.FilePath(), "UTF-8"))["hotkeys"]
        catch
            return rows
        for rule in rules {
            if !(rule is Map) || !rule.Get("enabled", true)
                continue
            rows.Push(["Hotkey", this.Pretty(rule.Get("combo", "")), rule.Get("description", "")])
        }
        if (this.HelpAlternate = "^+h")
            rows.Push(["Hotkey", "Ctrl+Shift+H", "Open this shortcuts reference (alternate)"])
        else if (this.HelpAlternate = "^+/")
            rows.Push(["Hotkey", "Ctrl+Shift+/", "Open this shortcuts reference (alternate)"])
        return rows
    }
}

SharedHotkeys.Init()
