; =============================================================================
; Shared hotstrings (Windows side)
; =============================================================================
; The hotstrings live in JSON shared with the Linux daemon and are edited in the
; web config GUI (tray menu > Edit Hotstrings). This file loads them, keeps them
; up to date when the files change, and types what they render to.
;
; This machine's copies: %LOCALAPPDATA%\WorkShortcuts\hotstrings.json and
; phrase_banks.json. Until they exist the repo defaults in linux\data are used.
; `python -m workshortcuts.rulestore` (run at startup) creates them and copies in
; entries added to the repo defaults later.
;
; Template tokens, as on Linux: {{greeting}} {{user_name}} {{first_name}}
; {{random:bank}} {{config.Section.key}} {{input.field}} {{weekend_wish}}
; {{date}} {{iso_date}} {{mdy_date}} {{offline_threshold}} {{clipboard}} {{urlencode:token}}
; Live AI (type "ai" with AI on) is Linux only; Windows types the fallback text.
; [Hotstrings] trigger in config.ini can replace the leading colon. Linux does the same.
; Triggers that do not start with a colon, such as @iso, stay as written.
; =============================================================================

class SharedHotstrings {
    static Folder := EnvGet("LOCALAPPDATA") "\WorkShortcuts"
    static Defaults := A_ScriptDir "\linux\data"
    static EditorUrl := "http://127.0.0.1:17865/"
    static Rules := Map()   ; saved trigger -> rule
    static Registered := Map()  ; trigger AutoHotkey was given -> saved trigger
    static ByActive := Map()  ; the same, for the hotstring that just fired
    static Banks := Map()
    static Stamp := ""

    static Init() {
        this.Load()
        try Run(EditorPython() " -m workshortcuts.rulestore", A_ScriptDir "\linux", "Hide")
        SetTimer(() => this.CheckForChanges(), 2000)
        SetTimer(() => this.StartEditor(true), -1000)
    }

    static FilePath(name) => ProfileFile(name)

    static CurrentStamp() {
        stamp := ""
        for name in ["hotstrings.json", "phrase_banks.json"] {
            path := this.FilePath(name)
            stamp .= path "|" (FileExist(path) ? FileGetTime(path, "M") FileGetSize(path) : "") "|"
        }
        return stamp "|trigger=" this.TriggerSymbol()
    }

    static CheckForChanges() {
        if (this.CurrentStamp() != this.Stamp)
            this.Load()
    }

    ; A file that is half written or broken keeps the hotstrings that were already loaded.
    static Load() {
        stamp := this.CurrentStamp()
        try {
            rules := JsonParse(FileRead(this.FilePath("hotstrings.json"), "UTF-8"))["hotstrings"]
            banks := JsonParse(FileRead(this.FilePath("phrase_banks.json"), "UTF-8"))["banks"]
        } catch as err {
            if (this.Stamp != "")
                TrayTip("Kept the hotstrings already loaded: " err.Message, "Hotstrings not reloaded", "Icon!")
            this.Stamp := stamp
            return
        }
        wanted := Map()
        for rule in rules {
            if !(rule is Map) || !rule.Get("enabled", true)
                continue
            trigger := rule.Get("trigger", "")
            if (trigger != "")
                wanted[trigger] := rule
        }
        ; [Hotstrings] trigger replaces a leading :. Linux does the same. @iso and ntpconfig stay as written.
        symbol := this.TriggerSymbol()
        next := Map()
        rejected := []
        for stored, rule in wanted {
            registered := this.ForWindows(stored, symbol)
            if next.Has(registered) {
                rejected.Push(stored " (same as " next[registered] " with trigger character " symbol ")")
                continue
            }
            next[registered] := stored
        }
        for registered, stored in this.Registered
            if !next.Has(registered)
                try Hotstring(":*B0:" registered, (hk) => SharedHotstrings.Fire(hk), "Off")
        kept := Map()
        active := Map()
        for registered, stored in next {
            ; B0: the * option would erase one character less than was typed and leave the
            ; leading colon of :sa on screen. Fire() backspaces the whole abbreviation.
            try Hotstring(":*B0:" registered, (hk) => SharedHotstrings.Fire(hk), "On")
            catch as err {
                rejected.Push(registered " (" err.Message ")")
                continue
            }
            kept[stored] := wanted[stored]
            active[registered] := stored
        }
        if rejected.Length
            TrayTip("Not loaded: " StrJoin(rejected, ", "), "Some hotstrings were rejected", "Icon!")
        this.Rules := kept
        this.ByActive := active
        this.Registered := active.Clone()
        this.Banks := banks
        this.Stamp := stamp
    }

    static TriggerSymbol() {
        symbol := Config.Read("Hotstrings", "trigger", ":")
        return StrLen(symbol) = 1 ? symbol : ":"
    }

    ; The saved trigger, with a leading colon swapped for [Hotstrings] trigger.
    static ForWindows(trigger, symbol) {
        if (symbol != ":" && SubStr(trigger, 1, 1) = ":")
            return symbol SubStr(trigger, 2)
        return trigger
    }

    static Fire(thisHotkey) {
        active := RegExReplace(thisHotkey, "^:[^:]*:")
        trigger := this.ByActive.Has(active) ? this.ByActive[active] : active
        if !this.Rules.Has(trigger)
            return
        rule := this.Rules[trigger]
        ; Erase the whole abbreviation before a question box can take focus. With * and no B0,
        ; AutoHotkey deletes one less character than was typed, so :sa keeps its colon.
        Send("{Backspace " StrLen(active) "}")
        Sleep(Max(80, 15 * StrLen(active) + 40))
        type := rule.Get("type", "static")
        try {
            if (type = "image") {
                url := rule.Get("image_url", "")
                name := rule.Get("cache_name", "")
                SplitPath(url, &urlName)
                PasteImageFromUrl(url, name != "" ? name : urlName, trigger)
                return
            }
            if (type = "action") {
                this.RunAction(rule.Get("action", ""))
                return
            }
            inputs := this.AskInputs(rule)
            if !IsObject(inputs)
                return
            template := rule.Get("template", "")
            if (type = "ai")
                template := rule.Get("fallback_template", "") != "" ? rule["fallback_template"] : template
            this.Output(this.Render(template, inputs), rule.Get("output", "type"))
        } catch as err {
            TrayTip(err.Message, "Hotstring " trigger " failed", "Icon!")
        }
    }

    static Output(text, mode) {
        if (text = "")
            return
        if (mode = "paste") {
            A_Clipboard := text
            Send("^v")
        } else if (mode = "paste_lf") {
            PasteScScript(text)
        } else {
            SendText(text)
        }
    }

    static RunAction(action) {
        if (action = "fetch_ip") {
            ip := FetchIP()
            if InStr(ip, "Error:")
                ShowToolTip(ip, Config.Settings["tooltip_long"])
            else
                SendText(ip)
            return
        }
        if (action = "client_facing_prompt") {
            SendText("Give me a client facing communication:")
            Send("+{Enter}")
            return
        }
        throw Error("Unknown action: " action)
    }

    ; ---- Rendering (same rules as linux\workshortcuts\template.py) ----

    static Render(template, inputs := Map()) {
        out := template
        loop 6 {  ; phrases can hold tokens of their own
            next := this.RenderPass(out, inputs)
            if (next == out)
                break
            out := next
        }
        while InStr(out, "`n`n`n")
            out := StrReplace(out, "`n`n`n", "`n`n")
        return out
    }

    static RenderPass(text, inputs) {
        result := ""
        pos := 1
        while RegExMatch(text, "\{\{([^{}]+)\}\}", &m, pos) {
            result .= SubStr(text, pos, m.Pos - pos) this.Eval(Trim(m[1]), inputs)
            pos := m.Pos + m.Len
        }
        return result SubStr(text, pos)
    }

    static Eval(expr, inputs) {
        if (SubStr(expr, 1, 10) = "urlencode:")
            return UrlEncode(this.Eval(Trim(SubStr(expr, 11)), inputs))
        if (SubStr(expr, 1, 7) = "config.") {
            parts := StrSplit(expr, ".", , 3)
            return parts.Length = 3 ? Config.Read(parts[2], parts[3], "") : ""
        }
        if (SubStr(expr, 1, 7) = "random:")
            return this.RandomPhrase(Trim(SubStr(expr, 8)))
        if (SubStr(expr, 1, 6) = "input.") {
            key := SubStr(expr, 7)
            return inputs.Has(key) ? inputs[key] : ""
        }
        switch expr, true {
            case "greeting": return GetTimeGreeting()
            case "weekend_wish": return (A_WDay = 6) ? this.RandomPhrase("weekend") "`n`n" : ""
            case "date": return FormatTime(, "M/d/yyyy h:mm tt")
            case "iso_date": return FormatTime(, "yyyy-MM-dd")
            case "mdy_date": return FormatTime(, "MM/dd/yyyy")
            case "user_name": return Config.GetUserName()
            case "first_name": return Config.GetFirstName()
            case "offline_threshold": return Config.Settings["offline_threshold"]
            case "clipboard": return A_Clipboard
        }
        return "{{" expr "}}"
    }

    static RandomPhrase(bank) {
        phrases := this.Banks.Get(bank, "")
        if !(phrases is Array) || !phrases.Length
            return "[missing phrase bank: " bank "]"
        return phrases[Random(1, phrases.Length)]
    }

    ; ---- Questions asked before typing (prompt.form or prompt.fields) ----

    static AskInputs(rule) {
        prompt := rule.Get("prompt", "")
        if !(prompt is Map)
            return Map()
        form := prompt.Get("form", "")
        if (form = "scan")
            inputs := this.ScanForm()
        else if (form = "schedule")
            inputs := this.ScheduleForm()
        else {
            fields := prompt.Get("fields", [])
            if !(fields is Array) || !fields.Length
                return Map()
            inputs := this.FieldsForm(rule.Get("description", "") != "" ? rule["description"] : rule.Get("id", ""), fields)
        }
        if IsObject(inputs)
            Sleep(150)  ; let focus get back to the window the text goes to
        return inputs
    }

    ; Shows `win` until OK (returns its values) or Cancel/Esc/close (returns "").
    static RunForm(win, values) {
        state := {result: ""}
        hwnd := win.Hwnd
        win.Add("Button", "xm w100 Default", "OK").OnEvent("Click", (*) => (state.result := values(), win.Destroy()))
        win.Add("Button", "x+10 w100", "Cancel").OnEvent("Click", (*) => win.Destroy())
        win.OnEvent("Close", (*) => win.Destroy())
        win.OnEvent("Escape", (*) => win.Destroy())
        win.Show()
        WinWaitClose("ahk_id " hwnd)
        return state.result
    }

    static FieldsForm(title, fields) {
        win := Gui("+AlwaysOnTop", title)
        win.SetFont("s10")
        edits := Map()
        for field in fields {
            if !(field is Map)
                continue
            label := field.Get("label", "") != "" ? field["label"] : field.Get("id", "")
            win.Add("Text", "xm w420", label)
            edits[field.Get("id", "")] := win.Add("Edit", "xm w420" (field.Get("multiline", false) ? " r5 Multi WantReturn" : ""))
        }
        values() {
            out := Map()
            for id, edit in edits
                out[id] := edit.Value
            return out
        }
        return this.RunForm(win, values)
    }

    static ScanForm() {
        win := Gui("+AlwaysOnTop", "Disk Scan Results")
        win.SetFont("s10")
        win.Add("Text", "xm", "Results of disk scans:")
        chkdsk := win.Add("Checkbox", "xm", "Did chkdsk pass?")
        sfc := win.Add("Checkbox", "xm", "Did sfc /scannow pass?")
        dism := win.Add("Checkbox", "xm", "Did DISM complete successfully?")
        values() => Map(
            "chkdsk_status", "CHKDSK Status: " (chkdsk.Value ? "Passed" : "Failed"),
            "sfc_status", "SFC /scannow Status: " (sfc.Value ? "Passed" : "Failed"),
            "dism_status", "DISM Status: " (dism.Value ? "Passed" : "Failed"))
        return this.RunForm(win, values)
    }

    static ScheduleForm() {
        fields := [
            ["urgency", "Urgency of this request (update ticket priority):"],
            ["hours", "How many hours to schedule (note if unknown):"],
            ["remote_onsite", "Remote or onsite (note if unknown):"],
            ["engineer", "Recommended level of engineer (or specific skill set needed):"],
            ["participants", "Note specific participants needed if appropriate:"],
            ["confirm", "Should scheduling confirm with client or have you already confirmed? (YES/NO):"],
            ["downtime", "Downtime involved? YES/NO. If YES, how much, and when? (note if unknown):"],
        ]
        win := Gui("+AlwaysOnTop", "Schedule Request Form")
        win.SetFont("s10")
        edits := Map()
        for field in fields {
            win.Add("Text", "xm w420", field[2])
            edits[field[1]] := win.Add("Edit", "xm w420")
        }
        win.Add("Text", "xm w420", "To-Do:")
        edits["todo"] := win.Add("Edit", "xm w420 r4 Multi WantReturn")
        values() {
            out := Map()
            for id, edit in edits
                out[id] := edit.Value
            return out
        }
        return this.RunForm(win, values)
    }

    ; ---- Config GUI ----

    static OpenEditor(*) {
        if !this.EditorRunning() {
            if !this.StartEditor()
                return
            Loop 20
                Sleep(500)
            until this.EditorRunning()
        }
        Run(this.EditorUrl)
    }

    ; Runs in the background from startup, so the editor page is always reachable.
    static StartEditor(quiet := false) {
        if this.EditorRunning()
            return true
        try Run(EditorPython() " gui\launch.py --no-browser", A_ScriptDir "\linux", "Hide")
        catch as err {
            if !quiet
                MsgBox("Could not start the hotstring editor:`n" err.Message, "Edit Hotstrings", "Icon!")
            return false
        }
        return true
    }

    static EditorRunning() {
        try {
            http := ComObject("WinHttp.WinHttpRequest.5.1")
            http.SetTimeouts(500, 500, 500, 500)
            http.Open("GET", this.EditorUrl "api/health", false)
            http.Send()
            return http.Status = 200
        }
        return false
    }

    ; [Category, Trigger, Description] rows for the shortcuts reference.
    static CatalogRows() {
        sorted := Map()  ; a Map enumerates in key order, so this groups by category
        symbol := this.TriggerSymbol()
        for trigger, rule in this.Rules {
            category := rule.Get("category", "") != "" ? rule["category"] : "Other"
            shown := this.ForWindows(trigger, symbol)
            sorted[category "`t" shown] := [category, shown, rule.Get("description", "")]
        }
        rows := []
        for _, row in sorted
            rows.Push(row)
        return rows
    }
}

; A random line from a phrase bank. Lives here so it can see SharedHotstrings.
GetRandomPhrase(type) => SharedHotstrings.RandomPhrase(type)

StrJoin(items, separator) {
    out := ""
    for item in items
        out .= (A_Index > 1 ? separator : "") item
    return out
}

; ---- Minimal JSON reader: objects -> Map, arrays -> Array, true/false -> 1/0, null -> "" ----

JsonParse(text) {
    pos := 1
    value := _JsonValue(text, &pos)
    _JsonSkip(text, &pos)
    if (pos <= StrLen(text))
        throw Error("Unexpected text after the JSON at character " pos)
    return value
}

; The shortcut file for the profile in use. Chris uses the original folder.
; Another profile uses WorkShortcuts\profiles\<name>, or the copy shipped in linux\data\profiles.
ProfileFile(name) {
    folder := EnvGet("LOCALAPPDATA") "\WorkShortcuts"
    defaults := A_ScriptDir "\linux\data"
    active := "chris"
    state := folder "\profiles.json"
    if FileExist(state) {
        try {
            parsed := JsonParse(FileRead(state, "UTF-8"))
            candidate := parsed.Get("active", "chris")
            if (candidate is String && RegExMatch(candidate, "^[A-Za-z][A-Za-z0-9_-]{0,40}$"))
                active := candidate
        }
    }
    if (active != "chris") {
        user := folder "\profiles\" active "\" name
        if FileExist(user)
            return user
        shipped := defaults "\profiles\" active "\" name
        if FileExist(shipped)
            return shipped
    }
    own := folder "\" name
    return FileExist(own) ? own : defaults "\" name
}

_JsonSkip(text, &pos) {
    while (pos <= StrLen(text) && InStr(" `t`r`n", SubStr(text, pos, 1)))
        pos++
}

_JsonValue(text, &pos) {
    _JsonSkip(text, &pos)
    ch := SubStr(text, pos, 1)
    if (ch = "{") {
        obj := Map()
        pos++
        _JsonSkip(text, &pos)
        if (SubStr(text, pos, 1) = "}") {
            pos++
            return obj
        }
        loop {
            _JsonSkip(text, &pos)
            if (SubStr(text, pos, 1) != '"')
                throw Error("Expected a key at character " pos)
            key := _JsonString(text, &pos)
            _JsonSkip(text, &pos)
            if (SubStr(text, pos, 1) != ":")
                throw Error("Expected : at character " pos)
            pos++
            obj[key] := _JsonValue(text, &pos)
            _JsonSkip(text, &pos)
            ch := SubStr(text, pos++, 1)
            if (ch = "}")
                return obj
            if (ch != ",")
                throw Error("Expected , or } at character " (pos - 1))
        }
    }
    if (ch = "[") {
        arr := []
        pos++
        _JsonSkip(text, &pos)
        if (SubStr(text, pos, 1) = "]") {
            pos++
            return arr
        }
        loop {
            arr.Push(_JsonValue(text, &pos))
            _JsonSkip(text, &pos)
            ch := SubStr(text, pos++, 1)
            if (ch = "]")
                return arr
            if (ch != ",")
                throw Error("Expected , or ] at character " (pos - 1))
        }
    }
    if (ch = '"')
        return _JsonString(text, &pos)
    if RegExMatch(text, "S)\G-?\d+(\.\d+)?([eE][+-]?\d+)?", &m, pos) {
        pos += m.Len
        return m[0] + 0
    }
    for word, value in Map("true", true, "false", false, "null", "") {
        if (SubStr(text, pos, StrLen(word)) == word) {
            pos += StrLen(word)
            return value
        }
    }
    throw Error("Unexpected character at " pos)
}

_JsonString(text, &pos) {
    pos++  ; opening quote
    out := ""
    loop {
        quote := InStr(text, '"', true, pos)
        slash := InStr(text, "\", true, pos)
        if !quote
            throw Error("Unterminated string")
        if (!slash || quote < slash) {
            out .= SubStr(text, pos, quote - pos)
            pos := quote + 1
            return out
        }
        out .= SubStr(text, pos, slash - pos)
        esc := SubStr(text, slash + 1, 1)
        pos := slash + 2
        switch esc, true {
            case "n": out .= "`n"
            case "t": out .= "`t"
            case "r": out .= "`r"
            case "b": out .= "`b"
            case "f": out .= "`f"
            case "u":
                out .= Chr(Integer("0x" SubStr(text, pos, 4)))
                pos += 4
            default: out .= esc  ; \" \\ \/
        }
    }
}

SharedHotstrings.Init()
