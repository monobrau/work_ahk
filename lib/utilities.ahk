; =============================================================================
; Utility Functions Module
; =============================================================================
; Common helper functions used throughout the application
; =============================================================================

; Constants for sleep durations
global SLEEP_SHORT := 100
global SLEEP_MEDIUM := 300
global SLEEP_LONG := 500

; Ticket type constants
global TICKET_TYPE_SOC := 1
global TICKET_TYPE_VULN_SCAN := 2
global TICKET_TYPE_RMM := 3
global TICKET_TYPE_DISK_HEALTH := 4
global TICKET_TYPE_SECURITY := 5

; Result type constants
global RESULT_FALSE_POSITIVE := 1
global RESULT_TRUE_POSITIVE := 2
global RESULT_AUTHORIZED := 3
global RESULT_RESOLVED := 4

; =============================================================================
; Text Input Functions
; =============================================================================

/**
 * SendText - Safely sends text using SendInput
 * @param str String - The text to send
 */
SendText(str) {
    if !str || str == "" {
        return
    }
    SendInput("{Text}" . str)
}

/**
 * GetTimeGreeting - Returns a greeting based on current time
 * @return String - Time-appropriate greeting
 */
GetTimeGreeting() {
    static lastHour := -1
    static cachedGreeting := ""

    hour := Integer(FormatTime(, "HH"))

    ; Return cached greeting if same hour
    if (hour == lastHour && cachedGreeting != "") {
        return cachedGreeting
    }

    morningGreetings := ["Good morning", "Morning", "Hope you're having a great morning"]
    afternoonGreetings := ["Good afternoon", "Afternoon", "Hope your afternoon is going well"]
    eveningGreetings := ["Good evening", "Evening", "Hope you're having a nice evening"]

    if (hour >= 5 && hour < 12) {
        greeting := morningGreetings[Random(1, morningGreetings.Length)]
    } else if (hour >= 12 && hour < 18) {
        greeting := afternoonGreetings[Random(1, afternoonGreetings.Length)]
    } else {
        greeting := eveningGreetings[Random(1, eveningGreetings.Length)]
    }

    ; Cache the result
    lastHour := hour
    cachedGreeting := greeting

    return greeting
}

/**
 * GetRandomPhrase - Returns a random phrase from a shared phrase bank
 * @param type String - The phrase bank name (edited in the web config GUI)
 * @return String - Random phrase, or a note that the bank is missing
 */
GetRandomPhrase(type) => SharedHotstrings.RandomPhrase(type)

; =============================================================================
; URL & Network Functions
; =============================================================================

/**
 * UrlEncode - Properly encodes URL parameters
 * @param str String - The string to encode
 * @return String - URL-encoded string
 */
UrlEncode(str) {
    if !str || str == "" {
        return ""
    }

    ; Define character mappings
    encodings := Map(
        " ", "%20", "!", "%21", '""', "%22", "#", "%23", "$", "%24",
        "%", "%25", "&", "%26", "'", "%27", "(", "%28", ")", "%29",
        "*", "%2A", "+", "%2B", ",", "%2C", "/", "%2F", ":", "%3A",
        ";", "%3B", "<", "%3C", "=", "%3D", ">", "%3E", "?", "%3F",
        "@", "%40", "[", "%5B", "``\", "%5C", "]", "%5D", "^", "%5E",
        "``", "%60", "{", "%7B", "|", "%7C", "}", "%7D", "~", "%7E"
    )

    encoded := str
    for char, replacement in encodings {
        encoded := StrReplace(encoded, char, replacement)
    }

    return encoded
}

/**
 * FetchIP - Retrieves public IP address
 * @return String - IP address or error message
 */
FetchIP() {
    try {
        whr := ComObject("WinHttp.WinHttpRequest.5.1")
        whr.Open("GET", "https://api.ipify.org", true)
        whr.SetTimeouts(Config.API["http_timeout"], Config.API["http_timeout"], Config.API["http_timeout"], Config.API["http_timeout"])
        whr.Send()
        whr.WaitForResponse()
        return whr.ResponseText
    } catch Error as err {
        return "Error: " . err.Message
    }
}

; =============================================================================
; File System Functions
; =============================================================================

/**
 * OpenPathWithFallback - Opens a path, checking multiple possible locations
 * @param primaryPath String - Primary path to try
 * @param fallbackPaths Array - Alternative paths to try
 * @return Boolean - True if successful, false otherwise
 */
OpenPathWithFallback(primaryPath, fallbackPaths := []) {
    if DirExist(primaryPath) || FileExist(primaryPath) {
        Run(primaryPath)
        return true
    }

    for index, path in fallbackPaths {
        if DirExist(path) || FileExist(path) {
            Run(path)
            return true
        }
    }

    return false
}

; =============================================================================
; UI Helper Functions
; =============================================================================

/**
 * ShowToolTip - Shows a tooltip with automatic timeout
 * @param message String - Message to display
 * @param duration Integer - Duration in milliseconds (uses config if not specified)
 */
ShowToolTip(message, duration := 0) {
    if duration == 0 {
        duration := Config.Settings["tooltip_medium"]
    }

    ToolTip(message)
    SetTimer(() => ToolTip(), -duration)
}

/**
 * CheckWindowActive - Checks if a specific window is active
 * @param windowTitle String - Window title or ahk_exe identifier
 * @return Boolean - True if window is active
 */
CheckWindowActive(windowTitle) {
    return WinActive(windowTitle)
}

/**
 * PasteScScript - Paste ScreenConnect console script text without CR
 * Uses CF_UNICODETEXT with LF-only newlines so SC does not treat CR as Enter.
 * @param scriptText String - Multi-line or single-line script to paste
 */
PasteScScript(scriptText) {
    scriptText := StrReplace(scriptText, "`r`n", "`n")
    scriptText := StrReplace(scriptText, "`r", "")
    scriptText := RTrim(scriptText, "`n")

    if !DllCall("OpenClipboard", "Ptr", A_ScriptHwnd) {
        A_Clipboard := scriptText
        ClipWait(0.5)
        Send("^v")
        return
    }
    DllCall("EmptyClipboard")
    size := (StrLen(scriptText) + 1) * 2
    hMem := DllCall("GlobalAlloc", "UInt", 0x0002, "Ptr", size, "Ptr")  ; GMEM_MOVEABLE
    if !hMem {
        DllCall("CloseClipboard")
        A_Clipboard := scriptText
        ClipWait(0.5)
        Send("^v")
        return
    }
    pMem := DllCall("GlobalLock", "Ptr", hMem, "Ptr")
    StrPut(scriptText, pMem, "UTF-16")
    DllCall("GlobalUnlock", "Ptr", hMem)
    DllCall("SetClipboardData", "UInt", 13, "Ptr", hMem)  ; CF_UNICODETEXT
    DllCall("CloseClipboard")
    ClipWait(0.5)
    Send("^v")
}

/**
 * PasteImageFromUrl - Downloads/caches an image and pastes it via clipboard
 * @param url String - Image URL
 * @param cacheFileName String - Filename in A_Temp for cache
 * @param errorTitle String - TrayTip title on failure
 */
PasteImageFromUrl(url, cacheFileName, errorTitle := "Image Error") {
    tempPath := A_Temp "\" cacheFileName
    try {
        if !FileExist(tempPath) || (FileGetTime(tempPath, "M") < DateAdd(A_Now, -7, "days")) {
            Download(url, tempPath)
        }
        psScript := "Add-Type -AssemblyName System.Windows.Forms; $img = [System.Drawing.Image]::FromFile('" . tempPath . "'); [System.Windows.Forms.Clipboard]::SetImage($img); $img.Dispose()"
        RunWait('powershell.exe -NoProfile -Command "' . psScript . '"', , "Hide")
        Send("^v")
    } catch Error as err {
        TrayTip(errorTitle, err.Message, "Icon!")
    }
}

; =============================================================================
; Validation Functions
; =============================================================================

/**
 * ValidateNotEmpty - Validates that a value is not empty
 * @param value String - Value to validate
 * @param fieldName String - Name of field for error message
 * @return Boolean - True if valid
 */
ValidateNotEmpty(value, fieldName := "Field") {
    if !value || value == "" {
        MsgBox(fieldName . " cannot be empty", "Validation Error", "Icon!")
        return false
    }
    return true
}

/**
 * ValidateArrayIndex - Validates array index is within bounds
 * @param arr Array - Array to check
 * @param index Integer - Index to validate
 * @return Boolean - True if valid
 */
ValidateArrayIndex(arr, index) {
    return IsObject(arr) && index >= 1 && index <= arr.Length
}

; Python launcher for the hotstring editor. Keeper Fill finds its own.
EditorPython() {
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
    local := folder "\" name
    return FileExist(local) ? local : defaults "\" name
}
