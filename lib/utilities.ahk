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
 * GetRandomPhrase - Returns a random phrase of specified type
 * @param type String - The phrase type to retrieve
 * @return String - Random phrase or error message
 */
GetRandomPhrase(type) {
    if !type || type == "" {
        return "Error: No phrase type specified"
    }

    phrases := Map(
        "review", [
            "I've reviewed the Barracuda XDR ticket and associated activity.",
            "I've carefully reviewed the Barracuda XDR ticket.",
            "I've analyzed the Barracuda XDR ticket and corresponding actions.",
            "I have examined the Barracuda XDR ticket and related events.",
            "I've taken a look at this Barracuda XDR ticket and the related activity.",
            "I've gone through the details of this Barracuda XDR alert."
        ],
        "review_rmm", [
            "I've reviewed the RMM alert for this machine, which indicated a possible disk error.",
            "Upon examining the RMM alert, I noticed a potential disk issue on this device.",
            "The RMM system flagged this machine for a possible disk problem, which I've investigated.",
            "I checked the RMM alert that came in for this workstation regarding disk health.",
            "Looking at the RMM monitoring data, there appears to be a disk-related concern.",
            "The RMM platform detected what looks like a disk issue on this machine.",
            "I've been reviewing the RMM alert that triggered for potential disk problems."
        ],
        "investigation", [
            "After digging into this further, I found the following.",
            "Upon closer examination, I've determined the nature of this activity.",
            "Following my investigation, I can provide this assessment.",
            "After looking into the details, here are my findings.",
            "Based on my analysis, I've reached a conclusion.",
            "Having investigated this thoroughly, I can now report.",
            "After reviewing the available evidence, I have these results."
        ],
        "conclusion", [
            "Everything appears to be functioning normally.",
            "The system looks healthy at this point.",
            "No further action is needed at this time.",
            "All systems are operating as expected.",
            "This doesn't appear to require any additional intervention.",
            "The issue seems to have resolved itself.",
            "No ongoing concerns were identified."
        ],
        "signoff", [
            "Best regards,",
            "Thank you,",
            "Sincerely,",
            "Regards,",
            "All the best,",
            "Respectfully,",
            "Kind regards,",
            "Warm regards,"
        ],
        "weekend", [
            "Hope you have a great weekend!",
            "Enjoy your weekend!",
            "Have a fantastic weekend!",
            "Wishing you a wonderful weekend!",
            "Have a relaxing weekend!",
            "Hope your weekend is amazing!",
            "Enjoy some well-deserved downtime this weekend!"
        ],
        "authorized", [
            "I can confirm this is authorized activity.",
            "This appears to be legitimate, authorized activity.",
            "After investigation, this is authorized activity.",
            "I can verify this is authorized activity.",
            "This is confirmed as authorized activity.",
            "Based on my review, this is authorized activity.",
            "I can confirm this activity is legitimate and authorized.",
            "This represents normal, authorized activity.",
            "After thorough review, this is authorized activity.",
            "I can verify this as legitimate, authorized activity."
        ],
        "true_positive", [
            "This represents a legitimate security concern that required remediation. Appropriate steps have been taken to address the issue. Please mark this as a true positive.",
            "This was indeed a valid security alert. I have implemented the necessary remediation measures. Kindly categorize this as a true positive.",
            "This constitutes a genuine security threat that has been properly addressed. Please flag this as a true positive.",
            "This was a legitimate security incident. All necessary corrective actions have been completed. This should be marked as a true positive.",
            "This represents an actual security risk that required intervention. The threat has been successfully mitigated. Please categorize this as a true positive."
        ],
        "false_positive", [
            "This appears to be benign activity that triggered an incorrect alert. After thorough investigation, I can confirm this is a false positive.",
            "This represents normal, legitimate activity that was incorrectly flagged. Based on my analysis, this is a false positive.",
            "This is standard user behavior that was misidentified as suspicious. I can confirm this is a false positive.",
            "This appears to be routine activity that generated an erroneous alert. After investigation, this is clearly a false positive.",
            "This represents legitimate user activity that was incorrectly detected as malicious. This is a false positive.",
            "This is normal business activity that was mistakenly flagged as suspicious. I can verify this is a false positive."
        ],
        "disk_intro", [
            "I ran the standard disk diagnostic tools to check system health.",
            "I performed comprehensive disk scans to verify system integrity.",
            "I executed the full suite of disk health checks.",
            "I ran through our standard disk diagnostic procedures.",
            "I completed the typical disk scanning process.",
            "I performed our routine disk health verification steps."
        ],
        "task_completion", [
            "All tasks have been completed successfully.",
            "Everything has been taken care of.",
            "All diagnostic procedures are now complete.",
            "I've finished all the necessary steps.",
            "All requested tasks are done.",
            "The work has been completed as requested."
        ]
    )

    if phrases.Has(type) {
        arr := phrases[type]
        if IsObject(arr) && arr.Length > 0 {
            return arr[Random(1, arr.Length)]
        }
    }

    return "Message not found for type: " . type
}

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
