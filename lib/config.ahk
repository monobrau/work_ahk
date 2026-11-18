; =============================================================================
; Configuration Loader Module
; =============================================================================
; Loads configuration from config.ini file
; Provides global access to configuration values
; =============================================================================

ConfigFilePath() {
    ; The installed copy keeps settings beside install.json, so an update can replace the app folder.
    ; A checkout keeps the config.ini next to the script. A script that is not a checkout, and has
    ; no config of its own, uses the saved settings too.
    localApp := EnvGet("LOCALAPPDATA")
    if (localApp = "")
        return A_ScriptDir "\config.ini"
    root := RTrim(localApp, "\") "\WorkShortcuts"
    installed := FileExist(root "\install.json") && !FileExist(A_ScriptDir "\.git")
    if installed && (A_ScriptDir = root "\app" || !FileExist(A_ScriptDir "\config.ini"))
        return root "\config.ini"
    return A_ScriptDir "\config.ini"
}

class Config {
    static Emails := Map()
    static Paths := Map()
    static URLs := Map()
    static User := Map()
    static API := Map()
    static Settings := Map()
    static ConfigFile := ConfigFilePath()

    ; Load all configuration from config.ini
    static Load() {
        if !FileExist(this.ConfigFile) {
            MsgBox("Configuration file not found: " . this.ConfigFile . "`n`nPlease copy config.ini.example to config.ini and configure it.", "Configuration Error", "Icon!")
            ExitApp()
        }

        ; Load Emails section
        this.Emails["soc"] := this.Read("Emails", "soc", "soc@example.com")
        this.Emails["personal_riverrun"] := this.Read("Emails", "personal_riverrun", "")
        this.Emails["personal_gmail"] := this.Read("Emails", "personal_gmail", "")
        ; Not in the example anymore. Still read so a machine that already has :ckk keeps it.
        this.Emails["personal_other"] := this.Read("Emails", "personal_other", "")
        this.Emails["support"] := this.Read("Emails", "support", "support@example.com")
        this.Emails["licensing"] := this.Read("Emails", "licensing", "licensing@example.com")

        ; Load Paths section
        this.Paths["general_folder"] := this.Read("Paths", "general_folder", "")
        this.Paths["ahk_folder"] := this.Read("Paths", "ahk_folder", "")

        ; Load URLs section
        this.URLs["soc_dashboard"] := this.Read("URLs", "soc_dashboard", "https://dashboard.skoutsecure.com")
        this.URLs["soc_ticket_base"] := this.Read("URLs", "soc_ticket_base", "https://dashboard.skoutsecure.com/react-view-ticket/")
        this.URLs["connectwise_base"] := this.Read("URLs", "connectwise_base", "")
        this.URLs["abuseipdb_base"] := this.Read("URLs", "abuseipdb_base", "https://www.abuseipdb.com/check/")
        this.URLs["nvd_cve_base"] := this.Read("URLs", "nvd_cve_base", "https://nvd.nist.gov/vuln/detail/")
        this.URLs["virustotal_file_base"] := this.Read("URLs", "virustotal_file_base", "https://www.virustotal.com/gui/file/")
        this.URLs["teams_channel_url"] := this.Read("URLs", "teams_channel_url", "")

        ; Load User section
        this.User["full_name"] := this.Read("User", "full_name", "User")
        this.User["first_name"] := this.Read("User", "first_name", "User")

        ; Load API section
        this.API["http_timeout"] := Integer(this.Read("API", "http_timeout", "5000"))

        ; Load Settings section
        this.Settings["offline_threshold"] := Integer(this.Read("Settings", "offline_threshold", "21"))
        this.Settings["tooltip_short"] := Integer(this.Read("Settings", "tooltip_short", "2000"))
        this.Settings["tooltip_medium"] := Integer(this.Read("Settings", "tooltip_medium", "3000"))
        this.Settings["tooltip_long"] := Integer(this.Read("Settings", "tooltip_long", "5000"))
    }

    ; Read a value from INI file
    static Read(section, key, default := "") {
        value := IniRead(this.ConfigFile, section, key, default)
        return value != "" ? value : default
    }

    ; Helper methods for common access patterns
    static GetEmail(key) => this.Emails.Has(key) ? this.Emails[key] : ""
    static GetPath(key) => this.Paths.Has(key) ? this.Paths[key] : ""
    static GetURL(key) => this.URLs.Has(key) ? this.URLs[key] : ""
    static GetUserName() => this.User["full_name"]
    static GetFirstName() => this.User["first_name"]
}

; Initialize configuration on load
Config.Load()
