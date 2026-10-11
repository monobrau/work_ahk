# Work Shortcuts - IT Support Automation Tool

> **Version:** 2.0.0
> **Author:** Chris Knospe
> **Last Updated:** 2026-09-11
> **Requirements:** AutoHotkey v2.0+ (Windows) or Python 3 (Linux)

Windows and Linux share this repo so both sides can move together. Shared personal settings live in `config.ini` (copy from `config.ini.example`; gitignored).

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Installation](#installation)
- [Linux](#linux)
- [Configuration](#configuration)
- [Usage Guide](#usage-guide)
  - [Keyboard Shortcuts](#keyboard-shortcuts)
  - [Email Shortcuts](#email-shortcuts)
  - [Ticket Automation](#ticket-automation)
  - [System Tools](#system-tools)
- [Module Documentation](#module-documentation)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [Changelog](#changelog)

---

## 🎯 Overview

**Work Shortcuts** is a comprehensive AutoHotkey v2.0 script designed to streamline IT support workflows. It provides intelligent automation for common tasks including:

- **Email management** - Quick insertion of email addresses and templated responses
- **Ticket automation** - Generate professional ticket responses with randomized, natural language
- **System diagnostics** - Automated disk scanning and health check reporting
- **Quick access** - Hotkeys for ticketing systems, IP lookups, CVE searches, and more

The script uses a modular architecture for easy maintenance and customization.

---

## ✨ Features

### 🔧 Core Capabilities

- **Modular Architecture** - Organized into logical modules for easy maintenance
- **Configuration Management** - Externalized config file for sensitive data protection
- **Intelligent Responses** - Randomized phrase generation for natural-sounding communications
- **Error Handling** - Comprehensive error handling with user-friendly notifications
- **Path Fallbacks** - Smart path detection with multiple fallback options
- **Time-Aware Greetings** - Context-appropriate greetings based on time of day

### 📧 Email & Communication

- Pre-configured email address shortcuts
- Template-based response generation
- Conditional access policy explanations
- Phishing education templates
- Mobile geo-location explanations
- Outlook integration for SOC emails

### 🎫 Ticket Management

- Interactive ticket generator with GUI
- SOC alert automation (authorized, true positive, false positive)
- Vulnerability scan reporting
- RMM alert responses
- Disk health check automation
- Scheduling request form

### 🔍 System Utilities

- Public IP address lookup
- Abuse IP database integration
- CVE vulnerability search
- Date/time insertion
- NTP configuration templates
- PowerShell Exchange Online connector

---

## 🚀 Installation

### Prerequisites

1. **AutoHotkey v2.0 or later** - [Download here](https://www.autohotkey.com/)
2. **Windows 10/11** - Tested on modern Windows versions

### Setup Steps

1. **Clone or download** this repository:
   ```bash
   git clone https://github.com/your-username/work_ahk.git
   cd work_ahk
   ```

2. **Create your configuration file**:
   ```bash
   copy config.ini.example config.ini
   ```

3. **Edit `config.ini`** with your personal information:
   - Email addresses
   - File paths
   - URLs for ticketing systems
   - User name and preferences

4. **Run the script**:
   - Double-click `main.ahk`
   - Or right-click and select "Run Script"
   - Or compile to `.exe` for easier distribution

5. **Optional: Auto-start on login**:
   - Create a shortcut to `main.ahk`
   - Place in: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`

## Linux

The Fedora / KDE / Wayland port lives in [`linux/`](linux/) (evdev daemon, uinput inject, local web GUI).

```bash
cd linux
chmod +x bin/*.sh
./bin/smoke-test-env.sh
./bin/install-systemd-user.sh    # daemon + GUI user services
# GUI: http://127.0.0.1:8765/
```

Triggers still include the leading colon (`:ckr`, `:sa`). Details, AI key setup, and conflicts: [`linux/README.md`](linux/README.md).

---

## ⚙️ Configuration

### Configuration File (`config.ini`)

The `config.ini` file contains all personalized settings. **Never commit this file to version control** as it contains sensitive information.

#### Example Configuration:

```ini
[Emails]
soc=soc@barracuda.com
personal_riverrun=your_email@river-run.com
personal_gmail=your_email@gmail.com

[Paths]
general_folder=H:\OneDrive - Your Company\General
ahk_folder=H:\OneDrive - Your Company\Documents\AutoHotkey

[URLs]
soc_dashboard=https://dashboard.skoutsecure.com
connectwise_base=https://your-connectwise-instance.com/...

[User]
full_name=Your Full Name
first_name=Your First Name

[Settings]
offline_threshold=21
tooltip_short=2000
tooltip_medium=3000
tooltip_long=5000
```

### Customization

You can customize any module by editing the files in the `lib/` directory:

- `lib/config.ahk` - Configuration loading logic
- `lib/utilities.ahk` - Helper functions
- `lib/email_shortcuts.ahk` - Email templates
- `lib/ticket_responses.ahk` - Ticket automation
- `lib/system_tools.ahk` - System commands and hotkeys

---

## 📖 Usage Guide

### Keyboard Shortcuts

#### Quick Access Hotkeys

| Hotkey | Function | Description |
|--------|----------|-------------|
| `Ctrl+Shift+S` | Open SOC Ticket | Opens Barracuda XDR ticket or dashboard |
| `Ctrl+Shift+C` | Open ConnectWise Ticket | Opens specific ConnectWise ticket |
| `Ctrl+Shift+I` | IP Lookup | Searches IP on AbuseIPDB |
| `Ctrl+Shift+`` ` | CVE Search | Searches CVE on NVD database |
| `Ctrl+Alt+E` | Exchange Online | Launches PowerShell with Exchange connection |
| `Ctrl+Alt+S` | Subnet calculator | CIDR or IP + mask; uses clipboard when it looks valid |
| `Ctrl+Alt+Shift+G` | Open General Folder | Opens configured general folder |
| `Ctrl+Alt+Shift+A` | Open AHK Folder | Opens AutoHotkey scripts folder |
| `Ctrl+Shift+?` | Show Help | Displays keyboard shortcut reference |

### Email Shortcuts

**Usage:** Type the shortcut and it will automatically expand.

| Shortcut | Expands To | Description |
|----------|------------|-------------|
| `::soc` | SOC email | Security Operations Center email |
| `::ckr` | River Run email | Personal work email |
| `::ckg` | Gmail | Personal Gmail account |
| `::ckk` | Knospe.org email | Personal domain email |
| `::sup` | Support email | Company support address |
| `::lic` | Licensing email | Licensing department |

### Quick Responses

| Shortcut | Function |
|----------|----------|
| `::hi` | Inserts time-appropriate greeting |
| `::bye` | Inserts sign-off (with weekend wish on Fridays) |

### Ticket Automation

#### Quick SOC Responses

| Shortcut | Function |
|----------|----------|
| `::sa` | SOC Authorized Activity response |
| `::st` | SOC True Positive response |
| `::sf` | SOC False Positive response |

#### Disk Scan Automation

**Usage:** Type `::scan`

**Process:**
1. Opens dialog asking for scan results (pass/fail for each tool)
2. Generates formatted report with:
   - Time-appropriate greeting
   - Scan methodology
   - Results for CHKDSK, SFC, and DISM
   - Professional sign-off
3. Copies to clipboard ready to paste

#### Scheduling Request

**Usage:** Type `::sched`

Opens a form to collect:
- Urgency level
- Time required
- Remote vs onsite
- Engineer requirements
- Participants needed
- Client confirmation status
- Downtime details

### Other Useful Shortcuts

| Shortcut | Function |
|----------|----------|
| `::sfc` | System File Checker command |
| `::dism` | DISM repair command |
| `::chkscan` | Complete disk check sequence |
| `::psone` | PowerShell bypass execution policy |
| `::ntpconfig` | NTP server configuration script |
| `::ip` | Fetches and displays your public IP |
| `::date` | Inserts current date/time |
| `@date` | Inserts ISO format date |
| `::phish` | Inserts phishing education template |
| `::mobilegeo` | Explains mobile IP geolocation inaccuracies |

---

## 📂 Module Documentation

### File Structure

```
work_ahk/
├── main.ahk                    # Main entry point
├── config.ini                  # Your personal configuration (gitignored)
├── config.ini.example          # Template configuration file
├── work_shortcuts.ahk          # Original monolithic script (legacy)
├── README.md                   # This file
├── .gitignore                  # Git ignore rules
└── lib/                        # Module directory
    ├── config.ahk              # Configuration loader
    ├── utilities.ahk           # Helper functions
    ├── email_shortcuts.ahk     # Email automation
    ├── ticket_responses.ahk    # Ticket automation
    ├── system_tools.ahk        # System commands & hotkeys
    └── subnet_calc.ahk         # CIDR / IP+mask calculator (Ctrl+Alt+S)
```

### Module Descriptions

#### `lib/config.ahk`

**Purpose:** Loads and manages configuration from `config.ini`

**Key Features:**
- Validates config file exists
- Provides global `Config` class for accessing settings
- Organized into logical sections (Emails, Paths, URLs, User, Settings)
- Includes fallback defaults

**Usage:**
```ahk
emailAddress := Config.GetEmail("soc")
userName := Config.GetUserName()
timeout := Config.API["http_timeout"]
```

#### `lib/utilities.ahk`

**Purpose:** Common helper functions used across all modules

**Key Functions:**
- `SendText(str)` - Safely sends text input
- `GetTimeGreeting()` - Returns time-appropriate greeting (cached)
- `GetRandomPhrase(type)` - Returns randomized phrases for natural responses
- `UrlEncode(str)` - Properly encodes URL parameters
- `FetchIP()` - Retrieves public IP address
- `OpenPathWithFallback(path, fallbacks)` - Opens paths with fallback options
- `ShowToolTip(message, duration)` - Shows auto-dismissing tooltips

**Constants:**
- `SLEEP_SHORT`, `SLEEP_MEDIUM`, `SLEEP_LONG` - Standardized delays
- `TICKET_TYPE_*` - Ticket type enumerations
- `RESULT_*` - Result type enumerations

#### `lib/email_shortcuts.ahk`

**Purpose:** Email address shortcuts and response templates

**Features:**
- Email address hotstrings (::soc, ::ckr, etc.)
- Time-aware greetings
- Randomized message templates
- Conditional access explanations
- Phishing education content
- Outlook integration

#### `lib/ticket_responses.ahk`

**Purpose:** Ticket automation and response generation

**Features:**
- Interactive ticket generator GUI
- SOC response automation
- Disk scan result formatter
- Vulnerability scan templates
- Scheduling request form
- Intelligent response generation with randomization

**Key Functions:**
- `GenerateTicketText(ticketType, resultType, notes)` - Main ticket generator
- `SendSOCResponse(messageType)` - SOC-specific responses
- `ShowScanDialog()` - Disk scan results collector

#### `lib/system_tools.ahk`

**Purpose:** System commands, utilities, and hotkeys

**Features:**
- System diagnostic command shortcuts
- Network utilities (IP lookup, CVE search)
- Application integrations (Teams, PowerShell)
- Quick access hotkeys
- Path opening with fallbacks
- NTP configuration templates

---

## 🔧 Troubleshooting

### Common Issues

#### "Configuration file not found" Error

**Solution:**
1. Copy `config.ini.example` to `config.ini`
2. Edit with your information
3. Ensure it's in the same directory as `main.ahk`

#### Paths Not Working (General Folder, AHK Folder)

**Solution:**
1. Edit `config.ini` and verify paths are correct
2. The script will automatically try fallback locations:
   - OneDrive folders in different locations
   - Local Documents folder
   - User profile folders

#### Email Shortcuts Not Expanding

**Solution:**
1. Verify you're typing in a text input field
2. Check that the script is running (look for tray icon)
3. Some applications block hotstrings - try in Notepad first

#### Hotkeys Not Working

**Solution:**
1. Check for conflicts with other applications
2. Try reloading the script (right-click tray icon → Reload)
3. Some applications capture hotkeys - try in a different program

#### IP Lookup Returns "Error"

**Solution:**
1. Check internet connection
2. Firewall may be blocking HTTP requests
3. Try visiting https://api.ipify.org in a browser
4. Increase timeout in `config.ini` under `[API]` section

### Debug Mode

To see detailed error messages:

1. Open `main.ahk` in a text editor
2. Add this line after the `#Requires` statement:
   ```ahk
   #Warn All
   ```
3. Save and reload the script

### Getting Help

- Check this README thoroughly
- Review the inline comments in the source files
- Press `Ctrl+Shift+?` while script is running for quick reference
- Check the [AutoHotkey forums](https://www.autohotkey.com/boards/)

---

## 🤝 Contributing

### Reporting Issues

If you encounter bugs or have feature requests:

1. Check existing issues first
2. Provide detailed description
3. Include AutoHotkey version
4. Include relevant config (sanitized!)
5. Describe steps to reproduce

### Contributing Code

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request with clear description

### Coding Guidelines

- Follow existing code style
- Add comments for complex logic
- Update README if adding features
- Test on AutoHotkey v2.0
- Don't commit `config.ini` (use `config.ini.example`)

---

## 📝 Changelog

### Version 2.0.0 (2025-11-23)

**Major Refactor:**
- ✨ Modular architecture with separate files for each feature area
- 🔧 Externalized configuration to `config.ini`
- 🔒 Improved security by removing hardcoded sensitive data
- 🎨 Enhanced error handling and user feedback
- 📚 Comprehensive documentation
- ⚡ Performance improvements (caching, optimized functions)
- 🛠️ Better code organization and maintainability
- 🔍 Path fallback system for cross-machine compatibility
- 🎯 Consistent naming conventions
- 📦 Added `.gitignore` for proper version control

**New Features:**
- Interactive help system (`Ctrl+Shift+?`)
- Improved tray menu with quick access options
- Enhanced tooltip system with configurable durations
- Window detection for Teams integration
- Better URL encoding function
- Validation helpers for user input

**Bug Fixes:**
- Fixed Teams mirror GIF hotstring with window detection
- Fixed silent failures in network operations
- Fixed path issues across different system configurations
- Removed non-functional Cursor AI integration
- Corrected UrlEncode function for special characters

### Version 1.0.0 (Original)

- Initial monolithic script (`work_shortcuts.ahk`)
- Basic email shortcuts
- Ticket automation
- System utilities
- Hotkeys for quick access

---

## 📄 License

This project is intended for personal/internal use. Please respect any company policies and API terms of service when using this tool.

---

## 👤 Author

**Chris Knospe**
IT Support Professional
River Run Computers, Inc.

---

## 🙏 Acknowledgments

- AutoHotkey community for excellent documentation
- River Run Computers team for workflow inspiration
- All contributors and testers

---

**Last Updated:** 2025-11-23
**Version:** 2.0.0

For questions or support, please open an issue in the repository.
