# One-step install for Windows: AutoHotkey v2, Python and its packages, config.ini,
# Startup shortcuts for Work Shortcuts and Keeper Fill, a Start menu entry for
# Keeper Fill, then starts both. They are separate apps and share config.ini.
# Run install-windows.cmd, or: powershell -ExecutionPolicy Bypass -File install-windows.ps1
# Safe to run again.
$ErrorActionPreference = "Stop"
$Repo = $PSScriptRoot
$Config = Join-Path $Repo "config.ini"
$MainAhk = Join-Path $Repo "main.ahk"

function Step($text) { Write-Host ""; Write-Host "==> $text" -ForegroundColor Cyan }

function Find-First($paths) {
    foreach ($path in $paths) { if ($path -and (Test-Path $path)) { return $path } }
    return $null
}

function Install-WithWinget($id, $name, [string[]]$extra = @()) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw "winget is not available. Install $name by hand, then run this again."
    }
    winget install -e --id $id --accept-package-agreements --accept-source-agreements @extra
}

function Find-AutoHotkey {
    Find-First @(
        "$env:LOCALAPPDATA\Programs\AutoHotkey\v2\AutoHotkey64.exe",
        "$env:ProgramFiles\AutoHotkey\v2\AutoHotkey64.exe"
    )
}

function Find-PyLauncher {
    $cmd = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    Find-First @("$env:LOCALAPPDATA\Programs\Python\Launcher\py.exe", "$env:windir\py.exe")
}

function Find-Pyw {
    $py = Find-PyLauncher
    if ($py) {
        $pyw = Join-Path (Split-Path $py) "pyw.exe"
        if (Test-Path $pyw) { return $pyw }
    }
    Find-First @("$env:LOCALAPPDATA\Programs\Python\Launcher\pyw.exe", "$env:windir\pyw.exe")
}

Step "AutoHotkey v2"
$ahk = Find-AutoHotkey
if (-not $ahk) {
    Install-WithWinget "AutoHotkey.AutoHotkey" "AutoHotkey v2 (autohotkey.com)"
    $ahk = Find-AutoHotkey
    if (-not $ahk) { throw "AutoHotkey installed, but AutoHotkey64.exe was not found. Run this again." }
}
Write-Host "Using $ahk"

Step "Python 3"
$py = Find-PyLauncher
if (-not $py) {
    Install-WithWinget "Python.Python.3.13" "Python 3 (python.org)" @("--scope", "user")
    $py = Find-PyLauncher
    if (-not $py) { throw "Python installed, but the py launcher was not found. Run this again." }
}
Write-Host "Using $py"

Step "Python packages (Keeper Fill and the hotstring editor)"
& $py -3 -m pip install --user --upgrade -r (Join-Path $Repo "linux\requirements-windows.txt")
if ($LASTEXITCODE -ne 0) { throw "pip install failed (exit $LASTEXITCODE)." }

Step "Settings (config.ini)"
if (Test-Path $Config) {
    Write-Host "Keeping the existing $Config"
} else {
    $fullName = (Read-Host "Your full name").Trim()
    $workEmail = (Read-Host "Your work email").Trim()
    $keeperEmail = (Read-Host "Keeper sign-in email [$workEmail]").Trim()
    if (-not $keeperEmail) { $keeperEmail = $workEmail }
    $firstName = ""
    if ($fullName) { $firstName = ($fullName -split '\s+')[0] }
    $values = @{
        "User|full_name" = $fullName
        "User|first_name" = $firstName
        "Emails|personal_riverrun" = $workEmail
        "Keeper|email" = $keeperEmail
    }
    $section = ""
    $lines = foreach ($line in Get-Content (Join-Path $Repo "config.ini.example")) {
        $text = $line.Trim()
        if ($text -match '^\[(.+)\]$') {
            $section = $Matches[1]
        } elseif (-not $text.StartsWith(";") -and $text -match '^([^=]+)=') {
            $key = $Matches[1].Trim()
            $value = $values["$section|$key"]
            if ($value) { $line = "$key=$value" }
        }
        $line
    }
    # No byte-order mark: Python's configparser would read it as part of the first line.
    [IO.File]::WriteAllLines($Config, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
    Write-Host "Saved $Config. Change the other emails and paths in it, or in the editor's Config tab."
}

Step "Start at login"
$startup = [Environment]::GetFolderPath("Startup")
$shell = New-Object -ComObject WScript.Shell
$existing = Get-ChildItem $startup -Filter *.lnk | Where-Object {
    $link = $shell.CreateShortcut($_.FullName)
    ($link.TargetPath + " " + $link.Arguments) -like "*$MainAhk*"
}
if ($existing) {
    Write-Host "Already starts at login ($($existing[0].Name))"
} else {
    $link = $shell.CreateShortcut((Join-Path $startup "Work Shortcuts.lnk"))
    $link.TargetPath = $ahk
    $link.Arguments = "`"$MainAhk`""
    $link.WorkingDirectory = $Repo
    $link.Save()
    Write-Host "Added Work Shortcuts.lnk to your Startup folder"
}
$KeeperAhk = Join-Path $Repo "keeper.ahk"
$keeperIcon = Join-Path $Repo "linux\data\icons\keeper-fill.ico"
$keeperStartup = Get-ChildItem $startup -Filter *.lnk | Where-Object {
    $link = $shell.CreateShortcut($_.FullName)
    ($link.TargetPath + " " + $link.Arguments) -like "*$KeeperAhk*"
}
if ($keeperStartup) {
    Write-Host "Keeper Fill already starts at login ($($keeperStartup[0].Name))"
} else {
    $link = $shell.CreateShortcut((Join-Path $startup "Keeper Fill.lnk"))
    $link.TargetPath = $ahk
    $link.Arguments = "`"$KeeperAhk`""
    $link.WorkingDirectory = $Repo
    $link.Description = "Start Keeper Fill"
    if (Test-Path -LiteralPath $keeperIcon) { $link.IconLocation = "$keeperIcon,0" }
    $link.Save()
    Write-Host "Added Keeper Fill.lnk to your Startup folder"
}

Step "Start menu"
$programs = [Environment]::GetFolderPath("Programs")
$keeper = $shell.CreateShortcut((Join-Path $programs "Keeper Fill.lnk"))
$keeper.TargetPath = $ahk
$keeper.Arguments = "`"$KeeperAhk`" show"
$keeper.WorkingDirectory = $Repo
$keeper.Description = "Start Keeper Fill"
if (Test-Path -LiteralPath $keeperIcon) { $keeper.IconLocation = "$keeperIcon,0" }
$keeper.Save()
Write-Host "Added Keeper Fill.lnk to the Start menu"

Step "Starting Work Shortcuts and Keeper Fill"
Start-Process $ahk -ArgumentList "/restart", "`"$MainAhk`"" -WorkingDirectory $Repo
Start-Process $ahk -ArgumentList "/restart", "`"$KeeperAhk`"", "show" -WorkingDirectory $Repo

Step "Done"
Write-Host "Keeper Fill Setup opens in a few seconds if Keeper is not signed in yet; follow its steps."
Write-Host "Keeper Fill: Ctrl+Alt+Shift+K searches the vault."
Write-Host "Hotstrings: tray icon > Edit Hotstrings..."
