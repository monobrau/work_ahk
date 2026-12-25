# One-step install for Windows: AutoHotkey v2, Python and its packages, config.ini,
# a copy of the app in %LOCALAPPDATA%\WorkShortcuts\app, Startup shortcuts for
# Work Shortcuts and Keeper Fill, a Start menu entry for Keeper Fill, then starts both.
# They are separate apps and share %LOCALAPPDATA%\WorkShortcuts\config.ini, which stays
# outside the app folder an update replaces.
# Run install-windows.cmd from a checkout, or without cloning:
#   irm https://raw.githubusercontent.com/monobrau/work_ahk/main/install-windows.ps1 | iex
# Safe to run again.
$ErrorActionPreference = "Stop"
$RepoOrigin = "https://github.com/monobrau/work_ahk.git"
$PreferredBranch = "main"
$Repo = $PSScriptRoot
if (-not $Repo) { $Repo = "" }
$Config = if ($Repo) { Join-Path $Repo "config.ini" } else { $null }
$MainAhk = if ($Repo) { Join-Path $Repo "main.ahk" } else { $null }
$script:LocalCheckout = $false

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

function Test-LocalGitCheckout {
    if (-not $Repo) { return $false }
    if (-not (Test-Path (Join-Path $Repo "main.ahk"))) { return $false }
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return $false }
    & git -C $Repo rev-parse --is-inside-work-tree 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}

function Get-TrackingBranch {
    # Installed copies always track main so a clone that still defaults to an old
    # agent branch name does not keep updating from that branch after install.
    $preferred = $PreferredBranch
    & git -C $Repo rev-parse --verify --quiet "origin/$preferred" | Out-Null
    if ($LASTEXITCODE -eq 0) { return $preferred }
    $current = (& git -C $Repo rev-parse --abbrev-ref HEAD).Trim()
    if ($current -and $current -ne "HEAD") { return $current }
    return $preferred
}

function Get-GithubMainSha {
    $headers = @{
        "User-Agent" = "WorkShortcuts-Installer"
        "Accept" = "application/vnd.github+json"
    }
    $uri = "https://api.github.com/repos/monobrau/work_ahk/commits/$PreferredBranch"
    $commit = Invoke-RestMethod -Uri $uri -Headers $headers
    $sha = [string]$commit.sha
    if (-not $sha) { throw "GitHub did not return the main commit." }
    return $sha
}

function Expand-GithubZip($zipPath, $staging) {
    $extractRoot = Join-Path $staging "_extract"
    if (Test-Path $extractRoot) { Remove-Item -Recurse -Force $extractRoot }
    New-Item -ItemType Directory -Force -Path $extractRoot | Out-Null
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractRoot -Force
    $children = @(Get-ChildItem -LiteralPath $extractRoot)
    if ($children.Count -eq 1 -and $children[0].PSIsContainer) {
        Get-ChildItem -LiteralPath $children[0].FullName | ForEach-Object {
            Move-Item -LiteralPath $_.FullName -Destination (Join-Path $staging $_.Name)
        }
    } else {
        Get-ChildItem -LiteralPath $extractRoot | ForEach-Object {
            Move-Item -LiteralPath $_.FullName -Destination (Join-Path $staging $_.Name)
        }
    }
    Remove-Item -Recurse -Force $extractRoot
}

function Move-ItemWithRetry($path, $destination, $attempts = 6) {
    $delayMs = 400
    $last = $null
    for ($i = 0; $i -lt $attempts; $i++) {
        try {
            Move-Item -LiteralPath $path -Destination $destination -ErrorAction Stop
            return
        } catch {
            $last = $_
            Start-Sleep -Milliseconds $delayMs
        }
    }
    throw $last
}

function Mirror-AppFolder($staging, $dest) {
    # robocopy /MIR when rename is denied (Explorer/Defender/editor handle). Skip __pycache__.
    $robocopy = Get-Command robocopy.exe -ErrorAction SilentlyContinue
    if (-not $robocopy) { throw "Rename failed and robocopy.exe is not available." }
    if (-not (Test-Path -LiteralPath $dest)) {
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
    }
    & robocopy.exe $staging $dest /MIR /XD __pycache__ /NFL /NDL /NJH /NJS /nc /ns /np | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "robocopy mirror failed with exit $LASTEXITCODE"
    }
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}

function Swap-AppFolder($data, $staging, $dest) {
    $previous = Join-Path $data "app.prev"
    if (Test-Path $previous) { Remove-Item -Recurse -Force $previous }
    $repoMain = if ($Repo) { Join-Path $Repo "main.ahk" } else { $null }
    $repoKeeper = if ($Repo) { Join-Path $Repo "keeper.ahk" } else { $null }
    $repoSc = if ($Repo) { Join-Path $Repo "ScToolLauncher\ScToolLauncher.ahk" } else { $null }
    $destSc = Join-Path $dest "ScToolLauncher\ScToolLauncher.ahk"
    # The folder cannot be replaced while Work Shortcuts, Keeper Fill, or SC Tool
    # Launcher is running from it, and a leftover checkout would keep the hotkeys.
    Stop-ShortcutHosts @(
        $repoMain,
        $repoKeeper,
        $repoSc,
        (Join-Path $dest "main.ahk"),
        (Join-Path $dest "keeper.ahk"),
        $destSc,
        "workshortcuts.keeper_win",
        "workshortcuts.keeper_setup",
        "gui\launch.py",
        "gui/launch.py"
    )
    try {
        if (Test-Path -LiteralPath $dest) {
            Move-ItemWithRetry $dest $previous
        }
        Move-ItemWithRetry $staging $dest
    } catch {
        Write-Host "Rename swap failed ($($_.Exception.Message)); mirroring with robocopy."
        if ((Test-Path -LiteralPath $dest) -and -not (Test-Path -LiteralPath $previous)) {
            Copy-Item -LiteralPath $dest -Destination $previous -Recurse -Force
        }
        if ((Test-Path -LiteralPath $previous) -and -not (Test-Path -LiteralPath $dest)) {
            Move-ItemWithRetry $previous $dest
        }
        Mirror-AppFolder $staging $dest
    }
    if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Recurse -Force }
}

function Install-RuntimeFromGithub {
    $sha = Get-GithubMainSha
    $branch = $PreferredBranch
    $origin = $RepoOrigin
    $data = Join-Path $env:LOCALAPPDATA "WorkShortcuts"
    $dest = Join-Path $data "app"
    New-Item -ItemType Directory -Force -Path $data | Out-Null
    $staging = Join-Path $data "app.next"
    if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
    New-Item -ItemType Directory -Force -Path $staging | Out-Null
    $zip = Join-Path $data "app.zip"
    $headers = @{ "User-Agent" = "WorkShortcuts-Installer" }
    $uri = "https://github.com/monobrau/work_ahk/archive/$sha.zip"
    Write-Host "Downloading $PreferredBranch ($($sha.Substring(0, 7))) from GitHub..."
    Invoke-WebRequest -Uri $uri -Headers $headers -OutFile $zip
    try {
        Expand-GithubZip $zip $staging
    } finally {
        if (Test-Path $zip) { Remove-Item -Force $zip }
    }
    if (-not (Test-Path (Join-Path $staging "main.ahk"))) {
        throw "The downloaded copy is not Work Shortcuts."
    }
    Swap-AppFolder $data $staging $dest
    $json = @{ sha = $sha; branch = $branch; origin = $origin } | ConvertTo-Json -Compress
    [IO.File]::WriteAllText((Join-Path $data "install.json"), $json + "`n", (New-Object Text.UTF8Encoding $false))
    Write-Host "Installed $dest at $($sha.Substring(0, 7)) ($branch)"
    return $dest
}

function Install-RuntimeFromCheckout {
    $sha = (& git -C $Repo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $sha) { throw "Install from a git checkout so the update check knows which commit this is." }
    $branch = Get-TrackingBranch
    $origin = (& git -C $Repo remote get-url origin).Trim()
    $data = Join-Path $env:LOCALAPPDATA "WorkShortcuts"
    $dest = Join-Path $data "app"
    New-Item -ItemType Directory -Force -Path $data | Out-Null
    $userConfig = Join-Path $data "config.ini"
    if ($Config -and (Test-Path $Config) -and -not (Test-Path $userConfig)) {
        Copy-Item $Config $userConfig
        Write-Host "Copied settings to $userConfig"
    }
    $dirty = & git -C $Repo status --porcelain --untracked-files=no
    if ($dirty) {
        Write-Host "This checkout has uncommitted changes. The installed copy is the last commit, so those edits stay here."
    }
    $staging = Join-Path $data "app.next"
    if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
    New-Item -ItemType Directory -Force -Path $staging | Out-Null
    $archive = Join-Path $data "app.tar"
    & git -C $Repo archive --format=tar -o $archive HEAD
    if ($LASTEXITCODE -ne 0) { throw "Could not archive this commit." }
    & tar -xf $archive -C $staging
    if ($LASTEXITCODE -ne 0) { throw "Could not unpack the app." }
    Remove-Item -Force $archive
    Swap-AppFolder $data $staging $dest
    $json = @{ sha = $sha; branch = $branch; origin = $origin } | ConvertTo-Json -Compress
    [IO.File]::WriteAllText((Join-Path $data "install.json"), $json + "`n", (New-Object Text.UTF8Encoding $false))
    Write-Host "Installed $dest at $($sha.Substring(0, 7)) ($branch)"
    return $dest
}

function Install-Runtime {
    if ($script:LocalCheckout) {
        return Install-RuntimeFromCheckout
    }
    return Install-RuntimeFromGithub
}

function Stop-ShortcutHosts([string[]]$needles) {
    $procs = @(Get-CimInstance Win32_Process | Where-Object {
        $cmd = $_.CommandLine
        if (-not $cmd -or $_.ProcessId -eq $PID) { return $false }
        foreach ($needle in $needles) {
            if ($needle -and $cmd -like "*$needle*") { return $true }
        }
        return $false
    })
    foreach ($proc in $procs) {
        Write-Host "Stopping $($proc.Name) ($($proc.ProcessId))"
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }
    if ($procs.Count -gt 0) { Start-Sleep -Seconds 1 }
}

function Save-AppShortcut($path, $script, [string]$extraArgs, [string]$description, [string]$icon) {
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = $ahk
    if ($extraArgs) { $link.Arguments = "`"$script`" $extraArgs" } else { $link.Arguments = "`"$script`"" }
    $link.WorkingDirectory = Split-Path $script
    $link.Description = $description
    if ($icon -and (Test-Path -LiteralPath $icon)) { $link.IconLocation = "$icon,0" }
    $link.Save()
}

function Find-Pyw {
    $py = Find-PyLauncher
    if ($py) {
        $pyw = Join-Path (Split-Path $py) "pyw.exe"
        if (Test-Path $pyw) { return $pyw }
    }
    Find-First @("$env:LOCALAPPDATA\Programs\Python\Launcher\pyw.exe", "$env:windir\pyw.exe")
}

function Write-UserConfigFromExample($examplePath, $userConfig) {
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
    $lines = foreach ($line in Get-Content $examplePath) {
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
    [IO.File]::WriteAllLines($userConfig, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
    Write-Host "Saved $userConfig. Change the other emails and paths in it, or in the editor's Config tab."
}

$script:LocalCheckout = Test-LocalGitCheckout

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

Step "Install the app outside this checkout"
$shell = New-Object -ComObject WScript.Shell
$App = Install-Runtime
$repoMain = $MainAhk
$repoKeeper = if ($Repo) { Join-Path $Repo "keeper.ahk" } else { $null }
$repoSc = if ($Repo) { Join-Path $Repo "ScToolLauncher\ScToolLauncher.ahk" } else { $null }
$MainAhk = Join-Path $App "main.ahk"
$KeeperAhk = Join-Path $App "keeper.ahk"
$ScAhk = Join-Path $App "ScToolLauncher\ScToolLauncher.ahk"
$keeperIcon = Join-Path $App "linux\data\icons\keeper-fill.ico"

Step "Settings (config.ini)"
$userConfig = Join-Path $env:LOCALAPPDATA "WorkShortcuts\config.ini"
New-Item -ItemType Directory -Force -Path (Split-Path $userConfig) | Out-Null
if (Test-Path $userConfig) {
    Write-Host "Keeping the existing $userConfig"
} elseif ($Config -and (Test-Path $Config)) {
    Copy-Item $Config $userConfig
    Write-Host "Copied settings to $userConfig"
} else {
    $example = Find-First @(
        (Join-Path $App "config.ini.example"),
        $(if ($Repo) { Join-Path $Repo "config.ini.example" } else { $null })
    )
    if (-not $example) { throw "config.ini.example was not found in the installed app." }
    Write-UserConfigFromExample $example $userConfig
}

function Shortcut-Mentions($link, $needle) {
    if (-not $needle) { return $false }
    $hay = ("{0}`n{1}" -f $link.TargetPath, $link.Arguments)
    return $hay.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0
}

Step "Python packages (Keeper Fill and the hotstring editor)"
& $py -3 -m pip install --user --upgrade -r (Join-Path $App "linux\requirements-windows.txt")
if ($LASTEXITCODE -ne 0) { throw "pip install failed (exit $LASTEXITCODE)." }

Step "Start at login"
$startup = [Environment]::GetFolderPath("Startup")
Save-AppShortcut (Join-Path $startup "Work Shortcuts.lnk") $MainAhk "" "Start Work Shortcuts" ""
Save-AppShortcut (Join-Path $startup "Keeper Fill.lnk") $KeeperAhk "" "Start Keeper Fill" $keeperIcon
$hadScStartup = $false
Get-ChildItem $startup -Filter *.lnk | ForEach-Object {
    $link = $shell.CreateShortcut($_.FullName)
    if (Shortcut-Mentions $link $repoMain) {
        Save-AppShortcut $_.FullName $MainAhk "" $link.Description ""
    } elseif (Shortcut-Mentions $link $repoKeeper) {
        $extra = ""
        if ($link.Arguments -like "*show*") { $extra = "show" }
        Save-AppShortcut $_.FullName $KeeperAhk $extra $link.Description $keeperIcon
    } elseif ((Shortcut-Mentions $link $repoSc) -or ($_.BaseName -match 'SC Tool|ScToolLauncher')) {
        $hadScStartup = $true
        Save-AppShortcut $_.FullName $ScAhk "" $link.Description ""
    }
}
if ($hadScStartup -or (Test-Path (Join-Path $startup "SC Tool Launcher.lnk"))) {
    Save-AppShortcut (Join-Path $startup "SC Tool Launcher.lnk") $ScAhk "" "Start SC Tool Launcher" ""
}
Write-Host "Startup shortcuts point at $App (not the git checkout)"

Step "Start menu"
$programs = [Environment]::GetFolderPath("Programs")
Save-AppShortcut (Join-Path $programs "Keeper Fill.lnk") $KeeperAhk "show" "Start Keeper Fill" $keeperIcon
Write-Host "Added Keeper Fill.lnk to the Start menu"

Step "Starting Work Shortcuts and Keeper Fill"
Start-Process $ahk -ArgumentList "/restart", "`"$MainAhk`"" -WorkingDirectory $App
Start-Process $ahk -ArgumentList "/restart", "`"$KeeperAhk`"", "show" -WorkingDirectory $App
if ($hadScStartup -or (Test-Path (Join-Path $startup "SC Tool Launcher.lnk"))) {
    Start-Process $ahk -ArgumentList "/restart", "`"$ScAhk`"" -WorkingDirectory (Split-Path $ScAhk)
}

Step "Done"
Write-Host "Apps now run from $App. Keep the git checkout for editing; do not start main.ahk or keeper.ahk from it."
Write-Host "Keeper Fill Setup opens in a few seconds if Keeper is not signed in yet; follow its steps."
Write-Host "Keeper Fill: Ctrl+Alt+Shift+K searches the vault."
Write-Host "Hotstrings: tray icon > Edit Hotstrings..."
Write-Host "To migrate another machine that still starts from the checkout: run install-windows.cmd again."
