#Requires -Version 5.1
<#
    Pester coverage for VulnSoftwareUpdate TeamViewer branch selection,
    version compare helpers, catalog wiring, and 7-bit ASCII.
#>

BeforeAll {
    if (-not $env:ProgramData) {
        $env:ProgramData = Join-Path ([IO.Path]::GetTempPath()) 'VulnSoftwareUpdate-pester'
        New-Item -ItemType Directory -Force -Path $env:ProgramData | Out-Null
    }
    $script:VulnScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'Update-VulnSoftware.ps1'
    . $script:VulnScript
}

Describe 'TeamViewer fixed-version branch selection' {
    It 'targets 15.84.7 for modern Windows on the 15.x Full client' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'15.70.1') -Edition Full -Arch x64 -LegacyOs:$false
        $t.Branch | Should -Be '15'
        $t.FixedText | Should -Be '15.84.7'
        (Compare-VulnVersion -Left $t.FixedVersion -Right '15.84.7') | Should -Be 0
        $t.FixedVersion.Revision | Should -BeGreaterOrEqual 0
        $t.CanDownload | Should -BeTrue
        $t.Url | Should -Match 'TeamViewer_Setup_x64\.exe'
        $t.ManualReason | Should -BeNullOrEmpty
    }

    It 'targets 15.84.7 Host x64 download on modern Windows' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'15.80.0') -Edition Host -Arch x64 -LegacyOs:$false
        $t.FixedText | Should -Be '15.84.7'
        $t.Url | Should -Match 'TeamViewer_Host_Setup_x64\.exe'
        $t.WingetId | Should -Be 'TeamViewer.TeamViewer.Host'
    }

    It 'targets 15.64.12 on legacy Windows 7/8 hosts' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'15.60.0') -Edition Host -Arch x64 -LegacyOs:$true
        $t.Branch | Should -Be '15.64'
        $t.FixedText | Should -Be '15.64.12'
        $t.Url | Should -Match 'version_15x/15\.64\.12/TeamViewer_Host_Setup_x64\.exe'
    }

    It 'keeps 14.7 Full MANUAL even on Win7/8 (does not jump to 15.64.12)' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'14.7.10000') -Edition Full -Arch x64 -LegacyOs:$true
        $t.Branch | Should -Be '14.7'
        $t.FixedText | Should -Be '14.7.48883'
        $t.CanDownload | Should -BeFalse
        $t.ManualReason | Should -Match 'in-product update only'
        $t.Url | Should -BeNullOrEmpty
    }

    It 'keeps 13.2 Full MANUAL on Win7/8' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'13.2.10000') -Edition Full -Arch x86 -LegacyOs:$true
        $t.CanDownload | Should -BeFalse
        $t.FixedText | Should -Be '13.2.36233'
        $t.ManualReason | Should -Match 'in-product update only'
    }

    It 'still downloads 14.7 Host on Win7/8 to the 14.7 floor' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'14.7.10000') -Edition Host -Arch x86 -LegacyOs:$true
        $t.CanDownload | Should -BeTrue
        $t.FixedText | Should -Be '14.7.48883'
        $t.Url | Should -Match 'version_14x/TeamViewer_Host_Setup\.exe'
    }

    It 'marks 14.7 Full Client as MANUAL in-product only' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'14.7.10000') -Edition Full -Arch x64 -LegacyOs:$false
        $t.Branch | Should -Be '14.7'
        $t.FixedText | Should -Be '14.7.48883'
        $t.CanDownload | Should -BeFalse
        $t.ManualReason | Should -Match 'in-product update only'
    }

    It 'allows 14.7 Host download to 14.7.48883' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'14.7.10000') -Edition Host -Arch x86 -LegacyOs:$false
        $t.CanDownload | Should -BeTrue
        (Compare-VulnVersion -Left $t.FixedVersion -Right '14.7.48883') | Should -Be 0
        $t.Url | Should -Match 'version_14x/TeamViewer_Host_Setup\.exe'
    }

    It 'marks 13.2 Full Client as MANUAL and Host as downloadable' {
        $full = Get-TeamViewerFixedTarget -InstalledVersion ([version]'13.2.10000') -Edition Full -Arch x64 -LegacyOs:$false
        $full.CanDownload | Should -BeFalse
        $full.FixedText | Should -Be '13.2.36233'
        $full.ManualReason | Should -Match 'in-product update only'

        $hostTv = Get-TeamViewerFixedTarget -InstalledVersion ([version]'13.2.10000') -Edition Host -Arch x86 -LegacyOs:$false
        $hostTv.CanDownload | Should -BeTrue
        $hostTv.Url | Should -Match 'version_13x/TeamViewer_Host_Setup\.exe'
    }

    It 'rejects unsupported majors as MANUAL' {
        $t = Get-TeamViewerFixedTarget -InstalledVersion ([version]'12.0.5') -Edition Full -Arch x64 -LegacyOs:$false
        $t.CanDownload | Should -BeFalse
        $t.ManualReason | Should -Match 'Unsupported TeamViewer major 12'
    }
}

Describe 'TeamViewer preferred install selection' {
    It 'prefers Host over Full even when Full has a higher DisplayVersion' {
        $rows = @(
            [pscustomobject]@{ Edition = 'Full'; DisplayVersion = '15.84.7'; DisplayName = 'TeamViewer' }
            [pscustomobject]@{ Edition = 'Host'; DisplayVersion = '15.70.0'; DisplayName = 'TeamViewer Host' }
        )
        $pick = Select-TeamViewerPreferredInstall -Rows $rows
        $pick.Edition | Should -Be 'Host'
        $pick.DisplayVersion | Should -Be '15.70.0'
    }

    It 'picks the newest Host when multiple Host rows exist' {
        $rows = @(
            [pscustomobject]@{ Edition = 'Host'; DisplayVersion = '15.60.0'; DisplayName = 'TeamViewer Host' }
            [pscustomobject]@{ Edition = 'Host'; DisplayVersion = '15.70.0'; DisplayName = 'TeamViewer Host' }
        )
        $pick = Select-TeamViewerPreferredInstall -Rows $rows
        $pick.DisplayVersion | Should -Be '15.70.0'
    }

    It 'survives mixed x86/x64 and stale uninstall rows with odd DisplayVersion' {
        $rows = @(
            [pscustomobject]@{ Edition = 'Full'; DisplayVersion = '15.76.5'; DisplayName = 'TeamViewer'; Hive = 'WOW6432Node' }
            [pscustomobject]@{ Edition = 'Full'; DisplayVersion = '15.40.0'; DisplayName = 'TeamViewer'; Hive = 'HKLM64' }
            [pscustomobject]@{ Edition = 'Full'; DisplayVersion = 'TeamViewer 15'; DisplayName = 'TeamViewer'; Hive = 'stale' }
            [pscustomobject]@{ Edition = 'Full'; DisplayVersion = $null; DisplayName = 'TeamViewer'; Hive = 'empty' }
        )
        { $script:pickMixed = Select-TeamViewerPreferredInstall -Rows $rows } | Should -Not -Throw
        $script:pickMixed.DisplayVersion | Should -Be '15.76.5'
    }

    It 'RENO-APP1: registry 15.76.5 + file 15.76.5.0 x86 rows do not throw' {
        # Matches Get-TeamViewerInstall when uninstall InstallLocation is empty/mismatched
        # so both the WOW6432Node EXE entry and the Program Files (x86) file probe remain.
        $rows = @(
            [pscustomobject]@{
                Edition         = 'Full'
                DisplayVersion  = '15.76.5'
                DisplayName     = 'TeamViewer'
                InstallLocation = 'C:\Program Files (x86)\TeamViewer'
                ExePath         = 'C:\Program Files (x86)\TeamViewer\TeamViewer.exe'
                Hive            = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
                IsMsi           = $false
            }
            [pscustomobject]@{
                Edition         = 'Full'
                DisplayVersion  = '15.76.5.0'
                DisplayName     = 'TeamViewer'
                InstallLocation = 'C:\Program Files (x86)\TeamViewer'
                ExePath         = 'C:\Program Files (x86)\TeamViewer\TeamViewer.exe'
                Hive            = 'File'
                IsMsi           = $false
            }
        )
        { $script:pickReno = Select-TeamViewerPreferredInstall -Rows $rows } | Should -Not -Throw
        $script:pickReno | Should -Not -BeNullOrEmpty
        $script:pickReno.DisplayVersion | Should -Match '^15\.76\.5'
        $installed = ConvertTo-VulnVersion '15.76.5.0'
        $target = Get-TeamViewerFixedTarget -InstalledVersion $installed -Edition Full -Arch x86 -LegacyOs:$false
        { $null = Test-VulnVersionOlder -Left $installed -Right $target.FixedVersion } | Should -Not -Throw
        (Test-VulnVersionOlder -Left $installed -Right $target.FixedVersion) | Should -BeTrue
        $target.Url | Should -Match 'TeamViewer_Setup\.exe$'
    }

    It 'RENO-APP1: single registry row alone still selects without Sort-Object' {
        $rows = @(
            [pscustomobject]@{
                Edition         = 'Full'
                DisplayVersion  = '15.76.5'
                DisplayName     = 'TeamViewer'
                InstallLocation = 'C:\Program Files (x86)\TeamViewer'
                ExePath         = 'C:\Program Files (x86)\TeamViewer\TeamViewer.exe'
                Hive            = 'WOW6432Node'
                IsMsi           = $false
            }
        )
        { $script:pickOne = Select-TeamViewerPreferredInstall -Rows $rows } | Should -Not -Throw
        $script:pickOne.DisplayVersion | Should -Be '15.76.5'
    }

    It 'does not use Sort-Object with Version typed keys in TeamViewer helpers' {
        $raw = Get-Content -LiteralPath $script:VulnScript -Raw
        $raw | Should -Match 'Select-VulnNewestItem'
        $raw | Should -Match 'Get-VulnVersionSortKey'
        $tvFn = [regex]::Match($raw, '(?s)function Select-TeamViewerPreferredInstall \{.*?^\}', 'Multiline').Value
        $tvFn | Should -Not -BeNullOrEmpty
        # Comments may mention Sort-Object; the function body must not invoke it.
        $tvFn | Should -Not -Match '(?m)^\s*[^#\r\n]*\|?\s*Sort-Object'
        $tvFn | Should -Match 'Select-VulnNewestItem'
    }
}

Describe 'TeamViewer version compare' {
    It 'normalizes every parsed version to four parts (PS 5.1 -lt safety)' {
        foreach ($text in @('15.84.7', '15.76.5.0', '14.7.48883', '9.0.259122')) {
            $v = ConvertTo-VulnVersion $text
            $v | Should -Not -BeNullOrEmpty
            $v.Build | Should -BeGreaterOrEqual 0
            $v.Revision | Should -BeGreaterOrEqual 0
        }
    }

    It 'RENO-APP1: 4-part FileVersion vs 3-part floor does not throw and is behind' {
        # Real shape: DisplayVersion 15.76.5, FileVersion/ProductVersion 15.76.5.0,
        # fixed floor [version]15.84.7. Windows PowerShell 5.1 LanguagePrimitives
        # throws "Argument types do not match" when comparing mismatched field counts.
        $fileVer = ConvertTo-VulnVersion '15.76.5.0'
        $displayVer = ConvertTo-VulnVersion '15.76.5'
        $floor = ConvertTo-VulnVersion '15.84.7'
        $fileVer.Revision | Should -Be 0
        $displayVer.Revision | Should -Be 0
        $floor.Revision | Should -Be 0
        { $null = Test-VulnVersionOlder -Left $fileVer -Right $floor } | Should -Not -Throw
        { $null = Test-VulnVersionOlder -Left $displayVer -Right $floor } | Should -Not -Throw
        (Test-VulnVersionOlder -Left $fileVer -Right $floor) | Should -BeTrue
        (Test-VulnVersionOlder -Left $displayVer -Right $floor) | Should -BeTrue
        (Test-VulnVersionOlder -Left $floor -Right $fileVer) | Should -BeFalse
    }

    It 'RENO-APP1 Full x86 install shape selects target download for 32-bit setup' {
        $installed = ConvertTo-VulnVersion '15.76.5.0'
        $t = Get-TeamViewerFixedTarget -InstalledVersion $installed -Edition Full -Arch x86 -LegacyOs:$false
        $t.FixedText | Should -Be '15.84.7'
        $t.CanDownload | Should -BeTrue
        $t.Url | Should -Match 'TeamViewer_Setup\.exe$'
        $t.Url | Should -Not -Match 'x64'
        (Test-VulnVersionOlder -Left $installed -Right $t.FixedVersion) | Should -BeTrue
    }

    It 'treats 15.84.7 as current against the fixed floor' {
        $installed = ConvertTo-VulnVersion '15.84.7'
        $fixed = ConvertTo-VulnVersion '15.84.7'
        (Test-VulnVersionOlder -Left $installed -Right $fixed) | Should -BeFalse
        (Compare-VulnVersion -Left $installed -Right $fixed) | Should -Be 0
    }

    It 'flags 15.70.0 as needing the 15.84.7 floor' {
        $installed = ConvertTo-VulnVersion '15.70.0'
        $fixed = ConvertTo-VulnVersion '15.84.7'
        (Test-VulnVersionOlder -Left $installed -Right $fixed) | Should -BeTrue
    }

    It 'accepts a newer patch above the fixed floor' {
        $installed = ConvertTo-VulnVersion '15.84.8'
        $fixed = ConvertTo-VulnVersion '15.84.7'
        (Test-VulnVersionOlder -Left $installed -Right $fixed) | Should -BeFalse
        (Compare-VulnVersion -Left $installed -Right $fixed) | Should -BeGreaterThan 0
    }

    It 'parses four-part 14.7 and 13.2 fixed versions' {
        (Compare-VulnVersion -Left (ConvertTo-VulnVersion '14.7.48883') -Right '14.7.48883') | Should -Be 0
        (Compare-VulnVersion -Left (ConvertTo-VulnVersion '13.2.36233') -Right '13.2.36233') | Should -Be 0
        (Test-VulnVersionOlder -Left (ConvertTo-VulnVersion '14.7.40000') -Right '14.7.48883') | Should -BeTrue
    }

    It 'compares legacy 15.64.12 correctly' {
        (Test-VulnVersionOlder -Left (ConvertTo-VulnVersion '15.64.11') -Right '15.64.12') | Should -BeTrue
        (Test-VulnVersionOlder -Left (ConvertTo-VulnVersion '15.64.12') -Right '15.64.12') | Should -BeFalse
    }
}

Describe 'TeamViewer installer idle wait and 1618 retry' {
    It 'treats exit 1618 and busy text as installer-busy' {
        (Test-InstallerExitCodeBusy -ExitCode 1618) | Should -BeTrue
        (Test-InstallerExitCodeBusy -ExitCode 0 -StdOut 'Another installation is already in progress. Try again later.') | Should -BeTrue
        (Test-InstallerExitCodeBusy -ExitCode 0 -StdErr 'ERROR_INSTALL_ALREADY_RUNNING') | Should -BeTrue
        (Test-InstallerExitCodeBusy -ExitCode 0 -StdOut 'ok') | Should -BeFalse
        (Test-InstallerExitCodeBusy -ExitCode 2) | Should -BeFalse
    }

    It 'polls after vendor exit 2 (ISC-FISC24 handoff) but not after 0' {
        (Test-TeamViewerShouldPollAfterVendorExit -ExitCode 2) | Should -BeTrue
        (Test-TeamViewerShouldPollAfterVendorExit -ExitCode 0) | Should -BeFalse
        (Test-TeamViewerShouldPollAfterVendorExit -ExitCode 1) | Should -BeFalse
    }

    It 'wires MSI idle wait, version poll, and winget 1618 retry helpers' {
        $raw = Get-Content -LiteralPath $script:VulnScript -Raw
        $raw | Should -Match 'function Wait-WindowsInstallerIdle'
        $raw | Should -Match 'function Test-WindowsInstallerBusy'
        $raw | Should -Match 'function Wait-TeamViewerVersionAtLeast'
        $raw | Should -Match 'Test-InstallerExitCodeBusy'
        $raw | Should -Match 'Wait-WindowsInstallerIdle -TimeoutSec 600'
        $raw | Should -Match 'Wait-TeamViewerVersionAtLeast -MinVersion'
        $raw | Should -Match 'winget/msiexec 1618'
        $raw | Should -Match 'No direct vendor-MSI fallback'
        $raw | Should -Not -Match '(?-i)@\(\$(rows|all|hostRows|hits|unique|script:Results|list)\)'
    }
}

Describe 'TeamViewer service preserve-after-update' {
    It 'does not restart when prior snapshot was Stopped/Manual (RENO-APP1 shape)' {
        $snap = @(
            [pscustomobject]@{
                Name       = 'TeamViewer'
                Status     = 'Stopped'
                StartType  = 'Manual'
                WasRunning = $false
            }
        )
        (Test-TeamViewerServiceShouldRestart -PriorSnapshot $snap) | Should -BeFalse
    }

    It 'restarts only when prior snapshot was Running' {
        $snap = @(
            [pscustomobject]@{
                Name       = 'TeamViewer'
                Status     = 'Running'
                StartType  = 'Auto'
                WasRunning = $true
            }
        )
        (Test-TeamViewerServiceShouldRestart -PriorSnapshot $snap) | Should -BeTrue
    }

    It 'wires snapshot capture and conditional sync (no unconditional Restart-TeamViewerService)' {
        $raw = Get-Content -LiteralPath $script:VulnScript -Raw
        $raw | Should -Match 'function Get-TeamViewerServiceSnapshot'
        $raw | Should -Match 'function Sync-TeamViewerServiceAfterUpdate'
        $raw | Should -Match 'leaving it as is'
        $raw | Should -Match 'Get-TeamViewerServiceSnapshot'
        $raw | Should -Match 'Sync-TeamViewerServiceAfterUpdate -PriorSnapshot'
        $raw | Should -Not -Match 'function Restart-TeamViewerService'
        $raw | Should -Not -Match 'Restart-TeamViewerService \|'
    }
}

Describe 'Vuln error diagnostics' {
    It 'Format-VulnErrorDetail includes type, line, and stack' {
        $err = $null
        try { throw [ArgumentException]::new('Argument types do not match') }
        catch { $err = $_ }
        $info = Format-VulnErrorDetail -ErrorRecord $err
        $info.Brief | Should -Match 'ArgumentException'
        $info.Brief | Should -Match 'Argument types do not match'
        $info.Brief | Should -Match 'line'
        $info.TypeName | Should -Match 'ArgumentException'
        $info.ScriptStackTrace | Should -Not -BeNullOrEmpty
        $info.Line | Should -Match '^\d+$'
    }
}

Describe 'VulnSoftwareUpdate catalog and script standards' {
    It 'includes TeamViewer in the default non-browser catalog' {
        $cat = @(Get-VulnCatalog)
        $tv = @($cat | Where-Object { $_.Id -eq 'TeamViewer' })
        $tv.Count | Should -Be 1
        $tv[0].Method | Should -Be 'TeamViewer'
        $tv[0].OptionalGroup | Should -BeNullOrEmpty
        @($cat | Where-Object { $_.OptionalGroup -eq 'Browsers' }).Id | Should -Not -Contain 'TeamViewer'
    }

    It 'is version 1.4.19, emits RESULT, and stays 7-bit ASCII' {
        $ScriptVersion | Should -Be '1.4.19'
        $CatalogUpdated | Should -Match '^\d{4}-\d{2}-\d{2}$'
        $raw = Get-Content -LiteralPath $script:VulnScript -Raw
        $raw | Should -Match 'RESULT:'
        $raw | Should -Match 'Id = ''TeamViewer'''
        $raw | Should -Match 'CVE-2026-125690'
        $raw | Should -Match 'TV-2026-1017'
        $raw | Should -Match ('(?m)^\$CatalogUpdated = ''{0}''' -f $CatalogUpdated)
        $raw | Should -Match 'Catalog last updated:'
        $raw | Should -Not -Match 'Start-Process[^\r\n]*-NoNewWindow[^\r\n]*-WindowStyle'
        $raw | Should -Not -Match 'Start-Process[^\r\n]*-WindowStyle[^\r\n]*-NoNewWindow'
        $bytes = [IO.File]::ReadAllBytes($script:VulnScript)
        @($bytes | Where-Object { $_ -gt 0x7F }).Count | Should -Be 0
    }

    It 'never wraps a List[object] variable in @() (PS 5.1 throws Argument types do not match)' {
        $raw = Get-Content -LiteralPath $script:VulnScript -Raw
        # Case-sensitive: do not flag @($Rows) parameter unwrap (array), only List vars like @($rows).
        $raw | Should -Not -Match '(?-i)@\(\$(rows|all|hostRows|hits|unique|script:Results)\)'
    }

    It 'exposes CatalogUpdated for launcher date parsing' {
        $CatalogUpdated | Should -Be '2026-12-14'
        $raw = Get-Content -LiteralPath $script:VulnScript -Raw
        $parsed = $null
        if ($raw -match '(?m)^\s*\$CatalogUpdated\s*=\s*''([0-9]{4}-[0-9]{2}-[0-9]{2})''') {
            $parsed = $Matches[1]
        }
        $parsed | Should -Be $CatalogUpdated
    }

    It 'ScreenConnect and Automate helpers use DownloadFile not DownloadString' {
        $root = Split-Path $script:VulnScript -Parent
        foreach ($name in @('ScreenConnect-Commands.ps1', 'Automate-Commands.ps1')) {
            $path = Join-Path $root $name
            $text = Get-Content -LiteralPath $path -Raw
            $text | Should -Match 'DownloadFile'
            $text | Should -Not -Match '\$wc\.DownloadString|\.DownloadString\('
            $text | Should -Match "TeamViewer"
            ($text -match "-Product TeamViewer" -or $text -match "'-Product','TeamViewer'") | Should -BeTrue
            $bytes = [IO.File]::ReadAllBytes($path)
            @($bytes | Where-Object { $_ -gt 0x7F }).Count | Should -Be 0
        }
    }
}
