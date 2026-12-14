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
        $t.FixedVersion | Should -Be ([version]'15.84.7')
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
        $t.FixedVersion | Should -Be ([version]'14.7.48883')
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
}

Describe 'TeamViewer version compare' {
    It 'treats 15.84.7 as current against the fixed floor' {
        $installed = ConvertTo-VulnVersion '15.84.7'
        $fixed = [version]'15.84.7'
        ($installed -ge $fixed) | Should -BeTrue
        ($installed -lt $fixed) | Should -BeFalse
    }

    It 'flags 15.70.0 as needing the 15.84.7 floor' {
        $installed = ConvertTo-VulnVersion '15.70.0'
        $fixed = [version]'15.84.7'
        ($installed -lt $fixed) | Should -BeTrue
    }

    It 'accepts a newer patch above the fixed floor' {
        $installed = ConvertTo-VulnVersion '15.84.8'
        $fixed = [version]'15.84.7'
        ($installed -ge $fixed) | Should -BeTrue
    }

    It 'parses four-part 14.7 and 13.2 fixed versions' {
        (ConvertTo-VulnVersion '14.7.48883') | Should -Be ([version]'14.7.48883')
        (ConvertTo-VulnVersion '13.2.36233') | Should -Be ([version]'13.2.36233')
        ((ConvertTo-VulnVersion '14.7.40000') -lt [version]'14.7.48883') | Should -BeTrue
    }

    It 'compares legacy 15.64.12 correctly' {
        ((ConvertTo-VulnVersion '15.64.11') -lt [version]'15.64.12') | Should -BeTrue
        ((ConvertTo-VulnVersion '15.64.12') -ge [version]'15.64.12') | Should -BeTrue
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

    It 'is version 1.4.14, emits RESULT, and stays 7-bit ASCII' {
        $ScriptVersion | Should -Be '1.4.14'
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
