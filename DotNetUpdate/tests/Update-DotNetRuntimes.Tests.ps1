#Requires -Version 5.1
<#
    Pester coverage for the five DotNetUpdate gaps:
    EOL majors, stale side-by-side installs, ARM64 RIDs, -SkipHosting,
    and .NET Framework build 28000 / catalog / WU history matching.
#>

BeforeAll {
    if (-not $env:ProgramData) {
        $env:ProgramData = Join-Path ([IO.Path]::GetTempPath()) 'DotNetUpdate-pester'
        New-Item -ItemType Directory -Force -Path $env:ProgramData | Out-Null
    }
    $script:DotNetScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'Update-DotNetRuntimes.ps1'
    . $script:DotNetScript

    function script:New-TestComponent {
    param(
        [string]$Kind,
        [string]$Version,
        [string]$Architecture,
        [string]$AkaSlug
    )
    $ver = ConvertTo-DnVersion $Version
    [pscustomobject]@{
        Kind         = $Kind
        AkaSlug      = $AkaSlug
        Version      = $Version
        VersionObj   = $ver
        Major        = [int]$ver.Major
        Architecture = $Architecture
        Path         = "C:\fake\$Kind\$Version"
    }
}

    function script:New-FwState {
        param(
            [int]$Build,
            [string]$Fw,
            [bool]$Net35 = $false,
            [string]$Arch = 'x64',
            [string]$DisplayVersion = ''
        )
        [pscustomobject]@{
            Build          = $Build
            Fw             = $Fw
            Net35          = $Net35
            Arch           = $Arch
            DisplayVersion = $DisplayVersion
            Release        = 533320
            FwLabel        = '4.8.1'
        }
    }
}

Describe 'EOL major warnings' {
    It 'marks an EOL major that is already on its final patch as EOL, not a clean all-clear' {
        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
        )
        $meta = @{
            6 = [pscustomobject]@{ 'latest-runtime' = '6.0.36'; 'latest-sdk' = '6.0.428'; 'support-phase' = 'eol' }
            8 = [pscustomobject]@{ 'latest-runtime' = '8.0.11'; 'latest-sdk' = '8.0.404'; 'support-phase' = 'active' }
        }
        $plan = Get-DotNetCoreUpdatePlan -Installed $installed -MetadataByMajor $meta
        $six = @($plan.Plan | Where-Object { $_.Major -eq 6 })
        $six.Count | Should -Be 1
        $six[0].SupportPhase | Should -Be 'eol'
        $six[0].NeedsUpdate | Should -BeFalse
        $six[0].State | Should -Be 'EOL'
        $eight = @($plan.Plan | Where-Object { $_.Major -eq 8 })
        $eight[0].State | Should -Be 'UP_TO_DATE'
        $eight[0].SupportPhase | Should -Be 'active'

        $verdict = Get-DotNetCoreVerdict -ToUpdateCount 0 -Unknown 0 -EolMajors @(6) -StaleCount 0 -HostingSkipped 0
        $verdict.Status | Should -Not -Be 'UP TO DATE - NO UPDATES NEEDED'
        $verdict.Status | Should -Match 'EOL'
        $verdict.Attention | Should -BeTrue
        $verdict.Detail | Should -Match '6'
        $verdict.Token | Should -Be 'UP_TO_DATE'

        $headline = Get-DnRunHeadline -ExitCode 2 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE' -EolInstalled $true
        $headline | Should -Be 'UP_TO_DATE_WITH_EOL'
        $line = Format-DnResultLine -ExitCode 2 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE' -EolMajors @(6) -StaleCount 0 -HostingStatus 'current'
        $line | Should -Match '^RESULT: UP_TO_DATE_WITH_EOL exit=2 '
        $line | Should -Match 'eol=6'
        $line | Should -Not -Match 'RESULT: UP_TO_DATE '
    }

    It 'keeps maintenance and active phases off the EOL warning' {
        Get-DotNetSupportPhase ([pscustomobject]@{ 'support-phase' = 'maintenance' }) | Should -Be 'maintenance'
        Get-DotNetSupportPhase ([pscustomobject]@{ 'support-phase' = 'active' }) | Should -Be 'active'
        Get-DotNetSupportPhase ([pscustomobject]@{ 'support-phase' = 'preview' }) | Should -Be 'preview'
        Get-DotNetSupportPhase ([pscustomobject]@{ 'support-phase' = 'eol' }) | Should -Be 'eol'
        $clean = Get-DotNetCoreVerdict -ToUpdateCount 0 -Unknown 0 -EolMajors @() -StaleCount 0 -HostingSkipped 0
        $clean.Status | Should -Be 'UP TO DATE - NO UPDATES NEEDED'
        $clean.Attention | Should -BeFalse
        $clean.Code | Should -Be 0
        (Get-DnRunHeadline -ExitCode 0 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE') | Should -Be 'UP_TO_DATE'
    }
}

Describe 'Stale side-by-side versions' {
    It 'reports older runtime patches and older SDK feature bands, and keeps the newest' {
        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.10' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-arm64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'SDK' -Version '8.0.404' -Architecture 'win-x64' -AkaSlug 'dotnet-sdk')
            (New-TestComponent -Kind 'SDK' -Version '8.0.401' -Architecture 'win-x64' -AkaSlug 'dotnet-sdk')
            (New-TestComponent -Kind 'SDK' -Version '8.0.303' -Architecture 'win-x64' -AkaSlug 'dotnet-sdk')
        )
        $current = @(Select-CurrentDotNetComponents -Items $installed)
        @($current | Where-Object { $_.Kind -eq 'Runtime' -and $_.Architecture -eq 'win-x64' }).Version | Should -Be '8.0.11'
        @($current | Where-Object { $_.Kind -eq 'SDK' }).Version | Should -Be '8.0.404'

        $stale = @(Get-StaleDotNetComponents -Items $installed)
        @($stale | Where-Object { $_.Version -eq '8.0.11' }).Count | Should -Be 0
        ($stale | Where-Object { $_.Version -eq '8.0.10' }).Reason | Should -Match 'patch'
        ($stale | Where-Object { $_.Version -eq '8.0.303' }).Reason | Should -Match 'feature band'
        ($stale | Where-Object { $_.Version -eq '8.0.401' }).Reason | Should -Match 'patch'
        (Get-SdkFeatureBand -VersionObj ([version]'8.0.303')) | Should -Be 300
        (Get-SdkFeatureBand -VersionObj ([version]'8.0.404')) | Should -Be 400

        $verdict = Get-DotNetCoreVerdict -ToUpdateCount 0 -Unknown 0 -EolMajors @() -StaleCount $stale.Count -HostingSkipped 0
        $verdict.Attention | Should -BeTrue
        $verdict.Status | Should -Not -Be 'UP TO DATE - NO UPDATES NEEDED'
        $verdict.Status | Should -Match 'STALE'
        (Get-DnRunHeadline -ExitCode 2 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE' -StaleInstalled $true) | Should -Be 'STALE_SIDE_BY_SIDE'
    }

    It 'uninstalls stale MSI entries only when -RemoveStale is requested and never deletes directories' {
        $stale = New-TestComponent -Kind 'Runtime' -Version '8.0.10' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime'
        $current = New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime'
        $entry = [pscustomobject]@{
            DisplayName          = 'Microsoft .NET Runtime - 8.0.10 (x64)'
            QuietUninstallString = 'MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'
            UninstallString      = 'MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}'
        }
        $near = [pscustomobject]@{
            DisplayName          = 'Microsoft .NET Runtime - 8.0.1 (x64)'
            QuietUninstallString = 'MsiExec.exe /X{BBBBBBBB-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'
            UninstallString      = 'MsiExec.exe /X{BBBBBBBB-BBBB-CCCC-DDDD-EEEEEEEEEEEE}'
        }
        $arm = [pscustomobject]@{
            DisplayName          = 'Microsoft .NET Runtime - 8.0.10 (Arm64)'
            QuietUninstallString = 'MsiExec.exe /X{CCCCCCCC-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'
            UninstallString      = ''
        }
        $plan = Get-StaleDotNetUninstallPlan -Component $stale -UninstallEntries @($entry, $near, $arm)
        $plan.Method | Should -Be 'Registry'
        $plan.DeletesDirectory | Should -BeFalse
        ($plan.ArgumentList -join ' ') | Should -Match 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'
        ($plan.ArgumentList -join ' ') | Should -Match '/quiet'
        ($plan.ArgumentList -join ' ') | Should -Not -Match 'BBBBBBBB'
        ($plan.ArgumentList -join ' ') | Should -Not -Match 'CCCCCCCC'

        $wrong = Get-StaleDotNetUninstallPlan -Component $current -UninstallEntries @($entry)
        $wrong.Method | Should -Be 'Unavailable'
        $wrong.DeletesDirectory | Should -BeFalse

        $tool = Get-StaleDotNetUninstallPlan -Component $stale -UninstallEntries @() -DotNetCoreUninstallPath 'C:\Tools\dotnet-core-uninstall.exe'
        $tool.Method | Should -Be 'DotNetCoreUninstall'
        $tool.DeletesDirectory | Should -BeFalse
        ($tool.ArgumentList -join ' ') | Should -Match '--runtime'
        ($tool.ArgumentList -join ' ') | Should -Match '8\.0\.10'
        ($tool.ArgumentList -join ' ') | Should -Match '--yes'

        $none = Get-StaleDotNetUninstallPlan -Component $stale -UninstallEntries @() -DotNetCoreUninstallPath ''
        $none.Method | Should -Be 'Unavailable'
        $none.DeletesDirectory | Should -BeFalse
        $none.Reason | Should -Match 'not delete'

        $desktop = New-TestComponent -Kind 'Desktop' -Version '8.0.10' -Architecture 'win-x64' -AkaSlug 'windowsdesktop-runtime'
        $desktopPlan = Get-StaleDotNetUninstallPlan -Component $desktop -UninstallEntries @() -DotNetCoreUninstallPath 'C:\Tools\dotnet-core-uninstall.exe'
        $desktopPlan.Method | Should -Be 'Unavailable'
        $desktopPlan.DeletesDirectory | Should -BeFalse

        $script:UninstallCalls = @()
        Mock Start-DnUninstall {
            $script:UninstallCalls += ,@($FilePath, ($ArgumentList -join ' '))
            return 0
        }
        $report = @(Invoke-StaleDotNetCleanup -StaleItems @($stale) -UninstallEntries @($entry))
        $report[0].Action | Should -Be 'ReportOnly'
        $script:UninstallCalls.Count | Should -Be 0

        $check = @(Invoke-StaleDotNetCleanup -StaleItems @($stale) -RemoveStale -CheckOnly -UninstallEntries @($entry))
        $check[0].Action | Should -Be 'ReportOnly'
        $script:UninstallCalls.Count | Should -Be 0

        $ran = @(Invoke-StaleDotNetCleanup -StaleItems @($stale) -RemoveStale -UninstallEntries @($entry))
        $ran[0].Action | Should -Be 'Uninstalled'
        $script:UninstallCalls.Count | Should -Be 1
        $script:UninstallCalls[0][1] | Should -Match 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'

        $unsafe = @(Invoke-StaleDotNetCleanup -StaleItems @($stale) -RemoveStale -UninstallEntries @())
        $unsafe[0].Action | Should -Be 'SkippedUnsafe'
        $script:UninstallCalls.Count | Should -Be 1
    }
}

Describe 'ARM64 detection for .NET 6+' {
    It 'maps native Program Files to win-arm64, dotnet\x64 to win-x64, and Program Files (x86) to win-x86' {
        $root = Join-Path $TestDrive 'arm-layout'
        $pf = Join-Path $root 'Program Files'
        $pf86 = Join-Path $root 'Program Files (x86)'
        $native = Join-Path $pf 'dotnet'
        $emu = Join-Path $native 'x64'
        $x86 = Join-Path $pf86 'dotnet'
        foreach ($pair in @(
                @{ Root = $native; Rel = 'shared\Microsoft.NETCore.App\8.0.11' }
                @{ Root = $emu; Rel = 'shared\Microsoft.NETCore.App\8.0.10' }
                @{ Root = $x86; Rel = 'shared\Microsoft.NETCore.App\8.0.9' }
                @{ Root = $native; Rel = 'sdk\8.0.404' }
            )) {
            New-Item -ItemType Directory -Force -Path (Join-Path $pair.Root $pair.Rel) | Out-Null
        }
        $existing = @($native, $emu, $x86)
        $locs = @(Resolve-DotNetInstallLocations -NativeArch 'arm64' -NativeProgramFiles $pf -ProgramFilesX86 $pf86 -ExistingPaths $existing)
        @($locs | Where-Object { $_.Architecture -eq 'win-arm64' }).Count | Should -Be 1
        @($locs | Where-Object { $_.Architecture -eq 'win-x64' }).Count | Should -Be 1
        @($locs | Where-Object { $_.Architecture -eq 'win-x86' }).Count | Should -Be 1
        (@($locs | Where-Object { $_.Architecture -eq 'win-x64' })[0].Root) | Should -Be $emu

        $items = @(Get-InstalledDotNetComponentsFromLocations -Locations $locs)
        (@($items | Where-Object { $_.Kind -eq 'Runtime' -and $_.Version -eq '8.0.11' })[0].Architecture) | Should -Be 'win-arm64'
        (@($items | Where-Object { $_.Kind -eq 'Runtime' -and $_.Version -eq '8.0.10' })[0].Architecture) | Should -Be 'win-x64'
        (@($items | Where-Object { $_.Kind -eq 'Runtime' -and $_.Version -eq '8.0.9' })[0].Architecture) | Should -Be 'win-x86'
        (@($items | Where-Object { $_.Kind -eq 'SDK' -and $_.Version -eq '8.0.404' })[0].Architecture) | Should -Be 'win-arm64'

        $x64locs = @(Resolve-DotNetInstallLocations -NativeArch 'x64' -NativeProgramFiles $pf -ProgramFilesX86 $pf86 -ExistingPaths $existing)
        @($x64locs | Where-Object { $_.Architecture -eq 'win-x64' }).Count | Should -Be 1
        @($x64locs | Where-Object { $_.Root -eq $emu }).Count | Should -Be 0
        (@($x64locs | Where-Object { $_.Architecture -eq 'win-x64' })[0].Root) | Should -Be $native
    }

    It 'reads ARM64 from PROCESSOR_ARCHITEW6432 before the 32-bit process architecture' {
        (Resolve-NativeProcessorArchitecture -Wow64Arch 'ARM64' -ProcessArch 'x86' -RegistryArch '') | Should -Be 'arm64'
        (Resolve-NativeProcessorArchitecture -Wow64Arch '' -ProcessArch 'AMD64' -RegistryArch 'ARM64') | Should -Be 'arm64'
        (Resolve-NativeProcessorArchitecture -Wow64Arch 'AMD64' -ProcessArch 'x86' -RegistryArch '') | Should -Be 'x64'
        (Resolve-NativeProcessorArchitecture -Wow64Arch '' -ProcessArch 'AMD64' -RegistryArch '') | Should -Be 'x64'
        (Resolve-NativeProcessorArchitecture -Wow64Arch '' -ProcessArch 'x86' -RegistryArch 'x86') | Should -Be 'x86'
    }

    It 'selects win-arm64, win-x64, and win-x86 hosting and runtime download URLs' {
        $files = @(
            [pscustomobject]@{ name = 'dotnet-runtime-win-x64.exe'; rid = 'win-x64'; url = 'https://example/rt-x64.exe' }
            [pscustomobject]@{ name = 'dotnet-runtime-win-arm64.exe'; rid = 'win-arm64'; url = 'https://example/rt-arm64.exe' }
            [pscustomobject]@{ name = 'dotnet-runtime-win-x86.exe'; rid = 'win-x86'; url = 'https://example/rt-x86.exe' }
        )
        $hosting = @(
            [pscustomobject]@{ name = 'aspnetcore-runtime-8.0.11-win-x64.exe'; rid = 'win-x64'; url = 'https://example/asp-x64.exe' }
            [pscustomobject]@{ name = 'dotnet-hosting-8.0.11-win.exe'; rid = 'win-x64'; url = 'https://example/host-x64.exe' }
            [pscustomobject]@{ name = 'dotnet-hosting-8.0.11-win-arm64.exe'; rid = 'win-arm64'; url = 'https://example/host-arm64.exe' }
            [pscustomobject]@{ name = 'dotnet-hosting-8.0.11-win-x86.exe'; rid = 'win-x86'; url = 'https://example/host-x86.exe' }
        )
        $meta = [pscustomobject]@{
            releases = @(
                [pscustomobject]@{
                    'release-version'    = '8.0.11'
                    runtime              = [pscustomobject]@{ files = $files }
                    'aspnetcore-runtime' = [pscustomobject]@{ files = $hosting }
                }
            )
        }
        (Resolve-DotNetInstallerUrl -Meta $meta -Kind 'Runtime' -TargetVersion '8.0.11' -Architecture 'win-arm64' -Major 8 -AkaSlug 'dotnet-runtime') | Should -Be 'https://example/rt-arm64.exe'
        (Resolve-DotNetInstallerUrl -Meta $meta -Kind 'Runtime' -TargetVersion '8.0.11' -Architecture 'win-x64' -Major 8 -AkaSlug 'dotnet-runtime') | Should -Be 'https://example/rt-x64.exe'
        (Resolve-DotNetInstallerUrl -Meta $meta -Kind 'Runtime' -TargetVersion '8.0.11' -Architecture 'win-x86' -Major 8 -AkaSlug 'dotnet-runtime') | Should -Be 'https://example/rt-x86.exe'
        (Resolve-DotNetInstallerUrl -Meta $meta -Kind 'Hosting' -TargetVersion '8.0.11' -Architecture 'win-arm64' -Major 8 -AkaSlug 'dotnet-hosting') | Should -Be 'https://example/host-arm64.exe'
        (Resolve-DotNetInstallerUrl -Meta $meta -Kind 'Hosting' -TargetVersion '8.0.11' -Architecture 'win-x64' -Major 8 -AkaSlug 'dotnet-hosting') | Should -Be 'https://example/host-x64.exe'
        (Resolve-DotNetInstallerUrl -Meta $meta -Kind 'Hosting' -TargetVersion '8.0.11' -Architecture 'win-x86' -Major 8 -AkaSlug 'dotnet-hosting') | Should -Be 'https://example/host-x86.exe'
        (Get-AkaMsDownloadUrl -Major 8 -AkaSlug 'dotnet-runtime' -Architecture 'win-arm64') | Should -Be 'https://aka.ms/dotnet/8.0/dotnet-runtime-win-arm64.exe'
        (Get-AkaMsDownloadUrl -Major 8 -AkaSlug 'dotnet-hosting' -Architecture 'win-x64') | Should -Be 'https://aka.ms/dotnet/8.0/dotnet-hosting-win.exe'
        (Get-AkaMsDownloadUrl -Major 8 -AkaSlug 'dotnet-hosting' -Architecture 'win-arm64') | Should -Be 'https://aka.ms/dotnet/8.0/dotnet-hosting-win-arm64.exe'
        (Get-AkaMsDownloadUrl -Major 8 -AkaSlug 'dotnet-hosting' -Architecture 'win-x86') | Should -Be 'https://aka.ms/dotnet/8.0/dotnet-hosting-win-x86.exe'

        $bundle = ConvertTo-DotNetHostingComponent -DisplayName 'Microsoft .NET 8.0.11 - Windows Server Hosting' -Architecture 'win-arm64'
        $bundle.Kind | Should -Be 'Hosting'
        $bundle.Architecture | Should -Be 'win-arm64'
        $bundle.Version | Should -Be '8.0.11'
    }
}

Describe '-SkipHosting' {
    It 'skips a behind hosting bundle and says so in the assessment and verdict' {
        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Hosting' -Version '8.0.10' -Architecture 'win-x64' -AkaSlug 'dotnet-hosting')
        )
        $meta = @{
            8 = [pscustomobject]@{ 'latest-runtime' = '8.0.11'; 'latest-sdk' = '8.0.404'; 'support-phase' = 'active' }
        }
        $skipped = Get-DotNetCoreUpdatePlan -Installed $installed -MetadataByMajor $meta -SkipHosting
        @($skipped.ToUpdate | Where-Object { $_.Kind -eq 'Hosting' }).Count | Should -Be 0
        @($skipped.HostingSkipped).Count | Should -Be 1
        (@($skipped.Plan | Where-Object { $_.Kind -eq 'Hosting' })[0].State) | Should -Be 'SKIPPED_HOSTING'
        $skipped.HostingSkipped[0].Installed | Should -Be '8.0.10'
        $skipped.HostingSkipped[0].Target | Should -Be '8.0.11'

        $normal = Get-DotNetCoreUpdatePlan -Installed $installed -MetadataByMajor $meta
        @($normal.ToUpdate | Where-Object { $_.Kind -eq 'Hosting' }).Count | Should -Be 1
        (@($normal.Plan | Where-Object { $_.Kind -eq 'Hosting' })[0].State) | Should -Be 'UPDATE_AVAILABLE'

        $verdict = Get-DotNetCoreVerdict -ToUpdateCount 0 -Unknown 0 -EolMajors @() -StaleCount 0 -HostingSkipped 1
        $verdict.Attention | Should -BeTrue
        $verdict.Status | Should -Not -Be 'UP TO DATE - NO UPDATES NEEDED'
        $verdict.Status | Should -Match 'HOSTING'
        $verdict.Detail | Should -Match 'IIS'
        (Get-DnRunHeadline -ExitCode 2 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE' -HostingSkipped $true) | Should -Be 'HOSTING_SKIPPED'
        $line = Format-DnResultLine -ExitCode 2 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE' -HostingStatus 'skipped'
        $line | Should -Match '^RESULT: HOSTING_SKIPPED exit=2 '
        $line | Should -Match 'hosting=skipped'
    }
}

Describe '.NET Framework build 28000, catalog fallback, and WU history' {
    It 'maps build 28000 to 26H1 KBs and does not map a future build such as 29000' {
        $h1 = @(Get-FrameworkRequiredFixes -State (New-FwState -Build 28000 -Fw '481' -Net35 $true))
        @($h1 | ForEach-Object { $_.Kb }) | Should -Contain '5137297'
        @($h1 | ForEach-Object { $_.Kb }) | Should -Contain '5138063'
        @(Get-FrameworkRequiredFixes -State (New-FwState -Build 29000 -Fw '481' -Net35 $true)).Count | Should -Be 0
        @(Get-FrameworkRequiredFixes -State (New-FwState -Build 28001 -Fw '481' -Net35 $false)).Count | Should -Be 0
        @(Get-FrameworkRequiredFixes -State (New-FwState -Build 26300 -Fw '481')).Kb | Should -Be '5137299'
        (Get-Content -LiteralPath $script:DotNetScript -Raw) | Should -Not -Match '-ge 28000'
        $check = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'NemesIIS\Check-NemesIIS.ps1'
        (Get-Content -LiteralPath $check -Raw) | Should -Not -Match '-ge 28000'
    }

    It 'does not let a Preview or a 3.5-only history title satisfy a 4.8.1 cumulative update' {
        $row481 = [pscustomobject]@{ Kb = '5137297'; Cu = $true; Fw = @('481'); Also = @() }
        $row48 = [pscustomobject]@{ Kb = '5137287'; Cu = $true; Fw = @('48'); Also = @() }
        $preview = '2026-12 Cumulative Update Preview for .NET Framework 3.5 and 4.8.1 for Windows 11, version 26H1 (KB5138000)'
        $only35 = '2026-12 Cumulative Update for .NET Framework 3.5 for Windows 11, version 26H1 (KB5138063)'
        $only48 = '2026-12 Cumulative Update for .NET Framework 3.5 and 4.8 for Windows Server 2022 (KB5137287)'
        $good = '2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 (KB5137282)'

        (Test-FrameworkHistoryTitleCoversV4Cu -Title $preview) | Should -BeFalse
        (Test-FrameworkHistoryTitleCoversV4Cu -Title $only35) | Should -BeFalse
        (Test-FrameworkHistoryTitleCoversV4Cu -Title $good) | Should -BeTrue

        $misleading = Get-FrameworkUpdateRecordFromTitles -Titles @($preview, $only35)
        (Test-FrameworkFixInstalled -Row $row481 -Record $misleading) | Should -BeFalse
        $misleading.LatestByFw['481'] | Should -BeNullOrEmpty

        $wrongFamily = Get-FrameworkUpdateRecordFromTitles -Titles @($only48)
        (Test-FrameworkFixInstalled -Row $row481 -Record $wrongFamily) | Should -BeFalse
        (Test-FrameworkFixInstalled -Row $row48 -Record $wrongFamily) | Should -BeTrue

        $ok = Get-FrameworkUpdateRecordFromTitles -Titles @($good)
        (Test-FrameworkFixInstalled -Row $row481 -Record $ok) | Should -BeTrue
        $ok.LatestFrameworkMonth | Should -Be '2026-12'
    }

    It 'resolves a future monthly CU for the exact build and arch and ignores Dec 2026 26H1 packages' {
        $html = @(
            '<a onclick="goToDetails(&quot;aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee&quot;)">2026-12 Cumulative Update for .NET Framework 4.8.1 for Windows 11, version 26H1 for x64 (KB5137297)</a>'
            '<a onclick="goToDetails(&quot;bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee&quot;)">2026-12 Cumulative Update Preview for .NET Framework 4.8.1 for Windows 11, version 26H1 for x64 (KB5138000)</a>'
            '<a onclick="goToDetails(&quot;cccccccc-bbbb-cccc-dddd-eeeeeeeeeeee&quot;)">2027-02 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 27H2 for x64 (KB5141001)</a>'
            '<a onclick="goToDetails(&quot;dddddddd-bbbb-cccc-dddd-eeeeeeeeeeee&quot;)">2027-02 Cumulative Update for .NET Framework 3.5 for Windows 11, version 27H2 for x64 (KB5141002)</a>'
            '<a onclick="goToDetails(&quot;eeeeeeee-bbbb-cccc-dddd-eeeeeeeeeeee&quot;)">2027-01 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 27H2 for arm64 (KB5140999)</a>'
        ) -join "`n"
        $parsed = @(ConvertFrom-CatalogSearchHtml -Html $html)
        $parsed.Count | Should -Be 5

        $future = Select-CurrentFrameworkCatalogUpdate -Candidates $parsed -Build 29000 -Arch 'x64' -Fw '481' -DisplayVersion '27H2' -MinimumMonth '2026-12'
        $future.Kb | Should -Be '5141001'
        $future.Month | Should -Be '2027-02'
        $future.Kb | Should -Not -Be '5137297'

        $h1 = Select-CurrentFrameworkCatalogUpdate -Candidates $parsed -Build 28000 -Arch 'x64' -Fw '481' -DisplayVersion '26H1' -MinimumMonth '2026-12'
        $h1.Kb | Should -Be '5137297'

        $arm = Select-CurrentFrameworkCatalogUpdate -Candidates $parsed -Build 29000 -Arch 'arm64' -Fw '481' -DisplayVersion '27H2' -MinimumMonth '2026-12'
        $arm.Kb | Should -Be '5140999'

        $only35 = Select-CurrentFrameworkCatalogUpdate -Candidates $parsed -Build 29000 -Arch 'x64' -Fw '35' -DisplayVersion '27H2' -MinimumMonth '2026-12'
        $only35.Kb | Should -Be '5141002'

        $structured = @(
            [pscustomobject]@{ Kb = '5137297'; Month = '2026-12'; Preview = $false; Arch = 'x64'; Builds = @(28000); Fw = @('481'); Title = '26H1 floor' }
            [pscustomobject]@{ Kb = '5142001'; Month = '2027-03'; Preview = $false; Arch = 'x64'; Builds = @(29000); Fw = @('481'); Title = '27H2 March' }
            [pscustomobject]@{ Kb = '5142002'; Month = '2027-03'; Preview = $true; Arch = 'x64'; Builds = @(29000); Fw = @('481'); Title = '27H2 preview' }
        )
        $fromMeta = Select-CurrentFrameworkCatalogUpdate -Candidates $structured -Build 29000 -Arch 'x64' -Fw '481' -DisplayVersion '27H2' -MinimumMonth '2026-12'
        $fromMeta.Kb | Should -Be '5142001'
        $from26 = Select-CurrentFrameworkCatalogUpdate -Candidates $structured -Build 28000 -Arch 'x64' -Fw '481' -DisplayVersion '26H1'
        $from26.Kb | Should -Be '5137297'
        (Select-CurrentFrameworkCatalogUpdate -Candidates $structured -Build 29100 -Arch 'x64' -Fw '481' -DisplayVersion '27H2') | Should -BeNullOrEmpty

        $newer = Resolve-FrameworkCatalogInstallChoice -FloorKb '5137297' -CurrentUpdate $fromMeta
        $newer.Source | Should -Be 'CurrentMonthly'
        $newer.Kb | Should -Be '5142001'
        $newer.FallbackKb | Should -Be '5137297'
        $floor = Resolve-FrameworkCatalogInstallChoice -FloorKb '5137297' -CurrentUpdate $null
        $floor.Source | Should -Be 'FloorKb'
        $floor.Kb | Should -Be '5137297'
        $synth = New-FrameworkCatalogFallbackRow -Selected $fromMeta -State (New-FwState -Build 29000 -Fw '481' -DisplayVersion '27H2')
        $synth.Kb | Should -Be '5142001'
        $synth.Builds | Should -Contain 29000
        $synth.CatalogResolved | Should -BeTrue
    }
}

Describe 'Run summary and script safety' {
    It 'keeps the ScreenConnect summary under 5000 characters and always keeps RESULT' {
        $lines = 1..400 | ForEach-Object { ('component {0} ' -f $_) + ('x' * 60) }
        $result = 'RESULT: UP_TO_DATE_WITH_EOL exit=2 core=UP_TO_DATE framework=UP_TO_DATE eol=6 stale=1 hosting=skipped'
        $text = Format-DnRunSummary -Lines $lines -ResultLine $result
        $pattern = [regex]::Escape($result)
        $text.Length | Should -BeLessThan 5000
        $text | Should -Match $pattern
        $text | Should -Match 'summary truncated'
    }

    It 'writes the full run log under the requested folder' {
        $folder = Join-Path $TestDrive 'logs'
        Initialize-DnLog -LogFolder $folder
        try {
            Write-DnLog 'pester log line'
            $script:DnLogWriter.Flush()
            $file = Get-ChildItem -LiteralPath $folder -Filter 'DotNetUpdate-*.log' | Select-Object -First 1
            $file | Should -Not -BeNullOrEmpty
            (Get-Content -LiteralPath $file.FullName -Raw) | Should -Match 'pester log line'
        }
        finally {
            Close-DnLog
        }
    }

    It 'is version 1.4.0, exposes -SkipHosting, -RemoveStale, -Major, and -RemoveMajor, and stays 7-bit ASCII' {
        $ScriptVersion | Should -Be '1.4.0'
        $raw = Get-Content -LiteralPath $script:DotNetScript -Raw
        $raw | Should -Match '\[switch\]\$SkipHosting'
        $raw | Should -Match '\[switch\]\$RemoveStale'
        $raw | Should -Match '\[string\[\]\]\$Major'
        $raw | Should -Match '\[string\[\]\]\$RemoveMajor'
        $raw | Should -Match 'RESULT:'
        $raw | Should -Not -Match 'Start-Process[^\r\n]*-NoNewWindow[^\r\n]*-WindowStyle'
        $raw | Should -Not -Match 'Start-Process[^\r\n]*-WindowStyle[^\r\n]*-NoNewWindow'
        $bytes = [IO.File]::ReadAllBytes($script:DotNetScript)
        @($bytes | Where-Object { $_ -gt 0x7F }).Count | Should -Be 0
        if ($bytes.Length -ge 3) {
            ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse
        }
    }

    It 'parses as PowerShell and does not assign $args or delete dotnet directories' {
        $tokens = $null
        $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:DotNetScript, [ref]$tokens, [ref]$errs)
        @($errs).Count | Should -Be 0
        $raw = Get-Content -LiteralPath $script:DotNetScript -Raw
        $raw | Should -Match '#Requires -Version 5\.1'
        $raw | Should -Not -Match '(?m)^\s*\$args\s*='
        $raw | Should -Not -Match 'Remove-Item[^\r\n]*dotnet'
        $raw | Should -Not -Match '@\(\s*New-Object\s+System\.Collections\.Generic\.List\[object\]'
    }
}

Describe '-Major scoping' {
    It 'normalizes Framework, dotted majors, and comma-separated values' {
        $parsed = ConvertFrom-DnMajorSelection -Values @('Framework', '6.0', '8,10')
        $parsed.Error | Should -BeNullOrEmpty
        $parsed.IncludeFramework | Should -BeTrue
        @($parsed.CoreMajors) | Should -Be @(6, 8, 10)

        $one = ConvertFrom-DnMajorSelection -Values @('8.0')
        $one.IncludeFramework | Should -BeFalse
        @($one.CoreMajors) | Should -Be @(8)

        $fw = ConvertFrom-DnMajorSelection -Values @('framework')
        $fw.IncludeFramework | Should -BeTrue
        @($fw.CoreMajors).Count | Should -Be 0

        $all = ConvertFrom-DnMajorSelection -Values @()
        $all.ScopeAll | Should -BeTrue
        $all.IncludeFramework | Should -BeTrue
        $all.IncludeCore | Should -BeTrue
        $all.ScopeText | Should -Be 'all'
    }

    It 'rejects unknown -Major tokens with a clear error' {
        $bad = ConvertFrom-DnMajorSelection -Values @('preview')
        $bad.Error | Should -Match 'Major'
        $low = ConvertFrom-DnMajorSelection -Values @('5')
        $low.Error | Should -Match '6'
    }

    It 'keeps FrameworkOnly working and rejects a conflicting -Major list' {
        $ok = Resolve-DnRunScope -Major @() -FrameworkOnly
        $ok.Error | Should -BeNullOrEmpty
        $ok.IncludeFramework | Should -BeTrue
        $ok.IncludeCore | Should -BeFalse

        $fwOnly = Resolve-DnRunScope -Major @('Framework') -FrameworkOnly
        $fwOnly.Error | Should -BeNullOrEmpty
        $fwOnly.IncludeCore | Should -BeFalse

        $conflict = Resolve-DnRunScope -Major @('8') -FrameworkOnly
        $conflict.Error | Should -Match 'FrameworkOnly'
        $conflict.Error | Should -Match 'Major'
    }

    It 'scopes assessment to Framework only and does not treat unselected majors as EOL' {
        $scope = Resolve-DnRunScope -Major @('Framework')
        $scope.IncludeFramework | Should -BeTrue
        $scope.IncludeCore | Should -BeFalse
        $scope.ScopeText | Should -Be 'Framework'

        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
        )
        $scoped = @(Select-DnScopedDotNetComponents -Items $installed -Scope $scope)
        $scoped.Count | Should -Be 0
    }

    It 'patches only major 8 when -Major 8 is set and ignores EOL or stale copies of other majors' {
        $scope = Resolve-DnRunScope -Major @('8')
        $scope.IncludeFramework | Should -BeFalse
        $scope.IncludeCore | Should -BeTrue
        @($scope.CoreMajors) | Should -Be @(8)
        $scope.ScopeText | Should -Be '8'

        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.10' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '10.0.0' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'SDK' -Version '10.0.100' -Architecture 'win-x64' -AkaSlug 'dotnet-sdk')
            (New-TestComponent -Kind 'SDK' -Version '10.0.101' -Architecture 'win-x64' -AkaSlug 'dotnet-sdk')
        )
        $scoped = @(Select-DnScopedDotNetComponents -Items $installed -Scope $scope)
        @($scoped | Select-Object -ExpandProperty Major -Unique) | Should -Be @(8)
        @($scoped | Where-Object { $_.Major -eq 6 }).Count | Should -Be 0
        @($scoped | Where-Object { $_.Major -eq 10 }).Count | Should -Be 0

        $stale = @(Get-StaleDotNetComponents -Items $scoped)
        @($stale | Where-Object { $_.Major -ne 8 }).Count | Should -Be 0
        @($stale | Where-Object { $_.Version -eq '8.0.10' }).Count | Should -Be 1

        $meta = @{
            6  = [pscustomobject]@{ 'latest-runtime' = '6.0.36'; 'latest-sdk' = '6.0.428'; 'support-phase' = 'eol' }
            8  = [pscustomobject]@{ 'latest-runtime' = '8.0.11'; 'latest-sdk' = '8.0.404'; 'support-phase' = 'active' }
            10 = [pscustomobject]@{ 'latest-runtime' = '10.0.0'; 'latest-sdk' = '10.0.101'; 'support-phase' = 'eol' }
        }
        $plan = Get-DotNetCoreUpdatePlan -Installed $scoped -MetadataByMajor $meta
        @($plan.EolMajors) | Should -Not -Contain 6
        @($plan.EolMajors) | Should -Not -Contain 10
        @($plan.Plan | Where-Object { $_.Major -ne 8 }).Count | Should -Be 0

        $headline = Get-DnRunHeadline -ExitCode 0 -CoreToken 'UP_TO_DATE' -FrameworkToken 'SKIPPED'
        $headline | Should -Be 'UP_TO_DATE'
        $line = Format-DnResultLine -ExitCode 0 -CoreToken 'UP_TO_DATE' -FrameworkToken 'SKIPPED' -Scope '8' -RemovedMajors 'none'
        $line | Should -Match 'scope=8'
        $line | Should -Match 'removed_majors=none'
        $line | Should -Not -Match 'UP_TO_DATE_WITH_EOL'
        $line | Should -Not -Match 'STALE_SIDE_BY_SIDE'
    }

    It 'selects majors 8 and 10 together and still skips Framework' {
        $scope = Resolve-DnRunScope -Major @('8,10')
        $scope.IncludeFramework | Should -BeFalse
        @($scope.CoreMajors) | Should -Be @(8, 10)
        $scope.ScopeText | Should -Be '8,10'

        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '9.0.0' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '10.0.1' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
        )
        $scoped = @(Select-DnScopedDotNetComponents -Items $installed -Scope $scope)
        @($scoped | Select-Object -ExpandProperty Major -Unique | Sort-Object) | Should -Be @(8, 10)
    }

    It 'limits -RemoveStale to majors included in -Major' {
        $scope = Resolve-DnRunScope -Major @('8')
        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.10' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '9.0.5' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '9.0.4' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
        )
        $scoped = @(Select-DnScopedDotNetComponents -Items $installed -Scope $scope)
        $stale = @(Get-StaleDotNetComponents -Items $scoped)
        @($stale).Count | Should -Be 1
        $stale[0].Version | Should -Be '8.0.10'
        $stale[0].Major | Should -Be 8

        $entry8 = [pscustomobject]@{
            DisplayName          = 'Microsoft .NET Runtime - 8.0.10 (x64)'
            QuietUninstallString = 'MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'
            UninstallString      = 'MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}'
        }
        $entry9 = [pscustomobject]@{
            DisplayName          = 'Microsoft .NET Runtime - 9.0.4 (x64)'
            QuietUninstallString = 'MsiExec.exe /X{99999999-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'
            UninstallString      = 'MsiExec.exe /X{99999999-BBBB-CCCC-DDDD-EEEEEEEEEEEE}'
        }
        $script:UninstallCalls = @()
        Mock Start-DnUninstall {
            $script:UninstallCalls += ,@($FilePath, ($ArgumentList -join ' '))
            return 0
        }
        $ran = @(Invoke-StaleDotNetCleanup -StaleItems $stale -RemoveStale -UninstallEntries @($entry8, $entry9))
        $ran.Count | Should -Be 1
        $ran[0].Version | Should -Be '8.0.10'
        $script:UninstallCalls.Count | Should -Be 1
        ($script:UninstallCalls[0][1]) | Should -Match 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'
        ($script:UninstallCalls[0][1]) | Should -Not -Match '99999999'
    }

    It 'preserves default all-scope behavior when -Major is omitted' {
        $scope = Resolve-DnRunScope -Major @()
        $scope.ScopeAll | Should -BeTrue
        $scope.IncludeFramework | Should -BeTrue
        $scope.IncludeCore | Should -BeTrue
        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
        )
        $scoped = @(Select-DnScopedDotNetComponents -Items $installed -Scope $scope)
        $scoped.Count | Should -Be 2
    }
}

Describe '-RemoveMajor' {
    It 'accepts 6+ majors including dotted and comma-separated values' {
        $parsed = ConvertFrom-DnRemoveMajorSelection -Values @('9.0', '6,7')
        $parsed.Error | Should -BeNullOrEmpty
        @($parsed.Majors) | Should -Be @(6, 7, 9)
        $parsed.RemoveText | Should -Be '6,7,9'
    }

    It 'refuses Framework and majors below 6 so .NET Framework is never targeted' {
        $fw = ConvertFrom-DnRemoveMajorSelection -Values @('Framework')
        $fw.Error | Should -Match 'Framework'
        $fw.Error | Should -Match 'RemoveMajor'
        @($fw.Majors).Count | Should -Be 0

        $low = ConvertFrom-DnRemoveMajorSelection -Values @('4')
        $low.Error | Should -Match '6'
        $low.Error | Should -Match 'RemoveMajor'

        $mixed = ConvertFrom-DnRemoveMajorSelection -Values @('8', 'Framework')
        $mixed.Error | Should -Match 'Framework'
    }

    It 'reports installed components of the requested major under -CheckOnly and does not uninstall' {
        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Desktop' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'windowsdesktop-runtime')
            (New-TestComponent -Kind 'AspNetCore' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'aspnetcore-runtime')
            (New-TestComponent -Kind 'SDK' -Version '6.0.428' -Architecture 'win-x64' -AkaSlug 'dotnet-sdk')
            (New-TestComponent -Kind 'Hosting' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-hosting')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
        )
        $plan = Get-DnRemoveMajorPlan -Installed $installed -RemoveMajors @(6)
        @($plan.ToRemove).Count | Should -Be 5
        @($plan.ToRemove | Where-Object { $_.Major -ne 6 }).Count | Should -Be 0
        @($plan.ToRemove | Select-Object -ExpandProperty Kind | Sort-Object) | Should -Be @('AspNetCore', 'Desktop', 'Hosting', 'Runtime', 'SDK')
        $plan.Present | Should -BeTrue
        $plan.HostingSkipped.Count | Should -Be 0

        $entry = [pscustomobject]@{
            DisplayName          = 'Microsoft .NET Runtime - 6.0.36 (x64)'
            QuietUninstallString = 'MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'
            UninstallString      = 'MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}'
        }
        $script:UninstallCalls = @()
        Mock Start-DnUninstall {
            $script:UninstallCalls += ,@($FilePath, ($ArgumentList -join ' '))
            return 0
        }
        $runtime = @($plan.ToRemove | Where-Object { $_.Kind -eq 'Runtime' })
        $check = @(Invoke-DnRemoveMajorCleanup -Items $runtime -CheckOnly -UninstallEntries @($entry))
        $check[0].Action | Should -Be 'ReportOnly'
        $script:UninstallCalls.Count | Should -Be 0

        $none = Get-DnRemoveMajorPlan -Installed $installed -RemoveMajors @(9)
        $none.Present | Should -BeFalse
        @($none.ToRemove).Count | Should -Be 0
    }

    It 'uninstalls every component of the requested major in apply mode and never deletes directories' {
        $runtime = New-TestComponent -Kind 'Runtime' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime'
        $desktop = New-TestComponent -Kind 'Desktop' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'windowsdesktop-runtime'
        $asp = New-TestComponent -Kind 'AspNetCore' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'aspnetcore-runtime'
        $sdk = New-TestComponent -Kind 'SDK' -Version '6.0.428' -Architecture 'win-x64' -AkaSlug 'dotnet-sdk'
        $hosting = New-TestComponent -Kind 'Hosting' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-hosting'
        $keep = New-TestComponent -Kind 'Runtime' -Version '8.0.11' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime'
        $plan = Get-DnRemoveMajorPlan -Installed @($runtime, $desktop, $asp, $sdk, $hosting, $keep) -RemoveMajors @(6)
        @($plan.ToRemove | Where-Object { $_.Major -eq 8 }).Count | Should -Be 0

        $entries = @(
            [pscustomobject]@{ DisplayName = 'Microsoft .NET Runtime - 6.0.36 (x64)'; QuietUninstallString = 'MsiExec.exe /X{11111111-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'; UninstallString = '' }
            [pscustomobject]@{ DisplayName = 'Microsoft Windows Desktop Runtime - 6.0.36 (x64)'; QuietUninstallString = 'MsiExec.exe /X{22222222-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'; UninstallString = '' }
            [pscustomobject]@{ DisplayName = 'Microsoft ASP.NET Core 6.0.36 Shared Framework (x64)'; QuietUninstallString = 'MsiExec.exe /X{33333333-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'; UninstallString = '' }
            [pscustomobject]@{ DisplayName = 'Microsoft .NET SDK 6.0.428 (x64)'; QuietUninstallString = 'MsiExec.exe /X{44444444-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'; UninstallString = '' }
            [pscustomobject]@{ DisplayName = 'Microsoft .NET 6.0.36 - Windows Server Hosting'; QuietUninstallString = 'MsiExec.exe /X{55555555-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'; UninstallString = '' }
            [pscustomobject]@{ DisplayName = 'Microsoft .NET Runtime - 8.0.11 (x64)'; QuietUninstallString = 'MsiExec.exe /X{88888888-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /quiet'; UninstallString = '' }
        )
        foreach ($item in @($plan.ToRemove)) {
            $up = Get-StaleDotNetUninstallPlan -Component $item -UninstallEntries $entries
            $up.DeletesDirectory | Should -BeFalse
            $up.Method | Should -Be 'Registry'
        }

        $script:UninstallCalls = @()
        Mock Start-DnUninstall {
            $script:UninstallCalls += ,@($FilePath, ($ArgumentList -join ' '))
            return 0
        }
        $ran = @(Invoke-DnRemoveMajorCleanup -Items @($plan.ToRemove) -UninstallEntries $entries)
        @($ran | Where-Object { $_.Action -eq 'Uninstalled' }).Count | Should -Be 5
        $script:UninstallCalls.Count | Should -Be 5
        ($script:UninstallCalls | ForEach-Object { $_[1] }) -join ' ' | Should -Not -Match '88888888'
        @($ran | Where-Object { $_.DeletesDirectory }).Count | Should -Be 0
    }

    It 'does not patch a major that is listed in -RemoveMajor' {
        $scope = Resolve-DnRunScope -Major @() -RemoveMajor @('6')
        $scope.Error | Should -BeNullOrEmpty
        @($scope.RemoveMajors) | Should -Be @(6)

        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '6.0.20' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Runtime' -Version '8.0.10' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
        )
        $remaining = @(Select-DnScopedDotNetComponents -Items $installed -Scope $scope)
        @($remaining | Where-Object { $_.Major -eq 6 }).Count | Should -Be 0
        @($remaining | Where-Object { $_.Major -eq 8 }).Count | Should -Be 1

        $meta = @{
            6 = [pscustomobject]@{ 'latest-runtime' = '6.0.36'; 'latest-sdk' = '6.0.428'; 'support-phase' = 'eol' }
            8 = [pscustomobject]@{ 'latest-runtime' = '8.0.11'; 'latest-sdk' = '8.0.404'; 'support-phase' = 'active' }
        }
        $plan = Get-DotNetCoreUpdatePlan -Installed $remaining -MetadataByMajor $meta
        @($plan.ToUpdate | Where-Object { $_.Major -eq 6 }).Count | Should -Be 0
        @($plan.ToUpdate | Where-Object { $_.Major -eq 8 }).Count | Should -Be 1
        @($plan.EolMajors) | Should -Not -Contain 6
    }

    It 'skips hosting bundle removal when -SkipHosting is set and reports HOSTING_SKIPPED' {
        $installed = @(
            (New-TestComponent -Kind 'Runtime' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-runtime')
            (New-TestComponent -Kind 'Hosting' -Version '6.0.36' -Architecture 'win-x64' -AkaSlug 'dotnet-hosting')
        )
        $plan = Get-DnRemoveMajorPlan -Installed $installed -RemoveMajors @(6) -SkipHosting
        @($plan.ToRemove | Where-Object { $_.Kind -eq 'Hosting' }).Count | Should -Be 0
        @($plan.ToRemove | Where-Object { $_.Kind -eq 'Runtime' }).Count | Should -Be 1
        @($plan.HostingSkipped).Count | Should -Be 1
        $plan.HostingSkipped[0].Version | Should -Be '6.0.36'

        $headline = Get-DnRunHeadline -ExitCode 2 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE' -HostingSkipped $true
        $headline | Should -Be 'HOSTING_SKIPPED'
        $line = Format-DnResultLine -ExitCode 2 -CoreToken 'UP_TO_DATE' -FrameworkToken 'UP_TO_DATE' -HostingStatus 'skipped' -Scope 'all' -RemovedMajors '6'
        $line | Should -Match 'HOSTING_SKIPPED'
        $line | Should -Match 'removed_majors=6'
        $line | Should -Match 'hosting=skipped'
    }

    It 'rejects -RemoveMajor together with -FrameworkOnly' {
        $conflict = Resolve-DnRunScope -Major @() -RemoveMajor @('6') -FrameworkOnly
        $conflict.Error | Should -Match 'FrameworkOnly'
        $conflict.Error | Should -Match 'RemoveMajor'
    }
}
