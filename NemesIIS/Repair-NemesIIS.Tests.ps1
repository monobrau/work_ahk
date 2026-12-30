#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot 'Repair-NemesIIS.ps1'
    $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
    
    # Extract functions for unit testing
    $publicAddressBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrPublicAddress\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($publicAddressBlock))
    
    foreach ($fnName in @(
            'Test-NrRestartPending',
            'Test-NrTiWorkerIdleWaitingForReboot',
            'Test-NrWindowsUpdateBusy',
            'Resolve-NrSystemWebReviewForSummary'
        )) {
        $block = [regex]::Match($scriptContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
        if ($block) { . ([scriptblock]::Create($block)) }
    }
    
    $sharePointBlock = [regex]::Match($scriptContent, '(?ms)(function Get-NrSharePointExclusionReasons\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($sharePointBlock))

    $excludedRoleBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrExcludedRole\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($excludedRoleBlock))
    
    $rebootDecisionBlock = [regex]::Match($scriptContent, '(?ms)(function Get-NrRebootDecision\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($rebootDecisionBlock))
    
    # Stale-w3wp helper is called by the patch gate; stub before extracting the gate.
    function Get-NrStaleW3wpBeforeSystemWeb { @() }

    foreach ($fnName in 'ConvertFrom-NrCatalogSearch', 'Select-NrCatalogItems', 'Select-NrCatalogFiles',
        'Get-NrSha256Fingerprint', 'Get-NrRandomHex', 'Get-NrStaticKeyHex', 'Get-NrMachineKeyByteLengths',
        'Format-NrAspKeyFinding', 'Test-NrPatchesReadyForAspKeyRotation', 'Test-NrAspKeyRotationAllowed',
        'Get-NrMachineKeyFindingsFromFile', 'New-NrAclLockedFolder', 'Update-NrMachineKeyXmlFile',
        'Get-NrAspKeyRoleGuidance', 'Test-NrStrongCompromiseIndicators',
        'Test-NrLogFindingIsInternalNoise', 'Test-NrPrivateOrInternalClient',
        'Test-NrMicrosoftSignedIisAddonModule') {
        $block = [regex]::Match($scriptContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
        if (-not $block) { throw "Failed to extract function $fnName" }
        . ([scriptblock]::Create($block))
    }
    $script:OobTable = & ([scriptblock]::Create(([regex]::Match($scriptContent, '(?ms)\$OobFixTable = (@\(.*?^\))').Groups[1].Value)))

    # Extract Check-NemesIIS helpers used to suppress benign Windows/AD noise
    $script:CheckPath = Join-Path $PSScriptRoot 'Check-NemesIIS.ps1'
    $checkContent = Get-Content -LiteralPath $script:CheckPath -Raw
    foreach ($fnName in 'Test-IsMachineAccountName', 'Get-ScheduledTaskRunFromXml', 'Get-ScheduledTaskRunFromName', 'Test-IsWindowsSystemTaskRun', 'Test-IsBenignScheduledTask', 'Test-IsBenignHiddenProgramDataPath', 'Get-ProcessCreationAuditingState') {
        $block = [regex]::Match($checkContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
        if (-not $block) { throw "Failed to extract Check helper $fnName" }
        . ([scriptblock]::Create($block))
    }

    # Mock Write-NrLog for all tests
    function Write-NrLog { param($Message, $Level) }
    $script:NrLogLines = [System.Collections.Generic.List[string]]::new()
    function Write-NrLog {
        param($Message, $Level)
        $script:NrLogLines.Add([string]$Message)
    }
}

Describe 'IPv4 Reserved Ranges' {
    It 'Detects RFC1918 as private' {
        Test-NrPublicAddress -Text '10.1.2.3' | Should -Be $false
        Test-NrPublicAddress -Text '172.16.0.1' | Should -Be $false
        Test-NrPublicAddress -Text '192.168.1.1' | Should -Be $false
    }
    
    It 'Detects TEST-NET ranges as private' {
        Test-NrPublicAddress -Text '192.0.2.1' | Should -Be $false
        Test-NrPublicAddress -Text '198.51.100.1' | Should -Be $false
        Test-NrPublicAddress -Text '203.0.113.1' | Should -Be $false
    }
    
    It 'Detects benchmarking range as private' {
        Test-NrPublicAddress -Text '198.18.0.1' | Should -Be $false
        Test-NrPublicAddress -Text '198.19.255.254' | Should -Be $false
    }
    
    It 'Recognizes public addresses' {
        Test-NrPublicAddress -Text '8.8.8.8' | Should -Be $true
        Test-NrPublicAddress -Text '1.1.1.1' | Should -Be $true
        Test-NrPublicAddress -Text '203.0.114.1' | Should -Be $true
    }
}

Describe 'IPv6 Detection' {
    It 'Detects IPv6 private ranges' {
        Test-NrPublicAddress -Text '::1' | Should -Be $false
        Test-NrPublicAddress -Text 'fe80::1' | Should -Be $false
        Test-NrPublicAddress -Text 'fc00::1' | Should -Be $false
        Test-NrPublicAddress -Text '2001:db8::1' | Should -Be $false
    }
    
    It 'Recognizes IPv6 public addresses' {
        Test-NrPublicAddress -Text '2001:4860:4860::8888' | Should -Be $true
        Test-NrPublicAddress -Text '2601:1234:5678:9abc::1' | Should -Be $true
    }
}

Describe 'IPv6 ISP LAN Prefix Exclusion' {
    It 'Excludes addresses in local /64 prefix' {
        $localPrefixes = @('2601:1234:5678:9abc::/64')
        Test-NrPublicAddress -Text '2601:1234:5678:9abc::1' -LocalIPv6Prefixes $localPrefixes | Should -Be $false
    }
    
    It 'Does not exclude addresses outside local prefix' {
        $localPrefixes = @('2601:1234:5678:9abc::/64')
        Test-NrPublicAddress -Text '2601:1234:5678:9abd::1' -LocalIPv6Prefixes $localPrefixes | Should -Be $true
    }
}

Describe 'Windows Update Busy Detection' {
    BeforeAll {
        Mock Start-Sleep { }
        # Stubs so Pester Mock can bind (commands must exist before Mock).
        if (-not (Get-Command Test-NrRestartPending -ErrorAction SilentlyContinue)) {
            function Test-NrRestartPending { $false }
        }
        if (-not (Get-Command Test-NrTiWorkerIdleWaitingForReboot -ErrorAction SilentlyContinue)) {
            function Test-NrTiWorkerIdleWaitingForReboot { param([int]$SampleMilliseconds = 0, [double]$MaxCpuDeltaSeconds = 0.25) $false }
        }
    }
    
    It 'Detects when no update processes are running' {
        Mock Get-Process { $null }
        Mock Test-NrRestartPending { $false }
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $false
    }
    
    It 'Detects when wusa is running and waits' {
        $script:callCount = 0
        Mock Test-NrRestartPending { $false }
        Mock Get-Process {
            $script:callCount++
            if ($Name -eq 'wusa' -and $script:callCount -le 2) {
                return [PSCustomObject]@{ Name = 'wusa'; Id = 1234 }
            }
            return $null
        }
        # Should wait and then return false when process exits
        Test-NrWindowsUpdateBusy -WaitMinutes 1 | Should -Be $false
    }
    
    It 'Returns true if still busy after max wait' {
        Mock Test-NrRestartPending { $false }
        Mock Get-Process {
            if ($Name -eq 'wusa') {
                return [PSCustomObject]@{ Name = 'wusa'; Id = 1234 }
            }
            return $null
        }
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $true
    }

    It 'Treats active msiexec/dism/pkgmgr as busy even when reboot is pending' {
        Mock Test-NrRestartPending { $true }
        Mock Get-Process {
            if ($Name -eq 'msiexec') {
                return [PSCustomObject]@{ Name = 'msiexec'; Id = 55 }
            }
            return $null
        }
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $true
    }

    It 'Does not block when idle TiWorker waits for pending reboot' {
        Mock Test-NrRestartPending { $true }
        Mock Test-NrTiWorkerIdleWaitingForReboot { $true }
        Mock Get-Process {
            if ($Name -eq 'TiWorker') {
                return [PSCustomObject]@{
                    Name = 'TiWorker'
                    Id = 99
                    TotalProcessorTime = [TimeSpan]::FromSeconds(1312.6)
                }
            }
            return $null
        }
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $false
        ($script:NrLogLines -join "`n") | Should -Match 'idle.*reboot|waiting for reboot|idle-waiting'
    }

    It 'Still blocks when TiWorker is actively burning CPU' {
        Mock Test-NrRestartPending { $true }
        Mock Test-NrTiWorkerIdleWaitingForReboot { $false }
        Mock Get-Process {
            if ($Name -eq 'TiWorker') {
                return [PSCustomObject]@{
                    Name = 'TiWorker'
                    Id = 99
                    TotalProcessorTime = [TimeSpan]::FromSeconds(2000)
                }
            }
            return $null
        }
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $true
    }
}

Describe 'Reboot Decision Function' {
    BeforeAll {
        # Mock Test-NrExcludedRole and Test-NrWindowsUpdateBusy
        Mock Test-NrExcludedRole { $false }
        Mock Test-NrWindowsUpdateBusy { $false }
    }
    
    It 'Returns No when restart not needed' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $false `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be 'restart not needed'
    }
    
    It 'Returns No for CheckOnly mode' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $true `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be 'CheckOnly mode'
    }
    
    It 'Returns No when -Reboot not specified' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $false `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be '-Reboot not specified'
    }
    
    It 'Returns No when install timed out' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $true `
            -ThisRunInstalledWithReboot $false `
            -Failed $true `
            -OobKbInstalled $false `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be 'installer timed out or was killed; install did not complete'
    }
    
    It 'Returns No for stale pending flag without fresh install' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $false `
            -Failed $false `
            -OobKbInstalled $false `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be 'restart pending from before this run; not caused by this script'
    }
    
    It 'Returns No when all installations failed' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $true `
            -OobKbInstalled $false `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be 'all installations failed; nothing to activate with a reboot'
    }
    
    It 'Returns No for excluded role' {
        Mock Test-NrExcludedRole { $true }
        
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20 `
            -IgnoreExchange:$false
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be 'excluded role (Exchange/SharePoint/RDS/Cluster) detected'
        
        Mock Test-NrExcludedRole { $false }
    }
    
    It 'Returns No when Windows Update still busy' {
        Mock Test-NrWindowsUpdateBusy { $true }
        Mock Test-NrExcludedRole { $false }
        
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Match 'Windows Update or servicing still running'
        
        Mock Test-NrWindowsUpdateBusy { $false }
    }
    
    It 'Returns No when not public-facing' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Private' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Be 'not public-facing (exposure: Private)'
    }
    
    It 'Returns Yes when all gates pass - PROVES YES PATH IS REACHABLE' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'Yes'
        $result.Reason | Should -Match 'public-facing IIS'
        $result.Reason | Should -Match 'KB installed by this run'
        $result.DelaySeconds | Should -BeGreaterOrEqual 0
        $result.DelaySeconds | Should -BeLessOrEqual 900
        $result.RebootTimeLocal | Should -Not -BeNullOrEmpty
    }
    
    It 'Returns Yes with partial failure note when one install succeeded' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $true `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20 `
            -PartialFailureNote 'one install failed; restarting to activate KB5137299'
        
        $result.Decision | Should -Be 'Yes'
        $result.Reason | Should -Match 'one install failed'
        $result.Reason | Should -Match 'KB5137299'
    }
    
    It 'Delay falls within configured window' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 10 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'Yes'
        $result.DelaySeconds | Should -BeGreaterOrEqual 0
        $result.DelaySeconds | Should -BeLessOrEqual 600
    }
    
    It 'Reason includes local time and timezone' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $true `
            -Failed $false `
            -OobKbInstalled $true `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        
        $result.Decision | Should -Be 'Yes'
        $result.Reason | Should -Match 'ETA=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}'
        $result.Reason | Should -Match 'delay=\d+s'
    }
}

Describe 'Integration Tests' {
    It 'Script uses Get-NrRebootDecision function' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'Get-NrRebootDecision'
        $scriptContent | Should -Match '\$rebootResult = Get-NrRebootDecision'
    }
    
    It 'Script has -ServicingWaitMinutes parameter' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match '\[int\]\$ServicingWaitMinutes'
    }
    
    It 'Uses raw.githubusercontent.com for fetches' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'raw\.githubusercontent\.com'
    }
    
    It 'No invalid expression syntax (if/switch/foreach without $)' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        # Pattern: -f (if or similar constructs without $ subexpression
        # Valid: $(if ...) or @(foreach ...)
        # Invalid: (if ...) in -f context
        $scriptContent | Should -Not -Match '-f\s+\(if\s+\('
        $scriptContent | Should -Not -Match '-f\s+\(switch\s+\('
        $scriptContent | Should -Not -Match '-f\s+\(foreach\s+\('
    }
}

Describe 'Out-of-band KB table' {
    BeforeAll {
        function script:Find-Row($Build, $IsServer) {
            $script:OobTable | Where-Object { $_.Builds -contains $Build -and ($null -eq $_.Server -or $_.Server -eq $IsServer) } | Select-Object -First 1
        }
    }
    It 'Maps Server 2016 (build 14393) to KB5143581, not the 2019 row' {
        $r = Find-Row 14393 $true
        $r.Kb | Should -Be '5143581'
        $r.Ubr | Should -Be 9784
    }
    It 'Maps Server 2019 (build 17763) to KB5143582' {
        $r = Find-Row 17763 $true
        $r.Kb | Should -Be '5143582'
        $r.Ubr | Should -Be 9625
    }
    It 'Maps Server 2022 and Server 2025 to their own KBs' {
        (Find-Row 20348 $true).Kb | Should -Be '5143584'
        (Find-Row 26100 $true).Kb | Should -Be '5143580'
    }
    It 'Direct download links carry the KB number and x64' {
        foreach ($row in @($script:OobTable | Where-Object { $_.DirectX64Url })) {
            $row.DirectX64Url | Should -Match ('windows10\.0-kb{0}-x64_[0-9a-f]{{40}}\.msu$' -f $row.Kb)
        }
    }
    It 'Prints the detected product and build' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'Detected: \{0\}'
    }
}

Describe 'Catalog title matching' {
    BeforeAll {
        function script:Row($id, $title) { "<a id='$id`_link' href= `"javascript:void(0);`" onclick='goToDetails(`"$id`");' class=`"x`">`r`n   $title`r`n   </a>" }
        $script:Html2019 = (Row '8665c9a2-c77f-4766-a156-7a1dbe6cbd9a' '2026-12 Cumulative Update for Windows 10 Version 1809 for x64-based Systems (KB5143582)'),
            (Row '0fecaf03-98c1-4885-b23e-c83d498f301a' '2026-12 Cumulative Update for Windows 10 Version 1809 for x86-based Systems (KB5143582)'),
            (Row '2d034742-616e-4b29-a796-d9df05571ffc' '2026-12 Cumulative Update for Windows Server 2019 for x64-based Systems (KB5143582)') -join "`r`n"
        $script:Html2016 = (Row 'f91062cc-c386-46d4-8cc8-a180ee5b9f85' '2026-12 Cumulative Update for Windows 10 Version 1607 for x86-based Systems (KB5143581)'),
            (Row '4f10afd9-b74f-4bf2-a41c-bba78b7188f6' '2026-12 Cumulative Update for Windows Server 2016 for x64-based Systems (KB5143581)'),
            (Row '92d57017-82d3-4fce-89f9-b23d7370992c' '2026-12 Cumulative Update for Windows 10 Version 1607 for x64-based Systems (KB5143581)') -join "`r`n"
    }
    It 'Parses result rows from the Catalog page' {
        @(ConvertFrom-NrCatalogSearch -Html $script:Html2019).Count | Should -Be 3
    }
    It 'Parses double-quoted ids too' {
        $h = '<a id="2d034742-616e-4b29-a796-d9df05571ffc_link" href="#">Cumulative Update for Windows Server 2019 for x64-based Systems (KB5143582)</a>'
        @(ConvertFrom-NrCatalogSearch -Html $h).Count | Should -Be 1
    }
    It 'Picks the Server 2019 x64 row for build 17763' {
        $os = [pscustomobject]@{ Arch = 'x64'; Build = 17763; IsServer = $true }
        $r = @(Select-NrCatalogItems -Items (ConvertFrom-NrCatalogSearch -Html $script:Html2019) -Os $os)
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match 'Windows Server 2019 for x64'
    }
    It 'Picks the Server 2016 x64 row for build 14393' {
        $os = [pscustomobject]@{ Arch = 'x64'; Build = 14393; IsServer = $true }
        $r = @(Select-NrCatalogItems -Items (ConvertFrom-NrCatalogSearch -Html $script:Html2016) -Os $os)
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match 'Windows Server 2016 for x64'
    }
    It 'Picks the Windows 10 1809 x64 row for a workstation' {
        $os = [pscustomobject]@{ Arch = 'x64'; Build = 17763; IsServer = $false }
        $r = @(Select-NrCatalogItems -Items (ConvertFrom-NrCatalogSearch -Html $script:Html2019) -Os $os)
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match 'Windows 10 Version 1809 for x64'
    }
    It 'Finds the x64 .msu in a download page' {
        $os = [pscustomobject]@{ Arch = 'x64'; Build = 17763; IsServer = $true }
        $h = "downloadInformation[0].files[0].url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143582-x64_a3fdd1b89a3ac5080ad6cf1168696b93db34c5fc.msu';"
        $f = Select-NrCatalogFiles -Html $h -Os $os
        $f.Count | Should -Be 1
        @($f.Keys)[0] | Should -Match '^windows10\.0-kb5143582-x64_'
    }
    It 'Skips an x86 .msu on an x64 machine' {
        $os = [pscustomobject]@{ Arch = 'x64'; Build = 14393; IsServer = $true }
        $h = "'https://x.test/windows10.0-kb5143581-x86_f0e314d6c3678a8aa8da85363f1dfb8f952b4c8a.msu' 'https://x.test/windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu'"
        $f = Select-NrCatalogFiles -Html $h -Os $os
        $f.Count | Should -Be 1
        @($f.Keys)[0] | Should -Match 'x64_'
    }
}

Describe 'Non-interactive execution' {
    BeforeAll {
        function script:Get-ScriptAst($Path) {
            [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        }
        $script:RepairAst = Get-ScriptAst $script:ScriptPath
        $script:CheckPath = Join-Path $PSScriptRoot 'Check-NemesIIS.ps1'
        $script:CheckAst = Get-ScriptAst $script:CheckPath
    }
    
    It 'Repair-NemesIIS: no Read-Host calls' {
        $calls = $script:RepairAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Read-Host' }, $true)
        $calls.Count | Should -Be 0
    }
    
    It 'Check-NemesIIS: Read-Host is gated by UserInteractive' {
        $calls = $script:CheckAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Read-Host' }, $true)
        # Check-NemesIIS has one Read-Host, but it must be gated
        if ($calls.Count -gt 0) {
            $scriptContent = Get-Content -LiteralPath $script:CheckPath -Raw
            # Verify it's inside the UserInteractive check (allow for newlines/whitespace)
            $scriptContent | Should -Match '(?s)\[Environment\]::UserInteractive.*?Read-Host'
        }
    }
    
    It 'No Out-GridView calls in either script' {
        $repairCalls = $script:RepairAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Out-GridView' }, $true)
        $checkCalls = $script:CheckAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Out-GridView' }, $true)
        $repairCalls.Count + $checkCalls.Count | Should -Be 0
    }
    
    It 'No Get-Credential calls in either script' {
        $repairCalls = $script:RepairAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Get-Credential' }, $true)
        $checkCalls = $script:CheckAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Get-Credential' }, $true)
        $repairCalls.Count + $checkCalls.Count | Should -Be 0
    }
    
    It 'No Show-Command calls in either script' {
        $repairCalls = $script:RepairAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Show-Command' }, $true)
        $checkCalls = $script:CheckAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Show-Command' }, $true)
        $repairCalls.Count + $checkCalls.Count | Should -Be 0
    }
    
    It 'No pause command in either script' {
        $repairCalls = $script:RepairAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'pause' }, $true)
        $checkCalls = $script:CheckAst.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'pause' }, $true)
        $repairCalls.Count + $checkCalls.Count | Should -Be 0
    }
    
    It 'wusa.exe calls have /quiet /norestart' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $wusaCalls = [regex]::Matches($scriptContent, '(?i)wusa\.exe[^;]+')
        foreach ($call in $wusaCalls) {
            if ($call.Value -notmatch '(?i)usage|help|example|comment|#') {
                $call.Value | Should -Match '(?i)/quiet'
                $call.Value | Should -Match '(?i)/norestart'
            }
        }
    }
    
    It 'dism.exe calls have /Quiet /NoRestart' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $dismCalls = [regex]::Matches($scriptContent, '(?i)dism\.exe[^;]+')
        foreach ($call in $dismCalls) {
            if ($call.Value -notmatch '(?i)usage|help|example|comment|#') {
                $call.Value | Should -Match '(?i)/Quiet'
                $call.Value | Should -Match '(?i)/NoRestart'
            }
        }
    }
    
    It 'Start-Process calls use -NoNewWindow or -WindowStyle Hidden, never both' {
        $paths = @(
            $script:ScriptPath,
            $script:CheckPath,
            (Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1')
        )
        foreach ($path in $paths) {
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $ast = Get-ScriptAst $path
            $startCalls = $ast.FindAll({
                    $args[0] -is [System.Management.Automation.Language.CommandAst] -and
                    $args[0].GetCommandName() -eq 'Start-Process'
                }, $true)
            foreach ($call in $startCalls) {
                $callText = $call.Extent.Text
                $hasNoNew = $callText -match '-NoNewWindow'
                $hasStyle = $callText -match '-WindowStyle'
                # PS 5.1 rejects combining -NoNewWindow with -WindowStyle (mutually exclusive sets).
                (-not ($hasNoNew -and $hasStyle)) | Should -Be $true -Because ("{0}: {1}" -f $path, $callText)
                ($hasNoNew -or ($callText -match '-WindowStyle\s+Hidden')) | Should -Be $true -Because ("{0}: {1}" -f $path, $callText)
            }
        }
    }
    
    It 'Both scripts set ProgressPreference to SilentlyContinue' {
        $repairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $checkContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $repairContent | Should -Match '\$ProgressPreference\s*=\s*[''"]SilentlyContinue[''"]'
        $checkContent | Should -Match '\$ProgressPreference\s*=\s*[''"]SilentlyContinue[''"]'
    }
    
    It 'Both scripts set ConfirmPreference to None' {
        $repairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $checkContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $repairContent | Should -Match '\$ConfirmPreference\s*=\s*[''"]None[''"]'
        $checkContent | Should -Match '\$ConfirmPreference\s*=\s*[''"]None[''"]'
    }
    
    It 'No MessageBox or WScript popup calls' {
        $repairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $checkContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $repairContent | Should -Not -Match '\[System\.Windows\.Forms\.MessageBox\]'
        $repairContent | Should -Not -Match 'WScript\..*Popup'
        $checkContent | Should -Not -Match '\[System\.Windows\.Forms\.MessageBox\]'
        $checkContent | Should -Not -Match 'WScript\..*Popup'
    }
}

Describe 'Logging functionality' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:CheckContent = Get-Content -LiteralPath $script:CheckPath -Raw
    }
    
    It 'Repair log path follows the naming convention' {
        $script:RepairContent | Should -Match 'NemesIIS-Repair-\{0\}-\{1:yyyyMMdd-HHmmss\}\.log'
    }
    
    It 'Check log path follows the naming convention' {
        $script:CheckContent | Should -Match 'NemesIIS-Check-\{0\}-\{1:yyyyMMdd-HHmmss\}\.log'
    }
    
    It 'Repair log folder is C:\ProgramData\NemesIIS-Repair\Logs' {
        $script:RepairContent | Should -Match "Join-Path\s+\`$env:ProgramData\s+'NemesIIS-Repair\\Logs'"
    }
    
    It 'Check log folder matches Repair location' {
        $script:CheckContent | Should -Match "Join-Path\s+\`$env:ProgramData\s+'NemesIIS-Repair\\Logs'"
    }
    
    It 'Repair prints log path early (after initialization)' {
        $script:RepairContent | Should -Match 'Full log:'
    }
    
    It 'Repair prints log path in final SUMMARY' {
        # The summary section prints the log path
        $script:RepairContent | Should -Match 'if.*\$logPath.*\{[^}]*Write-Host.*"Full log:'
    }
    
    It 'Logs are retained (last 30 kept)' {
        $script:RepairContent | Should -Match 'Select-Object -Skip 30'
        $script:CheckContent | Should -Match 'Select-Object -Skip 30'
    }
    
    It 'Log writes use StreamWriter with AutoFlush' {
        $script:RepairContent | Should -Match 'System\.IO\.StreamWriter'
        $script:RepairContent | Should -Match 'AutoFlush\s*=\s*\$true'
    }
    
    It 'Log ACLs are locked to Administrators and SYSTEM' {
        $script:RepairContent | Should -Match "BUILTIN\\Administrators.*FullControl"
        $script:RepairContent | Should -Match "NT AUTHORITY\\SYSTEM.*FullControl"
        $script:RepairContent | Should -Match 'SetAccessRuleProtection'
    }
    
    It 'Verbose messages exist and are marked' {
        # Check for -Verbose flag usage in Write-NrLog calls
        $script:RepairContent | Should -Match 'Write-NrLog.*-Verbose'
    }
    
    It 'Log writes wrapped in try-catch (never break the run)' {
        # Verify log writes are protected from exceptions
        $script:RepairContent | Should -Match 'try\s*\{[^}]*\$script:NrLogWriter'
        $script:RepairContent | Should -Match 'catch\s*\{\s*\}\s*#.*Never break'
    }
    
    It 'Check-NemesIIS skips logging when CalledFromRepair' {
        $script:CheckContent | Should -Match 'if.*\$CalledFromRepair.*return \$null'
    }
}

Describe 'ASP.NET machineKey helpers' {
    BeforeEach {
        $script:NrLogLines.Clear()
    }

    It 'Get-NrStaticKeyHex accepts hex and rejects AutoGenerate' {
        Get-NrStaticKeyHex 'AutoGenerate,IsolateApps' | Should -Be $null
        Get-NrStaticKeyHex 'AutoGenerate' | Should -Be $null
        $hex = 'A' * 128
        Get-NrStaticKeyHex $hex | Should -Be $hex
        Get-NrStaticKeyHex ($hex + ',IsolateApps') | Should -Be $hex
        Get-NrStaticKeyHex 'not-a-key' | Should -Be $null
    }

    It 'Get-NrMachineKeyByteLengths defaults to HMACSHA256/AES and shortens 3DES' {
        $d = Get-NrMachineKeyByteLengths
        $d.ValidationBytes | Should -Be 64
        $d.DecryptionBytes | Should -Be 32
        $d.Validation | Should -Be 'HMACSHA256'
        $d.Decryption | Should -Be 'AES'
        (Get-NrMachineKeyByteLengths -Validation 'SHA1' -Decryption '3DES').DecryptionBytes | Should -Be 24
    }

    It 'Get-NrRandomHex returns requested length and uses cryptographically random bytes' {
        $a = Get-NrRandomHex -ByteLength 32
        $b = Get-NrRandomHex -ByteLength 32
        $a.Length | Should -Be 64
        $b.Length | Should -Be 64
        $a | Should -Not -Be $b
        $a | Should -Match '^[0-9A-F]+$'
    }

    It 'Format-NrAspKeyFinding never includes raw key material' {
        $vk = 'AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899'
        $line = Format-NrAspKeyFinding ([pscustomobject]@{
                Action = 'audited'; Type = 'StaticMachineKey'; Validation = 'HMACSHA256'
                Decryption = 'AES'; Fingerprint = 'abcd1234abcd1234'
                Path = 'C:\windows\microsoft.net\framework64\v4.0.30319\Config\machine.config'
                ValidationKeyHex = $vk
            })
        $line | Should -Match 'fp=abcd1234abcd1234'
        $line | Should -Match 'StaticMachineKey'
        $line | Should -Not -Match $vk
        $line | Should -Not -Match 'ValidationKeyHex'
        $line | Should -Not -Match 'AABBCCDD'
    }

    It 'Fingerprint is short and stable for the same material' {
        $fp1 = Get-NrSha256Fingerprint -Material 'same-key-material'
        $fp2 = Get-NrSha256Fingerprint -Material 'same-key-material'
        $fp1 | Should -Be $fp2
        $fp1.Length | Should -Be 16
        (Get-NrSha256Fingerprint -Material 'other') | Should -Not -Be $fp1
    }
}

Describe 'ASP.NET key inventory / audit (read-only)' {
    BeforeEach {
        $script:NrLogLines.Clear()
        $script:TempDir = Join-Path ([IO.Path]::GetTempPath()) ("nr-asp-audit-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null
    }
    AfterEach {
        Remove-Item -LiteralPath $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'Parses static machineKey from a web.config without exposing secrets' {
        $vk = -join ((1..64) | ForEach-Object { '{0:X2}' -f $_ })
        $dk = -join ((1..32) | ForEach-Object { '{0:X2}' -f ($_ * 2) })
        $cfg = Join-Path $script:TempDir 'web.config'
        @"
<?xml version="1.0"?>
<configuration>
  <system.web>
    <machineKey validationKey="$vk" decryptionKey="$dk" validation="SHA1" decryption="AES" />
  </system.web>
</configuration>
"@ | Set-Content -LiteralPath $cfg -Encoding UTF8

        $findings = @(Get-NrMachineKeyFindingsFromFile -FilePath $cfg)
        $findings.Count | Should -Be 1
        $findings[0].Type | Should -Be 'StaticMachineKey'
        $findings[0].HasStaticKeys | Should -Be $true
        $findings[0].Validation | Should -Be 'SHA1'
        $line = Format-NrAspKeyFinding $findings[0]
        $line | Should -Not -Match $vk
        $line | Should -Not -Match $dk
        Write-NrLog $line
        ($script:NrLogLines -join "`n") | Should -Not -Match $vk
    }

    It 'Classifies AutoGenerate machineKey separately from static keys' {
        $cfg = Join-Path $script:TempDir 'web.config'
        '<configuration><system.web><machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" /></system.web></configuration>' |
            Set-Content -LiteralPath $cfg -Encoding UTF8
        $findings = @(Get-NrMachineKeyFindingsFromFile -FilePath $cfg)
        $findings[0].Type | Should -Be 'AutoGenerateMachineKey'
        $findings[0].HasStaticKeys | Should -Be $false
    }
}

Describe 'ASP.NET key rotation mechanics' {
    BeforeEach {
        $script:NrLogLines.Clear()
        $script:TempDir = Join-Path ([IO.Path]::GetTempPath()) ("nr-asp-rot-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null
        $script:BackupDir = Join-Path $script:TempDir 'backup'
        New-Item -ItemType Directory -Path $script:BackupDir -Force | Out-Null
    }
    AfterEach {
        Remove-Item -LiteralPath $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'Rotates static machineKey hex values and keeps algorithms' {
        $vk = -join ((1..64) | ForEach-Object { '{0:X2}' -f $_ })
        $dk = -join ((1..32) | ForEach-Object { '{0:X2}' -f ($_ * 3) })
        $cfg = Join-Path $script:TempDir 'web.config'
        @"
<?xml version="1.0"?>
<configuration>
  <system.web>
    <machineKey validationKey="$vk" decryptionKey="$dk" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
"@ | Set-Content -LiteralPath $cfg -Encoding UTF8

        $results = @(Update-NrMachineKeyXmlFile -FilePath $cfg -BackupFolder $script:BackupDir)
        $results[0].Action | Should -Be 'rotated'
        $new = Get-Content -LiteralPath $cfg -Raw
        $new | Should -Not -Match $vk
        $new | Should -Not -Match $dk
        $new | Should -Match 'validation="HMACSHA256"'
        $new | Should -Match 'decryption="AES"'
        $new | Should -Match 'validationKey="[0-9A-F]{128}"'
        $new | Should -Match 'decryptionKey="[0-9A-F]{64}"'
        (Get-ChildItem -LiteralPath $script:BackupDir -Filter '*.bak').Count | Should -Be 1
        ($script:NrLogLines -join "`n") | Should -Not -Match $vk
        ($script:NrLogLines -join "`n") | Should -Not -Match ([regex]::Escape($dk))
    }

    It 'Skips AutoGenerate machineKey entries during rotation' {
        $cfg = Join-Path $script:TempDir 'web.config'
        '<configuration><system.web><machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="AES" decryption="AES" /></system.web></configuration>' |
            Set-Content -LiteralPath $cfg -Encoding UTF8
        $before = Get-Content -LiteralPath $cfg -Raw
        $results = @(Update-NrMachineKeyXmlFile -FilePath $cfg -BackupFolder $script:BackupDir)
        $results[0].Action | Should -Be 'skipped-autogenerate'
        (Get-Content -LiteralPath $cfg -Raw) | Should -Be $before
    }

    It 'Rolls back the file when a write fails after backup' {
        $vk = '0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF'
        $dk = 'FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210'
        $cfg = Join-Path $script:TempDir 'web.config'
        @"
<?xml version="1.0"?>
<configuration><system.web>
<machineKey validationKey="$vk" decryptionKey="$dk" validation="HMACSHA256" decryption="AES" />
</system.web></configuration>
"@ | Set-Content -LiteralPath $cfg -Encoding UTF8
        $before = Get-Content -LiteralPath $cfg -Raw

        Mock Get-NrRandomHex { throw 'rng failed' }
        $results = @(Update-NrMachineKeyXmlFile -FilePath $cfg -BackupFolder $script:BackupDir)
        $results[0].Action | Should -Be 'error-rolled-back'
        (Get-Content -LiteralPath $cfg -Raw) | Should -Be $before
    }

    It 'Creates ACL-locked backup folders via icacls Administrators+SYSTEM pattern' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'KeyBackups-\{0\}-\{1\}'
        $scriptContent | Should -Match 'icacls\.exe \$Folder /inheritance:r /grant:r ''\*S-1-5-32-544:\(OI\)\(CI\)F'' ''\*S-1-5-18:\(OI\)\(CI\)F'''
        $scriptContent | Should -Match 'New-NrAspKeyBackupFolder'
    }
}

Describe 'ASP.NET key modes and guardrails' {
    It 'Script declares AuditAspKeys, RotateAspKeys, AspKeysOnly, and convenience aliases' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match '\[switch\]\$AuditAspKeys'
        $c | Should -Match '\[switch\]\$RotateAspKeys'
        $c | Should -Match '\[switch\]\$AspKeysOnly'
        $c | Should -Match '\[switch\]\$AuditAspKeysOnly'
        $c | Should -Match '\[switch\]\$RotateAspKeysOnly'
        $c | Should -Match '\[switch\]\$IgnoreSharePoint'
        $c | Should -Match '\[switch\]\$InterimMitigate'
        $c | Should -Match '\[switch\]\$ConvertExplicitKeysToAutoGen'
        $c | Should -Match '\$ScriptVersion = ''1\.3\.14'''
        $c | Should -Match 'if \(\$AuditAspKeysOnly\)'
        $c | Should -Match 'if \(\$RotateAspKeysOnly\)'
    }

    It 'CheckOnly with IIS enables AuditAspKeys automatically' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match '(?s)if \(\$CheckOnly -and \$iis\.Installed\)\s*\{\s*\$AuditAspKeys = \$true'
    }

    It 'AspKeysOnly skips patching and reboot scheduling' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'ASP\.NET keys-only mode: skipping Windows Update'
        $c | Should -Match 'Windows Update: skipped install \(AspKeysOnly\); status='
        $c | Should -Match 'Restart: skipped install/reboot \(AspKeysOnly\); rebootPending='
        $c | Should -Match 'Invoke-NrIisAppPoolRecycle'
    }

    It 'Normal repair rotates only after both patches are confirmed Active (not PendingRestart)' {
        Mock Get-NrStaleW3wpBeforeSystemWeb { @() }
        $ready = Test-NrPatchesReadyForAspKeyRotation -OobStatus 'Active' -DotnetCode 0 -AspKeysOnlyMode:$false
        $ready.Ready | Should -Be $true
        $blocked = Test-NrPatchesReadyForAspKeyRotation -OobStatus 'Missing' -DotnetCode 0 -AspKeysOnlyMode:$false
        $blocked.Ready | Should -Be $false
        $blocked.Reason | Should -Match 'patches not confirmed'
        $pending = Test-NrPatchesReadyForAspKeyRotation -OobStatus 'PendingRestart' -DotnetCode 0 -AspKeysOnlyMode:$false
        $pending.Ready | Should -Be $false
        $pending.Reason | Should -Match 'PendingRestart'
        # Keys-only rotate must use the same KB/UBR gates (no AspKeysOnlyMode skip of Missing).
        $keysOnly = Test-NrPatchesReadyForAspKeyRotation -OobStatus 'Missing' -DotnetCode 2 -AspKeysOnlyMode:$true
        $keysOnly.Ready | Should -Be $false
        $keysOnly.Reason | Should -Match 'patches not confirmed'
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'Test-NrPatchesReadyForAspKeyRotation'
        $c | Should -Match 'rotation deferred'
        ($c.Contains("Test-NrPatchesReadyForAspKeyRotation -OobStatus 'Active' -DotnetCode 0 -AspKeysOnlyMode:`$true")) | Should -Be $false
    }

    It 'Refuses rotation when stale w3wp started before System.Web.dll' {
        Mock Get-NrStaleW3wpBeforeSystemWeb {
            @([pscustomobject]@{ ProcessId = 4242; StartTime = (Get-Date).AddHours(-2); DllWrite = (Get-Date).AddHours(-1) })
        }
        $blocked = Test-NrPatchesReadyForAspKeyRotation -OobStatus 'Active' -DotnetCode 0 -AspKeysOnlyMode:$true
        $blocked.Ready | Should -Be $false
        $blocked.Reason | Should -Match 'stale w3wp'
        $blocked.Reason | Should -Match 'RotateAspKeysOnly'
    }

    It 'SUMMARY includes ASP.NET Keys line and RESULT line' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'ASP\.NET Keys: \{0\}'
        $c | Should -Match "RESULT: exit="
        $c | Should -Match 'ISOLATE AND REBUILD'
        $c | Should -Match 'ALREADY_RUNNING'
    }

    It 'Combined and AspKeysOnly modes recycle app pools after rotation' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'Recycle app pools in combined mode too'
        $c | Should -Match '(?s)Invoke-NrAspKeyRotation.*?-RecycleAppPools'
    }

    It 'Skips rotation on Exchange/SharePoint/RDS/Cluster unless Ignore\* is set' {
        Mock Test-NrExcludedRole { @('Exchange Server detected (v15)') }
        $gate = Test-NrAspKeyRotationAllowed
        $gate.Allowed | Should -Be $false
        $gate.Reasons | Should -Match 'Exchange'

        Mock Test-NrExcludedRole { @() }
        (Test-NrAspKeyRotationAllowed).Allowed | Should -Be $true

        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'Get-NrSharePointExclusionReasons'
        $c | Should -Match 'IgnoreSharePoint'
        $c | Should -Match 'ASP\.NET key rotation skipped'
        $c | Should -Match 'Get-NrAspKeyRoleGuidance'
        $c | Should -Match 'Set-SPMachineKey'
        $c | Should -Match 'KB5086984'
    }

    It 'Keys-only rotate computes real patch status and never hardcodes Active/0' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'Get-NrAspKeysOnlyPatchStatus'
        $c | Should -Match 'Resolve-NrAspKeysOnlyRotationGate'
        $c | Should -Match 'Test-NrRestartPending'
        $c | Should -Match 'RESULT: AspKeysOnly exit='
        $c | Should -Match 'oob=\{1\} dotnet=\{2\} restart=\{3\}'
        ($c.Contains("Test-NrPatchesReadyForAspKeyRotation -OobStatus 'Active' -DotnetCode 0 -AspKeysOnlyMode:`$true")) | Should -Be $false
    }

    It 'SharePoint detection looks at services, registry, and products' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'SPTimerV4'
        $c | Should -Match 'Web Server Extensions'
        $c | Should -Match "DisplayName -match 'SharePoint'"
    }

    It 'AutoGen coverage includes HKLM, WOW6432Node, service SIDs, and IIS APPPOOL' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'S-1-5-19'
        $c | Should -Match 'S-1-5-20'
        $c | Should -Match 'S-1-5-82-'
        $c | Should -Match 'WOW6432Node\\Microsoft\\ASP\.NET'
        $c | Should -Match 'Get-NrUnloadedAutoGenCandidates'
        $c | Should -Match 'reg\.exe unload'
        $c | Should -Match '\[GC\]::Collect\(\)'
    }

    It 'Detects externalized machineKey configSource/file/configProtectionProvider' {
        $cfg = Join-Path $TestDrive 'ext-web.config'
        '<configuration><system.web><machineKey configSource="keys.config" /></system.web></configuration>' |
            Set-Content -LiteralPath $cfg -Encoding UTF8
        $findings = @(Get-NrMachineKeyFindingsFromFile -FilePath $cfg)
        $findings[0].Type | Should -Be 'ExternalizedMachineKey'
        $findings[0].Action | Should -Be 'skipped-externalized'
    }

    It 'Role guidance covers SharePoint, Exchange, and farms' {
        $g = @(Get-NrAspKeyRoleGuidance -Reasons @('SharePoint service detected (SPTimerV4)'))
        $g[0] | Should -Match 'Set-SPMachineKey'
        $g = @(Get-NrAspKeyRoleGuidance -Reasons @('Exchange Server detected (v15)'))
        $g[0] | Should -Match 'KB5086984'
        $g = @(Get-NrAspKeyRoleGuidance -Reasons @('IIS Shared Configuration enabled'))
        $g[0] | Should -Match 'shared key rotation'
    }

    It 'v1.3.4 preflights and interim mitigate are present' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        $c | Should -Match 'Test-NrEnterSingleInstance'
        $c | Should -Match 'Test-NrFreeDiskSpaceForCu'
        $c | Should -Match 'KB5134638'
        $c | Should -Match 'Invoke-NrInterimMitigate'
        $c | Should -Match 'EnableHttp2Tls'
        $c | Should -Match 'Convert-NrMachineKeyFileToAutoGen'
        $c | Should -Match 'Test-NrSystemWebDllFloors'
        $c | Should -Match 'Invoke-NrCompromisePreflight'
        $c | Should -Match 'Save-NrForensicArtifacts'
        $c | Should -Match 'Get-NrExposureTriage'
        $c | Should -Match 'Test-NrStrongCompromiseIndicators'
    }
}

Describe 'AutoGenKeys rotation keeps subkey and ACLs' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        foreach ($fnName in @(
                'Get-NrSha256Fingerprint',
                'Format-NrAspKeyFinding',
                'Get-NrAutoGenMaterialFingerprint',
                'Clear-NrAutoGenKeyValues',
                'Invoke-NrRotateOneAutoGenItem',
                'Write-NrPhase'
            )) {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }
        function Write-NrLog { param($Message, $Level) }
        function Save-NrRegistryKeyBackup { param($RegPath, $BackupFolder, $FileName) $true }
        # Linux hosts lack Get-Acl; stub so Pester can Mock it.
        if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
            function Get-Acl { param($LiteralPath) [pscustomobject]@{ Sddl = '' } }
        }
    }

    It 'Clear-NrAutoGenKeyValues removes values but not the subkey (HKU and HKLM shapes)' {
        foreach ($path in @(
                'Registry::HKEY_USERS\S-1-5-82-1\Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
                'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-1'
            )) {
            $script:props = [ordered]@{
                PSPath = $path
                PSParentPath = 'parent'
                PSChildName = 'AutoGenKeys'
                PSDrive = 'HKLM'
                PSProvider = 'Registry'
                AutoGenKeyV4 = [byte[]](1, 2, 3, 4)
                AutoGenKey = [byte[]](5, 6)
                AutoGenKeyCreationTime = 123456789
                AutoGenKeyFormat = 1
            }
            $script:removed = @()
            $script:keyDeleted = $false
            Mock Get-ItemProperty {
                $o = [pscustomobject]$script:props
                return $o
            }
            Mock Remove-ItemProperty {
                $n = [string]$PesterBoundParameters['Name']
                $script:removed += $n
                if ($script:props.Contains($n)) { [void]$script:props.Remove($n) }
            }
            Mock Remove-Item { $script:keyDeleted = $true; throw 'subkey must not be deleted' }

            $cleared = @(Clear-NrAutoGenKeyValues -PsPath $path)
            $cleared | Should -Contain 'AutoGenKeyV4'
            $cleared | Should -Contain 'AutoGenKey'
            $cleared | Should -Contain 'AutoGenKeyCreationTime'
            $cleared | Should -Contain 'AutoGenKeyFormat'
            $script:removed.Count | Should -Be 4
            $script:keyDeleted | Should -Be $false
            $script:RepairContent | Should -Not -Match 'Remove-Item -LiteralPath \$Item\.Path -Recurse'
        }
    }

    It 'Invoke-NrRotateOneAutoGenItem fingerprints value material and preserves ACL SDDL' {
        $path = 'Registry::HKEY_USERS\S-1-5-82-9\Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
        $keyBytes = [byte[]](10, 20, 30, 40)
        $script:props = [ordered]@{
            PSPath = $path
            AutoGenKeyV4 = $keyBytes
            AutoGenKeyCreationTime = 99
        }
        $script:aclSddl = 'O:BAG:BAD:(A;;KA;;;BA)(A;;KA;;;S-1-5-82-9)'
        $script:removedProps = @()
        Mock Save-NrRegistryKeyBackup { $true }
        Mock Get-ItemProperty { [pscustomobject]$script:props }
        Mock Remove-ItemProperty {
            $n = [string]$PesterBoundParameters['Name']
            $script:removedProps += $n
            if ($script:props.Contains($n)) { [void]$script:props.Remove($n) }
        }
        Mock Remove-Item { throw 'must not Remove-Item AutoGenKeys subkey' }
        Mock Test-Path { $true }
        Mock Get-Acl {
            [pscustomobject]@{ Sddl = $script:aclSddl }
        }

        $expectedFp = Get-NrAutoGenMaterialFingerprint -PsPath $path
        $item = [pscustomobject]@{
            Path = $path
            RegPath = 'HKEY_USERS\S-1-5-82-9\Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
            Sid = 'S-1-5-82-9'
            Framework = '4.0.30319.0'
        }
        $r = Invoke-NrRotateOneAutoGenItem -Item $item -BackupFolder 'C:\ProgramData\NemesIIS-Repair\KeyBackups-test'
        $r.Action | Should -Be 'rotated'
        $r.Fingerprint | Should -Be $expectedFp
        $r.Fingerprint | Should -Not -Match 'pathid:'
        $r.Fingerprint | Should -Not -Be (Get-NrSha256Fingerprint -Material ($item.RegPath + '|removed'))
        $script:removedProps | Should -Contain 'AutoGenKeyV4'
        $script:removedProps | Should -Contain 'AutoGenKeyCreationTime'
        $r.RemovedValues | Should -Match 'AutoGenKeyV4'
    }
}

Describe 'AspKeysOnly rotation gate (patch + reboot pending)' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        foreach ($fnName in @(
                'Test-NrPatchesReadyForAspKeyRotation',
                'Get-NrRepairExitCode',
                'Resolve-NrAspKeysOnlyRotationGate',
                'Resolve-NrAspKeysOnlyDotnetCode'
            )) {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }
        function Get-NrStaleW3wpBeforeSystemWeb { @() }
        function Write-NrLog { param($Message, $Level) }
    }

    BeforeEach {
        Mock Get-NrStaleW3wpBeforeSystemWeb { @() }
    }

    It 'Unpinned System.Web floor without .NET KB fails closed (dotnetCode=2)' {
        $sw = [pscustomobject]@{ NeedsReview = $false; V4FloorUnpinned = $true; Found = 1; Checked = 0; BelowFloor = @() }
        $empty = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $rec = [pscustomobject]@{ Kbs = $empty; LatestCuMonth = '' }
        (Resolve-NrAspKeysOnlyDotnetCode -Sw $sw -OobStatus 'Missing' -RebootPending:$false -Record $rec) | Should -Be 2
        (Resolve-NrAspKeysOnlyDotnetCode -Sw $sw -OobStatus 'Active' -RebootPending:$false -Record $rec) | Should -Be 0
        [void]$empty.Add('5143581')
        (Resolve-NrAspKeysOnlyDotnetCode -Sw $sw -OobStatus 'Missing' -RebootPending:$false -Record $rec) | Should -Be 0
        (Resolve-NrAspKeysOnlyDotnetCode -Sw $sw -OobStatus 'PendingRestart' -RebootPending:$false -Record $rec) | Should -Be 3
    }

    It 'Unpatched (Missing) refuses rotation with exit 2' {
        $g = Resolve-NrAspKeysOnlyRotationGate -OobStatus 'Missing' -DotnetCode 2 -RebootPending:$false
        $g.Ready | Should -Be $false
        $g.ExitCode | Should -Be 2
        $g.Reason | Should -Match 'patches not confirmed'
        $g.ResultLine | Should -Be 'RESULT: AspKeysOnly exit=2 oob=Missing dotnet=2 restart=NO keys=rotation deferred (patches not confirmed (OOB status=Missing; dotnetCode=2)) compromise=not run'
    }

    It 'PendingRestart refuses rotation with exit 3' {
        $g = Resolve-NrAspKeysOnlyRotationGate -OobStatus 'PendingRestart' -DotnetCode 0 -RebootPending:$false
        $g.Ready | Should -Be $false
        $g.ExitCode | Should -Be 3
        $g.Reason | Should -Match 'PendingRestart'
        $g.ResultLine | Should -Match '^RESULT: AspKeysOnly exit=3 oob=PendingRestart dotnet=0 restart=NEEDED keys=rotation deferred \(OOB patch is PendingRestart'
    }

    It 'Reboot pending refuses rotation with exit 3 even when patches Active' {
        $g = Resolve-NrAspKeysOnlyRotationGate -OobStatus 'Active' -DotnetCode 0 -RebootPending:$true
        $g.Ready | Should -Be $false
        $g.ExitCode | Should -Be 3
        $g.Reason | Should -Match 'reboot pending'
        $g.ResultLine | Should -Be 'RESULT: AspKeysOnly exit=3 oob=Active dotnet=0 restart=NEEDED keys=rotation deferred (reboot pending (CBS RebootPending or WU RebootRequired) -- reboot first so staged updates are active, then run -RotateAspKeysOnly. Rotating keys while a reboot is pending leaves the server exploitable.) compromise=not run'
    }

    It 'Patched and clean allows rotation (exit 0)' {
        $g = Resolve-NrAspKeysOnlyRotationGate -OobStatus 'Active' -DotnetCode 0 -RebootPending:$false
        $g.Ready | Should -Be $true
        $g.ExitCode | Should -Be 0
        $g.Reason | Should -Match 'both NemesIIS patches confirmed'
    }

    It 'Audit-only on unpatched does not refuse (source: audit runs; rotate gate only when RotateAspKeys)' {
        $c = $script:RepairContent
        $c | Should -Match '(?s)if \(\$AuditAspKeys\).*Invoke-NrAspKeyAudit'
        $c | Should -Match '(?s)if \(\$RotateAspKeys\).*Resolve-NrAspKeysOnlyRotationGate'
        # Audit-only final exit stays 0 when not rotating, even if patches are Missing.
        $c | Should -Match '(?s)elseif \(\$RotateAspKeys -and \$rotationRefused\) \{\s*\$finalCode = \$keysOnlyExitHint'
        $c | Should -Match 'Get-NrAspKeysOnlyPatchStatus'
    }
}

Describe 'Strong compromise indicators (ISOLATE AND REBUILD gate)' {
    It 'Generic REVIEW leads do NOT mark Strong (service/task/MSI/non-svc_iis account)' {
        $rows = @(
            [pscustomobject]@{
                Check = 'Scheduled tasks and services created since the cutoff'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = "service 'Wazuh' was installed. Runs: C:\Program Files\ossec-agent\wazuh-agent.exe"
            },
            [pscustomobject]@{
                Check = 'o_* files and new executables in Windows\Temp or hidden ProgramData folders'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = 'New executable or script in Windows\Temp: C:\WINDOWS\Temp\wazuh-agent-4.14.11-1.msi  created 2026-12-10'
            },
            [pscustomobject]@{
                Check = 'New local accounts (svc_iis*) and new Administrators / Remote Desktop Users members'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = "Account 'bob' had its password set on 2026-12-10: a new account, or a password reset."
            }
        )
        $r = Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0
        $r.Strong | Should -Be $false
        $r.Reasons.Count | Should -Be 0
    }

    It 'markerHits > 0 IS strong and blocks isolate path' {
        $r = Test-NrStrongCompromiseIndicators -Rows @() -MarkerHits 2
        $r.Strong | Should -Be $true
        ($r.Reasons -join ' ') | Should -Match 'markerHits'
    }

    It 'svc_iis account finding IS strong' {
        $rows = @(
            [pscustomobject]@{
                Check = 'New local accounts (svc_iis*) and new Administrators / Remote Desktop Users members'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = "Account 'svc_iis_backdoor' exists (enabled: True, password set: 2026-12-09)."
            }
        )
        $r = Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0
        $r.Strong | Should -Be $true
    }

    It 'NemesIIS file IOC finding IS strong' {
        $rows = @(
            [pscustomobject]@{
                Check = 'NemesIIS file IOCs under site roots (o_??????.txt, nmx_/nem_*, zz_probe, settings_prod_*, _vti_*)'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = 'IOC file (mtime ignored): C:\inetpub\wwwroot\o_abcd12.txt  created 2026-12-09'
            }
        )
        (Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0).Strong | Should -Be $true
    }

    It 'Compiled ASP.NET marker finding IS strong' {
        $rows = @(
            [pscustomobject]@{
                Check = 'Compiled ASP.NET markers (#ExternalSource breakout, U+2028/2029, Shared Sub New + Response)'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = 'Shared Sub New + HttpContext.Current.Response in C:\Windows\Microsoft.NET\...\App_Web_x.dll'
            }
        )
        (Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0).Strong | Should -Be $true
    }

    It 'w3wp.exe child shell finding IS strong' {
        $rows = @(
            [pscustomobject]@{
                Check = 'Suspicious processes under w3wp.exe (compilers, shells, recon) or machine-key command lines'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = 'w3wp/suspicious process: 2026-12-09  C:\Windows\System32\cmd.exe  (shell child of w3wp)'
            }
        )
        (Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0).Strong | Should -Be $true
    }

    It 'NemesIIS persistence finding IS strong' {
        $rows = @(
            [pscustomobject]@{
                Check = 'NemesIIS persistence (WinHost/WindowsTask/EdgeUpdate tasks, Run keys, folders)'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = "Persistence/staging folder present: C:\ProgramData\WinHost"
            }
        )
        (Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0).Strong | Should -Be $true
    }

    It 'Preflight does not set strong from exit code 1 alone (source contract)' {
        $c = Get-Content -LiteralPath $script:ScriptPath -Raw
        # Must NOT treat Check exit 1 / generic REVIEW as automatic StrongIndicators
        $c | Should -Not -Match '(?m)\$strong\s*=\s*\(\$code\s*-eq\s*1\)'
        $c | Should -Match 'Test-NrStrongCompromiseIndicators'
        $c | Should -Match 'REVIEW leads without high-confidence'
        $c | Should -Match 'ISOLATE AND REBUILD'
        # Rotation and reboot still gate on NrStrongCompromise
        $c | Should -Match '(?s)if \(\$script:NrStrongCompromise\).*ISOLATE AND REBUILD'
        $c | Should -Match '(?s)if \(\$script:NrStrongCompromise\).*automatic reboot blocked'
    }
}

Describe 'Check-NemesIIS benign Windows/AD false-positive filters' {
    It 'Filters computer accounts ending in $' {
        Test-IsMachineAccountName -Name 'TINY$' | Should -Be $true
        Test-IsMachineAccountName -Name 'DELLIO2$' | Should -Be $true
        Test-IsMachineAccountName -Name 'BLINGUS$' | Should -Be $true
        Test-IsMachineAccountName -Name 'svc_iis' | Should -Be $false
        Test-IsMachineAccountName -Name 'bob' | Should -Be $false
    }

    It 'Treats legitimate EdgeUpdate / Explorer / Defender tasks as benign' {
        Test-IsBenignScheduledTask -TaskName '\CreateExplorerShellUnelevatedTask' `
            -Run 'C:\WINDOWS\Explorer.EXE /NoUACCheck' | Should -Be $true
        Test-IsBenignScheduledTask -TaskName '\MicrosoftEdgeUpdateTaskMachineCore{ABC-123}' `
            -Run 'C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /c' | Should -Be $true
        Test-IsBenignScheduledTask -TaskName '\MicrosoftEdgeUpdateTaskMachineUA{DEF-456}' `
            -Run 'C:\Program Files\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /ua' | Should -Be $true
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan' `
            -Run 'C:\Program Files\Windows Defender\MpCmdRun.exe Scan' | Should -Be $true
        # Event 4698 noise: Defender task path alone (no executable yet) is also benign
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan' `
            -Run '' | Should -Be $true
    }

    It 'Treats WU-serviced built-in \Microsoft\Windows\* system tasks as benign' {
        # Live VM 156 false positives: TPM / PI / PCRPF / BrokerInfrastructure recreated by servicing.
        $cases = @(
            @{ Name = '\Microsoft\Windows\TPM\Tpm-HASCertRetr'; Run = '%SystemRoot%\System32\Tpmvscmgrsvc.exe' },
            @{ Name = '\Microsoft\Windows\TPM\Tpm-Maintenance'; Run = 'C:\Windows\System32\Tpmvscmgrsvc.exe' },
            @{ Name = '\Microsoft\Windows\PI\Secure-Boot-Update'; Run = '%SystemRoot%\System32\SecureBootEncodeUEFI.exe' },
            @{ Name = '\Microsoft\Windows\PI\SecureBootEncodeUEFI'; Run = 'C:\Windows\System32\SecureBootEncodeUEFI.exe' },
            @{ Name = '\Microsoft\Windows\PI\Sqm-Tasks'; Run = '%SystemRoot%\System32\rundll32.exe' },
            @{ Name = '\Microsoft\Windows\PCRPF\PCR Prediction Framework Firmware Update Task'; Run = '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe' },
            @{ Name = '\Microsoft\Windows\BrokerInfrastructure\BgTaskRegistrationMaintenanceTask'; Run = '%SystemRoot%\System32\rundll32.exe BthTelemetry.dll' }
        )
        foreach ($case in $cases) {
            Test-IsBenignScheduledTask -TaskName $case.Name -Run $case.Run |
                Should -Be $true -Because $case.Name
        }
        Test-IsWindowsSystemTaskRun -Run '(no program action)' | Should -Be $true
    }

    It 'Keeps unresolved \Microsoft\Windows\* registration events reviewable (empty Run)' {
        # Empty/unresolved action must NOT auto-ignore: a deleted spoofed task may leave only 4698/106.
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\TPM\Tpm-Maintenance' -Run '' |
            Should -Be $false
        Test-IsWindowsSystemTaskRun -Run '' | Should -Be $false
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\Evil\Dropper' -Run '' |
            Should -Be $false
        # Defender scheduled-scan remains the path-only exception.
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan' `
            -Run '' | Should -Be $true
    }

    It 'Parses Exec actions from task XML for registration-event resolution' {
        $xml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <Exec>
      <Command>%SystemRoot%\System32\Tpmvscmgrsvc.exe</Command>
      <Arguments>-maintenance</Arguments>
    </Exec>
  </Actions>
</Task>
'@
        $run = Get-ScheduledTaskRunFromXml -XmlText $xml
        $run | Should -Match 'Tpmvscmgrsvc\.exe'
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\TPM\Tpm-Maintenance' -Run $run |
            Should -Be $true
        $evil = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\Temp\evil.exe</Command>
    </Exec>
  </Actions>
</Task>
'@
        $evilRun = Get-ScheduledTaskRunFromXml -XmlText $evil
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\TPM\Tpm-Maintenance' -Run $evilRun |
            Should -Be $false
    }

    It 'Still flags spoofed EdgeUpdate or \Microsoft\Windows\* tasks pointing outside system paths' {
        Test-IsBenignScheduledTask -TaskName '\MicrosoftEdgeUpdateTaskMachineCore{EVIL}' `
            -Run 'C:\Windows\Temp\evil.exe' | Should -Be $false
        Test-IsBenignScheduledTask -TaskName '\MicrosoftEdgeUpdateTaskMachineUA{EVIL}' `
            -Run 'C:\ProgramData\netsvc\update.exe /ua' | Should -Be $false
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\TPM\Tpm-Maintenance' `
            -Run 'C:\Windows\Temp\evil.exe' | Should -Be $false
        Test-IsBenignScheduledTask -TaskName '\Microsoft\Windows\Evil\Dropper' `
            -Run 'C:\Users\Public\payload.ps1' | Should -Be $false
        Test-IsWindowsSystemTaskRun -Run 'C:\ProgramData\netsvc\update.exe' | Should -Be $false
    }

    It 'Excludes Group Policy History from hidden ProgramData FOUND paths' {
        Test-IsBenignHiddenProgramDataPath -Path 'C:\ProgramData\Microsoft\Group Policy\History' | Should -Be $true
        Test-IsBenignHiddenProgramDataPath -Path 'C:\ProgramData\Microsoft\Group Policy\History\S-1-5-21-1' | Should -Be $true
        Test-IsBenignHiddenProgramDataPath -Path 'C:\ProgramData\WinHost' | Should -Be $false
        Test-IsBenignHiddenProgramDataPath -Path 'C:\ProgramData\evil' | Should -Be $false
    }

    It 'Check script wires the benign filters into account/task/ProgramData checks' {
        $c = Get-Content -LiteralPath $script:CheckPath -Raw
        $c | Should -Match 'Test-IsMachineAccountName'
        $c | Should -Match 'Test-IsBenignScheduledTask'
        $c | Should -Match 'Test-IsWindowsSystemTaskRun'
        $c | Should -Match 'Get-ScheduledTaskRunFromXml'
        $c | Should -Match 'Get-ScheduledTaskRunFromName'
        $c | Should -Match 'Test-IsBenignHiddenProgramDataPath'
        $c | Should -Match 'Get-ProcessCreationAuditingState'
        $c | Should -Match 'suite v1\.3\.14'
        # Registration loops must resolve Run before calling the benign filter.
        $c | Should -Match '(?s)Get-Events -LogName ''Security'' -Id 4698.*?Get-ScheduledTaskRunFrom'
        $c | Should -Match '(?s)Get-Events -LogName ''Microsoft-Windows-TaskScheduler/Operational'' -Id 106.*?Get-ScheduledTaskRunFromName'
    }
}

Describe 'Check-NemesIIS v1.3.7 live-test fixes (VM 156)' {
    BeforeAll {
        $script:CheckContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:ScCommands = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ScreenConnect-Commands.ps1') -Raw
    }

    It 'Stages 32-bit relaunch wrappers under ProgramData NemesIIS-Repair Staging, not TEMP' {
        $script:CheckContent | Should -Match "Join-Path \`$env:ProgramData 'NemesIIS-Repair\\Staging'"
        $script:CheckContent | Should -Match 'Check-NemesIIS-run-\$id\.ps1'
        $script:CheckContent | Should -Not -Match "Join-Path \`$env:TEMP `"Check-NemesIIS-run-"
        $script:RepairContent | Should -Match "Join-Path \`$env:ProgramData 'NemesIIS-Repair\\Staging'"
        $script:RepairContent | Should -Not -Match "Join-Path \`$env:TEMP `"Repair-NemesIIS-run-"
    }

    It 'Excludes own relaunch wrapper from Windows\\Temp executable findings' {
        $script:CheckContent | Should -Match 'NEMESIIS_CHECK_RELAUNCH_WRAPPER'
        $script:CheckContent | Should -Match 'Check-NemesIIS\(-run\)\?\-\[0-9a-f\]\{32\}'
    }

    It 'Treats existing-account password resets as Info, not REVIEW Findings' {
        $script:CheckContent | Should -Match 'existing-account password change; not flagged as REVIEW'
        $script:CheckContent | Should -Not -Match "a new account, or a password reset\."
    }

    It 'Checks Process Creation auditing via auditpol GUID, not only 4688 presence' {
        $script:CheckContent | Should -Match '0CCE922B-69AE-11D9-BED3-505054503030'
        $script:CheckContent | Should -Match 'Get-ProcessCreationAuditingState'
        $script:CheckContent | Should -Match 'Process Creation auditing is currently disabled'
        $script:CheckContent | Should -Match 'Process Creation auditing is currently enabled'
    }

    It 'ScreenConnect bootstrap uses DownloadFile + 64-bit -File (no scriptblock DownloadString)' {
        $script:ScCommands | Should -Match 'DownloadFile\('
        $script:ScCommands | Should -Match 'SysNative\\WindowsPowerShell\\v1\.0\\powershell\.exe'
        $script:ScCommands | Should -Match '-File \$f'
        $script:ScCommands | Should -Not -Match 'scriptblock\]::Create'
        $script:ScCommands | Should -Not -Match 'DownloadString\('
    }
}

Describe 'PowerShell 5.1 WebClient ANSI safety' {
    It 'Every .ps1 under NemesIIS is strictly 7-bit ASCII (no byte > 0x7F)' {
        $root = $PSScriptRoot
        $files = @(Get-ChildItem -LiteralPath $root -Filter '*.ps1' -File)
        $files.Count | Should -BeGreaterThan 0
        foreach ($f in $files) {
            $bytes = [IO.File]::ReadAllBytes($f.FullName)
            $bad = @()
            for ($i = 0; $i -lt $bytes.Length; $i++) {
                if ($bytes[$i] -gt 0x7F) { $bad += $i }
            }
            $bad.Count | Should -Be 0 -Because "$($f.Name) must contain only 7-bit ASCII so Windows-1252 WebClient.DownloadString cannot inject curly quotes"
        }
    }

    It 'DotNetUpdate/Update-DotNetRuntimes.ps1 is strictly 7-bit ASCII' {
        $path = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        Test-Path -LiteralPath $path | Should -Be $true
        $bytes = [IO.File]::ReadAllBytes($path)
        $bad = @($bytes | Where-Object { $_ -gt 0x7F })
        $bad.Count | Should -Be 0
    }

    It 'Repair-NemesIIS.ps1 and Check-NemesIIS.ps1 parse cleanly as UTF-8 and as Windows-1252' {
        foreach ($name in @('Repair-NemesIIS.ps1', 'Check-NemesIIS.ps1')) {
            $path = Join-Path $PSScriptRoot $name
            $bytes = [IO.File]::ReadAllBytes($path)
            foreach ($encName in @('utf-8', 'windows-1252')) {
                $text = [Text.Encoding]::GetEncoding($encName).GetString($bytes)
                $tokens = $null
                $errs = $null
                [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
                $errs.Count | Should -Be 0 -Because "$name must ParseInput with zero errors when decoded as $encName (ScreenConnect WebClient defaults to ANSI)"
            }
        }
    }
}

Describe 'Server 2016 (build 14393) patching fixes (v1.3.4)' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:DotNetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $script:DotNetContent = Get-Content -LiteralPath $script:DotNetPath -Raw

        # Constants referenced by extracted helpers
        $script:Server2016SsuKb = '5134638'
        $script:Server2016SsuDirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu'
        $script:Server2016July2025CuKb = '5062560'
        $script:Server2016July2025CuUbr = 8246

        foreach ($fnName in 'Test-NrServer2016Ssu', 'Write-NrServer2016LcuPrerequisiteHint', 'Test-NrSystemWebDllFloors') {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }

        # DotNetUpdate helpers for Also= / floor logic (dot-source param block + selected functions)
        $dnExtract = @'
$InstalledWindowsKbs = @('KB5143581')
$PendingWindowsReboot = $true
$FrameworkFixCve = 'CVE-2026-142748'
$FrameworkFixMonth = '2026-12'
$FrameworkFixTable = @(
    [pscustomobject]@{ Builds = @(14393); Fw = @('472', 'older', '35'); Kb = '5134786'; Cu = $false; Also = @('5143581'); Product = 'Windows cumulative update with .NET Framework 3.5 and 4.6.2-4.7.2 (Windows 10 1607, Server 2016)' }
)
'@
        $dnFns = @('Get-SystemWebMinimumVersion', 'Test-FrameworkFixInstalled')
        foreach ($fnName in $dnFns) {
            $block = [regex]::Match($script:DotNetContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract DotNet $fnName" }
            $dnExtract += "`n" + $block
        }
        . ([scriptblock]::Create($dnExtract))
    }

    It 'Does not pin System.Web.dll floor 4.7.4152.0 for .NET 4.6.x (older)' {
        $script:RepairContent | Should -Match "elseif \(\`$fw -eq '472'\) \{ \`$minV4 = \[version\]'4\.7\.4152\.0' \}"
        $script:RepairContent | Should -Match "(?s)elseif \(\`$fw -eq 'older'\).*?\`$minV4 = \`$null"
        $script:RepairContent | Should -Not -Match "elseif \(\`$fw -in @\('472', 'older'\)\)"
        $script:DotNetContent | Should -Match "'472' \{ return \[version\]'4\.7\.4152\.0' \}"
        $script:DotNetContent | Should -Match "(?s)'older' \{ return \`$null \}"
        $state = [pscustomobject]@{ Fw = 'older'; Build = 14393 }
        $min = Get-SystemWebMinimumVersion -State $state -Line 'v4'
        $min | Should -Be $null
        $state472 = [pscustomobject]@{ Fw = '472'; Build = 14393 }
        (Get-SystemWebMinimumVersion -State $state472 -Line 'v4') | Should -Be ([version]'4.7.4152.0')
    }

    It 'Test-NrSystemWebDllFloors does not NEEDS_REVIEW .NET 4.6.2 against a 4.7.x floor' {
        $script:NrLogLines.Clear()
        $prevWindir = $env:windir
        $env:windir = $TestDrive
        try {
            Mock Get-ItemProperty {
                param($LiteralPath, $Path, $ErrorAction)
                $target = if ($LiteralPath) { $LiteralPath } else { $Path }
                if ($target -match 'NDP\\v4\\Full') { return [pscustomobject]@{ Release = 394802 } }
                if ($target -match 'NDP\\v3\.5') { throw 'no 3.5' }
                throw "unexpected $target"
            }
            Mock Get-NrStaleW3wpBeforeSystemWeb { @() }
            # No Framework trees under TestDrive => no DLL copies to compare against a floor.
            $os = [pscustomobject]@{ Build = 14393; Ubr = 7000 }
            $r = Test-NrSystemWebDllFloors -Os $os
            $r.NeedsReview | Should -Be $false
            $r.BelowFloor.Count | Should -Be 0
            ($script:NrLogLines -join "`n") | Should -Match '4\.7\.4152\.0 floor unpinned|no pinned 4\.7\.4152\.0 floor'
        }
        finally {
            $env:windir = $prevWindir
        }
    }

    It 'Step 3 respects InstalledWindowsKbs KB5143581 and satisfies KB5134786 Also= without wusa' {
        $script:RepairContent | Should -Match 'InstalledWindowsKbs'
        $script:RepairContent | Should -Match 'PendingWindowsReboot'
        $script:DotNetContent | Should -Match '\[string\[\]\]\$InstalledWindowsKbs'
        $script:DotNetContent | Should -Match '\[switch\]\$PendingWindowsReboot'
        $script:DotNetContent | Should -Match 'satisfied by caller-staged Also'
        $row = [pscustomobject]@{ Kb = '5134786'; Cu = $false; Also = @('5143581') }
        $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        [void]$kbs.Add('5143581')
        $record = [pscustomobject]@{ Kbs = $kbs; LatestFrameworkMonth = '' }
        Test-FrameworkFixInstalled -Row $row -Record $record | Should -Be $true
        # Without Also KB, missing
        $empty = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        Test-FrameworkFixInstalled -Row $row -Record ([pscustomobject]@{ Kbs = $empty; LatestFrameworkMonth = '' }) | Should -Be $false
    }

    It 'SSU 0x80240017 is non-fatal and CBS package check detects SSU' {
        $script:RepairContent | Should -Match 'WU_E_NOT_APPLICABLE \(0x80240017\); treating as already installed or superseded'
        $script:RepairContent | Should -Match 'Component Based Servicing\\Packages'
        $script:RepairContent | Should -Match 'Server2016SsuDirectX64Url'
        $script:RepairContent.Contains($script:Server2016SsuDirectX64Url) | Should -Be $true
        $script:RepairContent | Should -Match 'before KB5143581 / Dec 2026 LCU'

        $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $record = [pscustomobject]@{ Kbs = $kbs }
        $os = [pscustomobject]@{ Build = 14393 }

        Mock Test-Path { param($LiteralPath) $LiteralPath -match 'Component Based Servicing\\Packages' }
        Mock Get-ChildItem {
            param($LiteralPath, $ErrorAction)
            ,[pscustomobject]@{ PSChildName = 'Package_for_KB5134638~31bf3856ad364e35~amd64~~10.0.14393.9000' }
        }
        $ssu = Test-NrServer2016Ssu -Os $os -Record $record
        $ssu.Installed | Should -Be $true
        $ssu.Needed | Should -Be $false
        $ssu.Source | Should -Match 'CBS'
    }

    It 'Catalog fallback success clears $failed after Windows Update failure' {
        $script:RepairContent | Should -Match '(?s)elseif \(\$res\.Installed\) \{.*?\$failed = \$false'
        $script:RepairContent | Should -Match 'Catalog fallback succeeded after Windows Update failure'
    }

    It 'Treats 0x80070BC2 as reboot-required same as 3010' {
        $script:RepairContent | Should -Match '0x80070BC2L'
        $script:RepairContent | Should -Match 'ERROR_SUCCESS_REBOOT_REQUIRED as HRESULT'
        $script:DotNetContent | Should -Match '0x80070BC2L'
        $script:RepairContent | Should -Match '\$null = \$p\.Handle'
        $script:DotNetContent | Should -Match '\$null = \$p\.Handle'
        $script:RepairContent | Should -Match 'Wait-NrServicingSettle'
        $script:DotNetContent | Should -Match '60 \* 60 \* 1000'
    }

    It 'Emits KB5062560 prerequisite warning when Server 2016 UBR < 8246 on LCU 0x80240017/0x80073701' {
        $script:NrLogLines.Clear()
        $os = [pscustomobject]@{ Build = 14393; Ubr = 7000 }
        Write-NrServer2016LcuPrerequisiteHint -Os $os -Kb '5143581' -Code 0x80240017L
        $joined = $script:NrLogLines -join "`n"
        $joined | Should -Match 'KB5062560'
        $joined | Should -Match '14393\.8246'
        $joined | Should -Match 'Current UBR is 7000'
        $joined | Should -Match 'KB5134638'

        $script:NrLogLines.Clear()
        Write-NrServer2016LcuPrerequisiteHint -Os $os -Kb '5143581' -Code 0x80073701L
        ($script:NrLogLines -join "`n") | Should -Match 'KB5062560'

        $script:RepairContent | Should -Match 'Write-NrServer2016LcuPrerequisiteHint'
        $script:RepairContent | Should -Match '0x800F0831L'
    }
}

Describe 'Server 2016 live bugs (v1.3.4)' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:CheckContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $script:DotNetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $script:DotNetContent = Get-Content -LiteralPath $script:DotNetPath -Raw

        foreach ($fnName in 'Get-NrRepairExitCode', 'Get-NrAutoGenKeyPaths', 'Test-NrSystemWebDllFloors', 'Test-NrStrongCompromiseIndicators') {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }

        $dnExtract = @'
$FrameworkFixCve = 'CVE-2026-142748'
function Write-DnLog { param($Message, $Level) $script:DnLogLines.Add([string]$Message) }
'@
        foreach ($fnName in 'Get-SystemWebMinimumVersion', 'Test-SystemWebSecurityFloor') {
            $block = [regex]::Match($script:DotNetContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract DotNet $fnName" }
            $dnExtract += "`n" + $block
        }
        # Stub inventory helpers used by Test-SystemWebSecurityFloor
        $dnExtract += @'

function Find-SystemWebDllPaths { @() }
function Get-SystemWebDllInfo { param($Path) $null }
function Get-SystemWebDllInventory { @() }
'@
        . ([scriptblock]::Create($dnExtract))
        $script:DnLogLines = [System.Collections.Generic.List[string]]::new()
    }

    It 'Start-NrProcessWithTimeout does not combine -NoNewWindow with -WindowStyle' {
        $script:RepairContent | Should -Match 'Start-Process -FilePath \$FilePath -ArgumentList \$ArgumentList -PassThru -WindowStyle Hidden'
        $script:RepairContent | Should -Not -Match 'Start-Process[^\r\n]*-NoNewWindow[^\r\n]*-WindowStyle'
        $script:RepairContent | Should -Match '\$null -eq \$p'
        $script:DotNetContent | Should -Not -Match 'Start-Process[^\r\n]*-NoNewWindow[^\r\n]*-WindowStyle'
        $script:DotNetContent | Should -Not -Match 'Start-Process[^\r\n]*-WindowStyle[^\r\n]*-NoNewWindow'
    }

    It 'Stock Server 2016 IIS modules UriCacheModule/FileCacheModule are allowlisted' {
        $script:CheckContent | Should -Match 'UriCacheModule'
        $script:CheckContent | Should -Match 'FileCacheModule'
        $script:CheckContent | Should -Match 'TokenCacheModule'
        $script:CheckContent | Should -Match 'HttpCacheModule'
        $script:CheckContent | Should -Match 'RequestMonitorModule'
        $script:CheckContent | Should -Match 'CertificateMappingAuthenticationModule'

        # Extract allowlist assignment line and verify stock names are listed
        $allowLine = @($script:CheckContent -split "`r?`n" | Where-Object { $_ -match '\$allowedNameRe\s*=' } | Select-Object -First 1)
        $allowLine.Count | Should -Be 1
        $reMatch = [regex]::Match($allowLine[0], "'(\(\?i\)\^.*?)'")
        $reMatch.Success | Should -Be $true
        $re = $reMatch.Groups[1].Value
        foreach ($name in @(
                'UriCacheModule', 'FileCacheModule', 'TokenCacheModule', 'HttpCacheModule',
                'StaticFileModule', 'DefaultDocumentModule', 'DirectoryListingModule',
                'ProtocolSupportModule', 'HttpLoggingModule', 'RequestFilteringModule',
                'StaticCompressionModule', 'DynamicCompressionModule', 'AnonymousAuthenticationModule',
                'ConfigurationValidationModule', 'ManagedEngine', 'ManagedEngineV4.0_32bit',
                'ManagedEngineV4.0_64bit', 'IsapiModule', 'IsapiFilterModule', 'CustomErrorModule',
                'FailedRequestsTracingModule', 'RequestMonitorModule'
            )) {
            $name | Should -Match $re
        }

        $rows = @(
            [pscustomobject]@{
                Status = 'REVIEW'
                Type = 'Finding'
                Check = 'Unexpected IIS native modules (non-Microsoft / unusual globalModules)'
                Detail = 'IIS native module with uncommon name (verify legitimacy): UriCacheModule -> C:\Windows\System32\inetsrv\cachuri.dll'
            }
        )
        # With allowlist fixed, Check should not emit this finding; STRONG_IOC rule still
        # matches the check name if a finding were present -- verify evil modules still flag.
        $evil = @(
            [pscustomobject]@{
                Status = 'REVIEW'
                Type = 'Finding'
                Check = 'Unexpected IIS native modules (non-Microsoft / unusual globalModules)'
                Detail = 'IIS native module outside typical Microsoft paths: EvilMod -> C:\Temp\evil.dll'
            }
        )
        $gate = Test-NrStrongCompromiseIndicators -Rows $evil -MarkerHits 0
        $gate.Strong | Should -Be $true
        $gate.Reasons | Should -Match 'Unexpected IIS native modules'
    }

    It 'Unpinned System.Web.dll floor never reports AllRelevantPatched on Server 2016 4.6.2' {
        $script:DnLogLines.Clear()
        $state = [pscustomobject]@{ Fw = 'older'; Build = 14393; Net35 = $false }
        function Get-SystemWebDllInventory {
            @(
                [pscustomobject]@{ Path = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'; Line = 'v4'; FileVersion = '4.6.1586.0'; VersionObj = [version]'4.6.1586.0'; LastWriteTime = (Get-Date) }
                [pscustomobject]@{ Path = 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.Web.dll'; Line = 'v4'; FileVersion = '4.6.1586.0'; VersionObj = [version]'4.6.1586.0'; LastWriteTime = (Get-Date) }
            )
        }
        $r = Test-SystemWebSecurityFloor -State $state
        $r.V4FloorUnpinned | Should -Be $true
        $r.AllRelevantPatched | Should -Be $false
        $r.HasRelevantDlls | Should -Be $false
        $r.MinimumV4 | Should -Be $null
        ($script:DnLogLines -join "`n") | Should -Match '4\.7\.4152\.0 floor unpinned|no pinned 4\.7\.4152\.0 floor'
        ($script:DnLogLines -join "`n") | Should -Match 'KB/UBR verification is authoritative'
        $script:DotNetContent | Should -Match 'V4FloorUnpinned'
        $script:DotNetContent | Should -Match '(?s)if \(\$filePatched -and -not \$fileCheck\.V4FloorUnpinned -and \$kbMissing\.Count -gt 0\)'
        $script:DotNetContent | Should -Match '(?s)\$allPatched = if \(\$v4FloorUnpinned\) \{ \$false \}'
    }

    It 'Get-NrAutoGenKeyPaths returns via ToArray without ArgumentException' {
        $script:RepairContent | Should -Match 'return @\(\$paths\.ToArray\(\)\)'
        $script:RepairContent | Should -Not -Match 'return @\(\$paths\)\s*$'

        Mock Get-ChildItem {
            param($Path, $LiteralPath, $ErrorAction)
            @()
        }
        Mock Test-Path { $false }
        { $null = @(Get-NrAutoGenKeyPaths) } | Should -Not -Throw
        $result = @(Get-NrAutoGenKeyPaths)
        $result.Count | Should -Be 0

        # Reproduce the PS List[object] @() bug and prove ToArray works
        $paths = New-Object System.Collections.Generic.List[object]
        [void]$paths.Add([pscustomobject]@{ Path = 'x'; RegPath = 'y'; Sid = 'S-1-5-18'; Framework = '4.0.30319.0'; TemporaryHive = $false })
        { $null = @($paths) } | Should -Throw -ExceptionType ([System.ArgumentException])
        { $null = @($paths.ToArray()) } | Should -Not -Throw
        @($paths.ToArray()).Count | Should -Be 1
    }

    It 'Test-NrSystemWebDllFloors reports Found count when floor is unpinned' {
        $script:NrLogLines.Clear()
        $prevWindir = $env:windir
        $env:windir = $TestDrive
        try {
            $fw64 = Join-Path $TestDrive 'Microsoft.NET\Framework64\v4.0.30319'
            New-Item -ItemType Directory -Path $fw64 -Force | Out-Null
            # Minimal PE-less file: GetVersionInfo still returns zeros; we just need Test-Path + GetVersionInfo not to throw.
            $dll = Join-Path $fw64 'System.Web.dll'
            [IO.File]::WriteAllBytes($dll, [byte[]](0x4D, 0x5A))  # MZ header stub
            Mock Get-ItemProperty {
                param($LiteralPath, $Path, $ErrorAction)
                $target = if ($LiteralPath) { $LiteralPath } else { $Path }
                if ($target -match 'NDP\\v4\\Full') { return [pscustomobject]@{ Release = 394802 } }
                if ($target -match 'NDP\\v3\.5') { throw 'no 3.5' }
                throw "unexpected $target"
            }
            Mock Get-NrStaleW3wpBeforeSystemWeb { @() }
            $os = [pscustomobject]@{ Build = 14393; Ubr = 693 }
            $r = Test-NrSystemWebDllFloors -Os $os
            $r.V4FloorUnpinned | Should -Be $true
            $r.Found | Should -BeGreaterThan 0
            $r.Checked | Should -Be 0
            $r.NeedsReview | Should -Be $false
            ($script:NrLogLines -join "`n") | Should -Match 'floor unpinned'
        }
        finally {
            $env:windir = $prevWindir
        }
    }

    It 'Get-NrRepairExitCode returns 2 for CheckOnly when KB5143581/KB5134786 missing' {
        $code = Get-NrRepairExitCode `
            -Failed $false `
            -AspKeysFailed $false `
            -StrongCompromise $false `
            -DotnetNeedsReview $false `
            -OobStatus 'Missing' `
            -DotnetCode 2 `
            -RestartNeeded $false `
            -DoReboot $false
        $code | Should -Be 2

        $codeOobOnly = Get-NrRepairExitCode `
            -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $false -OobStatus 'Missing' -DotnetCode 0 `
            -RestartNeeded $false -DoReboot $false
        $codeOobOnly | Should -Be 2

        $codeDnOnly = Get-NrRepairExitCode `
            -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $false -OobStatus 'Active' -DotnetCode 2 `
            -RestartNeeded $false -DoReboot $false
        $codeDnOnly | Should -Be 2

        $codeOk = Get-NrRepairExitCode `
            -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $false -OobStatus 'Active' -DotnetCode 0 `
            -RestartNeeded $false -DoReboot $false
        $codeOk | Should -Be 0

        $script:RepairContent | Should -Match 'Get-NrRepairExitCode'
        $script:RepairContent | Should -Match '\$ScriptVersion = ''1\.3\.14'''
    }
}

Describe 'Suite v1.3.5 Proxmox live-test fixes' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:DotNetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $script:DotNetContent = Get-Content -LiteralPath $script:DotNetPath -Raw

        $script:Server2016SsuKb = '5134638'
        $script:Server2016SsuDirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu'
        $script:Server2016July2025CuKb = '5062560'
        $script:Server2016July2025CuUbr = 8246
        $script:Server2019SsuKb = '5005112'
        $script:Server2019SsuMinRev = 2108
        $script:Server2019SsuDirectX64Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2021/08/windows10.0-kb5005112-x64_81d09dc6978520e1a6d44b3b15567667f83eba2c.msu'
        $script:WorkDir = Join-Path $TestDrive 'NemesIIS-Repair'
        New-Item -ItemType Directory -Path $script:WorkDir -Force | Out-Null
        $script:ScriptVersion = '1.3.11'

        foreach ($fnName in @(
                'Test-NrServer2016Ssu', 'Test-NrServer2019Ssu',
                'Get-NrIis2BleedSummary', 'Get-NrRebootDecision',
                'Set-NrPendingRebootMarker', 'Clear-NrPendingRebootMarker', 'Clear-NrStalePendingRebootMarker',
                'Test-NrPendingRebootMarker', 'Get-NrLastBootTime'
            )) {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }

        # Stubs so Pester Mock can bind (commands must exist before Mock).
        function Get-NrUpdateRecord {
            $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            [pscustomobject]@{ Kbs = $kbs; LatestCuMonth = '' }
        }
        function Get-NrHttp2MitigateState {
            [pscustomobject]@{ EnableHttp2Tls = 1; EnableHttp2Cleartext = 1; EnableHttp3 = 1 }
        }
        function Test-NrExcludedRole { $false }
        function Test-NrWindowsUpdateBusy { $false }

        Mock Test-NrExcludedRole { $false }
        Mock Test-NrWindowsUpdateBusy { $false }
        Mock Get-NrUpdateRecord {
            $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            [pscustomobject]@{ Kbs = $kbs; LatestCuMonth = '' }
        }
        Mock Get-NrHttp2MitigateState {
            [pscustomobject]@{ EnableHttp2Tls = 1; EnableHttp2Cleartext = 1; EnableHttp3 = 1 }
        }
    }

    It 'Detects Server 2019 SSU via CBS servicing stack revision >= 2108 without Get-HotFix' {
        $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $record = [pscustomobject]@{ Kbs = $kbs }
        $os = [pscustomobject]@{ Build = 17763 }

        Mock Test-Path { param($LiteralPath) $LiteralPath -match 'Component Based Servicing\\Packages' }
        Mock Get-ChildItem {
            param($LiteralPath, $ErrorAction)
            ,[pscustomobject]@{ PSChildName = 'Package_for_ServicingStack_XX~~amd64~~10.0.17763.2111' }
        }
        $ssu = Test-NrServer2019Ssu -Os $os -Record $record
        $ssu.Installed | Should -Be $true
        $ssu.Needed | Should -Be $false
        $ssu.Source | Should -Match 'CBS-ServicingStack'
        $ssu.Kb | Should -Be '5005112'
    }

    It 'Reports Server 2019 SSU missing when stack revision is below 2108' {
        $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $record = [pscustomobject]@{ Kbs = $kbs }
        $os = [pscustomobject]@{ Build = 17763 }

        Mock Test-Path { param($LiteralPath) $LiteralPath -match 'Component Based Servicing\\Packages' }
        Mock Get-ChildItem {
            param($LiteralPath, $ErrorAction)
            ,[pscustomobject]@{ PSChildName = 'Package_for_ServicingStack~~amd64~~10.0.17763.733' }
        }
        $ssu = Test-NrServer2019Ssu -Os $os -Record $record
        $ssu.Installed | Should -Be $false
        $ssu.Needed | Should -Be $true
        $ssu.Source | Should -Be 'missing'
    }

    It 'Server 2019 SSU helper is n/a on non-17763 builds' {
        $os = [pscustomobject]@{ Build = 20348 }
        $ssu = Test-NrServer2019Ssu -Os $os -Record ([pscustomobject]@{ Kbs = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)) })
        $ssu.Needed | Should -Be $false
        $ssu.Source | Should -Be 'n/a'
    }

    It 'Does not log Server 2016 SSU already present (n/a) outside build 14393' {
        $script:RepairContent | Should -Match '(?s)if \(\[int\]\$os\.Build -eq 14393\).*Test-NrServer2016Ssu'
        $script:RepairContent | Should -Match '(?s)if \(\[int\]\$os\.Build -eq 17763\).*Test-NrServer2019Ssu'
        # Preflight must gate each SSU helper on its OS build (no unconditional call / n/a spam).
        $pre = [regex]::Match($script:RepairContent, '(?s)# Disk-space \+ .*?# ---- 1\. Out-of-band').Value
        $pre | Should -Match 'if \(\[int\]\$os\.Build -eq 14393\)'
        $pre | Should -Match 'if \(\[int\]\$os\.Build -eq 17763\)'
        $pre | Should -Match 'Test-NrServer2016Ssu'
        $pre | Should -Match 'Test-NrServer2019Ssu'
        # Outside the 14393 block, the 2016 "already present" log must not run unconditionally.
        ($pre -split 'if \(\[int\]\$os\.Build -eq 14393\)')[0] | Should -Not -Match 'Test-NrServer2016Ssu'
    }

    It 'Gate 5 allows -Reboot when PriorScriptPendingReboot marker matches this boot' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $false `
            -PriorScriptPendingReboot $true `
            -Failed $false `
            -OobKbInstalled $false `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        $result.Decision | Should -Be 'Yes'
    }

    It 'Gate 5 still refuses unrelated pre-existing pending restart' {
        $result = Get-NrRebootDecision `
            -RestartNeeded $true `
            -CheckOnlyMode $false `
            -RebootRequested $true `
            -InstallTimedOut $false `
            -ThisRunInstalledWithReboot $false `
            -PriorScriptPendingReboot $false `
            -Failed $false `
            -OobKbInstalled $false `
            -DotnetKbInstalled $false `
            -ExposureResult 'Public' `
            -RebootWindowMinutes 15 `
            -ServicingWaitMinutes 20
        $result.Decision | Should -Be 'No'
        $result.Reason | Should -Match 'not caused by this script'
    }

    It 'Pending-reboot marker survives same boot and clears after boot time changes' {
        Mock Get-NrLastBootTime { [datetime]'2026-12-11T10:00:00Z' }
        Set-NrPendingRebootMarker -Kbs @('5143582', '5137290')
        Test-NrPendingRebootMarker | Should -Be $true

        Mock Get-NrLastBootTime { [datetime]'2026-12-11T18:00:00Z' }
        Test-NrPendingRebootMarker | Should -Be $false
        Clear-NrPendingRebootMarker
        Test-NrPendingRebootMarker | Should -Be $false
    }

    It 'DotNetUpdate returns PendingRestart (3) when KB installed and reboot pending with DLL still below floor' {
        $script:DotNetContent | Should -Match 'treating as PendingRestart \(ResultCode=3\)'
        $script:DotNetContent | Should -Match '(?s)if \(\$needsReview\).*\$reboot|\$PendingWindowsReboot'
        $script:DotNetContent | Should -Match 'Skipping Windows Update search in -CheckOnly'
    }

    It 'SUMMARY CheckOnly maps oob Missing to Missing not Failed' {
        $script:RepairContent | Should -Match "(?s)'Missing'\s*\{\s*if \(\`$CheckOnly\)\s*\{\s*'Missing'"
        $script:RepairContent | Should -Match "(?s)\`$dotnetCode -eq 2\).*'Missing'"
        $script:RepairContent | Should -Not -Match "\('\[WARN\] Compromise check returned REVIEW"
        $script:RepairContent | Should -Match 'Compromise check returned REVIEW leads without high-confidence'
        $script:RepairContent | Should -Match '\(3010, reboot required\)'
    }

    It 'iis2bleed summary reports staged PendingRestart when OOB is PendingRestart' {
        $script:RepairContent | Should -Match 'Get-NrIis2BleedSummary'
        $os = [pscustomobject]@{ Build = 17763 }
        $line = Get-NrIis2BleedSummary -Os $os -OobStatus 'PendingRestart'
        $line | Should -Match 'PendingRestart|staged'
        $line | Should -Not -Match 'NOT confirmed patched'
    }

}

Describe 'Suite v1.3.10 Server 2019 live-test fixes' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:DotNetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $script:DotNetContent = Get-Content -LiteralPath $script:DotNetPath -Raw
        $script:WorkDir = Join-Path $TestDrive 'NemesIIS-Repair-136'
        New-Item -ItemType Directory -Path $script:WorkDir -Force | Out-Null
        $script:ScriptVersion = '1.3.11'

        foreach ($fnName in @(
                'Test-NrRestartPending',
                'Test-NrTiWorkerIdleWaitingForReboot',
                'Test-NrWindowsUpdateBusy',
                'Resolve-NrSystemWebReviewForSummary',
                'Get-NrRepairExitCode',
                'Set-NrPendingRebootMarker',
                'Clear-NrPendingRebootMarker',
                'Clear-NrStalePendingRebootMarker',
                'Test-NrPendingRebootMarker',
                'Get-NrLastBootTime'
            )) {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }

        function Test-NrExcludedRole { $false }
        Mock Test-NrExcludedRole { $false }
        Mock Start-Sleep { }
    }

    It 'Idle TiWorker with reboot pending does not count as busy' {
        Mock Test-NrRestartPending { $true }
        $script:tiSample = 0
        Mock Get-Process {
            param($Name, $ErrorAction)
            if ($Name -in @('wusa', 'dism', 'msiexec', 'pkgmgr')) { return $null }
            if ($Name -eq 'TiWorker') {
                $script:tiSample++
                # Flat CPU across samples (idle waiting for reboot).
                return [PSCustomObject]@{
                    Name = 'TiWorker'
                    Id = 4242
                    TotalProcessorTime = [TimeSpan]::FromSeconds(1312.6)
                }
            }
            return $null
        }
        Test-NrTiWorkerIdleWaitingForReboot -SampleMilliseconds 50 -MaxCpuDeltaSeconds 0.25 | Should -Be $true
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $false
        ($script:NrLogLines -join "`n") | Should -Match 'idle|waiting for reboot'
    }

    It 'Active TiWorker CPU delta still counts as busy' {
        Mock Test-NrRestartPending { $true }
        $script:tiSample = 0
        Mock Get-Process {
            param($Name, $ErrorAction)
            if ($Name -in @('wusa', 'dism', 'msiexec', 'pkgmgr')) { return $null }
            if ($Name -eq 'TiWorker') {
                $script:tiSample++
                # Keep rising across every sample so nested idle checks still see active CPU.
                $cpu = 100.0 + (5.0 * $script:tiSample)
                return [PSCustomObject]@{
                    Name = 'TiWorker'
                    Id = 4242
                    TotalProcessorTime = [TimeSpan]::FromSeconds($cpu)
                }
            }
            return $null
        }
        Test-NrTiWorkerIdleWaitingForReboot -SampleMilliseconds 50 -MaxCpuDeltaSeconds 0.25 | Should -Be $false
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $true
    }

    It 'Active wusa/dism blocks reboot even when TiWorker is idle and reboot pending' {
        Mock Test-NrRestartPending { $true }
        Mock Get-Process {
            param($Name, $ErrorAction)
            if ($Name -eq 'wusa') {
                return [PSCustomObject]@{ Name = 'wusa'; Id = 7 }
            }
            if ($Name -eq 'TiWorker') {
                return [PSCustomObject]@{
                    Name = 'TiWorker'
                    Id = 4242
                    TotalProcessorTime = [TimeSpan]::FromSeconds(1312.6)
                }
            }
            return $null
        }
        Test-NrTiWorkerIdleWaitingForReboot -SampleMilliseconds 50 -MaxCpuDeltaSeconds 0.25 | Should -Be $false
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $true
    }

    It 'Pre-reboot PendingRestart summary is not NEEDS_REVIEW when DotnetCode=3' {
        $r = Resolve-NrSystemWebReviewForSummary `
            -DllNeedsReview $true `
            -BelowFloorCount 4 `
            -DotnetCode 3 `
            -RestartNeeded $true `
            -RebootPending $true
        $r.DotnetNeedsReview | Should -Be $false
        $r.SystemWebSummary | Should -Match 'PendingRestart'
        $r.ResultSystemWeb | Should -Be 'PendingRestart'
        $r.ResultDotnet | Should -Be '3'

        $exit = Get-NrRepairExitCode `
            -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $r.DotnetNeedsReview -OobStatus 'PendingRestart' `
            -DotnetCode 3 -RestartNeeded $true -DoReboot $false
        $exit | Should -Be 3
    }

    It 'Genuine System.Web disagreement without reboot pending stays NEEDS_REVIEW' {
        $r = Resolve-NrSystemWebReviewForSummary `
            -DllNeedsReview $true `
            -BelowFloorCount 2 `
            -DotnetCode 0 `
            -RestartNeeded $false `
            -RebootPending $false
        $r.DotnetNeedsReview | Should -Be $true
        $r.SystemWebSummary | Should -Match 'NEEDS_REVIEW'
        $r.ResultSystemWeb | Should -Be 'NEEDS_REVIEW'

        $exit = Get-NrRepairExitCode `
            -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $true -OobStatus 'Active' `
            -DotnetCode 0 -RestartNeeded $false -DoReboot $false
        $exit | Should -Be 2
    }

    It 'RESULT line tokens prefer PendingRestart over NEEDS_REVIEW when reboot pending' {
        $script:RepairContent | Should -Match 'Resolve-NrSystemWebReviewForSummary'
        $script:RepairContent | Should -Match 'ResultSystemWeb'
        $script:RepairContent | Should -Match 'PendingRestart \(\{0\} copy\(ies\) below floor until reboot\)'
    }

    It 'Clears stale pending-reboot.json when marker boot is older than current boot' {
        Mock Get-NrLastBootTime { [datetime]'2026-12-11T10:00:00Z' }
        Set-NrPendingRebootMarker -Kbs @('5143582')
        Test-Path -LiteralPath (Join-Path $script:WorkDir 'pending-reboot.json') | Should -Be $true

        Mock Get-NrLastBootTime { [datetime]'2026-12-12T04:00:00Z' }
        Clear-NrStalePendingRebootMarker
        Test-Path -LiteralPath (Join-Path $script:WorkDir 'pending-reboot.json') | Should -Be $false
    }

    It 'Clear-NrStalePendingRebootMarker is safe when delete fails (CheckOnly must not fail)' {
        Mock Get-NrLastBootTime { [datetime]'2026-12-11T10:00:00Z' }
        Set-NrPendingRebootMarker -Kbs @('5143582')
        Mock Get-NrLastBootTime { [datetime]'2026-12-12T04:00:00Z' }
        Mock Remove-Item { throw 'Access denied' }
        { Clear-NrStalePendingRebootMarker } | Should -Not -Throw
        # Marker may remain if delete failed; function must not throw.
    }

    It 'CheckOnly path invokes stale pending-reboot cleanup' {
        $script:RepairContent | Should -Match 'Clear-NrStalePendingRebootMarker'
        # Cleanup runs outside the -not `$CheckOnly write/honor block so CheckOnly clears stale markers.
        $script:RepairContent | Should -Match '(?s)Clear-NrStalePendingRebootMarker.*if \(-not \$CheckOnly\)'
    }

    It 'Suite version is 1.3.14 across Repair, Check, and ScreenConnect bootstrap; DotNetUpdate stays 1.4.1' {
        $script:RepairContent | Should -Match "\`$ScriptVersion = '1\.3\.14'"
        $script:DotNetContent | Should -Match "\`$ScriptVersion = '1\.4\.1'"
        (Get-Content -LiteralPath $script:CheckPath -Raw) | Should -Match 'suite v1\.3\.14'
        $sc = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ScreenConnect-Commands.ps1') -Raw
        $sc | Should -Match '1\.3\.14'
        $sc | Should -Not -Match 'bootstrap/1\.3\.5'
    }
}

Describe 'Suite v1.3.11 WU feature-update guard and no-IIS skips' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:DotNetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $script:DotNetContent = Get-Content -LiteralPath $script:DotNetPath -Raw

        foreach ($fnName in @(
                'Test-NrWuOfferIsFeatureOrUpgrade',
                'Test-NrWuOfferLooksLikeCumulativeOrKb',
                'Test-NrWuOobOfferAcceptable'
            )) {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }
    }

    It 'Excludes Windows 11 version feature-update titles even when OOB KB is listed' {
        $d = Test-NrWuOobOfferAcceptable `
            -Title 'Windows 11, version 26H2' `
            -CategoryNames @('Upgrades') `
            -KbArticleIds @('5143579') `
            -TargetKbs @('5143579') `
            -FixMonth '2026-12'
        $d.Accept | Should -Be $false
        $d.SkipLog | Should -Match 'Skipping feature update offered by Windows Update: Windows 11, version 26H2'
    }

    It 'Keeps KB5143579 cumulative update offers' {
        $title = '2026-12 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5143579)'
        $d = Test-NrWuOobOfferAcceptable `
            -Title $title `
            -CategoryNames @('Security Updates') `
            -KbArticleIds @('5143579') `
            -TargetKbs @('5143579') `
            -FixMonth '2026-12'
        $d.Accept | Should -Be $true
        $d.SkipLog | Should -BeNullOrEmpty
        Test-NrWuOfferLooksLikeCumulativeOrKb -Title $title -Kbs @('5143579') | Should -Be $true
    }

    It 'Keeps later-month cumulative updates that supersede the OOB month' {
        $title = '2027-01 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB9999999)'
        $d = Test-NrWuOobOfferAcceptable `
            -Title $title `
            -CategoryNames @('Updates') `
            -KbArticleIds @('9999999') `
            -TargetKbs @('5143579') `
            -FixMonth '2026-12'
        $d.Accept | Should -Be $true
        $d.SkipLog | Should -BeNullOrEmpty
    }

    It 'Flags enablement packages and Feature Packs category as feature/upgrade' {
        Test-NrWuOfferIsFeatureOrUpgrade -Title 'Windows 11 Version 25H2 Enablement Package' -CategoryNames @() | Should -Be $true
        Test-NrWuOfferIsFeatureOrUpgrade -Title 'Some update' -CategoryNames @('Feature Packs') | Should -Be $true
        Test-NrWuOfferIsFeatureOrUpgrade -Title 'Feature update to Windows 11, version 25H2' -CategoryNames @() | Should -Be $true
    }

    It 'Skips InterimMitigate when IIS is not installed' {
        $script:RepairContent | Should -Match 'InterimMitigate skipped: IIS not present'
        $script:RepairContent | Should -Match "skipped \(IIS not present\)"
        $script:RepairContent | Should -Match '(?s)if \(\$InterimMitigate\).*if \(-not \$iis\.Installed\)'
    }

    It 'Reports ASP.NET keys not applicable when IIS is absent (RESULT keys=n/a)' {
        $script:RepairContent | Should -Match 'ASP\.NET keys: not applicable \(IIS not present\)'
        $script:RepairContent | Should -Match 'not applicable \(IIS not present\)'
        $script:RepairContent | Should -Match "keysResultToken = if \(\`$aspKeysSummary -eq 'not applicable \(IIS not present\)'\) \{ 'n/a' \}"
        $script:RepairContent | Should -Match '(?s)\(\$AuditAspKeys -or \$RotateAspKeys\) -and -not \$iis\.Installed'
    }

    It 'DotNetUpdate WU picker also skips feature updates / OS upgrades' {
        $script:DotNetContent | Should -Match 'Test-DnWuOfferIsFeatureOrUpgrade'
        $script:DotNetContent | Should -Match 'Skipping feature update offered by Windows Update:'
        $script:DotNetContent | Should -Match '(?i)Upgrades\|Feature Packs'
    }
}

Describe 'ConnectWise Automate support (suite v1.3.11)' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:CheckContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $script:AutomateCommands = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Automate-Commands.ps1') -Raw
        $script:AutomateDoc = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'AUTOMATE.md') -Raw
        $script:ScCommands = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ScreenConnect-Commands.ps1') -Raw

        foreach ($fnName in 'Resolve-NrAutomateText', 'Get-NrAutomateArgTokens', 'Set-NrExtraSwitchFlags', 'Write-NrLastResultJson', 'Get-NrRepairExitCode') {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }
        foreach ($fnName in 'Resolve-CheckAutomateText', 'Get-CheckAutomateArgTokens', 'Set-CheckExtraSwitchFlags') {
            $block = [regex]::Match($script:CheckContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }
    }

    It 'Stages 32-bit relaunch under ProgramData and probes SysNative first' {
        $script:RepairContent | Should -Match "Join-Path \`$env:ProgramData 'NemesIIS-Repair\\Staging'"
        $script:RepairContent | Should -Match "Join-Path \`$env:windir 'SysNative\\WindowsPowerShell\\v1\.0\\powershell\.exe'"
        $script:CheckContent | Should -Match "Join-Path \`$env:ProgramData 'NemesIIS-Repair\\Staging'"
        $script:CheckContent | Should -Match "Join-Path \`$env:windir 'SysNative\\WindowsPowerShell\\v1\.0\\powershell\.exe'"
    }

    It 'Never combines -NoNewWindow with -WindowStyle on Start-Process' {
        $calls = [regex]::Matches($script:RepairContent, 'Start-Process[^\n]+')
        foreach ($m in $calls) {
            $t = $m.Value
            if ($t -match '-NoNewWindow' -and $t -match '-WindowStyle') {
                throw "Start-Process combines -NoNewWindow and -WindowStyle: $t"
            }
        }
        $calls.Count | Should -BeGreaterThan 0
    }

    It 'Resolve-NrAutomateText drops leftover @Variable@ tokens' {
        Resolve-NrAutomateText -Value '@GitHubRef@' -Default 'main' | Should -Be 'main'
        Resolve-NrAutomateText -Value '' -Default 'main' | Should -Be 'main'
        Resolve-NrAutomateText -Value 'abc123' -Default 'main' | Should -Be 'abc123'
        Resolve-CheckAutomateText -Value '@ExtraSwitches@' -Default '' | Should -Be ''
    }

    It 'Get-NrAutomateArgTokens splits ExtraSwitches without quoting bugs' {
        Get-NrAutomateArgTokens -Raw '-CheckOnly -Reboot' | Should -Be @('-CheckOnly', '-Reboot')
        Get-NrAutomateArgTokens -Raw '@ExtraSwitches@' | Should -Be @()
        Get-NrAutomateArgTokens -Raw '  -SaveEvidence   @Bogus@  -Exit ' | Should -Be @('-SaveEvidence', '-Exit')
        Get-CheckAutomateArgTokens -Raw '-NoPause -Exit' | Should -Be @('-NoPause', '-Exit')
    }

    It 'Accepts -ExtraSwitches and maps known Automate switch tokens' {
        $script:RepairContent | Should -Match '\[string\]\$ExtraSwitches'
        $script:RepairContent | Should -Match 'Set-NrExtraSwitchFlags'
        $script:CheckContent | Should -Match '\[string\]\$ExtraSwitches'
        $script:CheckContent | Should -Match 'Set-CheckExtraSwitchFlags'
    }

    It 'Set-NrExtraSwitchFlags binds valued options like -ConfirmHost and -GitHubRef' {
        $script:PublicFacing = $false
        $script:ConfirmHost = ''
        $script:GitHubRef = 'main'
        $script:RebootWindowMinutes = 15
        Set-NrExtraSwitchFlags -Raw '-PublicFacing -ConfirmHost SERVER01 -GitHubRef abc1234 -RebootWindowMinutes 5'
        $script:PublicFacing | Should -Be $true
        $script:ConfirmHost | Should -Be 'SERVER01'
        $script:GitHubRef | Should -Be 'abc1234'
        $script:RebootWindowMinutes | Should -Be 5
    }

    It 'Set-CheckExtraSwitchFlags binds -ReportFolder valued option' {
        $script:NoPause = $false
        $script:ReportFolder = 'C:\Users\Public\NemesIIS-Check'
        Set-CheckExtraSwitchFlags -Raw '-NoPause -ReportFolder D:\Reports\NemesIIS'
        $script:NoPause | Should -Be $true
        $script:ReportFolder | Should -Be 'D:\Reports\NemesIIS'
    }

    It 'Writes last-result.json and ends with RESULT as the Automate footer line' {
        $script:RepairContent | Should -Match 'Write-NrLastResultJson'
        $script:RepairContent | Should -Match 'Write-NrAutomateFooter'
        $script:RepairContent | Should -Match 'last-result\.json'
        $script:CheckContent | Should -Match 'Write-CheckLastResultJson'
        $script:CheckContent | Should -Match 'Write-CheckAutomateFooter'
        $script:CheckContent | Should -Match 'last-result\.json'
    }

    It 'Write-NrLastResultJson writes a small JSON file under the work folder' {
        $dir = Join-Path $TestDrive 'automate-json'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $path = Write-NrLastResultJson -Folder $dir -Data ([ordered]@{
                Script   = 'Repair-NemesIIS'
                ExitCode = 3
                Result   = 'RESULT: exit=3'
            })
        $path | Should -Be (Join-Path $dir 'last-result.json')
        $raw = Get-Content -LiteralPath $path -Raw
        $raw.Length | Should -BeLessThan 2000
        $obj = $raw | ConvertFrom-Json
        $obj.ExitCode | Should -Be 3
        $obj.Script | Should -Be 'Repair-NemesIIS'
    }

    It 'Get-NrRepairExitCode maps Automate branch codes (incl. PendingRestart and strong IOC)' {
        Get-NrRepairExitCode -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $false -OobStatus 'Active' -DotnetCode 0 -RestartNeeded $false -DoReboot $false |
            Should -Be 0
        Get-NrRepairExitCode -Failed $false -AspKeysFailed $false -StrongCompromise $true `
            -DotnetNeedsReview $false -OobStatus 'Active' -DotnetCode 0 -RestartNeeded $false -DoReboot $false |
            Should -Be 1
        Get-NrRepairExitCode -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $false -OobStatus 'Missing' -DotnetCode 0 -RestartNeeded $false -DoReboot $false |
            Should -Be 2
        Get-NrRepairExitCode -Failed $false -AspKeysFailed $false -StrongCompromise $false `
            -DotnetNeedsReview $false -OobStatus 'Active' -DotnetCode 0 -RestartNeeded $true -DoReboot $false |
            Should -Be 3
    }

    It 'Check RESULT tokens cover NO_EVIDENCE_FOUND / REVIEW / INCOMPLETE' {
        $script:CheckContent | Should -Match "RESULT: NO_EVIDENCE_FOUND"
        $script:CheckContent | Should -Match "RESULT: REVIEW"
        $script:CheckContent | Should -Match "RESULT: INCOMPLETE"
        $script:CheckContent | Should -Match '\[Environment\]::UserInteractive'
        $script:CheckContent | Should -Match "Read-Host"
    }

    It 'Repair RESULT includes compromise and PendingRestart tokens for Automate IF logic' {
        $script:RepairContent | Should -Match 'STRONG_IOC \(ISOLATE AND REBUILD\)'
        $script:RepairContent | Should -Match "RESULT: exit="
        $script:RepairContent | Should -Match 'PendingRestart'
        $script:RepairContent | Should -Match 'RESULT: ALREADY_RUNNING'
    }

    It 'Automate bootstrap uses DownloadFile + 64-bit -File and exit LASTEXITCODE (no iex)' {
        $script:AutomateCommands | Should -Match 'DownloadFile\('
        $script:AutomateCommands | Should -Match 'SysNative\\WindowsPowerShell\\v1\.0\\powershell\.exe'
        $script:AutomateCommands | Should -Match '-File'
        $script:AutomateCommands | Should -Match 'exit \$LASTEXITCODE'
        $script:AutomateCommands | Should -Match '@ExtraSwitches@'
        $script:AutomateCommands | Should -Match '@GitHubRef@'
        $script:AutomateCommands | Should -Not -Match 'DownloadString\('
        $script:AutomateCommands | Should -Not -Match '\|iex'
        $script:AutomateCommands | Should -Not -Match 'scriptblock\]::Create'
    }

    It 'Automate bootstrap includes check, repair CheckOnly, and repair apply modes' {
        $script:AutomateCommands | Should -Match 'Check-NemesIIS\.ps1'
        $script:AutomateCommands | Should -Match 'Repair-NemesIIS\.ps1'
        $script:AutomateCommands | Should -Match "-CheckOnly"
        $script:AutomateDoc | Should -Match 'Execute Script'
        $script:AutomateDoc | Should -Match 'NO_EVIDENCE_FOUND'
        $script:AutomateDoc | Should -Match 'STRONG_IOC'
        $script:AutomateDoc | Should -Match 'PendingRestart'
        $script:AutomateDoc | Should -Match 'last-result\.json'
    }

    It 'ScreenConnect bootstrap remains DownloadFile + -File (Automate must not regress SC)' {
        $script:ScCommands | Should -Match 'DownloadFile\('
        $script:ScCommands | Should -Match 'SysNative\\WindowsPowerShell\\v1\.0\\powershell\.exe'
        $script:ScCommands | Should -Match '-File \$f'
        $script:ScCommands | Should -Not -Match 'DownloadString\('
    }

    It 'Every .ps1 under NemesIIS is strictly 7-bit ASCII after Automate changes' {
        $files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File)
        $files.Count | Should -BeGreaterThan 0
        foreach ($f in $files) {
            $bytes = [IO.File]::ReadAllBytes($f.FullName)
            $bad = @()
            for ($i = 0; $i -lt $bytes.Length; $i++) {
                if ($bytes[$i] -gt 0x7F) { $bad += $i }
            }
            $bad.Count | Should -Be 0 -Because "$($f.Name) must contain only 7-bit ASCII"
        }
    }
}

Describe 'Suite v1.3.12 production hardening (ERPWEB / HIJUMP)' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:CheckContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $script:ScriptVersion = '1.3.14'
        $script:GitHubRawBase = 'https://raw.githubusercontent.com/monobrau/work_ahk'
        $script:GitHubRef = 'main'
        $script:WorkDir = Join-Path $TestDrive 'NemesIIS-Repair-v1312'
        New-Item -ItemType Directory -Path $script:WorkDir -Force | Out-Null
        $script:NrLogLines = [System.Collections.Generic.List[string]]::new()
        function Write-NrLog {
            param($Message, $Level)
            $script:NrLogLines.Add([string]$Message)
        }

        foreach ($fnName in @(
                'Write-NrPhase',
                'Get-NrHttpTimeoutSec',
                'Get-NrHttpString',
                'Get-NrRepoScript',
                'Get-NrCatalogSha1FromFileName',
                'Test-NrMsuPackageFile',
                'Test-NrInstallerShouldFallbackToDism',
                'Select-NrExpandedCab',
                'Test-NrPrivateOrInternalClient',
                'Test-NrLogFindingIsInternalNoise',
                'Test-NrMicrosoftSignedIisAddonModule',
                'ConvertFrom-NrCbsCurrentState',
                'Get-NrCbsRollupFixStateFromPackages',
                'Test-NrRebootOccurredByUptime',
                'Test-NrSetupLogIndicatesInstalled',
                'Get-NrRebootCommandLine',
                'Test-NrShouldPreserveWorkItem',
                'Test-NrIsStagedPackageFolder',
                'Test-NrStrongCompromiseIndicators',
                'Test-NrPublicAddress',
                'Get-NrNativeBinPath'
            )) {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }

        foreach ($fnName in @(
                'Test-CheckPrivateClientIp',
                'Test-CheckMicrosoftIisModulePath',
                'Test-CheckMicrosoftSignedIisAddon'
            )) {
            $block = [regex]::Match($script:CheckContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract Check helper $fnName" }
            . ([scriptblock]::Create($block))
        }
    }

    It 'Suite version is 1.3.14 across Repair, Check, ScreenConnect, and Automate docs' {
        $script:RepairContent | Should -Match "\`$ScriptVersion = '1\.3\.14'"
        $script:CheckContent | Should -Match 'suite v1\.3\.14'
        $script:CheckContent | Should -Match "\`$script:CheckSuiteVersion = '1\.3\.14'"
        $sc = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ScreenConnect-Commands.ps1') -Raw
        $sc | Should -Match '1\.3\.14'
        $auto = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Automate-Commands.ps1') -Raw
        $auto | Should -Match '1\.3\.14'
        $readme = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'README.md') -Raw
        $readme | Should -Match 'v1\.3\.14'
    }

    It 'Write-NrPhase emits machine-parseable PHASE lines' {
        $script:NrLogLines.Clear()
        $output = @(Write-NrPhase -Phase 'download' -Detail 'KB5143581 hash ok')
        $output.Count | Should -Be 0
        $script:NrLogLines | Should -Contain 'PHASE: download | KB5143581 hash ok'
        $script:RepairContent | Should -Match "PHASE: \{0\} \| \{1\}"
        $phaseFn = [regex]::Match($script:RepairContent, '(?ms)(function Write-NrPhase\s*\{.*?^})').Groups[1].Value
        $phaseFn | Should -Not -Match 'return \$line'
        foreach ($phase in @('download', 'hash', 'expand', 'dpx', 'cbs-plan', 'stage', 'commit', 'reboot', 'keys')) {
            $script:RepairContent | Should -Match ([regex]::Escape($phase))
        }
    }

    It 'HTTP helpers enforce an explicit timeout and Repair no longer uses unbounded WebClient downloads' {
        Get-NrHttpTimeoutSec -TimeoutSec 0 | Should -Be 5
        Get-NrHttpTimeoutSec -TimeoutSec 60 | Should -Be 60
        Get-NrHttpTimeoutSec -TimeoutSec 9999 | Should -Be 600
        $script:RepairContent | Should -Match 'function Get-NrHttpString'
        $script:RepairContent | Should -Match 'function Save-NrHttpFile'
        $script:RepairContent | Should -Match 'HttpWebRequest'
        $script:RepairContent | Should -Match 'ReadWriteTimeout'
        $script:RepairContent | Should -Match '\.Timeout\s*='
        $script:RepairContent | Should -Not -Match '\$wc\.DownloadString\('
        $script:RepairContent | Should -Not -Match '\$wc\.DownloadFile\('
        $script:RepairContent | Should -Match 'Get-NrHttpString'
        $script:RepairContent | Should -Match 'Save-NrHttpFile'
    }

    It 'Get-NrRepoScript uses a timed HTTP fetch for Update-DotNetRuntimes.ps1' {
        $script:RepairContent | Should -Match '(?s)function Get-NrRepoScript.*?Get-NrHttpString'
        $script:RepairContent | Should -Match 'DotNetUpdate/Update-DotNetRuntimes\.ps1'
    }

    It 'Get-NrRepoScript GitHub download returns one parseable script string without PHASE lines' {
        $dotnetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $dotnetText = [IO.File]::ReadAllText($dotnetPath)
        Mock Test-Path { $false }
        Mock Get-NrHttpString { $dotnetText }

        $text = Get-NrRepoScript -RelPath 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $text | Should -BeOfType [string]
        @($text).Count | Should -Be 1
        ([string]$text) | Should -Not -Match 'PHASE:'
        ([string]$text).StartsWith('#Requires') | Should -Be $true

        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput([string]$text, [ref]$tokens, [ref]$parseErrors)
        @($parseErrors).Count | Should -Be 0
        { [scriptblock]::Create([string]$text) } | Should -Not -Throw
        Should -Invoke Get-NrHttpString -Times 1
    }

    It 'Get-NrRepoScript strips a leading UTF-8 BOM from the GitHub download' {
        $dotnetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $dotnetText = [IO.File]::ReadAllText($dotnetPath)
        Mock Test-Path { $false }
        Mock Get-NrHttpString { ([string][char]0xFEFF) + $dotnetText }

        $text = Get-NrRepoScript -RelPath 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $text | Should -BeOfType [string]
        @($text).Count | Should -Be 1
        ([string]$text)[0] | Should -Not -Be ([char]0xFEFF)
        ([string]$text) | Should -Not -Match 'PHASE:'
        { [scriptblock]::Create([string]$text) } | Should -Not -Throw
    }

    It 'Parses Catalog SHA1 from the .msu file name' {
        Get-NrCatalogSha1FromFileName -Name 'windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu' |
            Should -Be 'A44A2F58C9A7B0D1D7A623987553C969D24FEC47'
        Get-NrCatalogSha1FromFileName -Name 'not-a-catalog-file.msu' | Should -BeNullOrEmpty
    }

    It 'Rejects undersized, hash-mismatched, or unsigned MSU files and accepts a matching hash' {
        $dir = Join-Path $TestDrive 'msu-validate'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $tiny = Join-Path $dir 'tiny.msu'
        [IO.File]::WriteAllBytes($tiny, [byte[]](1, 2, 3))
        $tinyResult = Test-NrMsuPackageFile -Path $tiny -MinBytes 1024 -SkipAuthenticode
        $tinyResult.Ok | Should -Be $false
        $tinyResult.Reason | Should -Match 'size|small|undersize'

        $payload = [Text.Encoding]::ASCII.GetBytes(('NEMESIIS-MSU-TEST-' + ('x' * 2000)))
        $sha1 = [BitConverter]::ToString([Security.Cryptography.SHA1]::Create().ComputeHash($payload)).Replace('-', '')
        $goodName = "windows10.0-kb5143581-x64_$($sha1.ToLowerInvariant()).msu"
        $good = Join-Path $dir $goodName
        [IO.File]::WriteAllBytes($good, $payload)
        $goodResult = Test-NrMsuPackageFile -Path $good -MinBytes 1024 -SkipAuthenticode
        $goodResult.Ok | Should -Be $true
        $goodResult.Sha1 | Should -Be $sha1

        $bad = Join-Path $dir 'windows10.0-kb5143581-x64_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.msu'
        [IO.File]::WriteAllBytes($bad, $payload)
        $badResult = Test-NrMsuPackageFile -Path $bad -MinBytes 1024 -SkipAuthenticode
        $badResult.Ok | Should -Be $false
        $badResult.Reason | Should -Match 'SHA1'
    }

    It 'Install-NrCatalogFix validates cache, discards invalid MSU, and falls back to 64-bit DISM' {
        $script:RepairContent | Should -Match 'Test-NrMsuPackageFile'
        $script:RepairContent | Should -Match 'Get-AuthenticodeSignature'
        $script:RepairContent | Should -Match 'discard|re-download|redownload|Removing invalid'
        $script:RepairContent | Should -Match 'Test-NrInstallerShouldFallbackToDism'
        $script:RepairContent | Should -Match 'expand\.exe'
        $script:RepairContent | Should -Match '/Add-Package'
        $script:RepairContent | Should -Match 'Get-NrNativeBinPath'
        $script:RepairContent | Should -Match '0x80080005'
        $script:RepairContent | Should -Match 'Sysnative|sysnative|System32\\dism\.exe'
        # DISM is no longer limited to multi-package checkpoint updates
        $script:RepairContent | Should -Not -Match '(?s)if \(\$urls\.Count -gt 1\) \{\s*\$installer = ''dism'''
    }

    It 'Falls back to DISM on COM 0x80080005, wuauserv failure, timeout, and generic wusa failure' {
        Test-NrInstallerShouldFallbackToDism -ExitCode 0x80080005 -TimedOut $false | Should -Be $true
        Test-NrInstallerShouldFallbackToDism -ExitCode 0 -TimedOut $true | Should -Be $true
        Test-NrInstallerShouldFallbackToDism -ExitCode 0x8024001E -TimedOut $false | Should -Be $true
        Test-NrInstallerShouldFallbackToDism -ExitCode 1 -TimedOut $false -ErrorText 'CO_E_SERVER_EXEC_FAILURE' | Should -Be $true
        Test-NrInstallerShouldFallbackToDism -ExitCode 0 -TimedOut $false | Should -Be $false
        Test-NrInstallerShouldFallbackToDism -ExitCode 3010 -TimedOut $false | Should -Be $false
        Test-NrInstallerShouldFallbackToDism -ExitCode 0x80070BC2 -TimedOut $false | Should -Be $false
    }

    It 'Select-NrExpandedCab prefers the payload CAB and skips WSUSSCAN' {
        Select-NrExpandedCab -FileNames @('WSUSSCAN.cab', 'Windows10.0-KB5143581-x64.cab', 'readme.txt') |
            Should -Be 'Windows10.0-KB5143581-x64.cab'
        Select-NrExpandedCab -FileNames @('foo.cab') | Should -Be 'foo.cab'
        Select-NrExpandedCab -FileNames @('WSUSSCAN.cab') | Should -BeNullOrEmpty
    }

    It 'WU search treats COM 0x80080005 as a catalog/DISM fallthrough, with a bounded wait' {
        $script:RepairContent | Should -Match '0x80080005|CO_E_SERVER_EXEC_FAILURE'
        $script:RepairContent | Should -Match 'Invoke-NrWuSearchWithTimeout|WuSearchTimeout'
        $script:RepairContent | Should -Match 'wuauserv'
    }

    It 'Microsoft-signed IIS ARR requestRouter.dll is not a strong compromise indicator' {
        Test-NrMicrosoftSignedIisAddonModule -Name 'ApplicationRequestRouting' `
            -Image 'C:\Program Files\IIS\Application Request Routing\requestRouter.dll' `
            -Signer 'Microsoft Corporation' -SignatureStatus 'Valid' | Should -Be $true
        Test-CheckMicrosoftIisModulePath -Image 'C:\Program Files\IIS\Application Request Routing\requestRouter.dll' |
            Should -Be $true
        Test-CheckMicrosoftSignedIisAddon -Name 'ApplicationRequestRouting' `
            -Image 'C:\Program Files\IIS\Application Request Routing\requestRouter.dll' `
            -Signer 'Microsoft Corporation' -SignatureStatus 'Valid' | Should -Be $true

        $rows = @(
            [pscustomobject]@{
                Check = 'Unexpected IIS native modules (non-Microsoft / unusual globalModules)'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = 'IIS native module outside typical Microsoft paths: ApplicationRequestRouting -> C:\Program Files\IIS\Application Request Routing\requestRouter.dll'
            }
        )
        $gate = Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0
        $gate.Strong | Should -Be $false
    }

    It 'RFC1918 scanner long-path hits are REVIEW noise, not STRONG_IOC' {
        Test-NrPrivateOrInternalClient -Ip '192.168.1.1' | Should -Be $true
        Test-NrPrivateOrInternalClient -Ip '10.0.0.8' | Should -Be $true
        Test-NrPrivateOrInternalClient -Ip '8.8.8.8' | Should -Be $false
        Test-CheckPrivateClientIp -Ip '192.168.1.1' | Should -Be $true
        Test-NrLogFindingIsInternalNoise -Check 'IIS requests with long paths and no User-Agent' `
            -Detail '2026-12-01 12:00:00 UTC  client 192.168.1.1  status 404  path length 260' | Should -Be $true
        Test-NrLogFindingIsInternalNoise -Check 'IIS requests with long paths and no User-Agent' `
            -Detail '2026-12-09 12:00:00 UTC  client 8.8.8.8  status 404  path length 260' | Should -Be $false

        $rows = @(
            [pscustomobject]@{
                Check = 'IIS requests with long paths and no User-Agent'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = '2026-11-02 03:14:15 UTC  client 192.168.1.1  status 404  path length 300  u_ex.log  /scanner/qualys/...'
            }
        )
        $gate = Test-NrStrongCompromiseIndicators -Rows $rows -MarkerHits 0
        $gate.Strong | Should -Be $false
    }

    It 'Public-IP long-path findings and evil native modules remain strong' {
        $pub = @(
            [pscustomobject]@{
                Check = 'IIS requests with long paths and no User-Agent'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = '2026-12-09 12:00:00 UTC  client 198.51.100.20  status 404  path length 300'
            }
        )
        # 198.51.100.20 is TEST-NET-2 (documentation); treat as non-internal for this gate helper.
        # Public Internet clients stay strong.
        $evil = @(
            [pscustomobject]@{
                Check = 'Unexpected IIS native modules (non-Microsoft / unusual globalModules)'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = 'IIS native module outside typical Microsoft paths: EvilMod -> C:\Temp\evil.dll'
            }
        )
        (Test-NrStrongCompromiseIndicators -Rows $evil -MarkerHits 0).Strong | Should -Be $true
        $publicHit = @(
            [pscustomobject]@{
                Check = 'IIS requests with long paths and no User-Agent'
                Status = 'REVIEW'; Type = 'Finding'
                Detail = '2026-12-09 12:00:00 UTC  client 8.8.8.8  status 404  path length 300'
            }
        )
        (Test-NrStrongCompromiseIndicators -Rows $publicHit -MarkerHits 0).Strong | Should -Be $true
    }

    It 'Declares -ForceRemediate / -IgnoreCompromiseGate operator override' {
        $script:RepairContent | Should -Match '\[switch\]\$ForceRemediate'
        $script:RepairContent | Should -Match '\[switch\]\$IgnoreCompromiseGate'
        $script:RepairContent | Should -Match 'ForceRemediate'
        $script:RepairContent | Should -Match 'IgnoreCompromiseGate'
        $script:RepairContent | Should -Match '(?s)ForceRemediate|IgnoreCompromiseGate.*?NrStrongCompromise'
    }

    It 'Check-NemesIIS allowlists ARR / Program Files\IIS and demotes private-IP long-path noise' {
        $script:CheckContent | Should -Match 'Application Request Routing|ApplicationRequestRouting|requestRouter'
        $script:CheckContent | Should -Match 'Program Files'
        $script:CheckContent | Should -Match 'Test-CheckPrivateClientIp'
        $script:CheckContent | Should -Match 'Get-AuthenticodeSignature|Microsoft-signed'
        $script:CheckContent | Should -Match 'internal|RFC1918|private'
    }

    It 'Reboot uses CIM Win32_Process Create with shutdown.exe fallback and Event 1074 verification' {
        $cmd = Get-NrRebootCommandLine -DelaySeconds 10 -Comment 'NemesIIS repair'
        $cmd | Should -Match 'shutdown\.exe /r /t 10 /f'
        $script:RepairContent | Should -Match 'Invoke-CimMethod'
        $script:RepairContent | Should -Match 'Win32_Process'
        $script:RepairContent | Should -Match '1074'
        $script:RepairContent | Should -Match 'function Invoke-NrReboot'
        $script:RepairContent | Should -Not -Match '(?m)^\s*& shutdown\.exe /r /t \$rebootDelaySeconds'
    }

    It 'Idle TiWorker reboot safety remains intact' {
        $script:RepairContent | Should -Match 'Test-NrTiWorkerIdleWaitingForReboot'
        $script:RepairContent | Should -Match 'idle-waiting for reboot'
        $script:RepairContent | Should -Match 'Not blocking -Reboot'
    }

    It 'Uses tick-count uptime and CBS Package_for_RollupFix CurrentState for post-reboot verification' {
        ConvertFrom-NrCbsCurrentState -State 96 | Should -Be 'InstallPending'
        ConvertFrom-NrCbsCurrentState -State 112 | Should -Be 'Installed'
        ConvertFrom-NrCbsCurrentState -State 0 | Should -Be 'Absent'
        $pkgs = @(
            [pscustomobject]@{ Name = 'Package_for_RollupFix~31bf3856ad364e35~amd64~~14393.9784.1.1'; CurrentState = 112 }
        )
        $st = Get-NrCbsRollupFixStateFromPackages -Packages $pkgs -Ubr 9784
        $st.Installed | Should -Be $true
        $st.Pending | Should -Be $false
        $pending = Get-NrCbsRollupFixStateFromPackages -Packages @(
            [pscustomobject]@{ Name = 'Package_for_RollupFix~31bf3856ad364e35~amd64~~14393.9784.1.1'; CurrentState = 96 }
        ) -Ubr 9784
        $pending.Pending | Should -Be $true

        Test-NrRebootOccurredByUptime -UptimeSecondsBefore 86400 -UptimeSecondsAfter 120 | Should -Be $true
        Test-NrRebootOccurredByUptime -UptimeSecondsBefore 3600 -UptimeSecondsAfter 3700 | Should -Be $false
        $script:RepairContent | Should -Match 'Get-NrTickCountUptimeSeconds|TickCount|SystemUpTime'
        $script:RepairContent | Should -Match 'Package_for_RollupFix'
        $script:RepairContent | Should -Match 'wevtutil'
        $script:RepairContent | Should -Match 'Setup'
    }

    It 'Setup log Event IDs 1/2/4 plus KB text count as installed evidence' {
        $lines = @(
            'Event ID 1  Initiating changes for package KB5143581',
            'Event ID 4  Package KB5143581 Installed successfully'
        )
        Test-NrSetupLogIndicatesInstalled -Lines $lines -Kb '5143581' | Should -Be $true
        Test-NrSetupLogIndicatesInstalled -Lines @('Event ID 2  Package KB5143581 failed') -Kb '5143581' | Should -Be $false
    }

    It 'Setup log parser accepts wevtutil Event ID: N text and multi-line Setup events' {
        Test-NrSetupLogIndicatesInstalled -Lines @(
            'Event ID: 4',
            'Windows Servicing successfully installed package KB5143581.'
        ) -Kb '5143581' | Should -Be $true
        Test-NrSetupLogIndicatesInstalled -Lines @(
            'Event ID: 2',
            'Package KB5143581 failed to install.'
        ) -Kb '5143581' | Should -Be $false
        $script:RepairContent | Should -Match 'Get-WinEvent'
        $script:RepairContent | Should -Match 'function ConvertFrom-NrSetupEventText|Event ID:'
    }

    It 'Windows Update search, download, and install are bounded so a Server 2016 Express stall falls through to Catalog/DISM' {
        $script:RepairContent | Should -Match 'BeginSearch|Invoke-NrWuSearchWithTimeout'
        $script:RepairContent | Should -Match 'BeginDownload'
        $script:RepairContent | Should -Match 'BeginInstall'
        $script:RepairContent | Should -Match 'TimeoutSeconds'
        $install = [regex]::Match($script:RepairContent, '(?ms)function Install-NrWuUpdates\s*\{.*?^}').Value
        $install | Should -Match 'TimeoutSeconds'
        $install | Should -Match 'BeginDownload'
        $install | Should -Match 'BeginInstall'
        $find = [regex]::Match($script:RepairContent, '(?ms)function Find-NrOobWuUpdates\s*\{.*?^}').Value
        $find | Should -Match 'BeginSearch|Invoke-NrWuSearchWithTimeout|WuSearchTimeout'
        $find | Should -Match 'Wait-NrWuAsyncResult|Wait-Job'
        $find | Should -Match 'BeginSearch'
    }

    It 'Server 2016 post-DISM path accounts for poqexec delay and follow-up TrustedInstaller reboots' {
        $script:RepairContent | Should -Match 'poqexec'
        $script:RepairContent | Should -Match 'TrustedInstaller'
        $script:RepairContent | Should -Match '14393'
    }

    It 'Key rotation logs fingerprints only and notes pools that regenerate on next request' {
        $script:RepairContent | Should -Match 'never log raw|Fingerprint|fp='
        $script:RepairContent | Should -Match 'regenerat'
        $script:RepairContent | Should -Match "-Phase 'keys'"
        $script:RepairContent | Should -Match 'KeyBackups-'
        $script:RepairContent | Should -Match 'S-1-5-32-544'
        $script:RepairContent | Should -Match 'S-1-5-18'
    }

    It 'Cleans staged MSU/CAB folders after success while preserving logs, scripts, and KeyBackups' {
        Test-NrShouldPreserveWorkItem -Name 'Logs' | Should -Be $true
        Test-NrShouldPreserveWorkItem -Name 'Repair-NemesIIS.ps1' | Should -Be $true
        Test-NrShouldPreserveWorkItem -Name 'KeyBackups-ERPWEB-20261224-010101' | Should -Be $true
        Test-NrShouldPreserveWorkItem -Name 'Evidence-HIJUMP-20261224-010101' | Should -Be $true
        Test-NrShouldPreserveWorkItem -Name 'last-result.json' | Should -Be $true
        Test-NrIsStagedPackageFolder -Name 'KB5143581' | Should -Be $true
        Test-NrIsStagedPackageFolder -Name 'KB5143581-expand' | Should -Be $true
        Test-NrIsStagedPackageFolder -Name 'Logs' | Should -Be $false
        $script:RepairContent | Should -Match 'Clear-NrStagedPackageFolders|Remove-NrStagedPackage'
    }

    It 'Native 64-bit binary path prefers Sysnative then System32' {
        $p = Get-NrNativeBinPath -Leaf 'dism.exe'
        $p | Should -Match 'dism\.exe$'
        $script:RepairContent | Should -Match 'Sysnative'
    }

    It 'Every .ps1 under NemesIIS remains strictly 7-bit ASCII after v1.3.12' {
        $files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File)
        foreach ($f in $files) {
            $bytes = [IO.File]::ReadAllBytes($f.FullName)
            $bad = @($bytes | Where-Object { $_ -gt 0x7F })
            $bad.Count | Should -Be 0 -Because "$($f.Name) must contain only 7-bit ASCII"
        }
    }
}

Describe 'sc-batch progress callback and SkipForensics' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        foreach ($fnName in @(
                'Test-NrProgressPhaseName',
                'ConvertTo-NrProgressMessage',
                'Get-NrProgressCallbackUrl',
                'ConvertTo-NrJsonAsciiString',
                'Send-NrScBatchProgress',
                'Write-NrPhase'
            )) {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }
        function Write-NrLog { param($Message, $Level) }
    }

    It 'Declares ProgressUrl/ProgressToken with SC_BATCH env fallback and never logs the token' {
        $script:RepairContent | Should -Match '\[string\]\$ProgressUrl'
        $script:RepairContent | Should -Match '\[string\]\$ProgressToken'
        $script:RepairContent | Should -Match 'SC_BATCH_PROGRESS_URL'
        $script:RepairContent | Should -Match 'SC_BATCH_PROGRESS_TOKEN'
        $script:RepairContent | Should -Match 'ProgressUrl'
        $script:RepairContent | Should -Match 'ProgressToken'
        $script:RepairContent | Should -Not -Match 'Write-NrLog[^\r\n]*ProgressToken'
        $script:RepairContent | Should -Not -Match 'Write-Host[^\r\n]*ProgressToken'
        $script:RepairContent | Should -Match "ProgressUrl', 'ProgressToken'|ProgressToken.*sysnative|SC_BATCH_PROGRESS_TOKEN"
    }

    It 'Sysnative relaunch forwards progress secrets through the environment, not the wrapper command line' {
        $relaunch = [regex]::Match($script:RepairContent, '(?ms)if \(\[Environment\]::Is64BitOperatingSystem -and -not \[Environment\]::Is64BitProcess\).*?Complete-NemesIISRepair \$code').Value
        $relaunch | Should -Match 'SC_BATCH_PROGRESS_URL'
        $relaunch | Should -Match 'SC_BATCH_PROGRESS_TOKEN'
        $relaunch | Should -Match "ProgressUrl|ProgressToken"
        $relaunch | Should -Match "continue|not in|exclude"
    }

    It 'Sanitizes callback phase names and ASCII messages' {
        Test-NrProgressPhaseName -Phase 'download' | Should -Be $true
        Test-NrProgressPhaseName -Phase 'cbs-plan' | Should -Be $true
        Test-NrProgressPhaseName -Phase '1bad' | Should -Be $false
        Test-NrProgressPhaseName -Phase 'has space' | Should -Be $false
        ConvertTo-NrProgressMessage -Message 'KB5143581 hash ok' | Should -Be 'KB5143581 hash ok'
        ConvertTo-NrProgressMessage -Message 'bad <tag> & more' | Should -Be 'bad tag  more'
        $long = 'x' * 300
        (ConvertTo-NrProgressMessage -Message $long).Length | Should -Be 240
        Get-NrProgressCallbackUrl -Url 'https://sc-batch.example/progress?x=1&y=2' | Should -Be 'https://sc-batch.example/progress'
        ConvertTo-NrJsonAsciiString -Value 'a"b\c' | Should -Be 'a\"b\\c'
    }

    It 'Write-NrPhase POSTs best-effort JSON to ProgressUrl with a Bearer token' {
        $prefix = 'http://127.0.0.1:18765/'
        $listener = $null
        try {
            $listener = [System.Net.HttpListener]::new()
            $listener.Prefixes.Add($prefix)
            $listener.Start()
        }
        catch {
            Set-ItResult -Skipped -Because ("HttpListener unavailable: {0}" -f $_.Exception.Message)
            return
        }
        try {
            $async = $listener.BeginGetContext($null, $null)
            $job = Start-Job -ArgumentList $script:ScriptPath -ScriptBlock {
                param($Path)
                $content = Get-Content -LiteralPath $Path -Raw
                foreach ($fnName in @(
                        'Test-NrProgressPhaseName',
                        'ConvertTo-NrProgressMessage',
                        'Get-NrProgressCallbackUrl',
                        'ConvertTo-NrJsonAsciiString',
                        'Send-NrScBatchProgress',
                        'Write-NrPhase'
                    )) {
                    $block = [regex]::Match($content, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
                    . ([scriptblock]::Create($block))
                }
                function Write-NrLog { param($Message, $Level) }
                $script:NrProgressUrl = 'http://127.0.0.1:18765/progress?drop=1'
                $script:NrProgressToken = 'test-token-not-for-logs'
                Write-NrPhase -Phase 'download' -Detail 'KB5143581 hash ok'
            }
            if (-not $async.AsyncWaitHandle.WaitOne(8000)) { throw 'callback was not received' }
            $ctx = $listener.EndGetContext($async)
            $req = $ctx.Request
            $req.HttpMethod | Should -Be 'POST'
            $req.Url.Query | Should -BeNullOrEmpty
            $req.Headers['Authorization'] | Should -Be 'Bearer test-token-not-for-logs'
            $reader = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::ASCII)
            $body = $reader.ReadToEnd()
            $reader.Dispose()
            $buf = [Text.Encoding]::ASCII.GetBytes('{"ok":true}')
            $ctx.Response.StatusCode = 200
            $ctx.Response.ContentLength64 = $buf.Length
            $ctx.Response.OutputStream.Write($buf, 0, $buf.Length)
            $ctx.Response.Close()
            $null = Wait-Job -Job $job -Timeout 10
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
            $body | Should -Match '"phase"\s*:\s*"download"'
            $body | Should -Match '"message"\s*:\s*"KB5143581 hash ok"'
        }
        finally {
            if ($listener) { $listener.Stop(); $listener.Close() }
            $script:NrProgressUrl = ''
            $script:NrProgressToken = ''
        }
        $script:RepairContent | Should -Match 'Timeout\s*=\s*5000|Timeout = 5'
        $script:RepairContent | Should -Match 'Authorization'
        $script:RepairContent | Should -Match 'Bearer'
    }

    It 'Declares -SkipForensics / -UpdateAndRotateOnly and skips compromise log hunting' {
        $script:RepairContent | Should -Match '\[switch\]\$SkipForensics'
        $script:RepairContent | Should -Match '\[switch\]\$UpdateAndRotateOnly'
        $script:RepairContent | Should -Match 'SkipForensics'
        $script:RepairContent | Should -Match '(?s)if \(\$SkipForensics.*?Invoke-NrCompromisePreflight|SkipForensics.*?skip'
        $script:RepairContent | Should -Match 'SkipForensics'
        $script:RepairContent | Should -Match 'Skipping forensics'
        $readme = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'README.md') -Raw
        $readme | Should -Match 'SkipForensics|UpdateAndRotateOnly'
        $readme | Should -Match 'ProgressUrl|SC_BATCH_PROGRESS_URL'
    }
}

Describe 'Suite v1.3.14 Server 2016 fast-path and Event ID 104 provider filter' {
    BeforeAll {
        $script:RepairContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:CheckContent = Get-Content -LiteralPath $script:CheckPath -Raw
        $script:DotNetPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $script:DotNetContent = Get-Content -LiteralPath $script:DotNetPath -Raw
        $script:WuPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'WindowsUpdate/Invoke-WindowsUpdate.ps1'
        $script:WuContent = Get-Content -LiteralPath $script:WuPath -Raw
        $script:NrLogLines = [System.Collections.Generic.List[string]]::new()
        function Write-NrLog {
            param($Message, $Level)
            $script:NrLogLines.Add([string]$Message)
        }

        foreach ($fnName in 'Test-NrWuOfferIsSsu', 'Get-NrWuOfferMonth', 'Get-NrWuOfferKb', 'Select-NrWuOobInstallSet') {
            $block = [regex]::Match($script:RepairContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract $fnName" }
            . ([scriptblock]::Create($block))
        }
        foreach ($fnName in 'Test-IsEventLogClearedEvent') {
            $block = [regex]::Match($script:CheckContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
            if (-not $block) { throw "Failed to extract Check helper $fnName" }
            . ([scriptblock]::Create($block))
        }
        $dnBlock = [regex]::Match($script:DotNetContent, '(?ms)(function Test-DnWuOfferSuperseded\s*\{.*?^})').Groups[1].Value
        if (-not $dnBlock) { throw 'Failed to extract Test-DnWuOfferSuperseded' }
        $script:FrameworkFixTable = @(
            [pscustomobject]@{ Builds = @(14393); Fw = @('472', 'older', '35'); Kb = '5134786'; Cu = $false; Also = @('5143581'); Product = 'Windows cumulative update' }
        )
        . ([scriptblock]::Create($dnBlock))
    }

    It 'Check-NemesIIS filters System 104 and Security 1102 to Microsoft-Windows-Eventlog' {
        $script:CheckContent | Should -Match '-Id 1102 -Start \$Since -ProviderName ''Microsoft-Windows-Eventlog'''
        $script:CheckContent | Should -Match '-Id 104 -Start \$Since -ProviderName ''Microsoft-Windows-Eventlog'''
        $script:CheckContent | Should -Match 'Test-IsEventLogClearedEvent'
        $script:CheckContent | Should -Not -Match '-Id 104 -Start \$Since\r?\n'
    }

    It 'Treats only Microsoft-Windows-Eventlog Event ID 104 as a cleared log' {
        $cleared = [pscustomobject]@{ ProviderName = 'Microsoft-Windows-Eventlog'; Id = 104 }
        $gpo = [pscustomobject]@{ ProviderName = 'Application Management Group Policy'; Id = 104 }
        Test-IsEventLogClearedEvent -Event $cleared | Should -Be $true
        Test-IsEventLogClearedEvent -Event $gpo | Should -Be $false
        Test-IsEventLogClearedEvent -Event $null | Should -Be $false
    }

    It 'Repair restores High Performance power plan and optional Defender pause in finally' {
        $script:RepairContent | Should -Match '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
        $script:RepairContent | Should -Match 'powercfg.exe /getactivescheme|/getactivescheme'
        $script:RepairContent | Should -Match 'Start-NrServer2016PatchFastPath'
        $script:RepairContent | Should -Match 'Stop-NrServer2016PatchFastPath'
        $script:RepairContent | Should -Match '(?s)finally \{\s*try \{ Stop-NrServer2016PatchFastPath'
        $script:RepairContent | Should -Match '\[switch\]\$PauseDefenderDuringPatch'
        $script:RepairContent | Should -Match 'Set-MpPreference -DisableRealtimeMonitoring \$true'
        $script:RepairContent | Should -Match 'Set-MpPreference -DisableRealtimeMonitoring \$false'
        $script:RepairContent | Should -Match 'IsTamperProtected'
    }

    It 'Falls back to expand.exe + DISM cab when wusa hits 0x80080005' {
        $script:RepairContent | Should -Match '0x80080005L'
        $script:RepairContent | Should -Match 'Install-NrDismPackage'
        $script:RepairContent | Should -Match 'expand\.exe'
        $script:RepairContent | Should -Match '/Online'', ''/Add-Package'''
        $script:DotNetContent | Should -Match '0x80080005L'
        $script:DotNetContent | Should -Match 'Install-DnMsuViaDismCab'
        $script:RepairContent | Should -Match 'Test-NrInstallerShouldFallbackToDism'
    }

    It 'Selects SSU first and drops a superseded older LCU' {
        $ssu = [pscustomobject]@{ Title = 'Servicing Stack Update for Windows Server 2016 (KB5134638)'; KBArticleIDs = @('5134638') }
        $old = [pscustomobject]@{ Title = '2026-12 Cumulative Update for Windows Server 2016 (KB5134786)'; KBArticleIDs = @('5134786') }
        $new = [pscustomobject]@{ Title = '2026-12 Cumulative Update for Windows Server 2016 (KB5143581)'; KBArticleIDs = @('5143581') }
        $picked = @(Select-NrWuOobInstallSet -Updates @($old, $new, $ssu) -TargetKbs @('5143581'))
        $picked.Count | Should -Be 2
        (Test-NrWuOfferIsSsu -Title $picked[0].Title) | Should -Be $true
        $picked[1].Title | Should -Match 'KB5143581'
        ($picked | ForEach-Object { $_.Title }) -join ' ' | Should -Not -Match 'KB5134786'
    }

    It 'DotNetUpdate skips KB5134786 when KB5143581 is already staged' {
        $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        [void]$kbs.Add('5143581')
        $record = [pscustomobject]@{ Kbs = $kbs }
        Test-DnWuOfferSuperseded -Title '2026-12 Cumulative Update for Windows Server 2016 (KB5134786)' -KbArticleIds @('5134786') -Record $record | Should -Be $true
        Test-DnWuOfferSuperseded -Title '2026-12 Cumulative Update for Windows Server 2016 (KB5143581)' -KbArticleIds @('5143581') -Record $record | Should -Be $false
        $script:RepairContent | Should -Match 'Passing InstalledWindowsKbs'
        $script:DotNetContent | Should -Match 'Skipping superseded LCU'
    }

    It 'WindowsUpdate quality path installs SSU first and supports opt-in Defender pause' {
        $script:WuContent | Should -Match 'Select-QualityInstallSet'
        $script:WuContent | Should -Match 'Skip \(superseded LCU\)'
        $script:WuContent | Should -Match 'servicing-stack update\(s\) before the LCU'
        $script:WuContent | Should -Match 'Start-Server2016PatchFastPath'
        $script:WuContent | Should -Match 'Stop-Server2016PatchFastPath'
        $script:WuContent | Should -Match '\[switch\]\$PauseDefenderDuringPatch'
        $script:WuContent | Should -Match '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    }
}

