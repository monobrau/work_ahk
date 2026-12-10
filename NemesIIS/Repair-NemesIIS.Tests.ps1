#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot 'Repair-NemesIIS.ps1'
    $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
    
    # Extract functions for unit testing
    $publicAddressBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrPublicAddress\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($publicAddressBlock))
    
    $windowsUpdateBusyBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrWindowsUpdateBusy\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($windowsUpdateBusyBlock))
    
    $excludedRoleBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrExcludedRole\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($excludedRoleBlock))
    
    $rebootDecisionBlock = [regex]::Match($scriptContent, '(?ms)(function Get-NrRebootDecision\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($rebootDecisionBlock))
    
    # Mock Write-NrLog for all tests
    function Write-NrLog { param($Message, $Level) }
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
    }
    
    It 'Detects when no update processes are running' {
        Mock Get-Process { $null }
        Test-NrWindowsUpdateBusy -WaitMinutes 0 | Should -Be $false
    }
    
    It 'Detects when wusa is running and waits' {
        $script:callCount = 0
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
        Mock Get-Process {
            if ($Name -eq 'wusa') {
                return [PSCustomObject]@{ Name = 'wusa'; Id = 1234 }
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
        $result.Reason | Should -Be 'excluded role (Exchange/RDS/Cluster) detected'
        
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
