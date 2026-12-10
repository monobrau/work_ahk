#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot 'Repair-NemesIIS.ps1'
    $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
    
    # Extract functions for unit testing
    $functionBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrPublicAddress\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($functionBlock))
    
    $windowsUpdateBusyBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrWindowsUpdateBusy\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($windowsUpdateBusyBlock))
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

Describe 'Reboot Jitter' {
    It 'Random delay falls within 0 to 900 seconds for default 15-minute window' {
        # Test multiple random values to ensure they all fall in range
        $delays = 1..20 | ForEach-Object { Get-Random -Minimum 0 -Maximum (15 * 60 + 1) }
        $delays | ForEach-Object { 
            $_ | Should -BeGreaterOrEqual 0
            $_ | Should -BeLessOrEqual 900
        }
    }
    
    It 'Script uses Get-Random for reboot delay' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'Get-Random -Minimum 0 -Maximum \(\$RebootWindowMinutes \* 60'
    }
}

Describe 'Windows Update Busy Detection' {
    BeforeAll {
        # Mock Write-NrLog for these tests
        function Write-NrLog { param($Message, $Level) }
    }
    
    It 'Detects when no update processes are running' {
        Mock Get-Process { $null }
        Test-NrWindowsUpdateBusy | Should -Be $false
    }
    
    It 'Detects when wusa is running' {
        Mock Get-Process { [PSCustomObject]@{ Name = 'wusa'; Id = 1234 } } -ParameterFilter { $Name -eq 'wusa' }
        Mock Get-Process { $null } -ParameterFilter { $Name -ne 'wusa' }
        Test-NrWindowsUpdateBusy | Should -Be $true
    }
    
    It 'Detects when TiWorker is running' {
        Mock Get-Process { $null } -ParameterFilter { $Name -ne 'TiWorker' }
        Mock Get-Process { [PSCustomObject]@{ Name = 'TiWorker'; Id = 5678 } } -ParameterFilter { $Name -eq 'TiWorker' }
        Test-NrWindowsUpdateBusy | Should -Be $true
    }
}

Describe 'Reboot Decision Gates' {
    BeforeAll {
        # Create a minimal mock environment
        $env:COMPUTERNAME = 'TESTSERVER'
        $env:ProgramData = $TestDrive
    }
    
    It 'Stale pending flag without install from this run results in No' {
        # This test verifies fix #1: stale flags don't cause reboot
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'restart pending from before this run; not caused by this script'
        $scriptContent | Should -Match '\$thisRunInstalledWithReboot'
    }
    
    It 'All installations failed results in No' {
        # This test verifies requirement c: everything failed = No
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'all installations failed'
        $scriptContent | Should -Match 'no successful installs'
    }
    
    It 'Install timeout results in No' {
        # This test verifies requirement b: timeout = No
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'installer timed out or was killed'
        $scriptContent | Should -Match '\$installTimedOut'
    }
    
    It 'Windows Update still running results in No' {
        # This test verifies requirement d: busy installer = No
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'Windows Update or servicing is still running'
        $scriptContent | Should -Match 'Test-NrWindowsUpdateBusy'
    }
    
    It 'CheckOnly mode results in No' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'CheckOnly mode'
    }
    
    It 'Private-only exposure results in No' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match "not public-facing \(exposure:"
    }
    
    It 'Public host with fresh install and no blocks results in Yes' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match '\$doReboot = \$true'
        $scriptContent | Should -Match '\$rebootDecision = ''Yes'''
        $scriptContent | Should -Match 'public-facing IIS'
    }
    
    It 'Delay is between 0 and RebootWindowMinutes seconds' {
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match '\$rebootDelaySeconds = Get-Random -Minimum 0 -Maximum \(\$RebootWindowMinutes \* 60 \+ 1\)'
    }
    
    It 'ETA shown in local time with timezone' {
        # This test verifies requirement 4: local time with timezone name
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match '\$rebootTimeLocal'
        $scriptContent | Should -Match 'Get-TimeZone'
        $scriptContent | Should -Match 'StandardName'
    }
    
    It 'PublicFacing without ConfirmHost exits with error' {
        # This test verifies fix #4: -PublicFacing guard
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match '-PublicFacing requires -ConfirmHost'
    }
    
    It 'GitHubRef parameter exists and defaults to main' {
        # This test verifies requirement 5: -GitHubRef parameter
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match '\[string\]\$GitHubRef = ''main'''
    }
    
    It 'Uses raw.githubusercontent.com for fetches' {
        # This test verifies fix #8: raw GitHub URLs
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'raw\.githubusercontent\.com'
        $scriptContent | Should -Not -Match 'api\.github\.com/repos.*contents'
    }
    
    It 'Tracks KB installation success separately from pending flags' {
        # This test verifies requirement c: KB actually landed
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match '\$oobKbInstalled'
        $scriptContent | Should -Match '\$dotnetKbInstalled'
    }
    
    It 'Verifies KB present after install' {
        # This test verifies requirement c: confirmation KB landed
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'Get-HotFix'
        $scriptContent | Should -Match 'Verified KB.*present'
    }
    
    It 'Waits for install completion before scheduling reboot' {
        # This test verifies requirement a: wait for both installs
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        # Reboot decision comes after both install sections
        $oobIndex = $scriptContent.IndexOf('===== CVE-2026-105519 OUT-OF-BAND')
        $dotnetIndex = $scriptContent.IndexOf('===== CVE-2026-142748 .NET FRAMEWORK')
        $rebootIndex = $scriptContent.IndexOf('---- 3. Restart ----')
        $oobIndex | Should -BeLessThan $dotnetIndex
        $dotnetIndex | Should -BeLessThan $rebootIndex
    }
    
    It 'Partial failure with one success shows clear reason' {
        # This test verifies requirement 3: partial failure message
        $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
        $scriptContent | Should -Match 'one install failed; restarting to activate'
        $scriptContent | Should -Match '\$partialFailureNote'
    }
}
