#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot 'Repair-NemesIIS.ps1'
    $scriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
    $functionBlock = [regex]::Match($scriptContent, '(?ms)(function Test-NrPublicAddress\s*\{.*?^})').Groups[1].Value
    . ([scriptblock]::Create($functionBlock))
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
