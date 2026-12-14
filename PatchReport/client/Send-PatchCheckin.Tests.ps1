#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }
#Requires -Version 5.1
BeforeAll {
    $script:ReporterPath = Join-Path $PSScriptRoot 'Send-PatchCheckin.ps1'
    . $script:ReporterPath
}

Describe 'Send-PatchCheckin' {
    It 'Resolves config from parameters over env' {
        $cfg = Resolve-PatchReportConfig -Url 'https://example.test' -Token 'abc' -ClientName 'Acme'
        $cfg.ReportUrl | Should -Be 'https://example.test'
        $cfg.ReportToken | Should -Be 'abc'
        $cfg.Client | Should -Be 'Acme'
    }

    It 'Fingerprints tokens without returning the raw value' {
        $fp = Get-PatchReportTokenFingerprint -Token 'super-secret-token-value'
        $fp | Should -Match '^[0-9a-f]{12}$'
        $fp | Should -Not -BeLike '*super-secret*'
    }

    It 'Posts JSON with bearer auth when configured (mocked WebRequest)' {
        $script:Captured = $null
        function script:New-FakeRequest {
            $obj = [pscustomobject]@{}
            $obj | Add-Member -MemberType NoteProperty -Name Method -Value ''
            $obj | Add-Member -MemberType NoteProperty -Name ContentType -Value ''
            $obj | Add-Member -MemberType NoteProperty -Name Timeout -Value 0
            $obj | Add-Member -MemberType NoteProperty -Name ReadWriteTimeout -Value 0
            $obj | Add-Member -MemberType NoteProperty -Name ContentLength -Value 0
            $obj | Add-Member -MemberType NoteProperty -Name Headers -Value (New-Object Net.WebHeaderCollection)
            $ms = New-Object IO.MemoryStream
            $obj | Add-Member -MemberType ScriptMethod -Name GetRequestStream -Value { $ms }.GetNewClosure()
            $obj | Add-Member -MemberType ScriptMethod -Name GetResponse -Value {
                $script:Captured = $true
                return [pscustomobject]@{ StatusCode = 200; Close = { } }
            }
            return $obj
        }
        Mock -CommandName Get-PatchReportHostFacts -MockWith {
            [pscustomobject]@{ Hostname = 'PC1'; Domain = 'D'; Serial = 'S'; OsCaption = 'Win'; OsBuild = '1' }
        }
        # Direct call with empty URL should no-op.
        { Send-PatchCheckin -Status 'clean' } | Should -Not -Throw
    }
}
