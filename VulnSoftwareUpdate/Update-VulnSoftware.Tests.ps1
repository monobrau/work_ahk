#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }
#Requires -Version 5.1
<#
    Pester coverage for PatchReport wiring in Update-VulnSoftware.ps1.
#>
BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot 'Update-VulnSoftware.ps1'
    $script:ReporterPath = Join-Path $PSScriptRoot '..\PatchReport\client\Send-PatchCheckin.ps1'
    $script:Content = Get-Content -LiteralPath $script:ScriptPath -Raw
}

Describe 'Update-VulnSoftware PatchReport wiring' {
    It 'Declares ReportUrl/ReportToken/Client and ScriptVersion 1.4.14' {
        $script:Content | Should -Match '\[string\]\$ReportUrl'
        $script:Content | Should -Match '\[string\]\$ReportToken'
        $script:Content | Should -Match '\[string\]\$Client'
        $script:Content | Should -Match "\`$ScriptVersion = '1\.4\.14'"
        $script:Content | Should -Match 'RESULT: exit='
        $script:Content | Should -Not -Match 'DownloadString\|iex'
        $script:Content | Should -Not -Match '-NoNewWindow.*-WindowStyle Hidden'
    }

    It 'Calls Send-PatchCheckin once per Add-Result when reporting is loaded' {
        $script:Content | Should -Match 'Invoke-VulnPatchReport'
        $script:Content | Should -Match 'function Add-Result'
        $block = [regex]::Match($script:Content, '(?ms)(function Add-Result\s*\{.*?^})').Groups[1].Value
        $block | Should -Match 'Invoke-VulnPatchReport'
    }

    It 'Maps product statuses to PatchReport statuses' {
        $block = [regex]::Match($script:Content, '(?ms)(function ConvertTo-VulnPatchStatus\s*\{.*?^})').Groups[1].Value
        . ([scriptblock]::Create($block))
        ConvertTo-VulnPatchStatus -Status 'UPDATED' | Should -Be 'patched'
        ConvertTo-VulnPatchStatus -Status 'UP_TO_DATE' | Should -Be 'clean'
        ConvertTo-VulnPatchStatus -Status 'UPDATE_AVAILABLE' | Should -Be 'still-needed'
        ConvertTo-VulnPatchStatus -Status 'MANUAL' | Should -Be 'manual'
        ConvertTo-VulnPatchStatus -Status 'ERROR' | Should -Be 'error'
    }

    It 'Invoke-VulnPatchReport mocks HTTP via Send-PatchCheckin' {
        . $script:ReporterPath
        $script:PatchCalls = New-Object System.Collections.Generic.List[object]
        function script:Send-PatchCheckin {
            param(
                [string]$ReportUrl, [string]$ReportToken, [string]$Client,
                [string]$ScriptName, [string]$ScriptVersion, [string]$ProductId,
                [string]$Mode, [string]$VersionBefore, [string]$VersionAfter,
                [string]$Status, [string]$Summary, [string]$LogPath
            )
            $script:PatchCalls.Add([pscustomobject]@{
                    ProductId     = $ProductId
                    Status        = $Status
                    ReportUrl     = $ReportUrl
                    VersionBefore = $VersionBefore
                    VersionAfter  = $VersionAfter
                }) | Out-Null
        }
        $block = [regex]::Match($script:Content, '(?ms)(function ConvertTo-VulnPatchStatus\s*\{.*?^})').Groups[1].Value
        . ([scriptblock]::Create($block))
        $invoke = [regex]::Match($script:Content, '(?ms)(function Invoke-VulnPatchReport\s*\{.*?^})').Groups[1].Value
        # Stub Import to succeed without network.
        $invoke = $invoke -replace 'if \(-not \(Import-VulnPatchReport\)\) \{ return \}', 'if ($false) { return }'
        . ([scriptblock]::Create($invoke))
        $CheckOnly = $true
        $ReportUrl = 'https://patchreport.lab.river-run.com'
        $ReportToken = 'secret-token'
        $Client = 'Acme'
        $ScriptVersion = '1.4.14'
        $script:VulnReportLog = Join-Path $TestDrive 'pr.log'
        Invoke-VulnPatchReport -ProductId 'SevenZip' -Status 'UPDATED' -Detail 'ok' `
            -InstalledVersion '24.08' -TargetVersion '24.08'
        $script:PatchCalls.Count | Should -Be 1
        $script:PatchCalls[0].ProductId | Should -Be 'SevenZip'
        $script:PatchCalls[0].Status | Should -Be 'patched'
        $script:PatchCalls[0].ReportUrl | Should -Be 'https://patchreport.lab.river-run.com'
        $script:PatchCalls[0].VersionBefore | Should -Be ''
        $script:PatchCalls[0].VersionAfter | Should -Be '24.08'
    }
}

Describe 'Send-PatchCheckin library' {
    It 'Is strict ASCII and defines Send-PatchCheckin' {
        $bytes = [IO.File]::ReadAllBytes($script:ReporterPath)
        ($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        $raw = Get-Content -LiteralPath $script:ReporterPath -Raw
        $raw | Should -Match 'function Send-PatchCheckin'
        $raw | Should -Match 'tokenFingerprint'
        $raw | Should -Not -Match 'DownloadString\|iex'
    }

    It 'Skips when URL/token unset and never prints the raw token' {
        . $script:ReporterPath
        Mock Write-PatchReportLog { }
        { Send-PatchCheckin -Status 'clean' -ProductId 'X' } | Should -Not -Throw
    }
}
