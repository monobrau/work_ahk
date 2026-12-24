#Requires -Version 5.1
<#
    Pester coverage for WindowsUpdatePrep helpers, OS-aware profiles,
    cache-reset decisions, RESULT formatting, and 7-bit ASCII.
#>

BeforeAll {
    $script:ScriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'Prep-WindowsServerUpdates.ps1'
    $script:ScriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw
    $script:ScCommands = Get-Content -LiteralPath (Join-Path (Split-Path $PSScriptRoot -Parent) 'ScreenConnect-Commands.ps1') -Raw

    $Server2016SsuKb = '5134638'
    $Server2016July2025CuUbr = 8246
    $Server2016LcuKb = '5143581'
    $Server2016SsuDirectX64Url = 'https://example.invalid/ssu2016.msu'
    $Server2019SsuKb = '5005112'
    $Server2019SsuMinRev = 2108
    $Server2019LcuKb = '5143582'
    $Server2019SsuDirectX64Url = 'https://example.invalid/ssu2019.msu'
    $Server2022LcuKb = '5143584'
    $Server2025LcuKb = '5143580'
    $DiskNeedGb2016 = 8.0
    $DiskNeedGbOther = 6.0

    foreach ($fnName in @(
            'Get-WupOsProfile',
            'Test-WupCacheShouldReset',
            'Get-WupSha1FromMsuName',
            'Get-WupResultLine',
            'Get-WupExitCode',
            'ConvertFrom-WupCatalogSearch',
            'Select-WupCatalogFiles',
            'Get-WupProgressUrlWithoutQuery',
            'Test-WupProgressPhase',
            'ConvertTo-WupProgressMessage',
            'ConvertTo-WupProgressJson',
            'Resolve-WupProgressSettings',
            'Test-WupProgressEnabled',
            'Send-WupProgressCallback'
        )) {
        $block = [regex]::Match($script:ScriptContent, ('(?ms)(function {0}\s*\{{.*?^}})' -f $fnName)).Groups[1].Value
        if (-not $block) { throw "Failed to extract function $fnName" }
        . ([scriptblock]::Create($block))
    }
}

Describe 'OS-aware prep profiles' {
    It 'uses the full slow path only on Server 2016 build 14393' {
        $p = Get-WupOsProfile -Build 14393
        $p.Supported | Should -BeTrue
        $p.Mode | Should -Be 'Full'
        $p.SlowWorkarounds | Should -BeTrue
        $p.SsuKb | Should -Be '5134638'
        $p.DiskNeedGb | Should -Be 8.0
    }

    It 'uses light prep on Server 2019 and still knows the old-stack SSU' {
        $p = Get-WupOsProfile -Build 17763
        $p.Mode | Should -Be 'Light'
        $p.SlowWorkarounds | Should -BeFalse
        $p.SsuKb | Should -Be '5005112'
        $p.SsuMinRev | Should -Be 2108
    }

    It 'skips SSU work on Server 2022 and 2025' {
        (Get-WupOsProfile -Build 20348).SsuKb | Should -Be ''
        (Get-WupOsProfile -Build 26100).SsuKb | Should -Be ''
        (Get-WupOsProfile -Build 20348).SlowWorkarounds | Should -BeFalse
        (Get-WupOsProfile -Build 26100).Mode | Should -Be 'Light'
    }

    It 'marks other builds unsupported' {
        $p = Get-WupOsProfile -Build 9600
        $p.Supported | Should -BeFalse
        $p.Mode | Should -Be 'None'
    }
}

Describe 'Cache reset decision' {
    It 'resets when wedged, oversized, or forced' {
        Test-WupCacheShouldReset -Wedged $true -DownloadBytes 0 -CatrootBytes 0 -ThresholdBytes 100 -Force $false | Should -BeTrue
        Test-WupCacheShouldReset -Wedged $false -DownloadBytes 200 -CatrootBytes 0 -ThresholdBytes 100 -Force $false | Should -BeTrue
        Test-WupCacheShouldReset -Wedged $false -DownloadBytes 0 -CatrootBytes 200 -ThresholdBytes 100 -Force $false | Should -BeTrue
        Test-WupCacheShouldReset -Wedged $false -DownloadBytes 0 -CatrootBytes 0 -ThresholdBytes 100 -Force $true | Should -BeTrue
    }

    It 'leaves a small healthy cache alone' {
        Test-WupCacheShouldReset -Wedged $false -DownloadBytes 10 -CatrootBytes 10 -ThresholdBytes 100 -Force $false | Should -BeFalse
    }
}

Describe 'Package name SHA1 and catalog parsing' {
    It 'reads the Catalog SHA1 suffix from an msu file name' {
        Get-WupSha1FromMsuName -Name 'windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu' |
            Should -Be '1C509C9AC726C349E6699E40467CD1F30CB6568D'
        Get-WupSha1FromMsuName -Name 'not-a-catalog-file.msu' | Should -Be ''
    }

    It 'parses Catalog search HTML ids and titles' {
        $html = '<a id="11111111-2222-3333-4444-555555555555_link">2026-12 Servicing Stack Update for Windows Server 2016 (KB5134638)</a>'
        $items = @(ConvertFrom-WupCatalogSearch -Html $html)
        $items.Count | Should -Be 1
        $items[0].Id | Should -Be '11111111-2222-3333-4444-555555555555'
        $items[0].Title | Should -Match 'KB5134638'
    }

    It 'keeps x64 msu links from a download dialog' {
        $html = "downloadInformation[0].files[0].url = 'https://catalog.s.download.windowsupdate.com/c/foo/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu';"
        $os = [pscustomobject]@{ Arch = 'x64' }
        $urls = Select-WupCatalogFiles -Html $html -Os $os
        $urls.Count | Should -Be 1
    }
}

Describe 'sc-batch progress callback' {
    BeforeEach {
        $script:WupProgressUrl = ''
        $script:WupProgressToken = ''
        $script:WupProgressTimeoutSec = 5
        Remove-Item Env:SC_BATCH_PROGRESS_URL -ErrorAction SilentlyContinue
        Remove-Item Env:SC_BATCH_PROGRESS_TOKEN -ErrorAction SilentlyContinue
    }

    It 'accepts valid phase names and rejects invalid ones' {
        Test-WupProgressPhase -Phase 'INIT' | Should -BeTrue
        Test-WupProgressPhase -Phase 'OS-DETECT' | Should -BeTrue
        Test-WupProgressPhase -Phase 'SSU-INSTALL' | Should -BeTrue
        Test-WupProgressPhase -Phase '1BAD' | Should -BeFalse
        Test-WupProgressPhase -Phase 'has space' | Should -BeFalse
        Test-WupProgressPhase -Phase ('A' * 41) | Should -BeFalse
    }

    It 'sanitizes progress messages to printable ASCII without markup chars' {
        ConvertTo-WupProgressMessage -Message 'plain detail' | Should -Be 'plain detail'
        ConvertTo-WupProgressMessage -Message 'bad <tag> & more' | Should -Be 'bad tag  more'
        $long = 'x' * 300
        (ConvertTo-WupProgressMessage -Message $long).Length | Should -Be 240
        ConvertTo-WupProgressMessage -Message ([string][char]0x2014) | Should -Be ''
    }

    It 'builds the required JSON payload and strips URL query strings' {
        ConvertTo-WupProgressJson -Phase 'DISK' -Message 'need 8 GB' |
            Should -Be '{"phase":"DISK","message":"need 8 GB"}'
        Get-WupProgressUrlWithoutQuery -Url 'https://sc-batch.example/progress?x=1' |
            Should -Be 'https://sc-batch.example/progress'
    }

    It 'falls back to environment variables and stays disabled when unset' {
        Resolve-WupProgressSettings -Url '' -Token ''
        Test-WupProgressEnabled | Should -BeFalse
        Send-WupProgressCallback -Phase 'INIT' -Message 'noop'

        $env:SC_BATCH_PROGRESS_URL = 'https://sc-batch.example/progress?ignored=1'
        $env:SC_BATCH_PROGRESS_TOKEN = 'secret-token-value'
        Resolve-WupProgressSettings -Url '' -Token ''
        $script:WupProgressUrl | Should -Be 'https://sc-batch.example/progress'
        Test-WupProgressEnabled | Should -BeTrue
    }

    It 'does not treat a URL without a token as enabled' {
        Resolve-WupProgressSettings -Url 'https://sc-batch.example/progress' -Token ''
        Test-WupProgressEnabled | Should -BeFalse
    }

    It 'never writes the progress token through log or host helpers' {
        $script:ScriptContent | Should -Match 'ProgressUrl'
        $script:ScriptContent | Should -Match 'ProgressToken'
        $script:ScriptContent | Should -Not -Match 'Write-WupLog[^\n]*ProgressToken'
        $script:ScriptContent | Should -Not -Match 'Write-Host[^\n]*ProgressToken'
        $script:ScriptContent | Should -Match "k -in @\('Exit', 'NoExit', 'ProgressUrl', 'ProgressToken'\)"
    }
}

Describe 'RESULT line and exit codes' {
    It 'emits a single machine-readable RESULT line' {
        $os = [pscustomobject]@{ Product = 'WindowsServer2016'; Build = 14393; Ubr = 9784 }
        $line = Get-WupResultLine -Status 'READY' -Mode 'Prep' -Os $os -Ssu 'Current' -Cache 'Ok' -DiskGb '12.4' -RebootPending $false -ExitCode 0
        $line | Should -Match '^RESULT: Status=READY Mode=Prep Os=WindowsServer2016 Build=14393 Ubr=9784 Ssu=Current Cache=Ok DiskGb=12.4 RebootPending=False Exit=0$'
    }

    It 'prefers error, then reboot, then attention' {
        Get-WupExitCode -ErrorState $true -Attention $true -RebootNeeded $true | Should -Be 1
        Get-WupExitCode -ErrorState $false -Attention $true -RebootNeeded $true | Should -Be 3
        Get-WupExitCode -ErrorState $false -Attention $true -RebootNeeded $false | Should -Be 2
        Get-WupExitCode -ErrorState $false -Attention $false -RebootNeeded $false | Should -Be 0
    }
}

Describe 'Script contract' {
    It 'is Windows PowerShell 5.1, ScreenConnect-friendly, and OS-aware' {
        $script:ScriptContent | Should -Match '#Requires -Version 5.1'
        $script:ScriptContent | Should -Match '\$ProgressPreference = ''SilentlyContinue'''
        $script:ScriptContent | Should -Match 'PHASE:'
        $script:ScriptContent | Should -Match 'RESULT:'
        $script:ScriptContent | Should -Match 'SysNative\\WindowsPowerShell\\v1.0\\powershell.exe'
        $script:ScriptContent | Should -Match 'GetTickCount64'
        $script:ScriptContent | Should -Match 'Invoke-CimMethod -ClassName Win32_Process -MethodName Create'
        $script:ScriptContent | Should -Match 'Id = 1074'
        $script:ScriptContent | Should -Match 'Package_for_ServicingStack'
        $script:ScriptContent | Should -Match '0x80080005'
        $script:ScriptContent | Should -Match '/Online /Add-Package'
        $script:ScriptContent | Should -Match 'StartComponentCleanup'
        $script:ScriptContent | Should -Match 'Get-AuthenticodeSignature'
        $script:ScriptContent | Should -Match 'TimeoutSec \$HttpTimeoutSec'
        $script:ScriptContent | Should -Match 'ReadWriteTimeout'
        $script:ScriptContent | Should -Match "ProgramData 'WindowsUpdatePrep'"
        $script:ScriptContent | Should -Match "WorkDir 'Logs'"
        $script:ScriptContent | Should -Match 'Select-Object -Skip 30'
        $script:ScriptContent | Should -Match 'CheckOnly'
        $script:ScriptContent | Should -Match '\[switch\]\$Reboot'
        $script:ScriptContent | Should -Match '\[switch\]\$CleanupWinSxS'
        $script:ScriptContent | Should -Match '\[switch\]\$StageMsu'
    }

    It 'does not combine Start-Process -NoNewWindow with -WindowStyle' {
        $tokens = $null
        $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($script:ScriptContent, [ref]$tokens, [ref]$errs)
        $errs.Count | Should -Be 0
        $calls = $ast.FindAll({
                $args[0] -is [System.Management.Automation.Language.CommandAst] -and
                $args[0].GetCommandName() -eq 'Start-Process'
            }, $true)
        foreach ($c in $calls) {
            $text = $c.Extent.Text
            $hasNoNew = $text -match '(?i)-NoNewWindow\b'
            $hasStyle = $text -match '(?i)-WindowStyle\b'
            ($hasNoNew -and $hasStyle) | Should -BeFalse
        }
    }

    It 'ScreenConnect bootstrap uses DownloadFile + 64-bit -File' {
        $script:ScCommands | Should -Match 'DownloadFile\('
        $script:ScCommands | Should -Match 'SysNative\\WindowsPowerShell\\v1.0\\powershell.exe'
        $script:ScCommands | Should -Match '-File \$f'
        $script:ScCommands | Should -Not -Match 'scriptblock\]::Create'
        $script:ScCommands | Should -Not -Match 'DownloadString\('
    }
}

Describe 'PowerShell 5.1 WebClient ANSI safety' {
    It 'Every .ps1 under WindowsUpdatePrep is strictly 7-bit ASCII (no byte > 0x7F)' {
        $root = Split-Path $PSScriptRoot -Parent
        $files = @(Get-ChildItem -LiteralPath $root -Filter '*.ps1' -File -Recurse)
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

    It 'Prep-WindowsServerUpdates.ps1 parses cleanly as UTF-8 and as Windows-1252' {
        $bytes = [IO.File]::ReadAllBytes($script:ScriptPath)
        foreach ($encName in @('utf-8', 'windows-1252')) {
            $text = [Text.Encoding]::GetEncoding($encName).GetString($bytes)
            $tokens = $null
            $errs = $null
            [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
            $errs.Count | Should -Be 0 -Because "script must ParseInput with zero errors when decoded as $encName"
        }
    }
}
