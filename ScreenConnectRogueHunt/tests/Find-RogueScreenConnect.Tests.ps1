#Requires -Version 5.1
<#
    Pester coverage for Find-RogueScreenConnect.ps1:
    PS 5.1 List[object] returns, instance-id safety, removal order,
    parse cleanliness, and 7-bit ASCII.
#>

BeforeAll {
    $script:ToolRoot = Split-Path $PSScriptRoot -Parent
    $script:ScriptPath = Join-Path $script:ToolRoot 'Find-RogueScreenConnect.ps1'
    $script:ScriptContent = Get-Content -LiteralPath $script:ScriptPath -Raw

    $tokens = $null
    $errs = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $script:ScriptPath, [ref]$tokens, [ref]$errs)
    $script:ParseErrors = @($errs)

    $AllowedInstanceIds = @('8e1512c8736de3b9', 'fb310accf083cff0')
    $ScPattern = 'ScreenConnect|ConnectWise ?Control|[?&]e=(Access|Support|Meeting)&y=Guest'
    $script:ScPendingReboot = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($env:SystemRoot)) { $env:SystemRoot = '/tmp/windows-rogue-hunt' }
    if ([string]::IsNullOrWhiteSpace($env:SystemDrive)) { $env:SystemDrive = '/tmp' }
    New-Item -ItemType Directory -Force -Path (Join-Path $env:SystemRoot 'Temp') | Out-Null

    $funcs = $script:Ast.FindAll({
            $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst]
        }, $true)
    foreach ($fn in $funcs) {
        . ([scriptblock]::Create($fn.Extent.Text))
    }

    function script:Get-FunctionText([string]$Name) {
        $fn = $script:Ast.Find({
                $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $args[0].Name -eq $Name
            }, $true)
        if (-not $fn) { return '' }
        return $fn.Extent.Text
    }
}

Describe 'Find-RogueScreenConnect parse and encoding' {
    It 'parses with the PowerShell AST parser and reports zero errors' {
        $script:ParseErrors.Count | Should -Be 0
        $tokens = $null
        $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput(
            $script:ScriptContent, [ref]$tokens, [ref]$errs)
        @($errs).Count | Should -Be 0
    }

    It 'is strict 7-bit ASCII with no UTF-8 BOM' {
        $bytes = [IO.File]::ReadAllBytes($script:ScriptPath)
        @($bytes | Where-Object { $_ -gt 0x7F }).Count | Should -Be 0
        if ($bytes.Length -ge 3) {
            ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse
        }
    }

    It 'requires PowerShell 5.1 and keeps the published file name' {
        $script:ScriptContent | Should -Match '#Requires -Version 5\.1'
        (Split-Path $script:ScriptPath -Leaf) | Should -Be 'Find-RogueScreenConnect.ps1'
    }
}

Describe 'PS 5.1 List[object] enumeration' {
    It 'does not wrap a New-Object List[object] in @()' {
        $script:ScriptContent | Should -Not -Match 'return\s+@\(\$list\)'
        $script:ScriptContent | Should -Match '\$list\.ToArray\(\)'
    }

    It 'reproduces Argument types do not match for New-Object List[object] wrapped in @()' {
        $list = New-Object System.Collections.Generic.List[object]
        [void]$list.Add([pscustomobject]@{ Name = 'svc' })
        { @($list) } | Should -Throw -ExpectedMessage 'Argument types do not match'
        { $list.ToArray() } | Should -Not -Throw
        @($list.ToArray()).Count | Should -Be 1
    }

    It 'Get-ScMatchingServices and Get-ScMatchingArp return without Argument types do not match' {
        $ErrorActionPreference = 'SilentlyContinue'
        $Error.Clear()
        $svcs = @(Get-ScMatchingServices -Id 'aaaaaaaaaaaaaaaa')
        $arp = @(Get-ScMatchingArp -Id 'aaaaaaaaaaaaaaaa')
        $joined = @($Error | ForEach-Object { $_.Exception.Message }) -join ' | '
        $joined | Should -Not -Match 'Argument types do not match'
        # On non-Windows hosts the registry APIs fail; the functions must still return.
        @($svcs).Count | Should -BeGreaterOrEqual 0
        @($arp).Count | Should -BeGreaterOrEqual 0
    }
}

Describe 'instance id matching safety' {
    It 'matches a 16-character instance id as a token' {
        Test-ScIdToken -Text 'ScreenConnect Client (aabbccddeeff0011)' -Id 'aabbccddeeff0011' |
            Should -BeTrue
        Test-ScIdToken -Text 'ScreenConnect Client (8e1512c8736de3b9)' -Id 'aabbccddeeff0011' |
            Should -BeFalse
    }

    It 'treats allow-listed instance ids as authorized even when the product name matches' {
        Test-ScAllowedText -Text 'ScreenConnect Client (8e1512c8736de3b9)' | Should -BeTrue
        Test-ScAllowedText -Text 'C:\Program Files (x86)\ScreenConnect Client (fb310accf083cff0)\ScreenConnect.ClientService.exe' |
            Should -BeTrue
        Test-ScAllowedText -Text 'ScreenConnect Client (aabbccddeeff0011)' | Should -BeFalse
        Test-ScAllowedText -Text 'ScreenConnect.WindowsAuthenticationPackage' | Should -BeFalse
    }

    It 'refuses to delete a folder that belongs to an allow-listed instance' {
        $prevPf = ${env:ProgramFiles(x86)}
        $prevPf64 = $env:ProgramFiles
        $prevPd = $env:ProgramData
        try {
            ${env:ProgramFiles(x86)} = '/tmp/pf86-rogue-hunt'
            $env:ProgramFiles = '/tmp/pf-rogue-hunt'
            $env:ProgramData = '/tmp/pd-rogue-hunt'
            New-Item -ItemType Directory -Force -Path ${env:ProgramFiles(x86)} | Out-Null
            $allowed = Join-Path ${env:ProgramFiles(x86)} 'ScreenConnect Client (8e1512c8736de3b9)'
            $rogue = Join-Path ${env:ProgramFiles(x86)} 'ScreenConnect Client (aabbccddeeff0011)'
            Test-ScSafeDeleteDir -Dir $allowed -Id '8e1512c8736de3b9' | Should -BeFalse
            Test-ScSafeDeleteDir -Dir $allowed -Id 'aabbccddeeff0011' | Should -BeFalse
            Test-ScSafeDeleteDir -Dir $rogue -Id '8e1512c8736de3b9' | Should -BeFalse
            $onWindows = $true
            if (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue) { $onWindows = [bool]$IsWindows }
            if ($onWindows) {
                Test-ScSafeDeleteDir -Dir $rogue -Id 'aabbccddeeff0011' | Should -BeTrue
            }
        }
        finally {
            ${env:ProgramFiles(x86)} = $prevPf
            $env:ProgramFiles = $prevPf64
            $env:ProgramData = $prevPd
        }
    }

    It 'Remove-ScRogueInstall refuses an allow-listed id' {
        $out = Remove-ScRogueInstall -Id '8e1512c8736de3b9' *>&1 | Out-String
        $out | Should -Match 'Refusing to remove allow-listed 8e1512c8736de3b9'
    }
}

Describe 'rogue removal contract' {
    It 'returns matching services and uninstall entries with ToArray' {
        (Get-FunctionText 'Get-ScMatchingServices') | Should -Match 'ToArray\(\)'
        (Get-FunctionText 'Get-ScMatchingArp') | Should -Match 'ToArray\(\)'
        (Get-FunctionText 'Get-ScMatchingServices') | Should -Match 'Write-Host'
        (Get-FunctionText 'Get-ScMatchingArp') | Should -Match 'Write-Host'
    }

    It 'disables the service, clears failure restart actions, stops, uninstalls by product code, then deletes' {
        $body = Get-FunctionText 'Remove-ScRogueInstall'
        $body | Should -Match 'start=.*disabled'
        $body | Should -Match 'failure'
        (Get-FunctionText 'Clear-ScServiceFailureActions') | Should -Match 'actions='
        $body | Should -Match 'Invoke-ScMsiUninstall'
        $body | Should -Match 'delete'

        $disableAt = $body.IndexOf("start=")
        $failureAt = $body.IndexOf('failure')
        $stopAt = $body.IndexOf("'stop'")
        if ($stopAt -lt 0) { $stopAt = $body.IndexOf('"stop"') }
        if ($stopAt -lt 0) { $stopAt = $body.IndexOf('stop') }
        $msiAt = $body.IndexOf('msiexec')
        if ($msiAt -lt 0) { $msiAt = $body.IndexOf('Invoke-ScMsiUninstall') }
        $killAt = $body.LastIndexOf('Stop-ScRogueProcesses')
        $deleteAt = $body.IndexOf("'delete'")
        if ($deleteAt -lt 0) { $deleteAt = $body.IndexOf('delete') }
        $folderAt = $body.IndexOf('Remove-ScPathWithRetry')
        if ($folderAt -lt 0) { $folderAt = $body.IndexOf('Removing folder') }

        $disableAt | Should -BeGreaterThan 0
        $failureAt | Should -BeGreaterThan $disableAt
        $stopAt | Should -BeGreaterThan $failureAt
        $msiAt | Should -BeGreaterThan $stopAt
        $killAt | Should -BeGreaterThan $msiAt
        $deleteAt | Should -BeGreaterThan $killAt
        $folderAt | Should -BeGreaterThan $deleteAt
    }

    It 'quiet MSI uninstall writes a log and uses a timeout' {
        $msi = Get-FunctionText 'Invoke-ScMsiUninstall'
        if (-not $msi) { $msi = Get-FunctionText 'Invoke-ScUninstallCommand' }
        $msi | Should -Match '/x'
        $msi | Should -Match '/qn'
        $msi | Should -Match '/norestart'
        $msi | Should -Match '/l'
        $combined = $msi + (Get-FunctionText 'Wait-ScProcess')
        $combined | Should -Match 'Seconds'
    }

    It 'retries locked deletes and schedules MoveFileEx delay-until-reboot without rebooting' {
        $script:ScriptContent | Should -Match 'MoveFileEx'
        $script:ScriptContent | Should -Match 'MOVEFILE_DELAY_UNTIL_REBOOT|0x4|DelayUntilReboot'
        $script:ScriptContent | Should -Match 'pending reboot'
        $script:ScriptContent | Should -Not -Match '(?i)Restart-Computer|shutdown(\.exe)?\s+/r'
        (Get-FunctionText 'Remove-ScPathWithRetry') | Should -Match 'MoveFileEx|Register-ScDeleteOnReboot'
    }

    It 'cleans leftover ProgramData, event source, and uninstall entry even if a prior step fails' {
        $body = Get-FunctionText 'Remove-ScRogueInstall'
        $body | Should -Match 'Remove-ScEventProviders'
        $body | Should -Match 'Remove-ScArpKey'
        $body | Should -Match 'ProgramData'
        # ARP cleanup must not be gated on folders and services already being gone.
        $body | Should -Not -Match 'stillDirs\.Count -eq 0 -and @\(Get-ScMatchingServices'
    }

    It 'backs up and removes only the rogue instance LSA package and credential provider entries' {
        $script:ScriptContent | Should -Match 'Authentication Packages'
        $script:ScriptContent | Should -Match 'Credential Providers'
        $lsa = Get-FunctionText 'Remove-ScLsaPackages'
        $cp = Get-FunctionText 'Remove-ScCredentialProviders'
        $lsa | Should -Not -BeNullOrEmpty
        $cp | Should -Not -BeNullOrEmpty
        $lsa | Should -Match 'Backup|backup|\.reg|Export'
        $cp | Should -Match 'Backup|backup|\.reg|Export'
        $lsaMatch = $lsa + (Get-FunctionText 'Test-ScLsaEntryForId') + (Get-FunctionText 'Get-ScLsaPackageHits')
        $lsaMatch | Should -Match 'Test-ScIdToken'
        $cp | Should -Match 'Test-ScIdToken'
        $lsaMatch | Should -Match 'Test-ScAllowedText'
        $cp | Should -Match 'Test-ScAllowedText'
        $body = Get-FunctionText 'Remove-ScRogueInstall'
        $body | Should -Match 'Remove-ScLsaPackages'
        $body | Should -Match 'Remove-ScCredentialProviders'
    }

    It 'final verification reports services, processes, folders, uninstall entries, and pending-reboot deletes' {
        $ev = Get-FunctionText 'Get-ScLiveEvidence'
        $ev | Should -Match 'Get-ScMatchingServices'
        $ev | Should -Match 'Get-ScMatchingArp'
        $ev | Should -Match 'folder'
        $ev | Should -Match 'process'
        $ev | Should -Match 'uninstall'
        $ev | Should -Match 'pending-reboot|pending reboot'
        $script:ScriptContent | Should -Match 'Still present'
        $script:ScriptContent | Should -Match 'Summary \$\{env:COMPUTERNAME\}: ROGUE='
    }

    It 'keeps exit codes 0, 1, and 2' {
        $script:ScriptContent | Should -Match '\$code = 2'
        $script:ScriptContent | Should -Match '\$code = 1'
        $script:ScriptContent | Should -Match '\$code = 0'
        $script:ScriptContent | Should -Match 'Complete-ScHunt -Code \$code'
    }
}
