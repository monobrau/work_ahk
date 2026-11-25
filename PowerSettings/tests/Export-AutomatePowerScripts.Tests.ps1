#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'Export-AutomatePowerScripts.ps1')
    $script:ExpansionText = New-AutomatePowerExpansion -Root $root
    $script:Expansion = [xml]$script:ExpansionText

    function script:Expand-GzipBase64 {
        param([Parameter(Mandatory)][string]$Encoded)
        $bytes = [Convert]::FromBase64String($Encoded)
        $inputStream = New-Object System.IO.MemoryStream(,$bytes)
        $gzip = New-Object System.IO.Compression.GzipStream(
            $inputStream, [System.IO.Compression.CompressionMode]::Decompress)
        $output = New-Object System.IO.MemoryStream
        $gzip.CopyTo($output)
        $gzip.Dispose()
        [Text.Encoding]::UTF8.GetString($output.ToArray())
    }
}

Describe 'Automate power expansion' {
    It 'packs two computer scripts in the Power folder' {
        $packed = @($script:Expansion.LabTech_Expansion.PackedScript)
        $packed.Count | Should -Be 2
        $names = @($packed | ForEach-Object { $_.NewDataSet.Table.ScriptName })
        $names | Should -Contain 'Turn Fast Startup off'
        $names | Should -Contain 'No sleep or hibernate while plugged in'
        $packed | ForEach-Object {
            $_.NewDataSet.Table.ComputerScript | Should -Be '1'
            $_.ScriptFolder.NewDataSet.Table.Name | Should -Be 'Power'
            $_.NewDataSet.Table.FolderId | Should -Be $_.ScriptFolder.NewDataSet.Table.FolderID
        }
    }

    It 'runs each body as PowerShell Bypass under the admin credential' {
        foreach ($packed in @($script:Expansion.LabTech_Expansion.PackedScript)) {
            $inner = [xml](Expand-GzipBase64 $packed.NewDataSet.Table.ScriptData)
            $steps = @($inner.ScriptData.ScriptSteps)
            $steps.Count | Should -Be 2
            $steps[0].FunctionId | Should -Be '235'
            $steps[0].Param1 | Should -Be '3'
            $steps[0].Param4 | Should -Be '1'
            $steps[0].Param5 | Should -Be 'powerresult'
            $steps[0].Action | Should -Be '2'
            $steps[1].FunctionId | Should -Be '29'
            $steps[1].Param1 | Should -Be '@powerresult@'
        }
    }

    It 'embeds the Fast Startup script without turning hibernate off' {
        $packed = @($script:Expansion.LabTech_Expansion.PackedScript) |
            Where-Object { $_.NewDataSet.Table.ScriptName -eq 'Turn Fast Startup off' }
        $inner = [xml](Expand-GzipBase64 $packed.NewDataSet.Table.ScriptData)
        $body = [string]$inner.ScriptData.ScriptSteps[0].Param2
        $body | Should -Match 'HiberbootEnabled'
        $body | Should -Match '-Value 0'
        $body | Should -Not -Match 'powercfg'
        $body | Should -Not -Match 'hiberfil'
    }

    It 'embeds the AC idle script and leaves display and battery alone' {
        $packed = @($script:Expansion.LabTech_Expansion.PackedScript) |
            Where-Object { $_.NewDataSet.Table.ScriptName -eq 'No sleep or hibernate while plugged in' }
        $inner = [xml](Expand-GzipBase64 $packed.NewDataSet.Table.ScriptData)
        $body = [string]$inner.ScriptData.ScriptSteps[0].Param2
        $body | Should -Match 'standby-timeout-ac'
        $body | Should -Match 'hibernate-timeout-ac'
        $body | Should -Match 'STANDBYIDLE'
        $body | Should -Match 'HIBERNATEIDLE'
        $body | Should -Not -Match 'monitor-timeout'
        $body | Should -Not -Match 'standby-timeout-dc'
        $body | Should -Not -Match 'hibernate-timeout-dc'
        $body | Should -Not -Match 'HiberbootEnabled'
        $body | Should -Not -Match '/hibernate'
        $body | Should -Not -Match 'disk-timeout'
    }
}
