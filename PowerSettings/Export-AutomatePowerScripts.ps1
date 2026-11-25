#Requires -Version 5.1
<#
.SYNOPSIS
    Build the ConnectWise Automate XML expansion for the power scripts.

.DESCRIPTION
    Reads Disable-FastStartup.ps1 and Disable-AcSleepAndHibernate.ps1 and writes
    Automate-PowerScripts.xml. Each script is one Execute Script step
    (FunctionId 235): PowerShell Bypass, Run as Admin. A second step logs the
    captured output.

    FunctionId 235 parameters, from the Automate script function list:
      Param1 3 = PowerShell Bypass
      Param2   = script text
      Param4 1 = Run as Admin
      Param5   = variable that receives the output
    Action 2 is the Then section. Those numbers are the Control Center step,
    not guesses.

.PARAMETER OutFile
    Destination. Default is Automate-PowerScripts.xml beside this script.
#>
[CmdletBinding()]
param(
    [string]$OutFile
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$FolderId = '880000'
$FolderGuid = '6f2c8a14-1d47-4b8e-9c03-5a7e2b91d6c0'

function ConvertTo-AutomateXmlText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [System.Security.SecurityElement]::Escape($Text)
}

function ConvertTo-GzipBase64 {
    param([Parameter(Mandatory)][string]$Text)
    $payload = [Text.Encoding]::UTF8.GetBytes($Text)
    $memory = New-Object System.IO.MemoryStream
    $gzip = New-Object System.IO.Compression.GzipStream(
        $memory, [System.IO.Compression.CompressionMode]::Compress)
    $gzip.Write($payload, 0, $payload.Length)
    $gzip.Dispose()
    [Convert]::ToBase64String($memory.ToArray())
}

function New-AutomateStepXml {
    param(
        [Parameter(Mandatory)][int]$FunctionId,
        [string]$Param1 = '',
        [string]$Param2 = '',
        [string]$Param3 = '',
        [string]$Param4 = '',
        [string]$Param5 = '',
        [Parameter(Mandatory)][int]$Sort
    )
    $fields = [ordered]@{
        Action      = '2'
        FunctionId  = [string]$FunctionId
        Param1      = $Param1
        Param2      = $Param2
        Param3      = $Param3
        Param4      = $Param4
        Param5      = $Param5
        Sort        = [string]$Sort
        Continue    = '1'
        OsLimit     = '0'
        Indentation = '0'
    }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('  <ScriptSteps>')
    foreach ($name in $fields.Keys) {
        $escaped = ConvertTo-AutomateXmlText $fields[$name]
        $lines.Add(('    <{0}>{1}</{0}>' -f $name, $escaped))
    }
    $lines.Add('  </ScriptSteps>')
    return ($lines -join "`r`n")
}

function New-AutomateScriptData {
    param([Parameter(Mandatory)][string[]]$Steps)
    $body = @('<ScriptData>') + $Steps + @('</ScriptData>', '')
    return ($body -join "`r`n")
}

function New-AutomatePackedScript {
    param(
        [Parameter(Mandatory)][string]$ScriptId,
        [Parameter(Mandatory)][string]$ScriptName,
        [Parameter(Mandatory)][string]$ScriptNotes,
        [Parameter(Mandatory)][string]$ScriptGuid,
        [Parameter(Mandatory)][string]$ScriptBody
    )
    $execute = New-AutomateStepXml -FunctionId 235 -Param1 '3' -Param2 $ScriptBody `
        -Param4 '1' -Param5 'powerresult' -Sort 0
    $log = New-AutomateStepXml -FunctionId 29 -Param1 '@powerresult@' -Sort 1
    $scriptData = ConvertTo-GzipBase64 (New-AutomateScriptData -Steps @($execute, $log))
    $licenseData = ConvertTo-GzipBase64 ("<LicenseData>`r`n</LicenseData>`r`n")
    @"
	<PackedScript>
		<NewDataSet>
			<Table>
				<ScriptId>$ScriptId</ScriptId>
				<FolderId>$FolderId</FolderId>
				<ScriptName>$(ConvertTo-AutomateXmlText $ScriptName)</ScriptName>
				<ScriptNotes>$(ConvertTo-AutomateXmlText $ScriptNotes)</ScriptNotes>
				<Permission>0</Permission>
				<EditPermission>0</EditPermission>
				<ComputerScript>1</ComputerScript>
				<LocationScript>0</LocationScript>
				<MaintenanceScript>0</MaintenanceScript>
				<FunctionScript>0</FunctionScript>
				<LicenseData>$licenseData</LicenseData>
				<ScriptData>$scriptData</ScriptData>
				<ScriptVersion>1</ScriptVersion>
				<ScriptGuid>$ScriptGuid</ScriptGuid>
				<ScriptFlags>0</ScriptFlags>
				<Parameters></Parameters>
			</Table>
		</NewDataSet>
		<ScriptFolder>
			<NewDataSet>
				<Table>
					<FolderID>$FolderId</FolderID>
					<ParentID>0</ParentID>
					<Name>Power</Name>
					<GUID>$FolderGuid</GUID>
				</Table>
			</NewDataSet>
		</ScriptFolder>
	</PackedScript>
"@
}

function New-AutomatePowerExpansion {
    param([Parameter(Mandatory)][string]$Root)

    $fastPath = Join-Path $Root 'Disable-FastStartup.ps1'
    $idlePath = Join-Path $Root 'Disable-AcSleepAndHibernate.ps1'
    $fast = [IO.File]::ReadAllText($fastPath)
    $idle = [IO.File]::ReadAllText($idlePath)

    $fastScript = New-AutomatePackedScript -ScriptId '880001' `
        -ScriptName 'Turn Fast Startup off' `
        -ScriptGuid '3e91b7c4-8a26-4d55-b1f0-7c4a9e2d18b6' `
        -ScriptNotes 'Sets HiberbootEnabled to 0. Does not turn hibernate off and does not remove the hibernation file. Takes effect on the next shutdown. A domain policy can turn Fast Startup back on.' `
        -ScriptBody $fast
    $idleScript = New-AutomatePackedScript -ScriptId '880002' `
        -ScriptName 'No sleep or hibernate while plugged in' `
        -ScriptGuid '9a4d2e71-5c38-4f16-8b90-1d6e3a7c5f24' `
        -ScriptNotes 'Active plan only. Sets plugged-in sleep and hibernate idle to Never. Battery, display timeout, lid, and power buttons stay as they are. Does not turn hibernate off. A domain power policy can put the timeouts back.' `
        -ScriptBody $idle

    @"
<?xml version="1.0" encoding="utf-8"?>
<LabTech_Expansion
	Version="100.332"
	Name="LabTech Script Expansion"
	Type="PackedScript">
$fastScript
$idleScript
</LabTech_Expansion>
"@
}

if ($MyInvocation.InvocationName -ne '.') {
    $root = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($OutFile)) {
        $OutFile = Join-Path $root 'Automate-PowerScripts.xml'
    }
    $xml = New-AutomatePowerExpansion -Root $root
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [IO.File]::WriteAllText($OutFile, $xml, $utf8)
    Write-Output $OutFile
}
