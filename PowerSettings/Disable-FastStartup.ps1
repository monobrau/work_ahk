#Requires -Version 5.1
<#
.SYNOPSIS
    Turn Fast Startup off.

.DESCRIPTION
    Sets HiberbootEnabled to 0 so the next shutdown is a full shutdown.
    Does not turn hibernate off and does not remove the hibernation file.
    A domain policy can turn Fast Startup back on.

    Same change as ScToolLauncher, Power, Turn Fast Startup off.
    ConnectWise Automate runs this file from Automate-PowerScripts.xml.

.PARAMETER CheckOnly
    Report the current value. Do not write the registry.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'

function Get-FastStartupText {
    $value = (Get-ItemProperty -LiteralPath $Key -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
    if ($null -eq $value) {
        return 'HiberbootEnabled: missing (Fast Startup off)'
    }
    if ([int]$value -eq 0) {
        return 'HiberbootEnabled: 0 (Fast Startup off)'
    }
    return ('HiberbootEnabled: {0} (Fast Startup on)' -f [int]$value)
}

if ($CheckOnly) {
    Write-Output (Get-FastStartupText)
    Write-Output 'Hibernate was not turned off.'
    exit 0
}

if (-not (Test-Path -LiteralPath $Key)) {
    New-Item -Path $Key -Force | Out-Null
}
New-ItemProperty -LiteralPath $Key -Name HiberbootEnabled -PropertyType DWord -Value 0 -Force | Out-Null

$written = [int](Get-ItemProperty -LiteralPath $Key -Name HiberbootEnabled).HiberbootEnabled
$state = if ($written -eq 0) { 'off' } else { 'still on' }
Write-Output ('HiberbootEnabled: {0} (Fast Startup {1})' -f $written, $state)
Write-Output 'Takes effect on the next shutdown. Hibernate was not turned off.'
Write-Output 'A domain policy can turn Fast Startup back on.'
if ($written -ne 0) { exit 1 }
exit 0
