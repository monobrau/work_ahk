#Requires -Version 5.1
<#
.SYNOPSIS
    Set plugged-in sleep and hibernate idle to Never.

.DESCRIPTION
    On the active power plan only, sets standby-timeout-ac and
    hibernate-timeout-ac to 0. Battery, display timeout, lid, and power
    buttons are not read and not changed. Does not disable hibernate support
    and does not remove the hibernation file.

    A setting that is not in the plan is reported and left alone.
    A domain power policy can put the timeouts back.

    Same change as ScToolLauncher, Power, No sleep or hibernate while plugged in.
    ConnectWise Automate runs this file from Automate-PowerScripts.xml.

.PARAMETER CheckOnly
    Report the active plan. Do not change it.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$Pairs = @(
    @{ Change = 'standby-timeout-ac'; Query = 'STANDBYIDLE'; Label = 'Sleep' },
    @{ Change = 'hibernate-timeout-ac'; Query = 'HIBERNATEIDLE'; Label = 'Hibernate' }
)

function Write-AcIdleState {
    $scheme = (powercfg /getactivescheme) -join ' '
    Write-Output $scheme
    foreach ($pair in $Pairs) {
        $raw = powercfg /q SCHEME_CURRENT SUB_SLEEP $pair.Query 2>&1 | Out-String
        $match = [regex]::Match($raw, 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)')
        if (-not $match.Success) {
            Write-Output ('{0} on AC: not in this plan' -f $pair.Label)
            continue
        }
        $minutes = [Convert]::ToInt32($match.Groups[1].Value, 16)
        if ($minutes -eq 0) {
            Write-Output ('{0} on AC: Never' -f $pair.Label)
        }
        else {
            Write-Output ('{0} on AC: {1} min' -f $pair.Label, $minutes)
            $script:StillTimed = $true
        }
    }
}

$script:StillTimed = $false

if (-not $CheckOnly) {
    foreach ($pair in $Pairs) {
        $err = powercfg /change $pair.Change 0 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            Write-Output ('{0} on AC was not changed: {1}' -f $pair.Label, $err.Trim())
        }
    }
}

Write-AcIdleState

if ($CheckOnly) {
    Write-Output 'No changes. Battery, display, lid, and power buttons were not read for a change.'
    exit 0
}

Write-Output 'Battery, display, lid, and power buttons were left alone.'
Write-Output 'A domain power policy can put the timeouts back.'
if ($script:StillTimed) { exit 1 }
exit 0
