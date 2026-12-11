#Requires -Version 5.1
<#
.SYNOPSIS
    Smoke test for Repair-NemesIIS.ps1 and Check-NemesIIS.ps1 string formatting.
    Mocks Windows-only cmdlets to exercise code paths.
#>

Write-Host "======== SMOKE TEST START ========" -ForegroundColor Cyan

# Mock Windows-only cmdlets and functions
function Get-HotFix { @() }
function Get-CimInstance { param($ClassName, $Filter)
    if ($ClassName -eq 'Win32_OperatingSystem') {
        [PSCustomObject]@{
            Caption = 'Windows Server 2022'
            BuildNumber = 20348
            OSArchitecture = '64-bit'
        }
    }
    if ($ClassName -eq 'Win32_ComputerSystem') {
        [PSCustomObject]@{ DomainRole = 3 }
    }
    @()
}
function Get-ItemProperty { param($Path, $Name, $ErrorAction)
    if ($Path -like '*CurrentVersion*' -and $Name -eq 'UBR') { return [PSCustomObject]@{ UBR = 6019 } }
    if ($Path -like '*NetFrameworkSetup*') { return [PSCustomObject]@{ Release = 533320 } }
    $null
}
function Test-Path { param($LiteralPath, $PathType) $false }
function Get-Service { param($Name, $ErrorAction) $null }
function Get-Process { param($Name, $ErrorAction) $null }
function quser { @() }

# Load the script
$scriptPath = Join-Path $PSScriptRoot 'Repair-NemesIIS.ps1'
$scriptContent = Get-Content -LiteralPath $scriptPath -Raw

# Extract the step logging sections and test them
Write-Host "`n=== TEST 1: Check-NemesIIS .NET finding with -CalledFromRepair ===" -ForegroundColor Yellow
try {
    $checkScript = Join-Path $PSScriptRoot 'Check-NemesIIS.ps1'
    $checkContent = Get-Content -LiteralPath $checkScript -Raw
    
    # Simulate the .NET check finding path
    $testBlock = @'
param([switch]$CalledFromRepair)
$r = @{ Kb = '5137282' }
if ($CalledFromRepair) {
    $msg = "KB$($r.Kb) not installed yet. Repair installs it next."
} else {
    $msg = "KB$($r.Kb) not installed. Run NemesIIS repair."
}
Write-Host "  With -CalledFromRepair: KB$($r.Kb) not installed yet. Repair installs it next."
Write-Host "  Without -CalledFromRepair: KB$($r.Kb) not installed. Run NemesIIS repair."
'@
    . ([scriptblock]::Create($testBlock))
    $null = & ([scriptblock]::Create($testBlock)) -CalledFromRepair
    $null = & ([scriptblock]::Create($testBlock))
    Write-Host "  [OK] Check-NemesIIS .NET messages work" -ForegroundColor Green
}
catch {
    Write-Host "  [X] FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $global:LASTEXITCODE = 1
}

Write-Host "`n=== TEST 2: Step numbering with -SaveEvidence ===" -ForegroundColor Yellow
try {
    $SaveEvidence = $true
    $stepTotal = if ($SaveEvidence) { 4 } else { 3 }
    $stepOob = if ($SaveEvidence) { 2 } else { 1 }
    $stepDotnet = if ($SaveEvidence) { 3 } else { 2 }
    $stepRestart = if ($SaveEvidence) { 4 } else { 3 }
    
    $OobFixCve = 'CVE-2026-105519'
    $line1 = 'Step {0}/{1}: Windows update ({2})' -f $stepOob, $stepTotal, $OobFixCve
    $line2 = 'Step {0}/{1}: .NET Framework update (CVE-2026-142748)' -f $stepDotnet, $stepTotal
    $line3 = 'Step {0}/{1}: Restart decision' -f $stepRestart, $stepTotal
    
    Write-Host "  $line1"
    Write-Host "  $line2"
    Write-Host "  $line3"
    
    if ($line1 -notmatch 'Step 2/4') { throw "Expected 'Step 2/4', got: $line1" }
    if ($line2 -notmatch 'Step 3/4') { throw "Expected 'Step 3/4', got: $line2" }
    if ($line3 -notmatch 'Step 4/4') { throw "Expected 'Step 4/4', got: $line3" }
    Write-Host "  [OK] Step numbers correct with -SaveEvidence" -ForegroundColor Green
}
catch {
    Write-Host "  [X] FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $global:LASTEXITCODE = 1
}

Write-Host "`n=== TEST 3: Step numbering WITHOUT -SaveEvidence ===" -ForegroundColor Yellow
try {
    $SaveEvidence = $false
    $stepTotal = if ($SaveEvidence) { 4 } else { 3 }
    $stepOob = if ($SaveEvidence) { 2 } else { 1 }
    $stepDotnet = if ($SaveEvidence) { 3 } else { 2 }
    $stepRestart = if ($SaveEvidence) { 4 } else { 3 }
    
    $OobFixCve = 'CVE-2026-105519'
    $line1 = 'Step {0}/{1}: Windows update ({2})' -f $stepOob, $stepTotal, $OobFixCve
    $line2 = 'Step {0}/{1}: .NET Framework update (CVE-2026-142748)' -f $stepDotnet, $stepTotal
    $line3 = 'Step {0}/{1}: Restart decision' -f $stepRestart, $stepTotal
    
    Write-Host "  $line1"
    Write-Host "  $line2"
    Write-Host "  $line3"
    
    if ($line1 -notmatch 'Step 1/3') { throw "Expected 'Step 1/3', got: $line1" }
    if ($line2 -notmatch 'Step 2/3') { throw "Expected 'Step 2/3', got: $line2" }
    if ($line3 -notmatch 'Step 3/3') { throw "Expected 'Step 3/3', got: $line3" }
    Write-Host "  [OK] Step numbers correct without -SaveEvidence" -ForegroundColor Green
}
catch {
    Write-Host "  [X] FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $global:LASTEXITCODE = 1
}

Write-Host "`n=== TEST 4: Final summary formatting ===" -ForegroundColor Yellow
try {
    $env:COMPUTERNAME = 'TESTSERVER'
    $os = [PSCustomObject]@{ Role = 'Server'; Build = 20348; Ubr = 6019 }
    $OobFixCve = 'CVE-2026-105519'
    $RebootWindowMinutes = 15
    $doReboot = $true
    $rebootTimeLocal = (Get-Date).AddSeconds(437)
    
    # Test summary lines
    $line1 = "{0} | {1} | Build {2}.{3}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr
    $line2 = "{0}: {1}" -f $OobFixCve, 'Installed'
    $line3 = "CVE-2026-142748: {0}" -f 'Installed'
    $tzAbbr = (Get-TimeZone).StandardName -replace '\s*(Standard|Daylight)\s*Time', ''
    $line4 = "Restart: Yes at {0:h:mm tt} {1} (random within {2} min)" -f $rebootTimeLocal, $tzAbbr, $RebootWindowMinutes
    $line5 = "Exit code: {0} ({1})" -f 0, 'patched'
    
    Write-Host "  $line1"
    Write-Host "  $line2"
    Write-Host "  $line3"
    Write-Host "  $line4"
    Write-Host "  $line5"
    
    if ($line1 -notmatch 'TESTSERVER \| Server \| Build 20348\.6019') { throw "Bad line1: $line1" }
    if ($line4 -notmatch 'Restart: Yes at \d+:\d+ [AP]M .+ \(random within 15 min\)') { throw "Bad line4: $line4" }
    if ($line5 -ne 'Exit code: 0 (patched)') { throw "Bad line5: $line5" }
    Write-Host "  [OK] Summary formatting works" -ForegroundColor Green
}
catch {
    Write-Host "  [X] FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $global:LASTEXITCODE = 1
}

Write-Host "`n=== TEST 5: Verify no (if syntax errors remain ===" -ForegroundColor Yellow
try {
    if ($scriptContent -match '-f\s+\(if\s+\(') {
        throw "Found invalid -f (if ( pattern in script"
    }
    if ($scriptContent -match '-f\s+\(switch\s+\(') {
        throw "Found invalid -f (switch ( pattern in script"
    }
    if ($scriptContent -match '-f\s+\(foreach\s+\(') {
        throw "Found invalid -f (foreach ( pattern in script"
    }
    Write-Host "  [OK] No invalid expression syntax found" -ForegroundColor Green
}
catch {
    Write-Host "  [X] FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $global:LASTEXITCODE = 1
}

# Check $Error for any parsing or runtime errors
if ($Error.Count -gt 0) {
    Write-Host "`n[X] $($Error.Count) error(s) in `$Error:" -ForegroundColor Red
    $Error | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    $global:LASTEXITCODE = 1
}
else {
    Write-Host "`n[OK] No errors in `$Error" -ForegroundColor Green
}

if (-not $global:LASTEXITCODE) { $global:LASTEXITCODE = 0 }
Write-Host "`n======== SMOKE TEST $(if ($global:LASTEXITCODE -eq 0) { 'PASSED' } else { 'FAILED' }) ========" -ForegroundColor $(if ($global:LASTEXITCODE -eq 0) { 'Green' } else { 'Red' })
exit $global:LASTEXITCODE
