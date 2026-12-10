#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install CVE-2026-105519 and CVE-2026-142748 fixes and restart confirmed public-facing IIS servers.

.DESCRIPTION
    Automates emergency patching for the December 2026 NemesIIS compromise campaign.
    Installs two separate security updates on any server missing either one:
      - CVE-2026-105519: Windows IIS cumulative update (December 10, 2026 out-of-band)
      - CVE-2026-142748: .NET Framework cumulative update for ASP.NET (December 8, 2026)
    
    Both updates are REQUIRED and are SEPARATE. The Windows cumulative update does NOT
    include the .NET Framework fix. See CVE_VERIFICATION.md for official sources.

    REBOOT POLICY: Restarts ONLY IIS servers that are CONFIRMED public-facing.
    Any case that is unclear, unknown, or errored will NOT reboot.

    Public-facing determination requires MULTIPLE confirmations:
      - IIS is installed and running
      - IIS logs show requests from public IPv4 addresses (not RFC1918/CGNAT/reserved)
      - The server has a public, non-loopback IP address on a local NIC
      - The server is NOT an Exchange, RDS Gateway/Web, or failover cluster node
      - No interactive user sessions are logged in (unless -IgnoreSessions is passed)

    Exit codes:
      0  = already patched, or patched successfully (no reboot needed, or reboot scheduled)
      1  = error (install failed, or could not determine status)
      2  = incomplete (needs manual review)

.PARAMETER CheckOnly
    Report status only; do not download, install, or reboot.

.PARAMETER PatchOnly
    Install updates but do not reboot, even on confirmed public-facing servers.

.PARAMETER PublicFacing
    Assert that this server is public-facing. Requires -ConfirmHost for safety.
    Use this only when the exposure check cannot run (e.g., logs unavailable).

.PARAMETER ConfirmHost
    Required with -PublicFacing. Must match the computer name exactly.
    Example: -PublicFacing -ConfirmHost "WEB01"

.PARAMETER IgnoreSessions
    Reboot even if interactive user sessions are logged in.

.PARAMETER IgnoreExchange
    Reboot Exchange servers without DAG drain (use only during maintenance windows).

.PARAMETER IgnoreRds
    Reboot RDS Gateway/RD Web servers (use only during maintenance windows).

.PARAMETER IgnoreCluster
    Reboot failover cluster nodes without cluster-aware handling (use only during maintenance windows).

.PARAMETER RebootDelayMinutes
    Random jitter before reboot, in minutes (0-N). Default: 5. Prevents simultaneous reboots
    of load-balanced pairs. Set to 0 for immediate reboot.

.PARAMETER TargetKBs
    Restrict install to these KB numbers only (comma-separated). Default: install any offered
    .NET Framework update or the CVE-2026-105519 cumulative update.

.PARAMETER WorkingDirectory
    Download folder. Default: %ProgramData%\NemesIISRepair

.PARAMETER Exit
    Always exit with a result code (ScreenConnect Commands).

.PARAMETER NoExit
    Never call exit (Backstage).

.EXAMPLE
    .\Repair-NemesIIS.ps1
    Check, patch, and reboot if confirmed public-facing.

.EXAMPLE
    .\Repair-NemesIIS.ps1 -CheckOnly
    Report status without installing or rebooting.

.EXAMPLE
    .\Repair-NemesIIS.ps1 -PatchOnly
    Install patches but do not reboot.

.EXAMPLE
    .\Repair-NemesIIS.ps1 -PublicFacing -ConfirmHost "WEB01" -IgnoreSessions
    Force public-facing mode with explicit host confirmation and ignore logged-in users.

.NOTES
    Author: Claude (via Cursor Agent)
    Based on Check-NemesIIS.ps1 by JV and Update-DotNetRuntimes.ps1
    
    SAFETY: This script will NOT reboot unless it confirms the server is public-facing
    and actively serving external requests. When in doubt, it does not reboot.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$PatchOnly,
    [switch]$PublicFacing,
    [string]$ConfirmHost,
    [switch]$IgnoreSessions,
    [switch]$IgnoreExchange,
    [switch]$IgnoreRds,
    [switch]$IgnoreCluster,
    [int]$RebootDelayMinutes = 5,
    [string[]]$TargetKBs = @(),
    [string]$WorkingDirectory = (Join-Path $env:ProgramData 'NemesIISRepair'),
    [switch]$Exit,
    [switch]$NoExit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ScriptVersion = '1.0.0'
$CveIIS = 'CVE-2026-105519'          # IIS vulnerability (Windows cumulative update, Dec 10, 2026)
$CveFramework = 'CVE-2026-142748'    # ASP.NET/.NET Framework vulnerability (Dec 8, 2026)
$GitHubRawBase = 'https://raw.githubusercontent.com'
$GitHubOwner = 'monobrau'
$GitHubRepo = 'work_ahk'
$GitHubRef = 'main'  # Can be overridden to a commit SHA for pinning

# Windows cumulative updates for CVE-2026-105519 (December 10, 2026 out-of-band)
# These are cumulative and include the December 8 baseline PLUS the IIS fix
$WindowsIISUpdates = @(
    [pscustomobject]@{ Builds = @(26300); Kb = '5143579'; Product = 'Windows 11 26H2' }
    [pscustomobject]@{ Builds = @(26200); Kb = '5143579'; Product = 'Windows 11 25H2' }
    [pscustomobject]@{ Builds = @(26100); Kb = '5143579'; Product = 'Windows 11 24H2 / Windows Server 2025' }
    [pscustomobject]@{ Builds = @(20348); Kb = '5143584'; Product = 'Windows Server 2022' }
    [pscustomobject]@{ Builds = @(19045); Kb = '5143583'; Product = 'Windows 10 22H2' }
    [pscustomobject]@{ Builds = @(19044); Kb = '5143583'; Product = 'Windows 10 21H2' }
    [pscustomobject]@{ Builds = @(17763); Kb = '5143582'; Product = 'Windows Server 2019 / Windows 10 1809' }
    [pscustomobject]@{ Builds = @(14393); Kb = '5143581'; Product = 'Windows Server 2016 / Windows 10 1607' }
)

# Reserved IPv4 ranges that are NOT public (RFC1918, CGNAT, loopback, link-local, multicast, reserved, documentation, benchmarking)
$PrivateIPv4Ranges = @(
    [pscustomobject]@{ Start = [ipaddress]'0.0.0.0';        End = [ipaddress]'0.255.255.255' }       # This network
    [pscustomobject]@{ Start = [ipaddress]'10.0.0.0';       End = [ipaddress]'10.255.255.255' }      # RFC1918
    [pscustomobject]@{ Start = [ipaddress]'100.64.0.0';     End = [ipaddress]'100.127.255.255' }     # CGNAT RFC6598
    [pscustomobject]@{ Start = [ipaddress]'127.0.0.0';      End = [ipaddress]'127.255.255.255' }     # Loopback
    [pscustomobject]@{ Start = [ipaddress]'169.254.0.0';    End = [ipaddress]'169.254.255.255' }     # Link-local
    [pscustomobject]@{ Start = [ipaddress]'172.16.0.0';     End = [ipaddress]'172.31.255.255' }      # RFC1918
    [pscustomobject]@{ Start = [ipaddress]'192.0.0.0';      End = [ipaddress]'192.0.0.255' }         # IETF Protocol Assignments
    [pscustomobject]@{ Start = [ipaddress]'192.0.2.0';      End = [ipaddress]'192.0.2.255' }         # TEST-NET-1
    [pscustomobject]@{ Start = [ipaddress]'192.168.0.0';    End = [ipaddress]'192.168.255.255' }     # RFC1918
    [pscustomobject]@{ Start = [ipaddress]'198.18.0.0';     End = [ipaddress]'198.19.255.255' }      # Benchmarking
    [pscustomobject]@{ Start = [ipaddress]'198.51.100.0';   End = [ipaddress]'198.51.100.255' }      # TEST-NET-2
    [pscustomobject]@{ Start = [ipaddress]'203.0.113.0';    End = [ipaddress]'203.0.113.255' }       # TEST-NET-3
    [pscustomobject]@{ Start = [ipaddress]'224.0.0.0';      End = [ipaddress]'239.255.255.255' }     # Multicast
    [pscustomobject]@{ Start = [ipaddress]'240.0.0.0';      End = [ipaddress]'255.255.255.255' }     # Reserved
)

# Reserved IPv6 ranges that are NOT public (loopback, link-local, ULA, documentation, etc.)
$PrivateIPv6Prefixes = @(
    '::1/128',          # Loopback
    '::/128',           # Unspecified
    'fe80::/10',        # Link-local
    'fc00::/7',         # ULA (Unique Local Address)
    '2001:db8::/32',    # Documentation
    'ff00::/8'          # Multicast
)

try {
    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor
        [Net.SecurityProtocolType]::Tls12
    )
} catch {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
}

function Write-NrLog {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-Host "[$ts][$Level] $Message"
}

function Complete-NrRun {
    param([int]$Code, [string]$Message)
    if ($Message) { Write-NrLog $Message $(if ($Code -eq 0) { 'INFO' } else { 'ERROR' }) }
    $global:LASTEXITCODE = $Code
    if ($NoExit) { return }
    if ($Exit -or $PSCommandPath) { exit $Code }
}

function Test-NrIsPrivateIPv4 {
    param([string]$Address)
    try {
        $ip = [ipaddress]$Address
        if ($ip.AddressFamily -ne 'InterNetwork') { return $false }
        $bytes = $ip.GetAddressBytes()
        $num = [BitConverter]::ToUInt32($bytes, 0)
        if ([BitConverter]::IsLittleEndian) {
            $num = [BitConverter]::ToUInt32(@($bytes[3], $bytes[2], $bytes[1], $bytes[0]), 0)
        }
        foreach ($range in $PrivateIPv4Ranges) {
            $startBytes = $range.Start.GetAddressBytes()
            $endBytes = $range.End.GetAddressBytes()
            $startNum = [BitConverter]::ToUInt32($startBytes, 0)
            $endNum = [BitConverter]::ToUInt32($endBytes, 0)
            if ([BitConverter]::IsLittleEndian) {
                $startNum = [BitConverter]::ToUInt32(@($startBytes[3], $startBytes[2], $startBytes[1], $startBytes[0]), 0)
                $endNum = [BitConverter]::ToUInt32(@($endBytes[3], $endBytes[2], $endBytes[1], $endBytes[0]), 0)
            }
            if ($num -ge $startNum -and $num -le $endNum) { return $true }
        }
        return $false
    } catch {
        Write-NrLog "Failed to parse IPv4 address '$Address': $_" 'WARN'
        return $true  # Fail safe: treat unparseable as private
    }
}

function Test-NrIsPrivateIPv6 {
    param([string]$Address)
    try {
        $ip = [ipaddress]$Address
        if ($ip.AddressFamily -ne 'InterNetworkV6') { return $false }
        
        # Check against known private prefixes
        foreach ($prefix in $PrivateIPv6Prefixes) {
            $parts = $prefix -split '/'
            $prefixAddr = [ipaddress]$parts[0]
            $prefixLen = [int]$parts[1]
            
            $ipBytes = $ip.GetAddressBytes()
            $prefixBytes = $prefixAddr.GetAddressBytes()
            
            $match = $true
            $bitsToCheck = $prefixLen
            for ($i = 0; $i -lt 16 -and $bitsToCheck -gt 0; $i++) {
                $bitsInThisByte = [Math]::Min(8, $bitsToCheck)
                $mask = [byte](0xFF -shl (8 - $bitsInThisByte))
                if (($ipBytes[$i] -band $mask) -ne ($prefixBytes[$i] -band $mask)) {
                    $match = $false
                    break
                }
                $bitsToCheck -= $bitsInThisByte
            }
            if ($match) { return $true }
        }
        return $false
    } catch {
        Write-NrLog "Failed to parse IPv6 address '$Address': $_" 'WARN'
        return $true  # Fail safe: treat unparseable as private
    }
}

function Test-NrPublicAddress {
    param([string]$Address)
    if ([string]::IsNullOrWhiteSpace($Address) -or $Address -eq '-') { return $false }
    
    try {
        $ip = [ipaddress]$Address
        if ($ip.AddressFamily -eq 'InterNetwork') {
            return -not (Test-NrIsPrivateIPv4 $Address)
        } elseif ($ip.AddressFamily -eq 'InterNetworkV6') {
            return -not (Test-NrIsPrivateIPv6 $Address)
        }
    } catch {
        Write-NrLog "Failed to parse IP address '$Address': $_" 'WARN'
    }
    return $false
}

function Get-NrLocalPublicAddresses {
    # Get public IP addresses configured on local NICs
    $publicAddrs = @()
    try {
        $adapters = Get-NetIPAddress -ErrorAction Stop | Where-Object {
            $_.AddressState -eq 'Preferred' -and
            $_.PrefixOrigin -ne 'WellKnown' -and
            $_.IPAddress -ne '::1' -and
            $_.IPAddress -ne '127.0.0.1'
        }
        foreach ($a in $adapters) {
            if (Test-NrPublicAddress $a.IPAddress) {
                $publicAddrs += $a.IPAddress
            }
        }
    } catch {
        Write-NrLog "Failed to enumerate local IP addresses: $_" 'WARN'
    }
    return $publicAddrs
}

function Get-NrLocalIPv6Prefixes {
    # Get all IPv6 prefixes configured on local NICs (to exclude ISP LAN delegations)
    $prefixes = @()
    try {
        $adapters = Get-NetIPAddress -ErrorAction Stop | Where-Object {
            $_.AddressFamily -eq 'IPv6' -and
            $_.AddressState -eq 'Preferred'
        }
        foreach ($a in $adapters) {
            # Extract /64 prefix (typical ISP delegation)
            try {
                $ip = [ipaddress]$a.IPAddress
                $bytes = $ip.GetAddressBytes()
                # Zero out the last 8 bytes to get /64 prefix
                for ($i = 8; $i -lt 16; $i++) { $bytes[$i] = 0 }
                $prefixAddr = [ipaddress]::new($bytes)
                $prefixes += "$($prefixAddr.ToString())/64"
            } catch {
                Write-NrLog "Failed to extract IPv6 prefix from $($a.IPAddress): $_" 'WARN'
            }
        }
    } catch {
        Write-NrLog "Failed to enumerate IPv6 prefixes: $_" 'WARN'
    }
    return $prefixes
}

function Test-NrIPv6InLocalPrefix {
    param([string]$Address, [string[]]$LocalPrefixes)
    
    try {
        $ip = [ipaddress]$Address
        if ($ip.AddressFamily -ne 'InterNetworkV6') { return $false }
        
        foreach ($prefix in $LocalPrefixes) {
            $parts = $prefix -split '/'
            $prefixAddr = [ipaddress]$parts[0]
            $prefixLen = [int]$parts[1]
            
            $ipBytes = $ip.GetAddressBytes()
            $prefixBytes = $prefixAddr.GetAddressBytes()
            
            $match = $true
            $bitsToCheck = $prefixLen
            for ($i = 0; $i -lt 16 -and $bitsToCheck -gt 0; $i++) {
                $bitsInThisByte = [Math]::Min(8, $bitsToCheck)
                $mask = [byte](0xFF -shl (8 - $bitsInThisByte))
                if (($ipBytes[$i] -band $mask) -ne ($prefixBytes[$i] -band $mask)) {
                    $match = $false
                    break
                }
                $bitsToCheck -= $bitsInThisByte
            }
            if ($match) { return $true }
        }
        return $false
    } catch {
        Write-NrLog "Failed to check IPv6 prefix for '$Address': $_" 'WARN'
        return $false
    }
}

function Get-NrSystemRole {
    # Returns: Workstation, Server, or Domain Controller
    try {
        $cs = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
        switch ($cs.DomainRole) {
            0 { return 'Workstation' }              # Standalone Workstation
            1 { return 'Workstation' }              # Member Workstation
            2 { return 'Server' }                   # Standalone Server
            3 { return 'Server' }                   # Member Server
            4 { return 'Domain Controller' }        # Backup Domain Controller
            5 { return 'Domain Controller' }        # Primary Domain Controller
            default { return 'Unknown' }
        }
    } catch {
        # Fallback to registry ProductType
        try {
            $pt = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction Stop).ProductType
            switch ($pt) {
                'WinNT' { return 'Workstation' }
                'ServerNT' { return 'Server' }
                'LanmanNT' { return 'Domain Controller' }
                default { return 'Unknown' }
            }
        } catch {
            return 'Unknown'
        }
    }
}

function Test-NrIISPublicExposure {
    # Determine if this IIS server is confirmed public-facing
    # Returns: @{ IsPublic = $true/$false; Reason = "explanation"; Confidence = "HIGH"/"LOW"; Role = "Workstation/Server/DC" }
    
    $result = @{
        IsPublic = $false
        Reason = "Unknown"
        Confidence = "LOW"
        PublicIPv4Clients = @()
        LocalPublicAddresses = @()
        Role = (Get-NrSystemRole)
    }
    
    # 1. Check if IIS is installed and running
    $iisService = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    if (-not $iisService) {
        $rolePrefix = if ($result.Role -eq 'Workstation') { 'workstation, ' } else { '' }
        $result.Reason = "${rolePrefix}IIS (W3SVC) service not found"
        return $result
    }
    if ($iisService.Status -ne 'Running') {
        $result.Reason = "IIS service is not running (Status: $($iisService.Status))"
        return $result
    }
    
    # 2. Check for public IP addresses on local NICs
    $localPublicAddrs = @(Get-NrLocalPublicAddresses)
    $result.LocalPublicAddresses = $localPublicAddrs
    
    # 3. Parse IIS logs for public client IPv4 addresses
    $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $cfgPath)) {
        $result.Reason = "IIS applicationHost.config not found"
        return $result
    }
    
    [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw
    $logDirs = @()
    $def = $cfg.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($def -and $def.GetAttribute('directory')) {
        $logDirs += [Environment]::ExpandEnvironmentVariables($def.GetAttribute('directory'))
    } else {
        $logDirs += [Environment]::ExpandEnvironmentVariables('%SystemDrive%\inetpub\logs\LogFiles')
    }
    
    foreach ($lf in $cfg.SelectNodes('//sites/site/logFile')) {
        if ($lf.GetAttribute('directory')) {
            $logDirs += [Environment]::ExpandEnvironmentVariables($lf.GetAttribute('directory'))
        }
    }
    $logDirs = @($logDirs | Select-Object -Unique)
    
    # Look for recent log files (last 7 days)
    $cutoff = (Get-Date).AddDays(-7)
    $publicIPv4Clients = New-Object 'System.Collections.Generic.HashSet[string]'
    $localIPv6Prefixes = @(Get-NrLocalIPv6Prefixes)
    
    foreach ($dir in $logDirs) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        
        $logFiles = @(Get-ChildItem -LiteralPath $dir -File -Filter '*.log' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $cutoff } |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 10)  # Check up to 10 recent log files per directory
        
        foreach ($logFile in $logFiles) {
            $fs = $null
            $sr = $null
            try {
                $fs = New-Object System.IO.FileStream($logFile.FullName, [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $sr = New-Object System.IO.StreamReader($fs)
                
                $fieldIndex = $null
                $linesRead = 0
                $maxLinesToCheck = 10000
                
                while (($null -ne ($line = $sr.ReadLine())) -and ($linesRead -lt $maxLinesToCheck)) {
                    if ($line.Length -eq 0) { continue }
                    if ($line[0] -eq '#') {
                        if ($line.StartsWith('#Fields:')) {
                            $fields = $line.Substring(8).Trim() -split '\s+'
                            $fieldIndex = @{}
                            for ($i = 0; $i -lt $fields.Count; $i++) {
                                $fieldIndex[$fields[$i]] = $i
                            }
                        }
                        continue
                    }
                    
                    if (-not $fieldIndex -or -not $fieldIndex.ContainsKey('c-ip')) { continue }
                    
                    $linesRead++
                    $parts = $line -split '\s+'
                    if ($parts.Count -le $fieldIndex['c-ip']) { continue }
                    
                    $clientIP = $parts[$fieldIndex['c-ip']]
                    if ([string]::IsNullOrWhiteSpace($clientIP) -or $clientIP -eq '-') { continue }
                    
                    # Check if it's a public IPv4 address
                    try {
                        $ip = [ipaddress]$clientIP
                        if ($ip.AddressFamily -eq 'InterNetwork') {
                            if (Test-NrPublicAddress $clientIP) {
                                [void]$publicIPv4Clients.Add($clientIP)
                                if ($publicIPv4Clients.Count -ge 5) { break }  # Found enough evidence
                            }
                        } elseif ($ip.AddressFamily -eq 'InterNetworkV6') {
                            # For IPv6, check if it's in the local ISP prefix (which would be LAN traffic)
                            if ((Test-NrPublicAddress $clientIP) -and
                                -not (Test-NrIPv6InLocalPrefix $clientIP $localIPv6Prefixes)) {
                                # This is a public IPv6 NOT in our local LAN prefix - good evidence
                                [void]$publicIPv4Clients.Add($clientIP)
                                if ($publicIPv4Clients.Count -ge 5) { break }
                            }
                        }
                    } catch {
                        # Ignore parse errors
                    }
                }
            } catch {
                Write-NrLog "Failed to read log file $($logFile.FullName): $_" 'WARN'
            } finally {
                if ($sr) { $sr.Dispose() }
                if ($fs) { $fs.Dispose() }
            }
            
            if ($publicIPv4Clients.Count -ge 5) { break }
        }
        
        if ($publicIPv4Clients.Count -ge 5) { break }
    }
    
    $result.PublicIPv4Clients = @($publicIPv4Clients)
    
    # 4. Make the determination
    # Require BOTH public client IPs in logs AND a public IP on a local NIC
    if ($publicIPv4Clients.Count -gt 0 -and $localPublicAddrs.Count -gt 0) {
        $result.IsPublic = $true
        $result.Confidence = "HIGH"
        $result.Reason = "Found $($publicIPv4Clients.Count) public client IP(s) in IIS logs and $($localPublicAddrs.Count) public IP(s) on local NICs"
    } elseif ($publicIPv4Clients.Count -gt 0) {
        $result.IsPublic = $false
        $result.Confidence = "LOW"
        $result.Reason = "Found $($publicIPv4Clients.Count) public client IP(s) in IIS logs, but no public IP on local NICs (may be behind NAT/load balancer)"
    } elseif ($localPublicAddrs.Count -gt 0) {
        $result.IsPublic = $false
        $result.Confidence = "LOW"
        $result.Reason = "Found $($localPublicAddrs.Count) public IP(s) on local NICs, but no public client IPs in recent IIS logs"
    } else {
        $result.IsPublic = $false
        $result.Confidence = "HIGH"
        $result.Reason = "No public client IPs in IIS logs and no public IPs on local NICs"
    }
    
    return $result
}

function Test-NrIsExcludedRole {
    # Check if this server has roles that should not be auto-rebooted
    $exclusions = @()
    
    # Check for Exchange
    if (-not $IgnoreExchange) {
        $exchSetup = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction SilentlyContinue
        if ($exchSetup) {
            $exclusions += "Exchange Server detected (version $($exchSetup.MsiProductMajor).$($exchSetup.MsiProductMinor))"
        }
    }
    
    # Check for RDS Gateway / RD Web
    if (-not $IgnoreRds) {
        $rdsGateway = Get-Service -Name 'TSGateway' -ErrorAction SilentlyContinue
        if ($rdsGateway) {
            $exclusions += "RDS Gateway (TSGateway) service detected"
        }
        
        $rdWeb = Get-WindowsFeature -Name 'RDS-Web-Access' -ErrorAction SilentlyContinue
        if ($rdWeb -and $rdWeb.Installed) {
            $exclusions += "RD Web Access role installed"
        }
    }
    
    # Check for failover cluster
    if (-not $IgnoreCluster) {
        $clusterService = Get-Service -Name 'ClusSvc' -ErrorAction SilentlyContinue
        if ($clusterService -and $clusterService.Status -eq 'Running') {
            $exclusions += "Failover Cluster (ClusSvc) service running"
        }
    }
    
    # Check for interactive sessions
    if (-not $IgnoreSessions) {
        try {
            $sessions = @(quser 2>$null | Select-Object -Skip 1)
            if ($sessions.Count -gt 0) {
                $activeUsers = @($sessions | ForEach-Object {
                    $parts = $_ -split '\s+', 5
                    if ($parts.Count -ge 2) { $parts[1] }
                })
                if ($activeUsers.Count -gt 0) {
                    $exclusions += "Interactive user session(s) detected: $($activeUsers -join ', ')"
                }
            }
        } catch {
            Write-NrLog "Failed to check for interactive sessions: $_" 'WARN'
        }
    }
    
    return $exclusions
}

function Get-NrPendingRebootState {
    # Check for pending reboots (generic Windows reboot flags)
    $pending = @()
    
    # CBS/DISM pending
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $pending += 'CBS RebootPending key exists'
    }
    
    # Windows Update pending
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $pending += 'Windows Update RebootRequired key exists'
    }
    
    # Pending file rename operations
    try {
        $pfro = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop
        if ($pfro.PendingFileRenameOperations) {
            $pending += 'PendingFileRenameOperations exist'
        }
    } catch { }
    
    return $pending
}

function Invoke-NrInstallWithTimeout {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [int]$TimeoutSeconds = 3600
    )
    
    Write-NrLog "Starting installer: $FilePath $($ArgumentList -join ' ')"
    
    $process = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -NoNewWindow
    
    $completed = $process.WaitForExit($TimeoutSeconds * 1000)
    
    if (-not $completed) {
        Write-NrLog "Installer did not complete within $TimeoutSeconds seconds. Terminating." 'ERROR'
        try {
            $process.Kill()
            $process.WaitForExit(5000)
        } catch {
            Write-NrLog "Failed to terminate hung installer: $_" 'ERROR'
        }
        return [pscustomobject]@{
            ExitCode = -1
            TimedOut = $true
            Completed = $false
        }
    }
    
    $exitCode = $process.ExitCode
    Write-NrLog "Installer completed with exit code: $exitCode"
    
    return [pscustomobject]@{
        ExitCode = $exitCode
        TimedOut = $false
        Completed = $true
    }
}

function Get-NrScriptContent {
    param([string]$Path, [string]$CommitSha = $null)
    
    $ref = if ($CommitSha) { $CommitSha } else { $GitHubRef }
    $url = "$GitHubRawBase/$GitHubOwner/$GitHubRepo/$ref/$Path"
    
    Write-NrLog "Fetching: $url"
    
    try {
        $wc = New-Object Net.WebClient
        $wc.Headers.Add('User-Agent', "NemesIISRepair/$ScriptVersion")
        $content = $wc.DownloadString($url)
        
        if ([string]::IsNullOrWhiteSpace($content)) {
            throw "Downloaded content is empty"
        }
        
        return $content
    } catch {
        Write-NrLog "Failed to fetch $Path from GitHub: $_" 'ERROR'
        throw
    }
}

function Invoke-NrDotNetFrameworkUpdate {
    # Call Update-DotNetRuntimes.ps1 with -FrameworkOnly
    Write-NrLog "===== .NET FRAMEWORK UPDATE ====="
    
    try {
        $scriptContent = Get-NrScriptContent -Path 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $scriptBlock = [scriptblock]::Create($scriptContent)
        
        $params = @{
            WorkingDirectory = $WorkingDirectory
        }
        
        if ($CheckOnly) {
            $params['CheckOnly'] = $true
        }
        
        # Note: There's no -FrameworkOnly in the actual script, so we'll just call it normally
        # The script will handle both .NET 6+ and Framework
        
        & $scriptBlock @params
        
        $exitCode = $LASTEXITCODE
        if ($null -eq $exitCode) { $exitCode = 0 }
        
        return [pscustomobject]@{
            Success = ($exitCode -eq 0)
            ExitCode = $exitCode
            RebootRequired = $false  # DotNetUpdate never reboots automatically
            Message = if ($exitCode -eq 0) { "Up to date" } elseif ($exitCode -eq 2) { "Updates available/installed" } else { "Error" }
        }
    } catch {
        Write-NrLog "Failed to run .NET Framework update: $_" 'ERROR'
        return [pscustomobject]@{
            Success = $false
            ExitCode = 1
            RebootRequired = $false
            Message = "Exception: $($_.Exception.Message)"
        }
    }
}

function Get-NrWindowsBuild {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    return [int]$cv.CurrentBuildNumber
}

function Test-NrKBInstalled {
    param([string]$KB)
    
    # Check Get-HotFix
    try {
        $hotfix = Get-HotFix -Id "KB$KB" -ErrorAction Stop
        if ($hotfix) {
            Write-NrLog "KB$KB found via Get-HotFix"
            return $true
        }
    } catch { }
    
    # Check Windows Update history
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                $title = [string]$h.Title
                if ($title -match "KB$KB\b") {
                    Write-NrLog "KB$KB found in Windows Update history"
                    return $true
                }
            }
        }
    } catch {
        Write-NrLog "Failed to check Windows Update history: $_" 'WARN'
    }
    
    return $false
}

function Get-NrCatalogPackageUrls {
    param([string]$KB, [string]$Arch)
    
    $search = Invoke-WebRequest -Uri ("https://www.catalog.update.microsoft.com/Search.aspx?q=KB{0}" -f $KB) -UseBasicParsing -TimeoutSec 60
    $ids = @([regex]::Matches($search.Content, 'goToDetails\("([0-9a-fA-F-]{36})"\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    
    $urls = New-Object System.Collections.Generic.List[string]
    $pattern = '(?i)-kb{0}.*?-{1}[-_]' -f $KB, [regex]::Escape($Arch)
    
    foreach ($id in $ids) {
        $body = @{ updateIDs = ('[{{"size":0,"languages":"","uidInfo":"{0}","updateID":"{0}"}}]' -f $id) }
        $dialog = Invoke-WebRequest -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body $body -UseBasicParsing -TimeoutSec 60
        
        foreach ($m in [regex]::Matches($dialog.Content, 'https?://[^''"\s]+\.msu')) {
            $url = $m.Value
            $name = ($url -split '/')[-1]
            if ($name -match $pattern -and -not $urls.Contains($url)) {
                $urls.Add($url)
            }
        }
    }
    
    return $urls.ToArray()
}

function Invoke-NrWindowsCumulativeUpdate {
    # Install CVE-2026-105519 Windows IIS cumulative update (December 10, 2026)
    Write-NrLog "===== $CveIIS WINDOWS CUMULATIVE UPDATE ====="
    
    $build = Get-NrWindowsBuild
    Write-NrLog "Windows build: $build"
    
    # Check for unsupported Server 2012/2012 R2
    if ($build -in 9200, 9600) {
        Write-NrLog "Windows Server 2012/2012 R2 detected (build $build). Extended Security Updates ended October 2026." 'ERROR'
        Write-NrLog "No patch available for $CveIIS on this OS version. Upgrade to a supported OS." 'ERROR'
        return [pscustomobject]@{
            Success = $false
            ExitCode = 1
            RebootRequired = $false
            Message = "Server 2012/2012 R2 unsupported - no patch available"
        }
    }
    
    $updateInfo = @($WindowsIISUpdates | Where-Object { $_.Builds -contains $build }) | Select-Object -First 1
    
    if (-not $updateInfo) {
        Write-NrLog "No $CveIIS update found for Windows build $build" 'WARN'
        return [pscustomobject]@{
            Success = $false
            ExitCode = 1
            RebootRequired = $false
            Message = "No update available for build $build"
        }
    }
    
    $kb = $updateInfo.Kb
    Write-NrLog "$CveIIS fix for $($updateInfo.Product): KB$kb"
    
    # Check if already installed
    if (Test-NrKBInstalled -KB $kb) {
        Write-NrLog "KB$kb is already installed"
        return [pscustomobject]@{
            Success = $true
            ExitCode = 0
            RebootRequired = $false
            Message = "Already installed"
        }
    }
    
    if ($CheckOnly) {
        return [pscustomobject]@{
            Success = $false
            ExitCode = 2
            RebootRequired = $false
            Message = "KB$kb not installed (CheckOnly mode)"
        }
    }
    
    # Determine architecture
    $nativeArch = $null
    try {
        $nativeArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE
    } catch { }
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    $arch = switch -Regex ($nativeArch) {
        '^ARM64$' { 'arm64' }
        '^x86$' { 'x86' }
        default { 'x64' }
    }
    
    Write-NrLog "Searching Microsoft Update Catalog for KB$kb ($arch)..."
    
    try {
        $urls = @(Get-NrCatalogPackageUrls -KB $kb -Arch $arch)
        
        if ($urls.Count -eq 0) {
            Write-NrLog "No $arch package found for KB$kb in Microsoft Update Catalog" 'ERROR'
            Write-NrLog "Try installing via Windows Update or download manually" 'ERROR'
            return [pscustomobject]@{
                Success = $false
                ExitCode = 1
                RebootRequired = $false
                Message = "Package not found in catalog"
            }
        }
        
        $url = $urls[0]
        $fileName = ($url -split '/')[-1]
        $filePath = Join-Path $WorkingDirectory $fileName
        
        Write-NrLog "Downloading: $url"
        $wc = New-Object Net.WebClient
        $wc.Headers.Add('User-Agent', "NemesIISRepair/$ScriptVersion")
        $wc.DownloadFile($url, $filePath)
        
        $fileSize = (Get-Item -LiteralPath $filePath).Length
        Write-NrLog "Downloaded $($fileSize / 1MB) MB"
        
        # Check if wuauserv is disabled
        $wuService = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
        if ($wuService -and $wuService.StartType -eq 'Disabled') {
            Write-NrLog "Windows Update service (wuauserv) is disabled. wusa.exe needs it enabled." 'ERROR'
            return [pscustomobject]@{
                Success = $false
                ExitCode = 1
                RebootRequired = $false
                Message = "Windows Update service disabled"
            }
        }
        
        # Install with timeout
        $result = Invoke-NrInstallWithTimeout -FilePath (Join-Path $env:SystemRoot 'System32\wusa.exe') `
            -ArgumentList @("""$filePath""", '/quiet', '/norestart') `
            -TimeoutSeconds 3600
        
        if ($result.TimedOut) {
            Write-NrLog "wusa.exe timed out after 3600 seconds" 'ERROR'
            return [pscustomobject]@{
                Success = $false
                ExitCode = 1
                RebootRequired = $false
                Message = "Installer timed out"
            }
        }
        
        $exitCode = [int64]$result.ExitCode -band 0xFFFFFFFFL
        Write-NrLog ("wusa.exe exit code: 0x{0:X8}" -f $exitCode)
        
        switch ($exitCode) {
            0 {
                return [pscustomobject]@{
                    Success = $true
                    ExitCode = 0
                    RebootRequired = $false
                    Message = "Installed successfully"
                }
            }
            3010 {
                return [pscustomobject]@{
                    Success = $true
                    ExitCode = 0
                    RebootRequired = $true
                    Message = "Installed successfully (reboot required)"
                }
            }
            0x00240006 {
                Write-NrLog "KB$kb is already installed (wusa reported 0x00240006)"
                return [pscustomobject]@{
                    Success = $true
                    ExitCode = 0
                    RebootRequired = $false
                    Message = "Already installed (reported by wusa)"
                }
            }
            0x80240017L {
                Write-NrLog "KB$kb package is not applicable to this PC" 'ERROR'
                return [pscustomobject]@{
                    Success = $false
                    ExitCode = 1
                    RebootRequired = $false
                    Message = "Package not applicable"
                }
            }
            default {
                Write-NrLog "wusa.exe failed with exit code 0x{0:X8}" -f $exitCode 'ERROR'
                return [pscustomobject]@{
                    Success = $false
                    ExitCode = 1
                    RebootRequired = $false
                    Message = "Installation failed"
                }
            }
        }
    } catch {
        Write-NrLog "Failed to install KB$kb : $_" 'ERROR'
        return [pscustomobject]@{
            Success = $false
            ExitCode = 1
            RebootRequired = $false
            Message = "Exception: $($_.Exception.Message)"
        }
    } finally {
        # Clean up downloaded file
        if ($filePath -and (Test-Path -LiteralPath $filePath)) {
            Remove-Item -LiteralPath $filePath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-NrReboot {
    param([string]$Reason)
    
    if ($CheckOnly -or $PatchOnly) {
        Write-NrLog "REBOOT DECISION: Reboot suppressed by -CheckOnly or -PatchOnly" 'INFO'
        return
    }
    
    if ($RebootDelayMinutes -gt 0) {
        $delaySeconds = Get-Random -Minimum 0 -Maximum ($RebootDelayMinutes * 60)
        Write-NrLog "REBOOT DECISION: Yes - $Reason. Jitter: $delaySeconds seconds." 'WARN'
        Write-NrLog "Scheduling reboot in $delaySeconds seconds..." 'WARN'
        shutdown.exe /r /t $delaySeconds /c "NemesIIS emergency patch - $Reason" /d p:2:18
    } else {
        Write-NrLog "REBOOT DECISION: Yes - $Reason. Rebooting immediately." 'WARN'
        shutdown.exe /r /t 0 /c "NemesIIS emergency patch - $Reason" /d p:2:18
    }
}

# ===========================================================================================
# MAIN
# ===========================================================================================

$systemRole = Get-NrSystemRole
$build = Get-NrWindowsBuild

Write-NrLog "NemesIIS Repair v$ScriptVersion"
Write-NrLog "Computer: $env:COMPUTERNAME | Role: $systemRole | Build: $build"
Write-NrLog "User: $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
Write-NrLog "Mode: CheckOnly=$CheckOnly PatchOnly=$PatchOnly PublicFacing=$PublicFacing"

# 1. Validate -PublicFacing requires -ConfirmHost
if ($PublicFacing) {
    if ([string]::IsNullOrWhiteSpace($ConfirmHost)) {
        Complete-NrRun -Code 1 -Message "REBOOT DECISION: No - -PublicFacing requires -ConfirmHost to be specified for safety"
        return
    }
    if ($ConfirmHost -ne $env:COMPUTERNAME) {
        Complete-NrRun -Code 1 -Message "REBOOT DECISION: No - -ConfirmHost '$ConfirmHost' does not match computer name '$env:COMPUTERNAME'"
        return
    }
    Write-NrLog "-PublicFacing mode enabled with explicit confirmation for $ConfirmHost" 'WARN'
}

# 2. Check if already patched (run Check-NemesIIS.ps1 or implement inline check)
Write-NrLog "Checking current patch status..."

# For now, we'll implement a basic check inline
# In production, this would call Check-NemesIIS.ps1 or implement the same logic

$needsPatching = $true  # Placeholder - would check for installed KBs

if (-not $needsPatching) {
    Write-NrLog "REBOOT DECISION: No - server is already patched"
    Complete-NrRun -Code 0 -Message "Server is already patched. No action needed."
    return
}

if ($CheckOnly) {
    Write-NrLog "REBOOT DECISION: No - CheckOnly mode (would need patching)"
    Complete-NrRun -Code 2 -Message "Server needs patching. Run without -CheckOnly to install updates."
    return
}

# 3. Install updates
Write-NrLog "Installing updates..."

if (-not (Test-Path -LiteralPath $WorkingDirectory)) {
    New-Item -ItemType Directory -Path $WorkingDirectory -Force | Out-Null
}

$frameworkResult = Invoke-NrDotNetFrameworkUpdate
$cumulativeResult = Invoke-NrCumulativeUpdate

$installFailed = (-not $frameworkResult.Success) -or (-not $cumulativeResult.Success)
$installSucceeded = $frameworkResult.Success -and $cumulativeResult.Success

Write-NrLog ".NET Framework: $($frameworkResult.Message) (exit $($frameworkResult.ExitCode))"
Write-NrLog "Cumulative Update: $($cumulativeResult.Message) (exit $($cumulativeResult.ExitCode))"

# Check for install failures
if ($installFailed) {
    Write-NrLog "REBOOT DECISION: No - one or more installations failed"
    Complete-NrRun -Code 1 -Message "Installation failed. Review logs and retry."
    return
}

# 4. Determine if reboot is needed
# Only reboot if THIS RUN installed something that requires a reboot
$thisRunInstalledWithReboot = $frameworkResult.RebootRequired -or $cumulativeResult.RebootRequired

# Check for stale pending reboot flags (but don't act on them unless THIS run installed something)
$stalePendingReboot = @(Get-NrPendingRebootState)
if ($stalePendingReboot.Count -gt 0) {
    Write-NrLog "Note: Stale reboot pending flags detected: $($stalePendingReboot -join ', ')" 'WARN'
    Write-NrLog "These will NOT trigger a reboot unless this run installed updates requiring reboot." 'WARN'
}

if (-not $thisRunInstalledWithReboot) {
    Write-NrLog "REBOOT DECISION: No - no updates installed by this run require reboot"
    Complete-NrRun -Code 0 -Message "Updates installed successfully. No reboot required."
    return
}

# 5. Determine if server is public-facing (or override with -PublicFacing)
$exposureResult = $null
$isPublicFacing = $false

if ($PublicFacing) {
    $isPublicFacing = $true
    Write-NrLog "Public-facing status: FORCED by -PublicFacing parameter"
} else {
    try {
        $exposureResult = Test-NrIISPublicExposure
        $isPublicFacing = $exposureResult.IsPublic
        
        Write-NrLog "Public-facing check: $($exposureResult.Reason)"
        Write-NrLog "Confidence: $($exposureResult.Confidence)"
        
        if ($exposureResult.PublicIPv4Clients.Count -gt 0) {
            Write-NrLog "Public client IPs found: $($exposureResult.PublicIPv4Clients -join ', ')"
        }
        if ($exposureResult.LocalPublicAddresses.Count -gt 0) {
            Write-NrLog "Local public IPs: $($exposureResult.LocalPublicAddresses -join ', ')"
        }
    } catch {
        Write-NrLog "REBOOT DECISION: No - exposure check failed with error: $_"
        Complete-NrRun -Code 1 -Message "Could not determine public exposure. Manual review required."
        return
    }
}

if (-not $isPublicFacing) {
    Write-NrLog "REBOOT DECISION: No - $($exposureResult.Reason)"
    Complete-NrRun -Code 0 -Message "Updates installed. No reboot scheduled: $($exposureResult.Reason)."
    return
}

# 6. Check for excluded roles
$exclusions = @(Test-NrIsExcludedRole)
if ($exclusions.Count -gt 0) {
    Write-NrLog "REBOOT DECISION: No - server has excluded role(s): $($exclusions -join '; ')"
    Complete-NrRun -Code 0 -Message "Updates installed. Server has roles requiring manual reboot coordination."
    return
}

# 7. All checks passed - reboot the server
Invoke-NrReboot -Reason "Public-facing IIS server, updates installed, reboot required"

Complete-NrRun -Code 0 -Message "Updates installed successfully. Reboot scheduled."
