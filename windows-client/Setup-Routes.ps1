param(
    [Parameter(Mandatory=$true)][string]$ServerIP,
    [Parameter(Mandatory=$true)][string]$ClientIP,
    [Parameter(Mandatory=$true)][int]$MTU
)
$ErrorActionPreference = "Stop"
$adapter = Get-NetAdapter -Name "JOLY-Orange-UDP" -ErrorAction Stop
$uplink = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" |
    Where-Object { $_.InterfaceIndex -ne $adapter.ifIndex -and $_.NextHop -ne "0.0.0.0" } |
    Sort-Object RouteMetric | Select-Object -First 1
if (-not $uplink) { throw "Could not find the physical internet gateway." }
$gateway = $uplink.NextHop
$dns = @(Get-DnsClientServerAddress -InterfaceIndex $uplink.InterfaceIndex -AddressFamily IPv4 |
    Select-Object -ExpandProperty ServerAddresses)
$stateDir = Join-Path $env:ProgramData "JOLYPLUS"
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$state = [ordered]@{
    ServerIP = $ServerIP
    UplinkIndex = [int]$uplink.InterfaceIndex
    Gateway = $gateway
    UplinkDNS = $dns
    TunnelIndex = [int]$adapter.ifIndex
    ClientIP = $ClientIP
}
$state | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $stateDir "route-state.json")
try {
    if (-not (Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $ClientIP })) {
        New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $ClientIP -PrefixLength 24 -AddressFamily IPv4 | Out-Null
    }
    Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 5
    & netsh.exe interface ipv4 set subinterface "$($adapter.Name)" mtu=$MTU store=active | Out-Null
    Get-NetRoute -DestinationPrefix "$ServerIP/32" -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceIndex -eq $uplink.InterfaceIndex } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    New-NetRoute -DestinationPrefix "$ServerIP/32" -InterfaceIndex $uplink.InterfaceIndex -NextHop $gateway -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
    foreach ($prefix in @("0.0.0.0/1","128.0.0.0/1")) {
        Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceIndex -eq $adapter.ifIndex } |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $adapter.ifIndex -NextHop "0.0.0.0" -RouteMetric 5 -PolicyStore ActiveStore | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses @("1.1.1.1","8.8.8.8")
    
} catch {
    $rollback = Join-Path $PSScriptRoot "Cleanup-Routes.ps1"
    if (Test-Path $rollback) { & $rollback $ServerIP }
    throw
}
