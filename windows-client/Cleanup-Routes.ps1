param([Parameter(Mandatory=$true)][string]$ServerIP)
$ErrorActionPreference = "SilentlyContinue"
$statePath = Join-Path $env:ProgramData "JOLYPLUS\route-state.json"
$state = $null
if (Test-Path $statePath) { $state = Get-Content $statePath -Raw | ConvertFrom-Json }
$adapter = Get-NetAdapter -Name "JOLY-Orange-UDP" -ErrorAction SilentlyContinue
if ($adapter) {
    foreach ($prefix in @("0.0.0.0/1","128.0.0.0/1")) {
        Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceIndex -eq $adapter.ifIndex } |
            Remove-NetRoute -Confirm:$false
    }
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
    if ($state -and $state.ClientIP) {
        Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -eq $state.ClientIP } |
            Remove-NetIPAddress -Confirm:$false
    }
}
if ($state -and $state.UplinkIndex) {
    Get-NetRoute -DestinationPrefix "$($state.ServerIP)/32" -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceIndex -eq [int]$state.UplinkIndex } |
        Remove-NetRoute -Confirm:$false
}
if (Test-Path $statePath) { Remove-Item $statePath -Force }
