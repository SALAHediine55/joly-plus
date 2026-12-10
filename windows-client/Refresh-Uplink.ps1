param([Parameter(Mandatory=$true)][string]$ServerIP)
$ErrorActionPreference = "Stop"
$statePath = Join-Path $env:ProgramData "JOLYPLUS\route-state.json"
if (-not (Test-Path $statePath)) { throw "JOLY route state not found." }
$state = Get-Content $statePath -Raw | ConvertFrom-Json
$adapter = Get-NetAdapter -Name "JOLY-Orange-UDP" -ErrorAction Stop
$existing = Get-NetRoute -DestinationPrefix "$ServerIP/32" -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceIndex -eq [int]$state.UplinkIndex }
if (-not $existing) {
    New-NetRoute -DestinationPrefix "$ServerIP/32" -InterfaceIndex ([int]$state.UplinkIndex) -NextHop $state.Gateway -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
}
