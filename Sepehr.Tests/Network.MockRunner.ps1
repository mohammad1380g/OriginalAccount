param([string]$ProductionScript,[string]$Fixture,[string]$Mode,[string]$PlanPath)
$ErrorActionPreference='Stop'
$global:fixturePath=$Fixture
$global:mock=Get-Content -LiteralPath $Fixture -Raw | ConvertFrom-Json
$env:ProgramData=$global:mock.ProgramData
function Write-Mock { $global:mock | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $global:fixturePath -Encoding UTF8 }
function Set-Acl {param($LiteralPath,$AclObject) $global:mock.Calls+='Set-Private-ACL';Write-Mock}
function Get-ItemProperty {param($LiteralPath) [pscustomobject]@{PortNumber=3389}}
function Get-Service {param($Name) [pscustomobject]@{Status='Running'}}
function Get-NetTCPConnection {param($State,$LocalPort,$ErrorAction) foreach($ip in $global:mock.Peers){[pscustomobject]@{RemoteAddress=$ip}}}
function Get-NetIPConfiguration { [pscustomobject]@{InterfaceAlias='Ethernet';InterfaceIndex=7;IPv4DefaultGateway='192.0.2.254'} }
function Get-NetFirewallProfile {param($PolicyStore) $global:mock.Profiles}
function Set-NetFirewallProfile {
 param([Alias('Profile')]$Name,$DefaultOutboundAction,$Enabled,$PolicyStore)
 foreach($p in $global:mock.Profiles){if($p.Name -in $Name){$p.DefaultOutboundAction=[string]$DefaultOutboundAction;$p.Enabled=[string]$Enabled}}
 $global:mock.Calls+= 'Set-Profile';Write-Mock
}
function Get-NetFirewallRule {
 param($Name,$Group,$PolicyStore,$Direction,$Enabled,$Action,$ErrorAction)
 $global:mock.Rules | Where-Object {
  (-not $Name -or $_.Name -like $Name) -and (-not $Group -or $_.Group -eq $Group) -and (-not $Direction -or $_.Direction -eq $Direction) -and
  (-not $Enabled -or $_.Enabled -eq $Enabled) -and (-not $Action -or $_.Action -eq $Action) -and
  ($PolicyStore -ne 'PersistentStore' -or $_.PolicyStoreSourceType -eq 'Local')
 }
}
function New-NetFirewallRule {
 param($Name,$DisplayName,$Group,$Direction,$Action,$Enabled,$Profile,$PolicyStore,$RemoteAddress,$LocalAddress,$Protocol,$LocalPort,$RemotePort,$Program,$Service,$InterfaceAlias,$IcmpType)
 foreach($scope in @($RemoteAddress)+@($LocalAddress)) {
  if(-not $scope){continue};$ip=$null
  if([ipaddress]::TryParse(($scope -split '/')[0],[ref]$ip) -and $ip.AddressFamily -eq 'InterNetworkV6' -and ($ip.Equals([ipaddress]::IPv6Any) -or [ipaddress]::IsLoopback($ip) -or $ip.IsIPv6Multicast)) {
   throw 'An unspecified, multicast, broadcast, or loopback IPv6 address was specified.'
  }
 }
 if($global:mock.PSObject.Properties.Name -contains 'FailRulePattern' -and $Name -like $global:mock.FailRulePattern){throw 'Injected Windows rule creation failure'}
 $r=[pscustomobject]@{Name=$Name;Group=$Group;Direction=$Direction;Action=$Action;Enabled=[string]$Enabled;PolicyStoreSourceType='Local';RemoteAddress=$RemoteAddress;LocalAddress=$LocalAddress;Protocol=$Protocol;LocalPort=$LocalPort;RemotePort=$RemotePort;Program=$Program;Service=$Service;InterfaceAlias=$InterfaceAlias;IcmpType=$IcmpType}
 $global:mock.Rules+= $r;$global:mock.Calls+= 'Add-'+$Name;Write-Mock;$r
}
function Disable-NetFirewallRule {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process {foreach($r in $global:mock.Rules){if($r.Name -eq $InputObject.Name){$r.Enabled='False'}};$global:mock.Calls+='Disable-'+$InputObject.Name;Write-Mock}
}
function Enable-NetFirewallRule {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process {foreach($r in $global:mock.Rules){if($r.Name -eq $InputObject.Name){$r.Enabled='True'}};$global:mock.Calls+='Enable-'+$InputObject.Name;Write-Mock}
}
function Remove-NetFirewallRule {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process {$global:mock.Rules=@($global:mock.Rules|Where-Object Name -ne $InputObject.Name);$global:mock.Calls+='Remove-'+$InputObject.Name;Write-Mock}
}
function Get-NetRoute {param($DestinationPrefix,$InterfaceIndex,$PolicyStore,$ErrorAction)
 $global:mock.Routes | Where-Object { $_.DestinationPrefix -eq $DestinationPrefix -and (-not $InterfaceIndex -or $_.InterfaceIndex -eq $InterfaceIndex) }
}
function Find-NetRoute {param($RemoteIPAddress) [pscustomobject]@{DestinationPrefix='0.0.0.0/0';InterfaceIndex=7;InterfaceAlias='Ethernet';NextHop='192.0.2.254'}}
function New-NetRoute {
 param($DestinationPrefix,$InterfaceIndex,$NextHop,$RouteMetric,$PolicyStore)
 $r=[pscustomobject]@{DestinationPrefix=$DestinationPrefix;InterfaceIndex=$InterfaceIndex;NextHop=$NextHop}
 $global:mock.Routes+=$r;$global:mock.Calls+='Add-Route';Write-Mock;$r
}
function Remove-NetRoute {
 param([Parameter(ValueFromPipeline=$true)]$InputObject,$Confirm)
 process {$global:mock.Routes=@($global:mock.Routes|Where-Object { $_.DestinationPrefix -ne $InputObject.DestinationPrefix -or $_.InterfaceIndex -ne $InputObject.InterfaceIndex -or $_.NextHop -ne $InputObject.NextHop });Write-Mock}
}
function Get-NetAdapter {param($Name,$ErrorAction) [pscustomobject]@{Name='SepehrTun'}}
# Only in the isolated mock runner: bypass the privilege gate because every network mutation is mocked.
$code=Get-Content -LiteralPath $ProductionScript -Raw
$code=$code.Replace("if(-not "+'$admin'+"){throw 'Administrator privileges are required.'}","")
& ([scriptblock]::Create($code)) -Mode $Mode -PlanPath $PlanPath
