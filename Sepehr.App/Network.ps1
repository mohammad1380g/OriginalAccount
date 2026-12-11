param(
    [Parameter(Mandatory=$true)][ValidateSet('Inspect','Arm','TunReady','Verify','Restore','LanAdd','LanRemove')][string]$Mode,
    [string]$PlanPath
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$root=Join-Path $env:ProgramData 'SepehrConnect'
$statePath=Join-Path $root 'network-state.json'
$group='SepehrConnect'
function Save-State($state) {
    $state | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath ($statePath+'.tmp') -Encoding UTF8
    Move-Item -LiteralPath ($statePath+'.tmp') -Destination $statePath -Force
}
function Get-Peers($extra) {
    $port=[int](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
    $peers=@(Get-NetTCPConnection -State Established -LocalPort $port -ErrorAction SilentlyContinue | ForEach-Object RemoteAddress)
    foreach($ip in @($extra)) { if($ip) { $peers+=([ipaddress]$ip).ToString() } }
    [pscustomobject]@{Port=$port;Peers=@($peers | Where-Object { $_ -and $_ -notin @('127.0.0.1','::1','0.0.0.0','::') } | Sort-Object -Unique)}
}
function New-Allow($name,$direction,$params) {
    try {New-NetFirewallRule -Name $name -DisplayName $name -Group $group -Direction $direction -Action Allow -Enabled True -Profile Any -PolicyStore PersistentStore @params | Out-Null}
    catch {throw "Firewall rule '$name' could not be created: $($_.Exception.Message)"}
}
if($Mode -eq 'Inspect') {
    $rdp=Get-Peers @()
    [pscustomobject]@{
        RdpPort=$rdp.Port; Peers=$rdp.Peers
        Locked=(Test-Path -LiteralPath $statePath)
        Interfaces=@(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object InterfaceAlias,InterfaceIndex)
        Firewall=@(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled,DefaultOutboundAction)
    } | ConvertTo-Json -Depth 6
    exit 0
}
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $admin){throw 'Administrator privileges are required.'}
if($Mode -eq 'Restore') {
    if(-not(Test-Path -LiteralPath $statePath)) {
        Get-NetFirewallRule -Name 'Sepehr-LAN-*' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Write-Output '{"Restored":true,"Changed":false}'; exit 0
    }
    $state=Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    # Restore the baseline before removing management exceptions. Do not reset unrelated firewall state.
    foreach($p in $state.Profiles) {
        Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction $p.DefaultOutboundAction -Enabled $p.Enabled -PolicyStore PersistentStore
    }
    foreach($name in $state.DisabledAllows) {
        $rule=Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue
        if($rule){$rule | Enable-NetFirewallRule}
    }
    Get-NetFirewallRule -Group $group -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach($r in $state.AddedRoutes) {
        Get-NetRoute -DestinationPrefix $r.Prefix -InterfaceIndex $r.InterfaceIndex -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Where-Object NextHop -eq $r.NextHop | Remove-NetRoute -Confirm:$false
    }
    # Deletion is restricted to this app's exact state file.
    Remove-Item -LiteralPath $statePath
    Write-Output '{"Restored":true,"Changed":true}'
    exit 0
}
if($Mode -eq 'LanRemove') {
    Get-NetFirewallRule -Name 'Sepehr-LAN-*' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Output '{"Removed":true}'; exit 0
}
if($Mode -eq 'Verify') {
    if(-not(Test-Path -LiteralPath $statePath)){throw 'Protection snapshot is missing.'}
    $bad=@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultOutboundAction -ne 'Block' })
    $extra=@(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Enabled True -Action Allow | Where-Object Group -ne $group)
    if($bad.Count -gt 0 -or $extra.Count -gt 0){throw 'Firewall policy changed: an external outbound allow rule or disabled profile was detected. Protection cannot be verified.'}
    Write-Output '{"Verified":true}'; exit 0
}
if($Mode -eq 'TunReady') {
    if(-not(Test-Path -LiteralPath $statePath)){throw 'Protection is not armed.'}
    $adapter=Get-NetAdapter -Name 'SepehrTun' -ErrorAction Stop
    Get-NetFirewallRule -Name 'Sepehr-Tun-Out' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-Allow 'Sepehr-Tun-Out' Outbound @{InterfaceAlias=$adapter.Name}
    Write-Output '{"TunReady":true}'; exit 0
}
if(-not $PlanPath -or -not(Test-Path -LiteralPath $PlanPath)){throw 'Plan file is missing.'}
$plan=Get-Content -LiteralPath $PlanPath -Raw | ConvertFrom-Json
if(-not(Test-Path -LiteralPath $plan.CorePath) -or -not(Test-Path -LiteralPath $plan.AppPath)){throw 'Application files are missing.'}
if($Mode -eq 'LanAdd') {
    if($plan.ListenAddress -eq '127.0.0.1'){Write-Output '{"Changed":false}';exit 0}
    if(@($plan.LanClients).Count -eq 0){throw 'LAN client allowlist is required.'}
    foreach($ip in $plan.LanClients){[void][ipaddress]$ip}
    New-Allow ('Sepehr-LAN-'+[guid]::NewGuid().ToString('N')) Inbound @{Program=$plan.CorePath;Protocol='TCP';LocalPort=[int]$plan.ListenPort;LocalAddress=$plan.ListenAddress;RemoteAddress=@($plan.LanClients)}
    Write-Output '{"Changed":true}';exit 0
}
# Arm. Refuse Group Policy allowances instead of claiming a lock that does not apply.
$foreign=@(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Enabled True -Action Allow | Where-Object Group -ne $group)
foreach($rule in $foreign) {
    if($rule.PolicyStoreSourceType -ne 'Local' -or -not(Get-NetFirewallRule -Name $rule.Name -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) {
        throw 'An outbound allow rule is managed outside the local persistent store. This server needs an administrator-reviewed policy.'
    }
}
if((Get-Service BFE).Status -ne 'Running' -or (Get-Service MpsSvc).Status -ne 'Running'){throw 'Windows Firewall services must be running.'}
if(-not(Test-Path -LiteralPath $root)){New-Item -ItemType Directory -Path $root | Out-Null}
$acl=New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
foreach($sid in @('S-1-5-18','S-1-5-32-544')) {
    $identity=New-Object System.Security.Principal.SecurityIdentifier($sid)
    $access=New-Object System.Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($access)
}
Set-Acl -LiteralPath $root -AclObject $acl
$rdp=Get-Peers $plan.ExtraPeers
if(Test-Path -LiteralPath $statePath) {
    $state=Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    if($foreign.Count -gt 0){throw 'New outbound allow rules were added while protection was active. Restore the original policy and review these rules first.'}
} else {
    $state=[pscustomobject]@{
        Version=1; CreatedUtc=[DateTime]::UtcNow.ToString('o')
        Profiles=@(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;Enabled=[string]$_.Enabled;DefaultOutboundAction=[string]$_.DefaultOutboundAction}})
        DisabledAllows=@($foreign | ForEach-Object Name)
        AddedRoutes=@()
        Peers=@()
        RdpPort=$rdp.Port
    }
    Save-State $state
}
# Keep both current and previously recorded management peers during a reconnect.
$allPeers=@(@($rdp.Peers)+@($state.Peers) | Sort-Object -Unique)
$state.Peers=$allPeers
$state.RdpPort=$rdp.Port
Save-State $state
foreach($ip in @(@($allPeers)+@($plan.LanClients) | Sort-Object -Unique)) {
    $parsed=[ipaddress]$ip
    $prefix=$ip+$(if($parsed.AddressFamily -eq 'InterNetwork'){'/32'}else{'/128'})
    if(-not(Get-NetRoute -DestinationPrefix $prefix -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) {
        $route=Find-NetRoute -RemoteIPAddress $ip | Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' } | Select-Object -First 1
        if(-not $route -or $route.InterfaceAlias -eq 'SepehrTun'){throw 'The original management route could not be determined.'}
        New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $route.InterfaceIndex -NextHop $route.NextHop -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
        $state.AddedRoutes+= [pscustomobject]@{Prefix=$prefix;InterfaceIndex=$route.InterfaceIndex;NextHop=$route.NextHop}
        Save-State $state
    }
}
$id=[guid]::NewGuid().ToString('N')
$newPrefix='Sepehr-'+$id+'-'
# Windows Firewall rejects an explicit IPv6 loopback address in a rule scope.
# All local listeners used by this application bind to IPv4 loopback.
New-Allow ($newPrefix+'Loopback') Outbound @{RemoteAddress='127.0.0.0/8'}
New-Allow ($newPrefix+'Bootstrap') Outbound @{Program=$plan.AppPath;Protocol='TCP';RemoteAddress='1.1.1.1';RemotePort=443}
if($plan.AllowCoreDirect -eq $true) {
    # Explicit split-routing opt-in. Only the verified core can send direct IPv4;
    # application traffic still enters TUN and follows the ordered core rules.
    foreach($transport in @('TCP','UDP')) {
        New-Allow ($newPrefix+'Explicit-Direct-'+$transport) Outbound @{Program=$plan.CorePath;Protocol=$transport;RemoteAddress='0.0.0.0/0'}
    }
}
foreach($remote in $plan.Remotes) {
    [void][ipaddress]$remote.Address
    if($remote.Network -notin @('TCP','UDP') -or $remote.Port -lt 1 -or $remote.Port -gt 65535){throw 'Invalid remote transport.'}
    New-Allow ($newPrefix+'Endpoint-'+[guid]::NewGuid().ToString('N')) Outbound @{Program=$plan.CorePath;Protocol=$remote.Network;RemoteAddress=$remote.Address;RemotePort=[int]$remote.Port}
}
if($allPeers.Count -gt 0) {
    foreach($proto in @('TCP','UDP')) {
        New-Allow ($newPrefix+'RDP-Out-'+$proto) Outbound @{Protocol=$proto;LocalPort=$rdp.Port;RemoteAddress=$allPeers}
        New-Allow ($newPrefix+'RDP-In-'+$proto) Inbound @{Protocol=$proto;LocalPort=$rdp.Port;RemoteAddress=$allPeers}
    }
}
# DHCP is restricted to the Windows DHCP service and link bootstrap ports.
New-Allow ($newPrefix+'DHCP') Outbound @{Program=(Join-Path $env:SystemRoot 'System32\svchost.exe');Service='Dhcp';Protocol='UDP';LocalPort=68;RemotePort=67}
# Explicit IPv6 multicast scopes are rejected too. Limit this exception to
# kernel-generated neighbour/router discovery (type and code), never TCP/UDP.
New-Allow ($newPrefix+'IPv6-NDP') Outbound @{Program='System';Protocol='ICMPv6';IcmpType=@('133:0','134:0','135:0','136:0')}
if($plan.ListenAddress -ne '127.0.0.1') {
    if(@($plan.LanClients).Count -eq 0){throw 'LAN allowlist is missing.'}
    New-Allow ($newPrefix+'LAN-In') Inbound @{Program=$plan.CorePath;Protocol='TCP';LocalAddress=$plan.ListenAddress;LocalPort=[int]$plan.ListenPort;RemoteAddress=@($plan.LanClients)}
    New-Allow ($newPrefix+'LAN-Out') Outbound @{Program=$plan.CorePath;Protocol='TCP';LocalAddress=$plan.ListenAddress;LocalPort=[int]$plan.ListenPort;RemoteAddress=@($plan.LanClients)}
}
# Management allowances are present before existing outbound allowances are disabled.
foreach($name in $state.DisabledAllows) {
    Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Disable-NetFirewallRule
}
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultOutboundAction Block -PolicyStore PersistentStore
Get-NetFirewallRule -Group $group -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notlike ($newPrefix+'*') } | Remove-NetFirewallRule
$bad=@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object {$_.Enabled -ne 'True' -or $_.DefaultOutboundAction -ne 'Block'})
$extras=@(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Enabled True -Action Allow | Where-Object Group -ne $group)
if($bad.Count -gt 0 -or $extras.Count -gt 0){throw 'The effective firewall policy could not be locked. Protection remains armed; use Restore to recover.'}
[pscustomobject]@{Armed=$true;Peers=$allPeers;RdpPort=$rdp.Port} | ConvertTo-Json -Depth 4
