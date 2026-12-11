param([Parameter(Mandatory=$true)][string]$Fixture)
$ErrorActionPreference='Stop'
Import-Module NetSecurity
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $admin){throw 'Native rule validation requires an Administrator test runner.'}
$state=Get-Content -LiteralPath $Fixture -Raw | ConvertFrom-Json
$rules=@($state.Rules|Where-Object Group -eq 'SepehrConnect')
if($rules.Count -eq 0){throw 'No generated firewall rules to validate'}
$prefix='OriginalAccount-Validation-'+[guid]::NewGuid().ToString('N')+'-'
$names=@();$count=0
function Read-Profiles { Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress }
$before=Read-Profiles
try {
 foreach($rule in $rules) {
  $name=$prefix+$count;$names+=$name
  $parameters=@{Name=$name;DisplayName=$name;Group=$prefix;Direction=$rule.Direction;Action='Allow';Enabled='False';Profile='Any';PolicyStore='PersistentStore'}
  foreach($key in @('RemoteAddress','LocalAddress','Protocol','LocalPort','RemotePort','Program','Service','InterfaceAlias','IcmpType')) {
   $value=$rule.$key
   if($null -ne $value -and @($value).Count -gt 0 -and [string]$value -ne ''){$parameters[$key]=$value}
  }
  # Inactive rules exercise the real Server 2022 CIM validator without opening
  # any connection or changing defaults. Only these exact temporary names are removed.
  $created=New-NetFirewallRule @parameters
  if([string]$created.Enabled -ne 'False'){throw 'Validation rule unexpectedly enabled'}
  $count++
 }
} finally {
 foreach($name in $names){Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule}
}
if((Read-Profiles) -ne $before){throw 'Firewall profile settings changed during validation'}
Write-Output "ALL $count NATIVE WINDOWS FIREWALL RULE SHAPES ACCEPTED AS DISABLED; PROFILE SETTINGS UNCHANGED"
