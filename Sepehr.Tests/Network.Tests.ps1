param([string]$WorkDirectory,[switch]$ValidateWindowsRules)
$ErrorActionPreference='Stop'
$production=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\Sepehr.App\Network.ps1'))
$runner=Join-Path $PSScriptRoot 'Network.MockRunner.ps1'
$work=[IO.Path]::GetFullPath($WorkDirectory)
New-Item -ItemType Directory -Force -Path $work | Out-Null
$fixture=Join-Path $work 'fixture.json';$plan=Join-Path $work 'plan.json'
$core=Join-Path $work 'core.txt';$app=Join-Path $work 'app.txt'
Set-Content -LiteralPath $core -Value 'test';Set-Content -LiteralPath $app -Value 'test'
$initial=[pscustomobject]@{
 ProgramData=$work;Peers=@('198.51.100.40')
 Profiles=@('Domain','Private','Public' | ForEach-Object {[pscustomobject]@{Name=$_;Enabled='True';DefaultOutboundAction='Allow'}})
 Rules=@(
  [pscustomobject]@{Name='Existing-Allow';Group='Existing';Direction='Outbound';Action='Allow';Enabled='True';PolicyStoreSourceType='Local'}
  [pscustomobject]@{Name='Existing-Disabled';Group='Existing';Direction='Outbound';Action='Allow';Enabled='False';PolicyStoreSourceType='Local'}
  [pscustomobject]@{Name='Existing-Inbound';Group='Existing';Direction='Inbound';Action='Allow';Enabled='True';PolicyStoreSourceType='Local'}
 )
 Routes=@();Calls=@()
}
$initial | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $fixture -Encoding UTF8
[pscustomobject]@{CorePath=$core;AppPath=$app;Remotes=@([pscustomobject]@{Host='proxy.example';Address='192.0.2.1';Port=10080;Network='TCP'});ExtraPeers=@();LanClients=@();ListenAddress='127.0.0.1';ListenPort=2080} |
 ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $plan -Encoding UTF8
$script:passed=0
function Assert($condition,$name){if(-not $condition){throw "FAIL: $name"};$script:passed++;Write-Output "PASS: $name"}
function Run($mode) {
 $text=& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner -ProductionScript $production -Fixture $fixture -Mode $mode -PlanPath $plan 2>&1
 if($LASTEXITCODE -ne 0){throw "Mock operation $mode failed: $text"}
 return $text
}
Run 'Arm' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
if($ValidateWindowsRules) {
 & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Firewall.Compatibility.Tests.ps1') -Fixture $fixture
 if($LASTEXITCODE -ne 0){throw 'Native Windows Firewall rule validation failed'}
}
Assert (($state.Rules|Where-Object Name -like '*Loopback').RemoteAddress -eq '127.0.0.0/8') 'Loopback rule avoids unsupported IPv6 scope'
$ndp=$state.Rules|Where-Object Name -like '*IPv6-NDP'
Assert ($ndp.Program -eq 'System' -and $ndp.Protocol -eq 'ICMPv6' -and @($ndp.IcmpType).Count -eq 4 -and @($ndp.IcmpType|Where-Object {$_ -notin @('133:0','134:0','135:0','136:0')}).Count -eq 0) 'IPv6 exception is limited to System discovery messages with code zero'
Assert (@($state.Profiles|Where-Object DefaultOutboundAction -ne 'Block').Count -eq 0) 'All firewall profiles deny outbound by default'
Assert (($state.Rules|Where-Object Name -eq 'Existing-Allow').Enabled -eq 'False') 'Preexisting broad outbound allow is disabled'
Assert (($state.Rules|Where-Object Name -eq 'Existing-Inbound').Enabled -eq 'True') 'Existing inbound policy is preserved'
Assert (@($state.Routes|Where-Object DestinationPrefix -eq '198.51.100.40/32').Count -eq 1) 'RDP host route pinned'
$rdp=$state.Rules|Where-Object Name -like '*RDP-Out-TCP'
Assert ($rdp.LocalPort -eq 3389 -and $rdp.RemoteAddress -contains '198.51.100.40') 'RDP return rule uses local service port and peer address'
$remote=$state.Rules|Where-Object Name -like '*Endpoint-*'
Assert ($remote.RemotePort -eq 10080 -and $remote.RemoteAddress -eq '192.0.2.1' -and $remote.Program -eq $core) 'Core egress restricted to provider IP port and executable'
Assert ($state.Calls.IndexOf('Set-Profile') -gt $state.Calls.IndexOf('Add-'+$rdp.Name)) 'Management permissions precede default deny'
Run 'TunReady' | Out-Null
Run 'Verify' | Out-Null
Assert $true 'Guard verifies after tunnel rule is added'
$snapshotBefore=Get-Content (Join-Path $work 'SepehrConnect\network-state.json') -Raw | ConvertFrom-Json
Run 'Arm' | Out-Null
$snapshotAfter=Get-Content (Join-Path $work 'SepehrConnect\network-state.json') -Raw | ConvertFrom-Json
Assert ($snapshotAfter.CreatedUtc -eq $snapshotBefore.CreatedUtc -and $snapshotAfter.Profiles[0].DefaultOutboundAction -eq 'Allow') 'Reconnect retains original recovery baseline'
Run 'Restore' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
Assert (@($state.Profiles|Where-Object DefaultOutboundAction -ne 'Allow').Count -eq 0) 'Restore returns original outbound defaults'
Assert (($state.Rules|Where-Object Name -eq 'Existing-Allow').Enabled -eq 'True') 'Restore re-enables exactly prior enabled allowance'
Assert (($state.Rules|Where-Object Name -eq 'Existing-Disabled').Enabled -eq 'False') 'Restore leaves originally disabled rules disabled'
Assert (@($state.Rules|Where-Object Group -eq 'SepehrConnect').Count -eq 0 -and $state.Routes.Count -eq 0) 'Restore removes only owned rules and routes'
Assert (-not(Test-Path (Join-Path $work 'SepehrConnect\network-state.json'))) 'Completed recovery clears journal'
Run 'Restore' | Out-Null
Assert $true 'Recovery is idempotent'
# Explicit direct routing adds only core-scoped IPv4 allowances and can be removed on reconnect.
$baselinePlan=Get-Content -LiteralPath $plan -Raw
$directPlan=$baselinePlan | ConvertFrom-Json
$directPlan | Add-Member -NotePropertyName AllowCoreDirect -NotePropertyValue $true
$directPlan.Remotes+= [pscustomobject]@{Host='resolver.example';Address='192.0.2.53';Port=53;Network='UDP'}
$directPlan | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $plan -Encoding UTF8
Run 'Arm' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
$directRules=@($state.Rules|Where-Object Name -like '*Explicit-Direct-*')
Assert ($directRules.Count -eq 2 -and @($directRules|Where-Object {$_.Program -ne $core -or $_.RemoteAddress -ne '0.0.0.0/0' -or $_.Protocol -notin @('TCP','UDP')}).Count -eq 0) 'Direct routing opt-in is limited to the core executable and IPv4'
Assert (@($state.Rules|Where-Object {$_.RemoteAddress -eq '192.0.2.53' -and $_.RemotePort -eq 53 -and $_.Protocol -eq 'UDP' -and $_.Program -eq $core}).Count -eq 1) 'Direct DNS exception is scoped to the chosen resolver port and core'
Assert (@($state.Routes|Where-Object DestinationPrefix -eq '198.51.100.40/32').Count -eq 1) 'Split routing preserves the RDP management route'
if($ValidateWindowsRules) {
 & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Firewall.Compatibility.Tests.ps1') -Fixture $fixture
 if($LASTEXITCODE -ne 0){throw 'Native split-routing rule validation failed'}
}
Set-Content -LiteralPath $plan -Value $baselinePlan -Encoding UTF8
Run 'Arm' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
Assert (@($state.Rules|Where-Object Name -like '*Explicit-Direct-*').Count -eq 0 -and @($state.Rules|Where-Object RemoteAddress -eq '192.0.2.53').Count -eq 0) 'Removing opt-in rules revokes direct routing and custom DNS allowances'
Run 'Restore' | Out-Null
# Simulate policy drift: Verify must fail, never silently change user policy.
Run 'Arm' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
$state.Rules+= [pscustomobject]@{Name='New-Unrelated-Allow';Group='New';Direction='Outbound';Action='Allow';Enabled='True';PolicyStoreSourceType='Local'}
$state | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $fixture -Encoding UTF8
$failed=$false;try{Run 'Verify'|Out-Null}catch{$failed=$true}
Assert $failed 'External firewall drift fails verification'
$failed=$false;try{Run 'Arm'|Out-Null}catch{$failed=$true}
Assert $failed 'Reconnect refuses newly introduced allowances'
Run 'Restore' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
Assert (($state.Rules|Where-Object Name -eq 'New-Unrelated-Allow').Enabled -eq 'True') 'Restore preserves subsequently added unrelated rule'
# Group Policy is rejected before route or firewall mutation.
$state.Rules+= [pscustomobject]@{Name='Organization-Allow';Group='Managed';Direction='Outbound';Action='Allow';Enabled='True';PolicyStoreSourceType='GroupPolicy'}
$state.Calls=@();$state | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $fixture -Encoding UTF8
$failed=$false;try{Run 'Arm'|Out-Null}catch{$failed=$true}
Assert $failed 'Unmanageable Group Policy is rejected'
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
Assert ($state.Calls.Count -eq 0 -and -not(Test-Path (Join-Path $work 'SepehrConnect\network-state.json'))) 'Policy refusal causes no mutation'
# A rule creation error must occur before default-deny and leave a recoverable journal.
$failureFixture=$initial | ConvertTo-Json -Depth 20 | ConvertFrom-Json
$failureFixture | Add-Member -NotePropertyName FailRulePattern -NotePropertyValue '*Endpoint-*'
$failureFixture | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $fixture -Encoding UTF8
$failureMessage='';try{Run 'Arm'|Out-Null}catch{$failureMessage=$_.Exception.Message}
Assert ($failureMessage -like '*Endpoint-*') 'Rule creation errors identify the failed rule'
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
Assert (@($state.Profiles|Where-Object DefaultOutboundAction -ne 'Allow').Count -eq 0 -and ($state.Rules|Where-Object Name -eq 'Existing-Allow').Enabled -eq 'True') 'Failed preparation leaves original outbound access unchanged'
Run 'Restore' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
Assert (@($state.Rules|Where-Object Group -eq 'SepehrConnect').Count -eq 0 -and $state.Routes.Count -eq 0 -and -not(Test-Path (Join-Path $work 'SepehrConnect\network-state.json'))) 'Explicit recovery cleans up a failed preparation'
Write-Output "ALL $script:passed NETWORK SIMULATION CHECKS PASSED; NO HOST ROUTE OR POLICY CHANGES"
