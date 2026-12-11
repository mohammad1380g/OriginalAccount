param([string]$WorkDirectory)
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
function Assert($condition,$name){if(-not $condition){throw "FAIL: $name"};Write-Output "PASS: $name"}
function Run($mode) {
 $text=& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner -ProductionScript $production -Fixture $fixture -Mode $mode -PlanPath $plan 2>&1
 if($LASTEXITCODE -ne 0){throw "Mock operation $mode failed: $text"}
 return $text
}
Run 'Arm' | Out-Null
$state=Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json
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
Write-Output 'ALL 20 NETWORK SIMULATION CHECKS PASSED; NO HOST NETWORK CHANGES'
