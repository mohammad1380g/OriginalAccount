using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Sepehr.Core;

var core=args[0];
var work=Path.GetFullPath(args[1]);Directory.CreateDirectory(work);
int passed=0;
void Assert(bool condition,string name) {if(!condition)throw new Exception("FAIL: "+name);Console.WriteLine("PASS: "+name);passed++;}
void Reject(Action action,string name) {try{action();}catch(FormatException){Assert(true,name);return;}catch(InvalidOperationException){Assert(true,name);return;}throw new Exception("FAIL: "+name);}
var proxy=Importers.Proxy("[label](http://user%40test:pass%3Aword@proxy.example:10080)");
Assert(proxy.Outbound["username"]!.GetValue<string>()=="user@test"&&proxy.Outbound["password"]!.GetValue<string>()=="pass:word","Encoded proxy credentials and Markdown paste");
Assert(!proxy.SupportsUdp,"HTTP UDP is fail closed");
Assert(Importers.Proxy("https://a:b@proxy.example:443").Outbound["tls"]!["server_name"]!.GetValue<string>()=="proxy.example","HTTPS proxy keeps TLS name");
Reject(()=>Importers.Proxy("file:///C:/Windows"),"Reject non-proxy URI");
Reject(()=>Importers.Proxy("http://x:80/a?password=secret"),"Reject paths/query");
Reject(()=>Importers.Proxy("http://user:pass%0d%0aevil@host:80"),"Reject credential control injection");
var secret=Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));var publicKey=Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
string wg=$"[Interface]\nPrivateKey = {secret}\nAddress = 10.77.0.2/32\nDNS = 8.8.8.8\n[Peer]\nPublicKey = {publicKey}\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n";
var wireguard=Importers.WireGuard(wg,"Test WG");
Assert(wireguard.SupportsUdp&&wireguard.IsEndpoint,"WireGuard full tunnel import");
Reject(()=>Importers.WireGuard(wg.Replace("DNS = 8.8.8.8","PostUp = powershell.exe"),"bad"),"Reject WireGuard scripts");
Reject(()=>Importers.WireGuard(wg.Replace("0.0.0.0/0","10.0.0.0/8"),"split"),"Do not silently expand WireGuard AllowedIPs");
Reject(()=>Importers.WireGuard(wg+"\n[Peer]\nPublicKey=x","multi"),"Reject unsupported multiple peers");
using var rsa=RSA.Create(2048);var req=new CertificateRequest("CN=Test VPN CA",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
using var certificate=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(5));
string ovpn=$"client\ndev tun\nproto udp\nremote 192.0.2.20 1194\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\nverify-x509-name vpn.example name\nauth-user-pass\n<ca>\n{certificate.ExportCertificatePem()}\n</ca>\n";
var openvpn=Importers.OpenVpn(ovpn,"Test OVPN");
Assert(openvpn.Kind=="OpenVPN"&&openvpn.NeedsCredentials,"OpenVPN CA and credential requirement");
Assert(openvpn.Outbound["tls"]!["remote_certificate_tls"]!.GetValue<string>()=="server","OpenVPN certificate purpose verified");
openvpn.Outbound["username"]="test";openvpn.Outbound["password"]="fake-test-password";openvpn.NeedsCredentials=false;
Reject(()=>Importers.OpenVpn(ovpn+"up evil.ps1\n","bad"),"Reject OpenVPN executable hooks");
Reject(()=>Importers.OpenVpn(ovpn+"comp-lzo yes\n","bad"),"Reject unsafe compression");
Reject(()=>Importers.OpenVpn(ovpn.Replace("dev tun","dev tap"),"bad"),"Reject TAP");
Reject(()=>Importers.OpenVpn("client\ndev tun\nremote server 1194\nca ../../secret.pem\n","bad",work),"Reject external traversal");
var options=new ConnectOptions();
var pins=new List<RemotePin>{new("proxy.example","192.0.2.1",10080,"TCP")};
var config=Configuration.Build(proxy,options,pins,["198.51.100.40"]);
Assert(config["dns"]!["servers"]![0]!["detour"]!.GetValue<string>()=="proxy","DoH explicitly detours through proxy");
Assert(config["route"]!["final"]!.GetValue<string>()=="proxy"&&!config.ToJsonString().Contains("\"direct\""),"No direct fallback outbound");
Assert(config["inbounds"]![1]!["route_exclude_address"]!.AsArray().Any(n=>n!.GetValue<string>()=="198.51.100.40/32"),"RDP peer excluded at OS route layer");
Assert(config["route"]!["rules"]!.AsArray().Any(n=>n!["ip_version"]?.GetValue<int>()==6),"IPv6 destinations rejected");
Assert(config["inbounds"]![1]!["strict_route"]!.GetValue<bool>()&&config["inbounds"]![1]!["dns_mode"]!.GetValue<string>()=="hijack","Windows strict DNS handling");
Reject(()=>new ConnectOptions{ListenAddress="0.0.0.0"}.Validate(),"No public wildcard listener");
Reject(()=>new ConnectOptions{ListenAddress="192.168.1.2"}.Validate(),"LAN requires authentication and allowlist");
var lanOptions=new ConnectOptions{ListenAddress="192.168.1.2",LocalUsername="local",LocalPassword="abcdefghijkl",LanClients="192.168.1.10"};
var lanConfig=Configuration.Build(proxy,lanOptions,pins,[]);
Assert(lanConfig["inbounds"]![2]!["route_exclude_address"]!.AsArray().Any(n=>n!.GetValue<string>()=="192.168.1.10/32"),"LAN return path excluded");
Assert(lanConfig["route"]!["rules"]![0]!["action"]!.GetValue<string>()=="reject","LAN source IP filter enforced in core");
var safe=new SafeLog(proxy,options);
Assert(!safe.Redact("http://user%40test:pass%3Aword@host failed user@test pass:word").Contains("pass"),"Credential redaction in logs");
safe.Parse("INFO [123 0ms] outbound connection to www.example.com:443");
Assert(safe.Parse("ERROR [123 500ms] connection refused").Domain=="www.example.com","Domain correlated to error connection ID");
Assert(SafeLog.Csv("=HYPERLINK(\"bad\")").StartsWith("\"'="),"CSV formula injection prevented");

var originalProxyJson=proxy.Outbound.ToJsonString();
var changed=ProfileEditor.Apply(proxy,"Edited proxy",[new("new.example",12345)],"new@user","new:p@ss word");
Assert(changed.Id==proxy.Id && changed.Outbound["server"]!.GetValue<string>()=="new.example" && changed.Outbound["server_port"]!.GetValue<int>()==12345 && changed.Outbound["password"]!.GetValue<string>()=="new:p@ss word","Edit endpoint and credentials without URI encoding");
changed.Notes.Add("new note");
Assert(proxy.Outbound.ToJsonString()==originalProxyJson && !proxy.Notes.Contains("new note"),"Editor does not mutate original profile or notes");
Reject(()=>ProfileEditor.Apply(proxy,"Bad",[new("http://new.example:80",80)],"u","p"),"Editor rejects URL in host field");
Reject(()=>ProfileEditor.Apply(proxy,"Bad",[new("new.example",65536)],"u","p"),"Editor rejects out-of-range port");
Reject(()=>ProfileEditor.Apply(proxy,"Bad",[new("new.example",80)],"u","p\nInjected"),"Editor rejects credential control characters");
Reject(()=>ProfileEditor.Apply(proxy,"Bad",[new("new.example",80)],"","password"),"Editor rejects password without username");
Assert(proxy.Outbound.ToJsonString()==originalProxyJson,"Invalid edits leave original credentials intact");
var noAuth=ProfileEditor.Apply(proxy,"No auth",[new("new.example",80)],"","");
Assert(noAuth.Outbound["username"]==null && noAuth.Outbound["password"]==null,"Editor can clear optional proxy authentication");
var tlsProxy=Importers.Proxy("https://test:fakepass@proxy.example:443");
var changedTls=ProfileEditor.Apply(tlsProxy,"TLS",[new("new.example",8443)],"test","fakepass");
Assert(changedTls.Outbound["tls"]!["server_name"]!.GetValue<string>()=="new.example" && changedTls.Outbound["tls"]!["enabled"]!.GetValue<bool>() && changedTls.Outbound["tls"]!["insecure"]==null,"HTTPS hostname edit keeps certificate validation enabled");
var pinnedTls=ProfileEditor.Apply(tlsProxy,"TLS IP",[new("192.0.2.3",443)],"test","fakepass");
Assert(pinnedTls.Outbound["tls"]!["server_name"]!.GetValue<string>()=="proxy.example","HTTPS IP pin preserves original certificate identity");
var changedWg=ProfileEditor.Apply(wireguard,"WG edited",[new("wg.example",51821)],"","");
Assert(changedWg.Outbound["private_key"]!.GetValue<string>()==secret && changedWg.Outbound["peers"]![0]!["public_key"]!.GetValue<string>()==publicKey && changedWg.Outbound["peers"]![0]!["allowed_ips"]!.ToJsonString()==wireguard.Outbound["peers"]![0]!["allowed_ips"]!.ToJsonString() && !changedWg.Outbound["system"]!.GetValue<bool>(),"WireGuard endpoint edit preserves keys, allowed IPs and userspace mode");
var multiVpn=Importers.OpenVpn(ovpn+"remote 192.0.2.21 443 tcp-client\n","Multi VPN");
var changedVpn=ProfileEditor.Apply(multiVpn,"VPN edited",[new("first.example",1195),new("second.example",444)],"updated-user","updated-pass");
Assert(changedVpn.Outbound["servers"]![0]!["network"]!.GetValue<string>()=="udp" && changedVpn.Outbound["servers"]![1]!["network"]!.GetValue<string>()=="tcp" && JsonNode.DeepEquals(changedVpn.Outbound["tls"],multiVpn.Outbound["tls"]),"OpenVPN multi-server edit preserves transports, CA and certificate identity");
Reject(()=>ProfileEditor.Apply(multiVpn,"Missing auth",[new("first.example",1194),new("second.example",443)],"",""),"Editor preserves required OpenVPN authentication");
Reject(()=>ProfileEditor.Apply(multiVpn,"Missing remote",[new("first.example",1194)],"u","p"),"Editor preserves every OpenVPN remote");
Assert(ProfileEditor.ValidateHost("  PROXY.example ")=="proxy.example","Editor normalizes host input");
Reject(()=>ProfileEditor.ValidateHost("::1"),"Editor rejects unsupported IPv6 upstream");

var sslWrapper=new HttpRequestException("The SSL connection could not be established",new IOException("Unexpected EOF"));
var explained=ConnectionFailure.Describe(sslWrapper,["ERROR no Proxy-Authorization header","ERROR dial tcp: connectex: An attempt was made to access a socket in a way forbidden by its access permissions. user@test pass:word"],safe.Redact);
Assert(explained.Contains("اجازه اتصال سوکت") && explained.Contains("Unexpected EOF") && !explained.Contains("pass:word") && !explained.Contains("user@test"),"Socket denial takes precedence over SSL wrapper with credentials redacted");
Assert(!ConnectionFailure.Describe(sslWrapper,["ERROR no Proxy-Authorization header"],safe.Redact).Contains("احراز هویت پروکسی پذیرفته نشد"),"Local authentication challenge is not an upstream password error");
Assert(ConnectionFailure.Describe(sslWrapper,["ERROR upstream proxy: 407 Proxy Authentication Required"],safe.Redact).Contains("احراز هویت"),"Actual upstream 407 explains credential failure");
Assert(ConnectionFailure.Describe(new InvalidOperationException("validation failed"),["ERROR 407"],safe.Redact)=="validation failed","Old core errors cannot override validation errors");
var localSecretLog=new SafeLog(proxy,new(){LocalUsername="probe-user",LocalPassword="probe-password"});
Assert(!localSecretLog.Redact("probe-user probe-password").Contains("probe-"),"Probe credentials both redacted");
Assert(config["route"]!["auto_detect_interface"]!.GetValue<bool>(),"System TUN retains interface binding to avoid route loops");

var counters=TrafficTotals.Parse("{\"uploadTotal\":4294967296,\"downloadTotal\":8589934592,\"connections\":[]}");
Assert(counters.Total==12884901888m && TrafficTotals.Format(1000000)=="1.00 MB","Traffic counters support values above 4 GB and decimal units");
Reject(()=>TrafficTotals.Parse("{\"uploadTotal\":-1,\"downloadTotal\":0}"),"Reject negative traffic totals");
Reject(()=>TrafficTotals.Parse("{\"uploadTotal\":\"invalid\",\"downloadTotal\":0}"),"Reject malformed traffic total types");
Reject(()=>TrafficTotals.Parse("{}"),"Missing counters are not reported as zero");
var privateApi=TrafficApi.Create(2080);var anotherApi=TrafficApi.Create(2080);
var apiSettings=privateApi.Configuration()["clash_api"]!;
Assert(apiSettings["external_controller"]!.GetValue<string>().StartsWith("127.0.0.1:") && privateApi.Secret.Length==64 && privateApi.Secret!=anotherApi.Secret && !apiSettings["access_control_allow_private_network"]!.GetValue<bool>() && apiSettings["external_ui"]==null,"Statistics API is loopback-only, authenticated and has no external dashboard");
Assert(!new SafeLog(proxy,options,privateApi.Secret).Redact(privateApi.Secret).Contains(privateApi.Secret),"Statistics token is redacted");
var routed=new ConnectOptions{Routing=new(){DefaultAction="direct",Rules=[new(){Kind="process",Target=@"C:\Apps\Browser\browser.exe",Action="proxy"},new(){Kind="domain",Target="blocked.example",Action="block"},new(){Kind="domain",Target="direct.example",Action="direct"}]},HealthPort=30556,HealthPassword=new string('x',32)};
var routedConfig=Configuration.Build(proxy,routed,pins,[],privateApi);
var routeRules=routedConfig["route"]!["rules"]!.AsArray();
Assert(routedConfig["route"]!["find_process"]!.GetValue<bool>() && routedConfig["route"]!["final"]!.GetValue<string>()=="direct" && routedConfig["outbounds"]!.AsArray().Any(n=>n!["tag"]!.GetValue<string>()=="direct"),"Only selected applications can use proxy with explicit direct default");
Assert(routeRules.Any(n=>n!["process_path"]!=null && n["outbound"]?.GetValue<string>()=="proxy") && routeRules.Any(n=>n!["domain_suffix"]?.ToJsonString().Contains("blocked.example")==true && n["action"]!.GetValue<string>()=="reject"),"Executable and domain rules retain their requested actions");
Assert(routeRules.First(n=>n!["inbound"]?.ToJsonString().Contains("health")==true && n["action"]!.GetValue<string>()=="route")!["outbound"]!.GetValue<string>()=="proxy","Health check and country detection always use selected proxy despite direct default");
Assert(routedConfig["inbounds"]![1]!["users"]![0]!["password"]!.GetValue<string>()==routed.HealthPassword,"Health listener requires its own temporary password");
Reject(()=>new TrafficRule{Kind="process",Target="browser.exe"}.Validate(),"Process rules require full executable paths");
Reject(()=>new TrafficRule{Kind="domain",Target="https://example.com"}.Validate(),"Domain rules reject full URLs");
Reject(()=>new DnsSettings{Server="0.0.0.0"}.Validate(),"DNS resolver cannot be a wildcard address");
var plainDns=new ConnectOptions{Dns=new(){Protocol="udp",Port=53,Server="9.9.9.9",ViaProxy=false}};
var plainConfig=Configuration.Build(proxy,plainDns,pins,[]);
Assert(plainConfig["dns"]!["servers"]![0]!["type"]!.GetValue<string>()=="udp" && plainConfig["dns"]!["servers"]![0]!["detour"]==null,"Unencrypted direct DNS requires explicit settings");
Reject(()=>Configuration.Build(proxy,new(){Dns=new(){Protocol="udp",Port=53,ViaProxy=true}},pins,[]),"UDP DNS through a TCP-only proxy fails validation");
var savedJson=System.Text.Json.JsonSerializer.Serialize(new SavedState{Options=routed});
var roundTrip=System.Text.Json.JsonSerializer.Deserialize<SavedState>(savedJson)!;
Assert(roundTrip.Options.Routing.Rules.Count==3 && roundTrip.Options.HealthPort==0 && roundTrip.Options.HealthPassword.Length==0,"Routing preferences persist but temporary health credentials do not");
Assert(CountryInfo.Normalize("us")=="US" && CountryInfo.Normalize("XX")=="" && CountryInfo.Normalize("<script>")=="","Country codes are validated before use in asset paths");
var countryProfile=Importers.Proxy("http://fake:fakepassword@proxy.example:80");countryProfile.CountryCode="US";countryProfile.CountryCheckedAt=DateTimeOffset.Now;
Assert(ProfileEditor.Apply(countryProfile,countryProfile.Name,[new("new.example",80)],"fake","fakepassword").CountryCode=="","Editing a profile invalidates previous country detection");

var probeOptions=ConnectionProbe.LocalOptions(30555);
var secondProbeOptions=ConnectionProbe.LocalOptions(30555);
Assert(!probeOptions.SystemMode && probeOptions.ListenAddress=="127.0.0.1" && probeOptions.ListenPort==30555 && probeOptions.LocalPassword.Length>=12 && probeOptions.LocalPassword!=secondProbeOptions.LocalPassword,"Probe uses temporary authenticated loopback settings");
foreach(var profile in new[]{proxy,wireguard,openvpn}) {
 var probePins=profile.Remotes().Select(r=>new RemotePin(r.Host,"192.0.2.1",r.Port,r.Network)).ToList();
 var generated=Configuration.Build(profile,probeOptions,probePins,[]);
 var listeners=generated["inbounds"]!.AsArray();
 Assert(listeners.Count==1 && listeners[0]!["type"]!.GetValue<string>()=="mixed" && !listeners[0]!["set_system_proxy"]!.GetValue<bool>() && listeners[0]!["listen"]!.GetValue<string>()=="127.0.0.1" && listeners[0]!["users"]!.AsArray().Count==1,"Probe config has no TUN or system proxy: "+profile.Kind);
 Assert(!generated["route"]!["auto_detect_interface"]!.GetValue<bool>() && generated["route"]!["final"]!.GetValue<string>()=="proxy" && generated["dns"]!["servers"]![0]!["detour"]!.GetValue<string>()=="proxy","Local probe respects OS/VPN route and keeps DNS through proxy: "+profile.Kind);
}
using(var handler=new ProbeHandler(HttpStatusCode.OK,"fl=test\nip=198.51.100.55\ncolo=AMS\nloc=US\n"))
using(var client=new HttpClient(handler)) {
 var measured=await ConnectionProbe.MeasureAsync(client,CancellationToken.None);
 Assert(measured.ExitAddress=="198.51.100.55" && measured.ElapsedMilliseconds>=0 && handler.LastUri==ConnectionProbe.Target,"Probe measures HTTPS response and parses exit IP");
 Assert(measured.CountryCode=="US","Country comes from exit geolocation, not edge data-center code");
}
using(var handler=new ProbeHandler(HttpStatusCode.OK,"ip=invalid\n"))
using(var client=new HttpClient(handler)) {
 bool rejected=false;try{await ConnectionProbe.MeasureAsync(client,CancellationToken.None);}catch(InvalidOperationException){rejected=true;}
 Assert(rejected,"Probe rejects a successful HTTP status without a valid exit IP");
}
using(var handler=new ProbeHandler(HttpStatusCode.ProxyAuthenticationRequired,""))
using(var client=new HttpClient(handler)) {
 bool rejected=false;try{await ConnectionProbe.MeasureAsync(client,CancellationToken.None);}catch(HttpRequestException){rejected=true;}
 Assert(rejected && handler.Calls==1,"Probe reports proxy authentication failure without direct fallback");
}
using(var handler=new ProbeHandler(HttpStatusCode.OK,"ip=198.51.100.55\n",waitForCancellation:true))
using(var client=new HttpClient(handler))
using(var cancelled=new CancellationTokenSource(TimeSpan.FromMilliseconds(50))) {
 bool stopped=false;try{await ConnectionProbe.MeasureAsync(client,cancelled.Token);}catch(OperationCanceledException){stopped=true;}
 Assert(stopped,"Probe cancellation stops a pending response");
}

async Task Check(Profile p,ConnectOptions o,string label) {
 var ps=p.Remotes().Select(r=>new RemotePin(r.Host,IPAddress.TryParse(r.Host,out _)?r.Host:"192.0.2.1",r.Port,r.Network)).ToList();
 var path=Path.Combine(work,label+".json");await File.WriteAllTextAsync(path,Configuration.Build(p,o,ps,["198.51.100.40"],privateApi).ToJsonString(JsonTools.Options));
 var start=new ProcessStartInfo(core){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};
 start.ArgumentList.Add("check");start.ArgumentList.Add("-c");start.ArgumentList.Add(path);
 using var process=Process.Start(start)!;var err=process.StandardError.ReadToEndAsync();await process.WaitForExitAsync();
 Assert(process.ExitCode==0,"Official sing-box check: "+label+" "+await err);
}
await Check(proxy,options,"http-system");await Check(proxy,new(){SystemMode=false},"http-local");
await Check(Importers.Proxy("https://fake:fakepassword@proxy.example:443"),options,"https-system");
await Check(Importers.Proxy("socks5://fake:fakepassword@proxy.example:1080"),options,"socks-system");
await Check(wireguard,options,"wireguard-system");await Check(openvpn,options,"openvpn-system");await Check(proxy,lanOptions,"lan-system");
await Check(proxy,routed,"selected-apps-system");await Check(proxy,plainDns,"direct-udp-dns");

// Real local-only integration: the stock engine forwards through a mock authenticated HTTP CONNECT proxy.
// No system proxy, TUN, firewall or external service is used.
var mock=new TcpListener(IPAddress.Loopback,0);mock.Start();int mockPort=((IPEndPoint)mock.LocalEndpoint).Port;
var portReservation=new TcpListener(IPAddress.Loopback,0);portReservation.Start();int localPort=((IPEndPoint)portReservation.LocalEndpoint).Port;portReservation.Stop();
using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(20));
var serve=Task.Run(async()=>{
 using var incoming=await mock.AcceptTcpClientAsync(timeout.Token);using var stream=incoming.GetStream();
 var header=new StringBuilder();var b=new byte[1];
 while(!header.ToString().EndsWith("\r\n\r\n")) {if(await stream.ReadAsync(b,timeout.Token)==0)throw new Exception("Proxy header missing");header.Append((char)b[0]);if(header.Length>16000)throw new Exception("Header too long");}
 Assert(header.ToString().StartsWith("CONNECT 192.0.2.55:80"),"Integration uses upstream CONNECT");
 Assert(header.ToString().Contains(Convert.ToBase64String(Encoding.UTF8.GetBytes("mock:fakepass"))),"Integration sends proxy auth");
 await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection established\r\n\r\n"),timeout.Token);
 var request=new byte[4096];var read=await stream.ReadAsync(request,timeout.Token);if(read==0)throw new IOException("Missing tunneled HTTP request.");
 await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nSEPEHR!"),timeout.Token);
});
var localProfile=Importers.Proxy($"http://mock:fakepass@127.0.0.1:{mockPort}");
var statsApi=TrafficApi.Create(localPort);
var localConfig=Configuration.Build(localProfile,new(){SystemMode=false,ListenPort=localPort,Routing=new(){DefaultAction="block",Rules=[new(){Kind="process",Target=Environment.ProcessPath!,Action="proxy"}]}},[new("127.0.0.1","127.0.0.1",mockPort,"TCP")],[],statsApi);
var localPath=Path.Combine(work,"integration.json");await File.WriteAllTextAsync(localPath,localConfig.ToJsonString());
var runInfo=new ProcessStartInfo(core){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};
foreach(var arg in new[]{"run","-c",localPath})runInfo.ArgumentList.Add(arg);
using(var process=Process.Start(runInfo)!) {
 var errors=process.StandardError.ReadToEndAsync();var stdout=process.StandardOutput.ReadToEndAsync();
 try {
  for(int n=0;n<40;n++){try{using var probe=new TcpClient();await probe.ConnectAsync(IPAddress.Loopback,localPort,timeout.Token);break;}catch(SocketException){await Task.Delay(100,timeout.Token);}}
  using var meter=new TrafficMeter(statsApi);
  using(var unauthenticated=new HttpClient(new HttpClientHandler{UseProxy=false})) {
   var response=await unauthenticated.GetAsync("http://127.0.0.1:"+statsApi.Port+"/connections",timeout.Token);
   Assert(response.StatusCode==HttpStatusCode.Unauthorized,"Real core statistics reject an unauthenticated request");
  }
  var before=await meter.RefreshAsync(timeout.Token);
  Assert(before.Totals==new TrafficTotals(0,0),"API polling itself is not counted as tunnel traffic");
  using var client=new HttpClient(new HttpClientHandler{UseProxy=true,Proxy=new WebProxy($"http://127.0.0.1:{localPort}")}){Timeout=TimeSpan.FromSeconds(10)};
  var body=await client.GetStringAsync("http://192.0.2.55/health",timeout.Token);
  Assert(body=="SEPEHR!","End-to-end proxy response for a selected executable with unmatched traffic blocked");
  await serve;
  var after=await meter.RefreshAsync(timeout.Token);var again=await meter.RefreshAsync(timeout.Token);
  Assert(after.Totals!.Upload>0 && after.Totals.Download>=7,"Real core counts uploaded and downloaded traffic after connection closes");
  Assert(again.Totals==after.Totals,"Repeated cumulative samples do not double-count traffic");
  process.Kill(true);await process.WaitForExitAsync();meter.Start();
  for(int i=0;i<20 && meter.Current.Available;i++)await Task.Delay(100,timeout.Token);
  Assert(!meter.Current.Available && meter.Current.Totals==after.Totals,"Unavailable stats preserve last valid totals rather than showing zero");
 } finally {if(!process.HasExited)process.Kill(true);await process.WaitForExitAsync();mock.Stop();}
}
await Check(proxy,new(){Dns=new(){UseProxyResolver=true}},"provider-dns-system");
await Check(Importers.Proxy("socks5://fake:fakepassword@proxy.example:1080"),new(){Dns=new(){UseProxyResolver=true}},"provider-dns-socks");
await Check(proxy,new(){Dns=new(){Protocol="tcp",Port=53}},"tcp-dns-proxied");
Reject(()=>Configuration.Build(wireguard,new(){Dns=new(){UseProxyResolver=true}},wireguard.Remotes().Select(r=>new RemotePin(r.Host,"192.0.2.1",r.Port,r.Network)).ToArray(),[]),"WireGuard cannot silently claim HTTP-style provider DNS");
var providerSplit=Configuration.Build(proxy,new(){Dns=new(){UseProxyResolver=true},Routing=new(){DefaultAction="direct"}},pins,[]);
Assert(providerSplit["route"]!["rules"]!.AsArray().Any(r=>r!["action"]?.GetValue<string>()=="resolve" && r["server"]?.GetValue<string>()=="secure-dns"),"Explicit direct routes retain their explicitly selected resolver under provider DNS mode");
await DnsTests.Run(Assert,core,work);
Console.WriteLine($"ALL {passed} CHECKS PASSED");

sealed class ProbeHandler(HttpStatusCode status,string body,bool waitForCancellation=false) : HttpMessageHandler
{
 public Uri? LastUri {get;private set;}
 public int Calls {get;private set;}
 protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
 {
  LastUri=request.RequestUri;Calls++;
  if(waitForCancellation)await Task.Delay(Timeout.Infinite,token);
  token.ThrowIfCancellationRequested();
  return new(status){Content=new StringContent(body)};
 }
}
