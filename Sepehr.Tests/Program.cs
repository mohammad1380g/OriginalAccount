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

var probeOptions=ConnectionProbe.LocalOptions(30555);
var secondProbeOptions=ConnectionProbe.LocalOptions(30555);
Assert(!probeOptions.SystemMode && probeOptions.ListenAddress=="127.0.0.1" && probeOptions.ListenPort==30555 && probeOptions.LocalPassword.Length>=12 && probeOptions.LocalPassword!=secondProbeOptions.LocalPassword,"Probe uses temporary authenticated loopback settings");
foreach(var profile in new[]{proxy,wireguard,openvpn}) {
 var probePins=profile.Remotes().Select(r=>new RemotePin(r.Host,"192.0.2.1",r.Port,r.Network)).ToList();
 var generated=Configuration.Build(profile,probeOptions,probePins,[]);
 var listeners=generated["inbounds"]!.AsArray();
 Assert(listeners.Count==1 && listeners[0]!["type"]!.GetValue<string>()=="mixed" && !listeners[0]!["set_system_proxy"]!.GetValue<bool>() && listeners[0]!["listen"]!.GetValue<string>()=="127.0.0.1" && listeners[0]!["users"]!.AsArray().Count==1,"Probe config has no TUN or system proxy: "+profile.Kind);
}
using(var handler=new ProbeHandler(HttpStatusCode.OK,"fl=test\nip=198.51.100.55\n"))
using(var client=new HttpClient(handler)) {
 var measured=await ConnectionProbe.MeasureAsync(client,CancellationToken.None);
 Assert(measured.ExitAddress=="198.51.100.55" && measured.ElapsedMilliseconds>=0 && handler.LastUri==ConnectionProbe.Target,"Probe measures HTTPS response and parses exit IP");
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
 var path=Path.Combine(work,label+".json");await File.WriteAllTextAsync(path,Configuration.Build(p,o,ps,["198.51.100.40"]).ToJsonString(JsonTools.Options));
 var start=new ProcessStartInfo(core){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};
 start.ArgumentList.Add("check");start.ArgumentList.Add("-c");start.ArgumentList.Add(path);
 using var process=Process.Start(start)!;var err=process.StandardError.ReadToEndAsync();await process.WaitForExitAsync();
 Assert(process.ExitCode==0,"Official sing-box check: "+label+" "+await err);
}
await Check(proxy,options,"http-system");await Check(proxy,new(){SystemMode=false},"http-local");
await Check(Importers.Proxy("https://fake:fakepassword@proxy.example:443"),options,"https-system");
await Check(Importers.Proxy("socks5://fake:fakepassword@proxy.example:1080"),options,"socks-system");
await Check(wireguard,options,"wireguard-system");await Check(openvpn,options,"openvpn-system");await Check(proxy,lanOptions,"lan-system");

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
var localConfig=Configuration.Build(localProfile,new(){SystemMode=false,ListenPort=localPort},[new("127.0.0.1","127.0.0.1",mockPort,"TCP")],[]);
var localPath=Path.Combine(work,"integration.json");await File.WriteAllTextAsync(localPath,localConfig.ToJsonString());
var runInfo=new ProcessStartInfo(core){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};
foreach(var arg in new[]{"run","-c",localPath})runInfo.ArgumentList.Add(arg);
using(var process=Process.Start(runInfo)!) {
 var errors=process.StandardError.ReadToEndAsync();var stdout=process.StandardOutput.ReadToEndAsync();
 try {
  for(int n=0;n<40;n++){try{using var probe=new TcpClient();await probe.ConnectAsync(IPAddress.Loopback,localPort,timeout.Token);break;}catch(SocketException){await Task.Delay(100,timeout.Token);}}
  using var client=new HttpClient(new HttpClientHandler{UseProxy=true,Proxy=new WebProxy($"http://127.0.0.1:{localPort}")}){Timeout=TimeSpan.FromSeconds(10)};
  var body=await client.GetStringAsync("http://192.0.2.55/health",timeout.Token);
  Assert(body=="SEPEHR!","End-to-end local proxy response through official core");
  await serve;
 } finally {if(!process.HasExited)process.Kill(true);await process.WaitForExitAsync();mock.Stop();}
}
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
