using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Sepehr.Core;
static class DnsTests
{
    public static async Task Run(Action<bool,string> check,string core,string work)
    {
        var entries=DnsCatalog.Load();check(entries.Count==50 && entries.Select(e=>e.Address).Distinct().Count()==50 && entries.All(e=>e.Country=="آمریکا"),"USA catalog preserves all 50 supplied addresses and labels");
        check(entries.Count(e=>e.Private)==4 && entries.All(e=>e.Network.Length>0 && e.Notes.Length>0),"Private resolver and source-evidence limitations are retained");
        var query=DnsProbe.CreateQuery("example.com",1234);var response=Answer(query);
        check(DnsProbe.ParseResponse(response,query).SequenceEqual(new[]{"192.0.2.123"}),"DNS parser verifies a real A answer with compressed names");
        void Invalid(byte[] bytes,string label){bool rejected=false;try{DnsProbe.ParseResponse(bytes,query);}catch(Exception e)when(e is FormatException or InvalidOperationException){rejected=true;}check(rejected,label);}
        var invalid=(byte[])response.Clone();invalid[0]^=1;Invalid(invalid,"DNS rejects unrelated transaction IDs");
        invalid=(byte[])response.Clone();invalid[3]=0x85;Invalid(invalid,"DNS REFUSED is not a successful ping");
        invalid=(byte[])response.Clone();invalid[2]|=2;Invalid(invalid,"Truncated UDP answers require an explicit TCP retest");
        invalid=(byte[])response.Clone();invalid[12]=0xc0;invalid[13]=12;Invalid(invalid,"Compressed-name loops cannot hang DNS tests");
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(25));var ct=timeout.Token;
        using(var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0))) {
            int port=((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            var serve=Task.Run(async()=>{var packet=await udp.ReceiveAsync(ct);await udp.SendAsync(Answer(packet.Buffer),packet.RemoteEndPoint,ct);});
            var result=await DnsProbe.MeasureAsync(new(){Protocol="udp",Server="127.0.0.1",Port=port,ViaProxy=false},null,ct);
            await serve;check(result.Addresses.Count==1,"UDP test measures an actual DNS answer");
        }
        var tcp=new TcpListener(IPAddress.Loopback,0);tcp.Start();
        try {
            var serve=Task.Run(async()=>{using var client=await tcp.AcceptTcpClientAsync(ct);await ServeDns(client.GetStream(),ct);});
            var result=await DnsProbe.MeasureAsync(new(){Protocol="tcp",Server="127.0.0.1",Port=((IPEndPoint)tcp.LocalEndpoint).Port,ViaProxy=false},null,ct);
            await serve;check(result.Addresses.Count==1,"TCP test uses DNS framing and validates the answer");
        }finally{tcp.Stop();}
        bool missing=false;try{await DnsProbe.MeasureAsync(new(){ViaProxy=true},null,ct);}catch(InvalidOperationException){missing=true;}check(missing,"Missing proxy transport never falls back to direct DNS");
        using(var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0)))using(var cancel=new CancellationTokenSource(50)) {
            bool stopped=false;try{await DnsProbe.MeasureAsync(new(){Protocol="udp",Server="127.0.0.1",Port=((IPEndPoint)udp.Client.LocalEndPoint!).Port,ViaProxy=false},null,cancel.Token);}catch(OperationCanceledException){stopped=true;}check(stopped,"Pending DNS tests are cancellable");
        }
        await RemoteResolution(check,core,work);
        await ProxyDnsTransport(check,core,work);
    }
    static byte[] Answer(byte[] query)
    {
        var answer=query.Concat(new byte[]{0xc0,0x0c,0,1,0,1,0,0,0,30,0,4,192,0,2,123}).ToArray();answer[2]=0x81;answer[3]=0x80;answer[6]=0;answer[7]=1;return answer;
    }
    static async Task ServeDns(Stream stream,CancellationToken ct)
    {
        var prefix=new byte[2];await stream.ReadExactlyAsync(prefix,ct);var query=new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];await stream.ReadExactlyAsync(query,ct);var answer=Answer(query);BinaryPrimitives.WriteUInt16BigEndian(prefix,(ushort)answer.Length);await stream.WriteAsync(prefix,ct);await stream.WriteAsync(answer,ct);
    }
    static async Task<string> Header(Stream stream,CancellationToken ct)
    {
        var bytes=new List<byte>();var one=new byte[1];while(bytes.Count<8192){if(await stream.ReadAsync(one,ct)==0)throw new IOException("Header closed");bytes.Add(one[0]);if(bytes.Count>=4 && bytes[^4]==13&&bytes[^3]==10&&bytes[^2]==13&&bytes[^1]==10)return Encoding.ASCII.GetString(bytes.ToArray());}throw new IOException("Header too long");
    }
    static async Task<(Process Process,Task<string> Error)> Start(string core,JsonObject config,string path,int port,CancellationToken ct)
    {
        await File.WriteAllTextAsync(path,config.ToJsonString(),ct);var info=new ProcessStartInfo(core){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};foreach(var a in new[]{"run","-c",path})info.ArgumentList.Add(a);
        var process=Process.Start(info)!;var error=process.StandardError.ReadToEndAsync();_ =process.StandardOutput.ReadToEndAsync();
        try{for(int i=0;i<60;i++){if(process.HasExited)throw new Exception(await error);try{using var c=new TcpClient();await c.ConnectAsync(IPAddress.Loopback,port,ct);return(process,error);}catch(SocketException){await Task.Delay(100,ct);}}throw new TimeoutException();}
        catch{if(!process.HasExited)process.Kill(true);process.Dispose();throw;}
    }
    static async Task RemoteResolution(Action<bool,string> check,string core,string work)
    {
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(25));var ct=timeout.Token;
        var upstream=new TcpListener(IPAddress.Loopback,0);upstream.Start();int upPort=((IPEndPoint)upstream.LocalEndpoint).Port;
        var profile=Importers.Proxy($"http://mock:test@127.0.0.1:{upPort}");var port=TrafficApi.Create(0).Port;var dnsPort=TrafficApi.Create(port).Port;
        var config=Configuration.Build(profile,new(){SystemMode=false,ListenPort=port,Dns=new(){UseProxyResolver=true}},[new("127.0.0.1","127.0.0.1",upPort,"TCP")],[]);
        check(!config["route"]!["rules"]!.AsArray().Any(r=>r!["action"]?.GetValue<string>()=="resolve"),"Provider-decided proxy routes do not pre-resolve destination domains");
        config["experimental"]!["cache_file"]!["path"]=Path.Combine(work,"test-fakeip.db");
        config["inbounds"]!.AsArray().Add(new JsonObject{["type"]="direct",["tag"]="test-dns",["listen"]="127.0.0.1",["listen_port"]=dnsPort,["network"]="udp"});
        config["route"]!["rules"]!.AsArray().Insert(0,new JsonObject{["inbound"]=JsonTools.Array(["test-dns"]),["action"]="hijack-dns"});
        var serve=Task.Run(async()=>{using var c=await upstream.AcceptTcpClientAsync(ct);var s=c.GetStream();var header=await Header(s,ct);if(!header.StartsWith("CONNECT provider-resolution.invalid:80 "))throw new Exception("Proxy did not receive original domain: "+header.Split('\r')[0]);await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\n"),ct);await Header(s,ct);await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"),ct);});
        var running=await Start(core,config,Path.Combine(work,"remote-dns.json"),port,ct);using var process=running.Process;
        try {
            using var udp=new UdpClient(AddressFamily.InterNetwork);udp.Connect(IPAddress.Loopback,dnsPort);var query=DnsProbe.CreateQuery("provider-resolution.invalid",222);await udp.SendAsync(query,ct);var answer=(await udp.ReceiveAsync(ct)).Buffer;var address=DnsProbe.ParseResponse(answer,query).Single();
            check(address.StartsWith("198.18.")||address.StartsWith("198.19."),"Core answers intercepted A queries with a local name mapping");
            using var client=new HttpClient(new HttpClientHandler{UseProxy=true,Proxy=new WebProxy("http://127.0.0.1:"+port)});var body=await client.GetStringAsync("http://"+address+"/test",ct);await serve;
            check(body=="OK","Core restores the mapped domain and delegates resolution to HTTP proxy");
        }finally{if(!process.HasExited)process.Kill(true);await process.WaitForExitAsync();upstream.Stop();}
    }
    static async Task ProxyDnsTransport(Action<bool,string> check,string core,string work)
    {
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(25));var ct=timeout.Token;var upstream=new TcpListener(IPAddress.Loopback,0);upstream.Start();int upPort=((IPEndPoint)upstream.LocalEndpoint).Port;
        var profile=Importers.Proxy($"http://mock:test@127.0.0.1:{upPort}");var port=TrafficApi.Create(0).Port;var options=ConnectionProbe.LocalOptions(port);
        var config=Configuration.DnsTestTransport(profile,options,[new("127.0.0.1","127.0.0.1",upPort,"TCP")]);
        check(config["route"]!["rules"]!.AsArray().All(r=>r!["action"]?.GetValue<string>()!="hijack-dns") && config["inbounds"]!.AsArray().Count==1,"Resolver test transport cannot substitute the configured DNS for the tested resolver");
        var serve=Task.Run(async()=>{using var client=await upstream.AcceptTcpClientAsync(ct);var stream=client.GetStream();var header=await Header(stream,ct);if(!header.StartsWith("CONNECT 192.0.2.53:53 "))throw new Exception("Wrong tested resolver");await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\n"),ct);await ServeDns(stream,ct);});
        var running=await Start(core,config,Path.Combine(work,"dns-transport.json"),port,ct);using var process=running.Process;
        try {
            async Task<Stream> Dial(string address,int targetPort,CancellationToken token){var stream=await DnsProbe.DialDirect("127.0.0.1",port,token);var auth=Convert.ToBase64String(Encoding.UTF8.GetBytes(options.LocalUsername+":"+options.LocalPassword));await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {address}:{targetPort} HTTP/1.1\r\nHost: {address}:{targetPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"),token);var header=await Header(stream,token);if(!header.StartsWith("HTTP/1.1 200")){stream.Dispose();throw new IOException(header);}return stream;}
            var result=await DnsProbe.MeasureAsync(new(){Protocol="tcp",Server="192.0.2.53",Port=53,ViaProxy=true},Dial,ct);await serve;check(result.Addresses.Single()=="192.0.2.123","Real core carries a DNS-over-TCP query to the exact chosen resolver via upstream CONNECT");
        }finally{if(!process.HasExited)process.Kill(true);await process.WaitForExitAsync();upstream.Stop();}
    }
}
