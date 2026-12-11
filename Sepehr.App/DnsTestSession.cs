using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Sepehr.Core;
namespace Sepehr.App;

// Isolated authenticated loopback transport for resolver tests. It never arms
// firewall rules, creates a TUN, changes system DNS or replaces failed proxy tests with direct traffic.
public sealed class DnsTestSession : IDisposable
{
    Process? process;string? runtime;IntPtr job;ConnectOptions? options;
    public async Task Start(Profile profile,CancellationToken cancel)
    {
        if(File.Exists(Engine.StatePath))throw new InvalidOperationException("حفاظت کل سیستم فعال است؛ آزمون جداگانه را پس از توقف و بازگردانی اجرا کن.");
        Engine.VerifyCore();var port=TrafficApi.Create(0).Port;options=ConnectionProbe.LocalOptions(port);
        var pins=await Configuration.ResolveRemotes(profile,cancel);
        var config=Configuration.DnsTestTransport(profile,options,pins);
        // Do not hijack destination port 53 here: each query must reach the exact selected resolver.
        PrivateStore.SecureDirectory(PrivateStore.Root);runtime=Path.Combine(PrivateStore.Root,"dns-test-"+Guid.NewGuid().ToString("N")+".json");
        await File.WriteAllTextAsync(runtime,config.ToJsonString(),cancel);
        using(var checker=new Engine())await checker.Check(runtime,cancel);
        var start=new ProcessStartInfo(Engine.CorePath){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true,WorkingDirectory=Path.GetDirectoryName(Engine.CorePath)};
        foreach(var arg in new[]{"run","-c",runtime})start.ArgumentList.Add(arg);
        process=Process.Start(start)??throw new InvalidOperationException("هسته تست DNS اجرا نشد.");job=Engine.CreateKillJob(process);
        process.BeginOutputReadLine();process.BeginErrorReadLine();
        for(int i=0;i<50;i++) {
            cancel.ThrowIfCancellationRequested();if(process.HasExited)throw new InvalidOperationException("هسته تست DNS متوقف شد.");
            try{using var socket=new TcpClient();await socket.ConnectAsync(IPAddress.Loopback,port,cancel);return;}catch(SocketException){await Task.Delay(100,cancel);}
        }
        throw new TimeoutException("پورت تست DNS آماده نشد.");
    }
    public async Task<Stream> Dial(string address,int port,CancellationToken cancel)
    {
        if(options==null || process is not {HasExited:false})throw new InvalidOperationException("مسیر تست پروکسی آماده نیست.");
        IPAddress.Parse(address);if(port is <1 or >65535)throw new ArgumentOutOfRangeException(nameof(port));
        var stream=await DnsProbe.DialDirect("127.0.0.1",options.ListenPort,cancel);
        try {
            var auth=Convert.ToBase64String(Encoding.UTF8.GetBytes(options.LocalUsername+":"+options.LocalPassword));
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {address}:{port} HTTP/1.1\r\nHost: {address}:{port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"),cancel);
            var header=new List<byte>();var one=new byte[1];
            while(header.Count<8192) {
                if(await stream.ReadAsync(one,cancel)==0)throw new IOException("پروکسی پیش از پاسخ اتصال را بست.");header.Add(one[0]);
                if(header.Count>=4 && header[^4]==13 && header[^3]==10 && header[^2]==13 && header[^1]==10)break;
            }
            var first=Encoding.ASCII.GetString(header.ToArray()).Split('\r','\n')[0].Split(' ');
            if(first.Length<2 || !int.TryParse(first[1],out int status) || status is <200 or >=300)throw new IOException("پروکسی اتصال به این DNS را نپذیرفت"+(first.Length>1&&int.TryParse(first[1],out int code)?" ("+code+")":"")+".");
            return stream;
        }catch{stream.Dispose();throw;}
    }
    public void Dispose()
    {
        try{if(process is {HasExited:false}){process.Kill(true);process.WaitForExit(3000);}}catch{}
        process?.Dispose();process=null;if(job!=IntPtr.Zero){Engine.CloseHandle(job);job=IntPtr.Zero;}
        if(runtime!=null && File.Exists(runtime))File.Delete(runtime);runtime=null;
    }
}
