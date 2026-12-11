using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sepehr.Core;
namespace Sepehr.App;
public sealed class Engine : IDisposable
{
    public event Action<LogEntry>? Log;
    public event Action<string>? Status;
    public event Action? Stopped;
    public event Action? TrafficChanged;
    private TrafficMeter? trafficMeter;
    public TrafficReading? Usage {get;private set;}
    public bool UsageIsProbe {get;private set;}
    public Process? Process { get; private set; }
    private SafeLog? safeLog;
    private readonly object logLock=new();
    private readonly Queue<string> recentErrors=new();
    private string? runtime;
    private IntPtr job;
    private bool stopping;
    public bool Running => Process is {HasExited:false};
    public static bool IsAdmin => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    public static string StatePath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"SepehrConnect","network-state.json");
    public static string CorePath => Path.Combine(AppContext.BaseDirectory,"engine","sing-box.exe");
    public static string ScriptPath => Path.Combine(AppContext.BaseDirectory,"Network.ps1");
    public static string AppPath => Environment.ProcessPath!;
    public bool SystemMode {get;private set;}
    public ProbeResult? LastProbe {get;private set;}
    public async Task<ProbeResult> Test(Profile profile,CancellationToken cancel,DnsSettings? dns=null)
    {
        if(Running)throw new InvalidOperationException("برای تست، اتصال فعلی را متوقف کن.");
        if(File.Exists(StatePath))throw new InvalidOperationException("تنظیمات حفاظت قبلی باقی مانده است. ابتدا «بازگردانی اینترنت مستقیم» را بزن و سپس تست کن.");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        var reservation=new TcpListener(IPAddress.Loopback,0);
        int port;
        try {reservation.Start();port=((IPEndPoint)reservation.LocalEndpoint).Port;}
        finally {reservation.Stop();}
        // A temporary authenticated loopback listener only: no TUN, system proxy,
        // LAN listener, route or firewall commands are used by this branch.
        var options=ConnectionProbe.LocalOptions(port);
        if(dns!=null)options.Dns=dns;
        try {await Start(profile,options,timeout.Token,true);return LastProbe??throw new InvalidOperationException("آزمون اتصال نتیجه نداد.");}
        finally {await StopAsync();}
    }
    public static async Task<JsonObject> Network(string mode,GuardPlan? plan=null,CancellationToken cancel=default)
    {
        string? planPath=null;
        try {
            if(plan!=null) {
                PrivateStore.SecureDirectory(PrivateStore.Root);
                planPath=Path.Combine(PrivateStore.Root,"plan-"+Guid.NewGuid().ToString("N")+".json");
                await File.WriteAllTextAsync(planPath,JsonSerializer.Serialize(plan),cancel);
            }
            var start=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"System32","WindowsPowerShell","v1.0","powershell.exe")){
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true
            };
            foreach(var arg in new[]{"-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",ScriptPath,"-Mode",mode})start.ArgumentList.Add(arg);
            if(planPath!=null){start.ArgumentList.Add("-PlanPath");start.ArgumentList.Add(planPath);}
            using var p=System.Diagnostics.Process.Start(start)??throw new InvalidOperationException("اجرای تنظیم شبکه ممکن نشد.");
            var output=p.StandardOutput.ReadToEndAsync(cancel);var error=p.StandardError.ReadToEndAsync(cancel);
            // Mutation commands must finish or leave their durable journal for recovery; do not kill them mid-transaction.
            await p.WaitForExitAsync();
            var o=await output;var e=await error;
            if(p.ExitCode!=0)throw new InvalidOperationException("تنظیم شبکه انجام نشد: "+e.Trim());
            return JsonNode.Parse(o.Trim('\uFEFF',' ','\r','\n'))?.AsObject()??new();
        } finally {if(planPath!=null && File.Exists(planPath))File.Delete(planPath);}
    }
    public static void VerifyCore()
    {
        if(!File.Exists(CorePath))throw new FileNotFoundException("فایل engine/sing-box.exe در کنار برنامه نیست.");
        using var s=File.OpenRead(CorePath);var hash=Convert.ToHexString(SHA256.HashData(s));
        if(hash!="3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C")
            throw new InvalidOperationException("هش هسته با نسخه بررسی‌شده مطابقت ندارد؛ بسته را دوباره استخراج کن.");
        var dll=Path.Combine(Path.GetDirectoryName(CorePath)!,"libcronet.dll");
        if(!File.Exists(dll))throw new FileNotFoundException("فایل libcronet.dll در پوشه engine نیست.");
        using var d=File.OpenRead(dll);
        if(Convert.ToHexString(SHA256.HashData(d))!="605AF9EFEB8DAEAB3926F6C3F34E0F075EDF31645E2952BE2E2A5DCA13A97FC2")
            throw new InvalidOperationException("هش کتابخانه همراه هسته مطابقت ندارد.");
    }
    public async Task Start(Profile profile,ConnectOptions options,CancellationToken cancel,bool isProbe=false)
    {
        if(Running)throw new InvalidOperationException("اتصال قبلی را متوقف کن.");
        var traffic=TrafficApi.Create(options.ListenPort);
        do {options.HealthPort=TrafficApi.Create(options.ListenPort).Port;}while(options.HealthPort==traffic.Port);
        options.HealthPassword=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        trafficMeter?.Dispose();trafficMeter=null;Usage=null;UsageIsProbe=isProbe;TrafficChanged?.Invoke();
        lock(logLock){recentErrors.Clear();safeLog=new(profile,options,traffic.Secret,options.HealthPassword);}
        VerifyCore();options.Validate();SystemMode=options.SystemMode;LastProbe=null;stopping=false;
        if(options.SystemMode && !IsAdmin)throw new InvalidOperationException("حالت کل سیستم به اجرای Administrator نیاز دارد.");
        if(!options.SystemMode && File.Exists(StatePath))throw new InvalidOperationException("ابتدا حفاظت قبلی کل سیستم را با دکمه بازگردانی آزاد کن.");
        Status?.Invoke("یافتن سرور با DNS رمزگذاری‌شده…");
        var pins=await Configuration.ResolveRemotes(profile,cancel);
        var plan=new GuardPlan { CorePath=CorePath, AppPath=AppPath,Remotes=pins,ExtraPeers=ConnectOptions.ParseIps(options.ManagementPeers),LanClients=ConnectOptions.ParseIps(options.LanClients),ListenAddress=options.ListenAddress,ListenPort=options.ListenPort };
        plan.AllowCoreDirect=options.Routing.AllowsDirect;
        if(!options.Dns.ViaProxy && (!options.Dns.UseProxyResolver || options.Routing.AllowsDirect))plan.Remotes=[..pins,new RemotePin(options.Dns.Server,options.Dns.Server,options.Dns.Port,options.Dns.Protocol=="udp"?"UDP":"TCP")];
        string[] peers=plan.ExtraPeers;
        if(options.SystemMode) {
            Status?.Invoke("بررسی مسیر RDP…");
            var inspect=await Network("Inspect",cancel:cancel);
            peers=peers.Concat(inspect["Peers"]!.AsArray().Select(n=>n!.GetValue<string>())).Distinct().ToArray();
            if(!options.ConsoleAvailable)throw new InvalidOperationException("قبل از اتصال کل سیستم، دسترسی به کنسول پنل سرور را تأیید کن.");
        }
        PrivateStore.SecureDirectory(PrivateStore.Root);
        runtime=Path.Combine(PrivateStore.Root,"runtime-"+Guid.NewGuid().ToString("N")+".json");
        var config=Configuration.Build(profile,options,pins,peers,traffic);
        await File.WriteAllTextAsync(runtime,config.ToJsonString(JsonTools.Options),cancel);
        Status?.Invoke("اعتبارسنجی کانفیگ…");
        await Check(runtime,cancel);
        if(options.SystemMode) {
            Status?.Invoke("حفظ RDP و فعال‌سازی حفاظت فایروال…");
            var armed=await Network("Arm",plan);
            // Rebuild using all peers retained in the persistent recovery journal.
            peers=armed["Peers"]!.AsArray().Select(n=>n!.GetValue<string>()).ToArray();
            await File.WriteAllTextAsync(runtime,Configuration.Build(profile,options,pins,peers,traffic).ToJsonString(JsonTools.Options),cancel);
        } else if(options.ListenAddress!="127.0.0.1") {
            if(!IsAdmin)throw new InvalidOperationException("بازکردن دسترسی شبکه داخلی به Administrator نیاز دارد.");
            await Network("LanAdd",plan);
        }
        cancel.ThrowIfCancellationRequested();
        Status?.Invoke("راه‌اندازی اتصال…");
        var psi=new ProcessStartInfo(CorePath){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true,WorkingDirectory=Path.GetDirectoryName(CorePath)!};
        foreach(var arg in new[]{"run","-c",runtime})psi.ArgumentList.Add(arg);
        Process=new Process {StartInfo=psi,EnableRaisingEvents=true};
        Process.OutputDataReceived+=(_,e)=>ReadLog(e.Data);Process.ErrorDataReceived+=(_,e)=>ReadLog(e.Data);
        Process.Exited+=(_,_)=>{if(!stopping){trafficMeter?.Dispose();Status?.Invoke(SystemMode?"هسته متوقف شد؛ اینترنت مستقیم همچنان قفل است.":"پروکسی محلی متوقف شد.");TrafficChanged?.Invoke();Stopped?.Invoke();}};
        if(!Process.Start())throw new InvalidOperationException("اجرای هسته ممکن نشد.");
        job=CreateKillJob(Process);
        Process.BeginOutputReadLine();Process.BeginErrorReadLine();
        var meter=new TrafficMeter(traffic);trafficMeter=meter;
        meter.Changed+=reading=>{if(ReferenceEquals(trafficMeter,meter)){Usage=reading;TrafficChanged?.Invoke();}};
        meter.TransferObserved+=entry=>{if(ReferenceEquals(trafficMeter,meter))Log?.Invoke(entry with {Message=safeLog!.Redact(entry.Message),Domain=safeLog.Redact(entry.Domain)});};
        meter.Start();
        if(options.SystemMode) {
            bool ready=false;
            for(int i=0;i<20;i++) {
                cancel.ThrowIfCancellationRequested();if(Process.HasExited)throw new InvalidOperationException("هسته پیش از آماده‌شدن تونل متوقف شد؛ گزارش را ببین.");
                try {await Network("TunReady");ready=true;break;} catch {await Task.Delay(500,cancel);}
            }
            if(!ready)throw new InvalidOperationException("کارت تونل آماده نشد؛ حفاظت فایروال باقی مانده است.");
            await Network("Verify");
        }
        var healthPort=options.HealthPort;
        bool listening=false;
        for(int i=0;i<60;i++) {
            cancel.ThrowIfCancellationRequested();
            if(Process.HasExited)throw new InvalidOperationException("هسته پیش از آماده‌شدن پروکسی متوقف شد؛ گزارش را ببین.");
            try {using var probe=new TcpClient();await probe.ConnectAsync(IPAddress.Loopback,healthPort,cancel);listening=true;break;}
            catch(SocketException){await Task.Delay(100,cancel);}
        }
        if(!listening)throw new InvalidOperationException("پورت پروکسی محلی در زمان مقرر آماده نشد.");
        using(var client=new HttpClient(new HttpClientHandler {
            UseProxy=true,AllowAutoRedirect=false,Proxy=new WebProxy("http://127.0.0.1:"+healthPort) { Credentials=new NetworkCredential("health",options.HealthPassword) }
        }){Timeout=TimeSpan.FromSeconds(35),MaxResponseContentBufferSize=65536}) {
            Status?.Invoke("آزمایش خروجی امن…");
            LastProbe=await ConnectionProbe.MeasureAsync(client,cancel);
            var address=LastProbe.ExitAddress;
            Log?.Invoke(new(DateTime.Now,"رویداد","", "آزمون نام دامنه و HTTPS از تونل موفق شد. IP خروجی: "+address));
            Status?.Invoke("متصل • IP خروجی "+address);
        }
    }
    private void ReadLog(string? raw)
    {
        if(raw==null)return;
        LogEntry entry;
        lock(logLock) {
            entry=safeLog!.Parse(raw);
            if(entry.Level=="خطا") {recentErrors.Enqueue(entry.Message);while(recentErrors.Count>12)recentErrors.Dequeue();}
        }
        Log?.Invoke(entry);
    }
    public string ExplainFailure(Exception error)
    {
        lock(logLock)return ConnectionFailure.Describe(error,recentErrors,s=>safeLog?.Redact(s)??s);
    }
    public async Task Check(string path,CancellationToken cancel=default)
    {
        var start=new ProcessStartInfo(CorePath){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};
        foreach(var arg in new[]{"check","-c",path})start.ArgumentList.Add(arg);
        using var p=System.Diagnostics.Process.Start(start)!;var output=p.StandardOutput.ReadToEndAsync(cancel);var err=p.StandardError.ReadToEndAsync(cancel);
        await p.WaitForExitAsync(cancel); var detail=(await output)+(await err);
        if(p.ExitCode!=0)throw new InvalidOperationException("کانفیگ پذیرفته نشد: "+(safeLog?.Redact(detail)??"خطای اعتبارسنجی"));
    }
    public void Stop()
    {
        stopping=true;
        var meter=trafficMeter;trafficMeter=null;meter?.Dispose();
        try {if(Process is {HasExited:false}){Process.Kill(true);Process.WaitForExit(5000);}} catch { }
        Process?.Dispose();Process=null;
        if(job!=IntPtr.Zero){CloseHandle(job);job=IntPtr.Zero;}
        if(runtime!=null && File.Exists(runtime))File.Delete(runtime);runtime=null;
        TrafficChanged?.Invoke();
    }
    public async Task StopAsync()
    {
        var meter=trafficMeter;
        if(meter!=null && Running) {
            using var timeout=new CancellationTokenSource(TimeSpan.FromMilliseconds(750));
            try {await meter.RefreshAsync(timeout.Token);}catch { /* Retain the last successful sample. */ }
        }
        Stop();
    }
    public void Dispose()=>Stop();
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attributes,string? name);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job,int info,IntPtr data,uint size);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll")] internal static extern bool CloseHandle(IntPtr handle);
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits { public long PerProcess,PerJob;public uint Flags; public UIntPtr Min,Max;public uint Active;public UIntPtr Affinity;public uint Priority,Scheduling; }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters { public ulong A,B,C,D,E,F; }
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits { public BasicLimits Basic;public IoCounters Io;public UIntPtr ProcessMemory,JobMemory,PeakProcess,PeakJob; }
    internal static IntPtr CreateKillJob(Process p) {
        var handle=CreateJobObject(IntPtr.Zero,null);var limits=new ExtendedLimits {Basic=new BasicLimits {Flags=0x2000}};
        int size=Marshal.SizeOf<ExtendedLimits>();var memory=Marshal.AllocHGlobal(size);
        try {Marshal.StructureToPtr(limits,memory,false);if(handle==IntPtr.Zero || !SetInformationJobObject(handle,9,memory,(uint)size) || !AssignProcessToJobObject(handle,p.Handle)){if(handle!=IntPtr.Zero)CloseHandle(handle);p.Kill(true);throw new InvalidOperationException("کنترل توقف هسته آماده نشد.");}return handle;}
        finally {Marshal.FreeHGlobal(memory);}
    }
}
