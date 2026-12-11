using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
namespace Sepehr.Core;

public sealed record TrafficApi(int Port,string Secret)
{
    public static TrafficApi Create(int proxyPort)
    {
        // The core binds the port after configuration validation; a collision fails startup.
        for(int i=0;i<10;i++) {
            var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
            int port=((IPEndPoint)listener.LocalEndpoint).Port;listener.Stop();
            if(port!=proxyPort && port!=2081)return new(port,Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        }
        throw new InvalidOperationException("پورت آزاد برای دریافت آمار پیدا نشد.");
    }
    public JsonObject Configuration()
    {
        if(Port is <1024 or >65535 || Secret.Length<32 || Secret.Any(c=>!char.IsAsciiLetterOrDigit(c)))throw new InvalidOperationException("تنظیمات آمار محلی معتبر نیست.");
        return new JsonObject { ["clash_api"]=new JsonObject {
            ["external_controller"]="127.0.0.1:"+Port, ["secret"]=Secret,
            ["access_control_allow_origin"]=JsonTools.Array(["http://127.0.0.1"]),
            ["access_control_allow_private_network"]=false
        }};
    }
}
public sealed record TrafficTotals(long Upload,long Download)
{
    public decimal Total=>(decimal)Upload+Download;
    public static TrafficTotals Parse(string json)
    {
        using var doc=JsonDocument.Parse(json);
        long Read(string name)=>doc.RootElement.ValueKind==JsonValueKind.Object && doc.RootElement.TryGetProperty(name,out var v) && v.ValueKind==JsonValueKind.Number && v.TryGetInt64(out long n) && n>=0?n:throw new FormatException("پاسخ آمار مصرف معتبر نیست.");
        return new(Read("uploadTotal"),Read("downloadTotal"));
    }
    public static string Format(decimal bytes)
    {
        string[] units=["B","KB","MB","GB","TB","PB","EB"];
        int i=0;while(bytes>=1000 && i<units.Length-1){bytes/=1000;i++;}
        return bytes.ToString(i==0?"0":"0.00",CultureInfo.InvariantCulture)+" "+units[i];
    }
}
public sealed record TrafficReading(TrafficTotals? Totals,bool Available,DateTimeOffset? UpdatedAt);
public sealed class TrafficMeter : IDisposable
{
    readonly HttpClient client;
    readonly CancellationTokenSource stop=new();
    readonly SemaphoreSlim gate=new(1,1);
    Task? loop;
    TrafficReading current=new(null,false,null);
    readonly HashSet<string> reported=[];
    readonly Queue<string> reportOrder=[];
    public TrafficReading Current=>Volatile.Read(ref current);
    public event Action<TrafficReading>? Changed;
    public event Action<LogEntry>? TransferObserved;
    public TrafficMeter(TrafficApi api)
    {
        api.Configuration();
        client=new HttpClient(new HttpClientHandler{UseProxy=false,AllowAutoRedirect=false}) {
            BaseAddress=new Uri("http://127.0.0.1:"+api.Port+"/"),Timeout=TimeSpan.FromSeconds(2),MaxResponseContentBufferSize=8*1024*1024
        };
        client.DefaultRequestHeaders.Authorization=new AuthenticationHeaderValue("Bearer",api.Secret);
    }
    public void Start()=>loop??=RunAsync();
    public async Task<TrafficReading> RefreshAsync(CancellationToken cancel)
    {
        await gate.WaitAsync(cancel).ConfigureAwait(false);
        try {
            var json=await client.GetStringAsync("connections",cancel).ConfigureAwait(false);
            var totals=TrafficTotals.Parse(json);
            // These are cumulative core counters, including already closed connections.
            // Repeated samples replace the totals; never integrate rate samples or add totals twice.
            if(Current.Totals is {} previous)totals=new(Math.Max(previous.Upload,totals.Upload),Math.Max(previous.Download,totals.Download));
            var reading=new TrafficReading(totals,true,DateTimeOffset.Now);
            Volatile.Write(ref current,reading);Changed?.Invoke(reading);ObserveTransfers(json);return reading;
        } finally {gate.Release();}
    }
    void ObserveTransfers(string json)
    {
        using var doc=JsonDocument.Parse(json);
        if(!doc.RootElement.TryGetProperty("connections",out var connections) || connections.ValueKind!=JsonValueKind.Array)return;
        foreach(var c in connections.EnumerateArray()) {
            if(!c.TryGetProperty("id",out var idValue) || idValue.ValueKind!=JsonValueKind.String)continue;
            var id=idValue.GetString()!;
            if(reported.Contains(id) || !c.TryGetProperty("upload",out var up) || !up.TryGetInt64(out long uploaded) || uploaded<=0 || !c.TryGetProperty("download",out var down) || !down.TryGetInt64(out long downloaded) || downloaded<=0)continue;
            if(!c.TryGetProperty("metadata",out var metadata))continue;
            string Text(string key)=>metadata.TryGetProperty(key,out var v)&&v.ValueKind==JsonValueKind.String?v.GetString()??"":"";
            var domain=Text("host");if(domain.Length==0)domain=Text("destinationIP");
            var route=c.TryGetProperty("chains",out var chains) && chains.ValueKind==JsonValueKind.Array && chains.EnumerateArray().Any(v=>v.ValueKind==JsonValueKind.String && v.GetString()=="direct")?"مستقیم":"VPN / پروکسی";
            var app=System.IO.Path.GetFileName(Text("processPath"));
            reported.Add(id);reportOrder.Enqueue(id);while(reportOrder.Count>4096)reported.Remove(reportOrder.Dequeue());
            TransferObserved?.Invoke(new(DateTime.Now,"موفق",domain,"ارسال و دریافت داده تأیید شد • "+Text("network")+" • "+(app.Length==0?"برنامه نامشخص":app)+" • "+domain+":"+Text("destinationPort"),route));
        }
    }
    async Task RunAsync()
    {
        try {
            while(!stop.IsCancellationRequested) {
                try {await RefreshAsync(stop.Token).ConfigureAwait(false);}
                catch(OperationCanceledException) when(stop.IsCancellationRequested){break;}
                catch(Exception) {
                    var reading=Current with {Available=false};Volatile.Write(ref current,reading);Changed?.Invoke(reading);
                }
                await Task.Delay(1000,stop.Token).ConfigureAwait(false);
            }
        }catch(OperationCanceledException) when(stop.IsCancellationRequested){}
    }
    public void Dispose(){stop.Cancel();client.Dispose();}
}
