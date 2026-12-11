using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
namespace Sepehr.Core;
public sealed class Profile
{
    public string CountryCode {get;set;}="";
    public DateTimeOffset? CountryCheckedAt {get;set;}
    public string CountryLabel=>CountryCode.Length>0?CountryInfo.Name(CountryCode):CountryCheckedAt==null?"کشور بررسی نشده":"کشور نامشخص";
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public string Kind { get; set; } = "";
    public JsonObject Outbound { get; set; } = new();
    public bool IsEndpoint { get; set; }
    public bool SupportsUdp { get; set; }
    public List<string> Notes { get; set; } = [];
    public bool NeedsCredentials { get; set; }
    public string Display => $"{Name}  ·  {Kind}";
    public override string ToString() => Display;
    public IEnumerable<(string Host, int Port, string Network)> Remotes()
    {
        if (Kind == "WireGuard")
            foreach (var p in Outbound["peers"]!.AsArray())
                yield return (p!["address"]!.GetValue<string>(), p["port"]!.GetValue<int>(), "UDP");
        else if (Outbound["servers"] is JsonArray servers)
            foreach (var p in servers)
                yield return (p!["server"]!.GetValue<string>(), p["server_port"]!.GetValue<int>(), p["network"]?.GetValue<string>() == "tcp" ? "TCP" : "UDP");
        else yield return (Outbound["server"]!.GetValue<string>(), Outbound["server_port"]!.GetValue<int>(), "TCP");
    }
}
public sealed class ConnectOptions
{
    [System.Text.Json.Serialization.JsonIgnore] public int HealthPort {get;set;}
    [System.Text.Json.Serialization.JsonIgnore] public string HealthPassword {get;set;}="";
    public DnsSettings Dns {get;set;}=new();
    public RoutingSettings Routing {get;set;}=new();
    public bool SystemMode { get; set; } = true;
    public string ListenAddress { get; set; } = "127.0.0.1";
    public int ListenPort { get; set; } = 2080;
    public string LocalUsername { get; set; } = "";
    public string LocalPassword { get; set; } = "";
    public string LanClients { get; set; } = "";
    public string ManagementPeers { get; set; } = "";
    public bool ConsoleAvailable { get; set; }
    public void Validate()
    {
        Dns.Validate();Routing.Validate();
        if (!IPAddress.TryParse(ListenAddress, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || ip.Equals(IPAddress.Any))
            throw new InvalidOperationException("آدرس پروکسی محلی باید IPv4 مشخص باشد؛ 0.0.0.0 مجاز نیست.");
        if (ListenPort is < 1024 or > 65535) throw new InvalidOperationException("پورت محلی باید بین ۱۰۲۴ و ۶۵۵۳۵ باشد.");
        if (LocalUsername.Length > 0 && LocalPassword.Length < 12) throw new InvalidOperationException("برای احراز هویت محلی، رمز حداقل ۱۲ کاراکتری لازم است.");
        if (!IPAddress.IsLoopback(ip))
        {
            if (ListenPort == 2081) throw new InvalidOperationException("در حالت LAN پورت 2081 برای آزمون محلی رزرو است.");
            var b=ip.GetAddressBytes();
            if (!(b[0]==10 || b[0]==172 && b[1]>=16 && b[1]<=31 || b[0]==192 && b[1]==168)) throw new InvalidOperationException("برای اشتراک شبکه فقط IP خصوصی کارت شبکه مجاز است.");
            if (string.IsNullOrWhiteSpace(LocalUsername) || LocalPassword.Length < 12)
                throw new InvalidOperationException("برای شبکه داخلی، نام کاربری و رمز حداقل ۱۲ کاراکتری لازم است.");
            if (string.IsNullOrWhiteSpace(LanClients)) throw new InvalidOperationException("IP مجاز کلاینت‌های شبکه داخلی را وارد کن.");
        }
        ParseIps(LanClients); ParseIps(ManagementPeers);
    }
    public static string[] ParseIps(string value) => value.Split([',', ';', ' ', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
        .Select(s => IPAddress.TryParse(s, out var ip) && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
            ? ip.ToString() : throw new InvalidOperationException("فهرست استثناها فقط IP مشخص می‌پذیرد، نه دامنه یا بازه: " + s)).Distinct().ToArray();
}
public sealed class GuardPlan
{
    public bool AllowCoreDirect {get;set;}
    public string CorePath { get; set; } = "";
    public string AppPath { get; set; } = "";
    public List<RemotePin> Remotes { get; set; } = [];
    public string[] ExtraPeers { get; set; } = [];
    public string[] LanClients { get; set; } = [];
    public string ListenAddress { get; set; } = "127.0.0.1";
    public int ListenPort { get; set; } = 2080;
}
public sealed record RemotePin(string Host, string Address, int Port, string Network);
public static class JsonTools
{
    public static readonly JsonSerializerOptions Options = new() { WriteIndented = true };
    public static JsonArray Array(IEnumerable<string> values) => new(values.Select(x => JsonValue.Create(x)).ToArray());
}
