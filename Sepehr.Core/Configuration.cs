using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
namespace Sepehr.Core;
public static class Configuration
{
    public const string TunName = "SepehrTun";
    public static JsonObject Build(Profile profile, ConnectOptions options, IReadOnlyList<RemotePin> pins, IEnumerable<string> managementPeers)
    {
        options.Validate();
        if(profile.NeedsCredentials && (string.IsNullOrEmpty(profile.Outbound["username"]?.GetValue<string>()) || string.IsNullOrEmpty(profile.Outbound["password"]?.GetValue<string>())))
            throw new InvalidOperationException("نام کاربری و رمز OpenVPN لازم است.");
        var outbound = (JsonObject)profile.Outbound.DeepClone();
        string Pin(string host,int port,string network) => pins.FirstOrDefault(p=>p.Host.Equals(host,StringComparison.OrdinalIgnoreCase) && p.Port==port && p.Network==network)?.Address
            ?? throw new InvalidOperationException("IP سرور اتصال مشخص نشده است.");
        if(profile.Kind=="WireGuard")
            foreach(var peer in outbound["peers"]!.AsArray()) peer!["address"]=Pin(peer["address"]!.GetValue<string>(),peer["port"]!.GetValue<int>(),"UDP");
        else if(outbound["servers"] is JsonArray servers)
            foreach(var server in servers) server!["server"]=Pin(server["server"]!.GetValue<string>(),server["server_port"]!.GetValue<int>(),server["network"]!.GetValue<string>()=="tcp"?"TCP":"UDP");
        else outbound["server"]=Pin(outbound["server"]!.GetValue<string>(),outbound["server_port"]!.GetValue<int>(),"TCP");

        JsonObject Mixed(string tag,string listen,int port,bool auth) {
            var m=new JsonObject { ["type"]="mixed", ["tag"]=tag, ["listen"]=listen, ["listen_port"]=port, ["set_system_proxy"]=false };
            if(auth && options.LocalUsername.Length>0) m["users"]=new JsonArray(new JsonObject { ["username"]=options.LocalUsername, ["password"]=options.LocalPassword });
            return m;
        }
        var inbounds=new JsonArray(Mixed("local",options.ListenAddress,options.ListenPort,true));
        if(!IPAddress.IsLoopback(IPAddress.Parse(options.ListenAddress)))
            inbounds.Add(Mixed("health","127.0.0.1",2081,false));
        if(options.SystemMode)
        {
            var excludes=managementPeers.Concat(ConnectOptions.ParseIps(options.LanClients)).Concat(pins.Select(p=>p.Address)).Distinct().Select(ip=>ip+(ip.Contains(':')?"/128":"/32"));
            inbounds.Add(new JsonObject {
                ["type"]="tun", ["tag"]="tun", ["interface_name"]=TunName,
                ["address"]=JsonTools.Array(["172.29.254.1/30","fd8a:9b:7c::1/126"]),
                ["mtu"]=1400, ["stack"]="mixed", ["auto_route"]=true, ["strict_route"]=true,
                ["dns_mode"]="hijack", ["route_exclude_address"]=JsonTools.Array(excludes)
            });
        }
        var rules=new JsonArray();
        if(!IPAddress.IsLoopback(IPAddress.Parse(options.ListenAddress))) {
            rules.Add(new JsonObject {
                ["type"]="logical", ["mode"]="and", ["rules"]=new JsonArray(
                    new JsonObject { ["inbound"]=JsonTools.Array(["local"]) },
                    new JsonObject { ["source_ip_cidr"]=JsonTools.Array(ConnectOptions.ParseIps(options.LanClients).Select(i=>i+(i.Contains(':')?"/128":"/32"))), ["invert"]=true }),
                ["action"]="reject"
            });
        }
        rules.Add(new JsonObject { ["port"]=53, ["action"]="hijack-dns" });
        rules.Add(new JsonObject { ["action"]="sniff", ["timeout"]="500ms" });
        rules.Add(new JsonObject { ["ip_version"]=6, ["action"]="reject" });
        if(!profile.SupportsUdp) rules.Add(new JsonObject { ["network"]="udp", ["action"]="reject" });
        // Resolve domain destinations with our proxied DoH, rather than delegating to an HTTP/SOCKS provider's resolver.
        rules.Add(new JsonObject { ["action"]="resolve", ["strategy"]="ipv4_only" });
        return new JsonObject {
            ["log"]=new JsonObject { ["level"]="info", ["timestamp"]=true, ["disabled"]=false },
            ["dns"]=new JsonObject {
                ["servers"]=new JsonArray(new JsonObject {
                    ["type"]="https", ["tag"]="secure-dns", ["server"]="1.1.1.1", ["server_port"]=443,
                    ["path"]="/dns-query", ["tls"]=new JsonObject { ["enabled"]=true, ["server_name"]="cloudflare-dns.com" }, ["detour"]="proxy"
                }),
                ["final"]="secure-dns", ["strategy"]="ipv4_only"
            },
            ["inbounds"]=inbounds,
            ["outbounds"]=profile.IsEndpoint ? new JsonArray() : new JsonArray(outbound),
            ["endpoints"]=profile.IsEndpoint ? new JsonArray(outbound) : new JsonArray(),
            // TUN needs interface binding to avoid routing back into itself. Local mode
            // must respect the OS route, including an existing VPN's virtual adapter.
            ["route"]=new JsonObject { ["rules"]=rules, ["final"]="proxy", ["auto_detect_interface"]=options.SystemMode, ["default_domain_resolver"]="secure-dns" }
        };
    }

    public static async Task<List<RemotePin>> ResolveRemotes(Profile profile,CancellationToken cancel)
    {
        var pins=new List<RemotePin>();
        foreach(var remote in profile.Remotes())
        {
            string ip;
            if(IPAddress.TryParse(remote.Host,out var parsed))
            {
                if(parsed.AddressFamily!=AddressFamily.InterNetwork) throw new InvalidOperationException("این نسخه برای IP خارجی سرور به IPv4 نیاز دارد.");
                ip=parsed.ToString();
            }
            else
            {
                // Bootstrap only provider hostnames via a TLS-authenticated DoH connection pinned to an IP.
                // Does not consult the OS resolver, and is never used for browsing destinations.
                using var handler=new SocketsHttpHandler { UseProxy=false, ConnectCallback=async (ctx,ct)=>{
                    var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
                    try { await socket.ConnectAsync(IPAddress.Parse("1.1.1.1"),443,ct); return new NetworkStream(socket,true); }
                    catch { socket.Dispose(); throw; }
                }};
                using var client=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(15)};
                client.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
                var name=new System.Globalization.IdnMapping().GetAscii(remote.Host);
                var body=await client.GetStringAsync("https://cloudflare-dns.com/dns-query?name="+Uri.EscapeDataString(name)+"&type=A",cancel);
                using var doc=JsonDocument.Parse(body);
                if(doc.RootElement.GetProperty("Status").GetInt32()!=0 || !doc.RootElement.TryGetProperty("Answer",out var answers)) throw new InvalidOperationException("نام سرور پروکسی با DNS امن پیدا نشد.");
                ip=answers.EnumerateArray().Where(a=>a.GetProperty("type").GetInt32()==1).Select(a=>a.GetProperty("data").GetString()).FirstOrDefault(s=>IPAddress.TryParse(s,out var a)&&a.AddressFamily==AddressFamily.InterNetwork)
                    ?? throw new InvalidOperationException("سرور پروکسی آدرس IPv4 ندارد.");
            }
            pins.Add(new(remote.Host,ip,remote.Port,remote.Network));
        }
        return pins.Distinct().ToList();
    }
}
