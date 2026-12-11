using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
namespace Sepehr.Core;
public static class Importers
{
    public static Profile Proxy(string input)
    {
        input = input.Trim();
        var markdown = Regex.Match(input, @"^\[[\s\S]*?\]\(([^\r\n]+)\)$");
        if (markdown.Success) input = markdown.Groups[1].Value;
        input = input.Trim('<', '>');
        if (input.Length > 8192 || input.Any(char.IsControl) || !Uri.TryCreate(input, UriKind.Absolute, out var uri))
            throw new FormatException("لینک معتبر HTTP، HTTPS یا SOCKS5 وارد کن.");
        if (uri.Scheme is not ("http" or "https" or "socks5")) throw new FormatException("این بخش فقط لینک HTTP، HTTPS و SOCKS5 می‌پذیرد.");
        if (uri.AbsolutePath is not ("" or "/") || uri.Query.Length != 0) throw new FormatException("لینک پروکسی نباید مسیر یا query داشته باشد.");
        var host = uri.IdnHost;
        if (host.Length == 0) throw new FormatException("آدرس سرور خالی است.");
        int port = uri.Port;
        if (port < 1 || port > 65535) throw new FormatException("پورت پروکسی را در لینک مشخص کن.");
        var credentials = uri.UserInfo.Split(':', 2);
        var user = Uri.UnescapeDataString(credentials[0]);
        var pass = credentials.Length == 2 ? Uri.UnescapeDataString(credentials[1]) : "";
        if (user.Any(char.IsControl) || pass.Any(char.IsControl)) throw new FormatException("نام کاربری یا رمز شامل کاراکتر غیرمجاز است.");
        var outbound = new JsonObject { ["type"] = uri.Scheme == "socks5" ? "socks" : "http", ["tag"] = "proxy", ["server"] = host, ["server_port"] = port };
        if (user.Length > 0) { outbound["username"] = user; outbound["password"] = pass; }
        if (uri.Scheme == "socks5") { outbound["version"] = "5"; outbound["network"] = "tcp"; }
        if (uri.Scheme == "https") outbound["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = host };
        return new Profile {
            Name = $"{host}:{port}", Kind = uri.Scheme.ToUpperInvariant(), Outbound = outbound, SupportsUdp = false,
            Notes = ["UDP و QUIC برای این پروفایل مسدود می‌شوند؛ ترافیک TCP از پروکسی عبور می‌کند.",
                uri.Scheme == "http" || uri.Scheme == "socks5" ? "خود ارتباط با این پروکسی رمزگذاری‌شده نیست؛ HTTPS سایت‌ها همچنان رمزگذاری می‌شود." : "اعتبار گواهی TLS پروکسی بررسی می‌شود."]
        };
    }
    public static Profile WireGuard(string text, string name)
    {
        if (text.Length > 1024 * 1024) throw new FormatException("فایل بیش از حد بزرگ است.");
        var iface = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var peer = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string>? section = null; int peers = 0;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Split('#', 2)[0].Trim();
            if (line.Length == 0 || line.StartsWith(';')) continue;
            if (line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase)) { section = iface; continue; }
            if (line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase)) { if (++peers > 1) throw new FormatException("در این نسخه فایل WireGuard باید یک Peer داشته باشد."); section = peer; continue; }
            var parts = line.Split('=', 2, StringSplitOptions.TrimEntries);
            if (section == null || parts.Length != 2 || !section.TryAdd(parts[0], parts[1])) throw new FormatException("ساختار WireGuard نامعتبر یا گزینه تکراری است.");
        }
        CheckKeys(iface, ["PrivateKey", "Address", "DNS", "MTU", "ListenPort"], "WireGuard Interface");
        CheckKeys(peer, ["PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"], "WireGuard Peer");
        static string Required(Dictionary<string,string> data, string key) => data.TryGetValue(key,out var v) ? v : throw new FormatException("گزینه لازم وجود ندارد: " + key);
        static string Key(string value) { try { if (Convert.FromBase64String(value).Length == 32) return value; } catch { } throw new FormatException("کلید WireGuard معتبر نیست."); }
        var addresses = Required(iface, "Address").Split(',', StringSplitOptions.TrimEntries); foreach (var a in addresses) ValidateCidr(a);
        if (!addresses.Any(a => !a.Contains(':'))) throw new FormatException("این نسخه برای تونل به آدرس IPv4 نیاز دارد.");
        var allowed = Required(peer, "AllowedIPs").Split(',', StringSplitOptions.TrimEntries); foreach (var a in allowed) ValidateCidr(a);
        if (!allowed.Contains("0.0.0.0/0")) throw new FormatException("برای عبور اینترنت، AllowedIPs باید شامل 0.0.0.0/0 باشد؛ مقدار فایل خودکار گسترش داده نمی‌شود.");
        if (!Uri.TryCreate("udp://" + Required(peer,"Endpoint"), UriKind.Absolute, out var ep) || ep.Port < 1 || ep.Port > 65535 || ep.UserInfo.Length > 0 || ep.Query.Length > 0 || ep.AbsolutePath is not ("/" or "")) throw new FormatException("Endpoint فایل WireGuard معتبر نیست.");
        var p = new JsonObject { ["address"] = ep.IdnHost, ["port"] = ep.Port, ["public_key"] = Key(Required(peer,"PublicKey")), ["allowed_ips"] = JsonTools.Array(allowed) };
        if (peer.TryGetValue("PresharedKey", out var psk)) p["pre_shared_key"] = Key(psk);
        if (peer.TryGetValue("PersistentKeepalive", out var keepalive)) p["persistent_keepalive_interval"] = Int(keepalive, 0, 65535);
        var outbound = new JsonObject { ["type"] = "wireguard", ["tag"] = "proxy", ["system"] = false, ["address"] = JsonTools.Array(addresses), ["private_key"] = Key(Required(iface,"PrivateKey")), ["peers"] = new JsonArray(p), ["mtu"] = iface.TryGetValue("MTU", out var mtu) ? Int(mtu,1280,9000) : 1408 };
        return new Profile { Name = name, Kind = "WireGuard", Outbound = outbound, IsEndpoint = true, SupportsUdp = true,
            Notes = ["DNS فایل با DNS رمزگذاری‌شده داخل تونل جایگزین می‌شود. IPv6 خروجی در این نسخه مسدود است.", "اسکریپت‌های PreUp و PostUp و گزینه‌های ناشناخته پذیرفته نمی‌شوند؛ ListenPort محلی توسط برنامه انتخاب می‌شود."] };
    }
    public static Profile OpenVpn(string text, string name, string? sourceDirectory = null)
    {
        if (text.Length > 1024 * 1024) throw new FormatException("فایل بیش از حد بزرگ است.");
        var blocks = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        text = Regex.Replace(text, @"(?ms)^\s*<([a-zA-Z0-9-]+)>\s*\r?\n(.*?)^\s*</\1>\s*$", m => {
            if (!blocks.TryAdd(m.Groups[1].Value, m.Groups[2].Value.Trim())) throw new FormatException("بخش تکراری در فایل OpenVPN.");
            return "";
        });
        CheckKeys(blocks, ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "auth-user-pass"], "OpenVPN block");
        var tls = new JsonObject { ["version_min"] = "1.2", ["remote_certificate_tls"] = "server", ["certificate_profile"] = "preferred" };
        var ep = new JsonObject { ["type"] = "openvpn-client", ["tag"] = "proxy", ["system"] = false, ["mode"] = "tls", ["allow_compression"] = "no", ["tls"] = tls };
        var remotes = new List<string[]>(); var notes = new List<string>(); string network = "udp", direction = ""; bool needsAuth = blocks.ContainsKey("auth-user-pass");
        var seen = new HashSet<string>();
        foreach(var raw in text.Split('\n'))
        {
            var line = raw.Trim(); if(line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
            var tokens = Regex.Matches(line, "\"([^\"]*)\"|'([^']*)'|([^\\s]+)").Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value).ToArray();
            var key = tokens[0].TrimStart('-').ToLowerInvariant(); var v = tokens.Skip(1).ToArray();
            string Arg(int i = 0) => v.Length > i ? v[i] : throw new FormatException("مقدار گزینه ناقص است: " + key);
            if (key != "remote" && !seen.Add(key)) throw new FormatException("گزینه تکراری پشتیبانی نمی‌شود: " + key);
            switch(key)
            {
                case "remote": if(v.Length is < 1 or > 3) throw new FormatException("remote نامعتبر است."); remotes.Add(v); break;
                case "proto": network = Network(Arg()); break;
                case "dev": if(!Arg().StartsWith("tun",StringComparison.OrdinalIgnoreCase)) throw new FormatException("فقط OpenVPN TUN پشتیبانی می‌شود، نه TAP."); break;
                case "dev-type": if(Arg() != "tun") throw new FormatException("فقط TUN پشتیبانی می‌شود."); break;
                case "ca": case "cert": case "key": case "tls-auth": case "tls-crypt": case "tls-crypt-v2":
                    if (Arg() != "[inline]") { if(blocks.ContainsKey(key)) throw new FormatException("گواهی همزمان inline و فایل است."); blocks[key] = ReadCompanion(sourceDirectory,Arg()); }
                    if (key == "tls-auth" && v.Length > 1) direction = Direction(v[1]); break;
                case "key-direction": direction = Direction(Arg()); break;
                case "auth-user-pass": needsAuth = true; if(v.Length > 0 && v[0] != "[inline]") blocks[key] = ReadCompanion(sourceDirectory,v[0]); break;
                case "remote-cert-tls": if(Arg() != "server") throw new FormatException("بررسی گواهی سرور نباید غیرفعال شود."); break;
                case "verify-x509-name": tls["server_name"] = Arg(); tls["server_name_type"] = v.Length > 1 ? Arg(1) : "subject"; break;
                case "tls-version-min": if(Arg() is not ("1.2" or "1.3")) throw new FormatException("حداقل TLS 1.2 لازم است."); tls["version_min"] = Arg(); break;
                case "tls-version-max": tls["version_max"] = Arg(); break;
                case "data-ciphers": case "ncp-ciphers": ep["data_ciphers"] = JsonTools.Array(Arg().Split(':')); break;
                case "data-ciphers-fallback": ep["data_ciphers_fallback"] = Arg(); break;
                case "cipher": if(Arg() is not ("AES-128-CBC" or "AES-256-CBC" or "AES-128-GCM" or "AES-256-GCM" or "CHACHA20-POLY1305")) throw new FormatException("رمزنگاری قدیمی این فایل پشتیبانی نمی‌شود."); ep["data_ciphers_fallback"] = Arg(); break;
                case "auth": ep["auth"] = Arg(); break;
                case "tun-mtu": ep["mtu"] = Int(Arg(),1280,9000); break;
                case "mssfix": ep["mss_fix"] = v.Length == 0 ? 1450 : Int(Arg(),0,9000); break;
                case "ping": ep["ping_interval"] = Int(Arg(),1,3600)+"s"; break;
                case "ping-restart": ep["ping_restart"] = Int(Arg(),1,3600)+"s"; break;
                case "keepalive": ep["ping_interval"] = Int(Arg(),1,3600)+"s"; ep["ping_restart"] = Int(Arg(1),1,3600)+"s"; break;
                case "reneg-sec": if(Arg()=="0") ep["renegotiate_disabled"] = true; else ep["renegotiate_interval"] = Int(Arg(),1,604800)+"s"; break;
                case "remote-random": ep["remote_random"] = true; break;
                case "comp-lzo": if(v.Length != 1 || Arg() != "no") throw new FormatException("فشرده‌سازی OpenVPN برای پیش‌فرض امن پذیرفته نمی‌شود."); ep["compression_lzo"] = "no"; break;
                case "compress": if(v.Length != 1 || Arg() is not ("stub" or "stub-v2")) throw new FormatException("فشرده‌سازی OpenVPN پذیرفته نمی‌شود."); ep["compression"] = Arg(); break;
                case "allow-compression": if(Arg() != "no") throw new FormatException("فشرده‌سازی باید غیرفعال باشد."); break;
                case "client": case "tls-client": case "nobind": case "persist-key": case "persist-tun": case "auth-nocache": case "pull": case "explicit-exit-notify": case "verb": case "mute": case "resolv-retry": case "connect-retry": case "connect-retry-max": case "connect-timeout":
                    notes.Add(key + ": مدیریت اجرا توسط فیلترشکن آقا ممد انجام می‌شود."); break;
                case "redirect-gateway": case "route": case "route-ipv6": case "dhcp-option": case "block-outside-dns":
                    notes.Add(key + ": مسیرها و DNS توسط حفاظت فیلترشکن آقا ممد مدیریت می‌شوند."); break;
                default: throw new FormatException("گزینه OpenVPN پشتیبانی نمی‌شود و نادیده گرفته نشد: " + key);
            }
        }
        if(remotes.Count == 0) throw new FormatException("فایل OpenVPN باید remote داشته باشد.");
        ep["servers"] = new JsonArray(remotes.Select(r => (JsonNode)new JsonObject { ["server"] = r[0], ["server_port"] = r.Length > 1 ? Int(r[1],1,65535) : 1194, ["network"] = r.Length > 2 ? Network(r[2]) : network }).ToArray());
        foreach(var pair in new[]{("ca","certificate"),("cert","client_certificate"),("key","client_key")}) if(blocks.TryGetValue(pair.Item1,out var value)) tls[pair.Item2] = JsonTools.Array([value]);
        if(tls["certificate"] == null) throw new FormatException("گواهی CA در فایل وجود ندارد؛ فایل دارای <ca> یا ca کنار پروفایل لازم است.");
        if((tls["client_certificate"] == null) != (tls["client_key"] == null)) throw new FormatException("گواهی کلاینت و کلید باید با هم وجود داشته باشند.");
        if(blocks.GetValueOrDefault("key","").Contains("ENCRYPTED")) throw new FormatException("کلید رمزدار OpenVPN در این نسخه پشتیبانی نمی‌شود.");
        var wraps = blocks.Keys.Where(k=>k.StartsWith("tls-")).ToArray(); if(wraps.Length>1) throw new FormatException("چند نوع کنترل TLS همزمان وجود دارد.");
        if(wraps.Length==1) { var w=wraps[0]; var cw=new JsonObject { ["type"] = w.Replace('-','_'), ["key"] = JsonTools.Array([blocks[w]]) }; if(w=="tls-auth" && direction.Length>0)cw["direction"]=direction; tls["control_wrap"] = cw; }
        if(blocks.TryGetValue("auth-user-pass",out var auth)) { var a=auth.Split(['\r','\n'],StringSplitOptions.RemoveEmptyEntries); if(a.Length!=2)throw new FormatException("بخش auth-user-pass باید دو خط داشته باشد."); ep["username"]=a[0]; ep["password"]=a[1]; needsAuth=false; }
        if(tls["server_name"] == null) notes.Add("فایل نام مشخصی برای گواهی سرور تعیین نکرده؛ اعتبار CA و کاربرد گواهی سرور بررسی می‌شود.");
        notes.Add("DNS فایل و مسیرهای سیستم جایگزین می‌شوند؛ ترافیک خروجی IPv6 مسدود است.");
        return new Profile { Name=name, Kind="OpenVPN", Outbound=ep, IsEndpoint=true, SupportsUdp=true, NeedsCredentials=needsAuth, Notes=notes.Distinct().ToList() };
    }
    private static string ReadCompanion(string? folder,string path)
    {
        if(folder==null || Path.IsPathRooted(path)) throw new FormatException("فایل جانبی باید در همان پوشه پروفایل باشد؛ مسیر مطلق پذیرفته نیست.");
        var full=Path.GetFullPath(Path.Combine(folder,path)); var root=Path.GetFullPath(folder)+Path.DirectorySeparatorChar;
        if(!full.StartsWith(root,StringComparison.OrdinalIgnoreCase) || !File.Exists(full) || new FileInfo(full).Length>1024*1024 || (File.GetAttributes(full)&FileAttributes.ReparsePoint)!=0) throw new FormatException("فایل جانبی معتبر در پوشه پروفایل پیدا نشد.");
        return File.ReadAllText(full);
    }
    private static string Network(string value) => value switch { "udp" or "udp4" => "udp", "tcp" or "tcp4" or "tcp-client" or "tcp4-client" => "tcp", _ => throw new FormatException("این نسخه برای اتصال خارجی OpenVPN فقط TCP/UDP روی IPv4 را می‌پذیرد.") };
    private static string Direction(string value) => value switch { "0"=>"server", "1"=>"client", _=>throw new FormatException("key-direction باید صفر یا یک باشد.") };
    private static int Int(string value,int min,int max) => int.TryParse(value,out var n) && n>=min && n<=max ? n : throw new FormatException("مقدار عددی خارج از محدوده است.");
    private static void CheckKeys(Dictionary<string,string> values,string[] allowed,string section) { var unknown=values.Keys.FirstOrDefault(k=>!allowed.Contains(k,StringComparer.OrdinalIgnoreCase)); if(unknown!=null)throw new FormatException($"گزینه پشتیبانی‌نشده {section}: {unknown}"); }
    private static void ValidateCidr(string value) { var a=value.Split('/'); if(a.Length!=2 || !IPAddress.TryParse(a[0],out var ip) || !int.TryParse(a[1],out var prefix) || prefix<0 || prefix>(ip.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork?32:128))throw new FormatException("آدرس CIDR نامعتبر است."); }
}
