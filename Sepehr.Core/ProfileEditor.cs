using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
namespace Sepehr.Core;

public sealed record EditedRemote(string Host, int Port);
public static class ProfileEditor
{
    public static bool HasCredentials(Profile profile) => profile.Kind is "HTTP" or "HTTPS" or "SOCKS5" or "OpenVPN";

    // Work on an independent copy. Neither cancel nor validation failure changes the original.
    public static Profile Apply(Profile original, string name, IReadOnlyList<EditedRemote> remotes, string username, string password)
    {
        name=name.Trim();
        if(name.Length is 0 or > 160 || name.Any(char.IsControl))throw new FormatException("نام کانفیگ باید بین ۱ تا ۱۶۰ کاراکتر باشد.");
        if(original.Kind is not ("HTTP" or "HTTPS" or "SOCKS5" or "WireGuard" or "OpenVPN"))throw new FormatException("ویرایش این نوع کانفیگ پشتیبانی نمی‌شود.");
        var oldRemotes=original.Remotes().ToArray();
        if(remotes.Count==0 || remotes.Count!=oldRemotes.Length)throw new FormatException("تعداد آدرس‌های سرور باید حفظ شود.");
        var checkedRemotes=remotes.Select(r=>new EditedRemote(ValidateHost(r.Host), r.Port is >=1 and <=65535 ? r.Port : throw new FormatException("پورت سرور باید بین ۱ و ۶۵۵۳۵ باشد."))).ToArray();
        var edited=JsonSerializer.Deserialize<Profile>(JsonSerializer.Serialize(original))!;
        edited.Name=name;
        edited.CountryCode="";edited.CountryCheckedAt=null;
        if(HasCredentials(original)) {
            if(username.Length>2048 || password.Length>4096 || username.Any(char.IsControl) || password.Any(char.IsControl))throw new FormatException("نام کاربری یا رمز شامل کاراکتر غیرمجاز است یا بیش از حد طولانی است.");
            if(username.Length==0 && password.Length>0)throw new FormatException("برای این رمز، نام کاربری را هم وارد کن.");
            bool required=original.Kind=="OpenVPN" && (original.NeedsCredentials || original.Outbound["username"]!=null);
            if(required && (string.IsNullOrWhiteSpace(username) || password.Length==0))throw new FormatException("این کانفیگ OpenVPN به نام کاربری و رمز نیاز دارد.");
            if(username.Length==0) {edited.Outbound.Remove("username");edited.Outbound.Remove("password");}
            else {edited.Outbound["username"]=username;edited.Outbound["password"]=password;}
        }
        for(int i=0;i<checkedRemotes.Length;i++) {
            var remote=checkedRemotes[i];
            if(edited.Kind=="WireGuard") {
                var peer=edited.Outbound["peers"]![i]!;peer["address"]=remote.Host;peer["port"]=remote.Port;
            } else if(edited.Outbound["servers"] is JsonArray servers) {
                servers[i]!["server"]=remote.Host;servers[i]!["server_port"]=remote.Port;
            } else {
                edited.Outbound["server"]=remote.Host;edited.Outbound["server_port"]=remote.Port;
                // Follow a changed HTTPS hostname, preserving custom TLS identities and IP pins.
                if(edited.Kind=="HTTPS" && !IPAddress.TryParse(remote.Host,out _) && edited.Outbound["tls"]?["server_name"]?.GetValue<string>()==oldRemotes[i].Host)
                    edited.Outbound["tls"]!["server_name"]=remote.Host;
            }
        }
        return edited;
    }
    public static string ValidateHost(string input)
    {
        var host=input.Trim();
        if(host.Length==0 || host.Any(c=>char.IsWhiteSpace(c)||char.IsControl(c)) || host.IndexOfAny(['/', '\\', '@', ':', '?', '#', '[', ']'])>=0)
            throw new FormatException("فقط دامنه یا IPv4 سرور را وارد کن؛ پورت در کادر جداگانه است.");
        if(IPAddress.TryParse(host,out var ip)) {
            var bytes=ip.GetAddressBytes();
            if(ip.AddressFamily!=AddressFamily.InterNetwork || ip.Equals(IPAddress.Any) || bytes[0]>=224)throw new FormatException("آدرس IPv4 سرور معتبر نیست.");
            return ip.ToString();
        }
        try {host=new IdnMapping().GetAscii(host).ToLowerInvariant();}
        catch(ArgumentException){throw new FormatException("دامنه سرور معتبر نیست.");}
        if(host.Length>253 || Uri.CheckHostName(host)!=UriHostNameType.Dns || host.TrimEnd('.').Split('.').Any(p=>p.Length is 0 or >63 || p[0]=='-' || p[^1]=='-' || p.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c!='-')))
            throw new FormatException("دامنه سرور معتبر نیست.");
        return host;
    }
}
