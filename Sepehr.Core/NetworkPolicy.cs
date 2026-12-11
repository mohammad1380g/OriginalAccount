using System.Net;
using System.Net.Sockets;
namespace Sepehr.Core;

public sealed class DnsSettings
{
    public bool UseProxyResolver {get;set;}
    public string Protocol {get;set;}="https";
    public string Server {get;set;}="1.1.1.1";
    public int Port {get;set;}=443;
    public string ServerName {get;set;}="cloudflare-dns.com";
    public string Path {get;set;}="/dns-query";
    public bool ViaProxy {get;set;}=true;
    public void Validate()
    {
        if(Protocol is not ("https" or "udp" or "tcp"))throw new InvalidOperationException("نوع DNS معتبر نیست.");
        if(!IPAddress.TryParse(Server,out var ip) || ip.AddressFamily!=AddressFamily.InterNetwork || ip.Equals(IPAddress.Any) || ip.GetAddressBytes()[0]>=224)throw new InvalidOperationException("سرور DNS باید یک IPv4 مشخص باشد.");
        if(Port is <1 or >65535)throw new InvalidOperationException("پورت DNS معتبر نیست.");
        if(Protocol=="https") {
            ProfileEditor.ValidateHost(ServerName);
            if(!Path.StartsWith('/') || Path.StartsWith("//") || Path.Any(c=>char.IsControl(c)||char.IsWhiteSpace(c)) || Path.Length>1024)throw new InvalidOperationException("مسیر DoH باید مانند /dns-query باشد.");
        }
    }
}
public sealed class TrafficRule
{
    public string Id {get;set;}=Guid.NewGuid().ToString("N");
    public bool Enabled {get;set;}=true;
    public string Kind {get;set;}="process";
    public string Target {get;set;}="";
    public string Action {get;set;}="proxy";
    public bool IncludeSubdomains {get;set;}=true;
    public string KindLabel=>Kind=="process"?"برنامه":"دامنه";
    public string ActionLabel=>Action switch {"proxy"=>"از VPN / پروکسی","direct"=>"مستقیم",_=>"مسدود"};
    public void Validate()
    {
        if(Action is not ("proxy" or "direct" or "block"))throw new InvalidOperationException("مسیر قانون معتبر نیست.");
        if(Kind=="process") {
            if(Target.Any(char.IsControl) || !System.IO.Path.IsPathFullyQualified(Target) || !Target.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("مسیر کامل فایل اجرایی برنامه با پسوند .exe لازم است.");
        }else if(Kind=="domain") {
            var host=ProfileEditor.ValidateHost(Target);
            if(IPAddress.TryParse(host,out _) || host.Contains('*'))throw new InvalidOperationException("دامنه را بدون *، آدرس IP یا https:// وارد کن.");
        }else throw new InvalidOperationException("نوع قانون معتبر نیست.");
    }
}
public sealed class RoutingSettings
{
    public string DefaultAction {get;set;}="proxy";
    public List<TrafficRule> Rules {get;set;}=[];
    public bool DetailedLogs {get;set;}=true;
    public bool AllowsDirect=>DefaultAction=="direct" || Rules.Any(r=>r.Enabled && r.Action=="direct");
    public void Validate()
    {
        if(DefaultAction is not ("proxy" or "direct" or "block"))throw new InvalidOperationException("مسیر پیش‌فرض معتبر نیست.");
        if(Rules.Count>500)throw new InvalidOperationException("حداکثر ۵۰۰ قانون قابل تعریف است.");
        foreach(var rule in Rules)rule.Validate();
    }
}
