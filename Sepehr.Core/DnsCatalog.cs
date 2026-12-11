using System.Text.Json;
namespace Sepehr.Core;
public sealed record DnsCatalogEntry
{
    public string Name {get;init;}="";
    public string Address {get;init;}="";
    public string Country {get;init;}="";
    public string Network {get;init;}="";
    public bool Private {get;init;}
    public string Notes {get;init;}="";
    public string Protocol {get;init;}="udp";
    public int Port {get;init;}=53;
    public string ServerName {get;init;}="";
    public DnsSettings Settings(string plainProtocol,bool viaProxy)=>new(){Server=Address,Protocol=Protocol=="https"?"https":plainProtocol,Port=Port,ServerName=ServerName,ViaProxy=viaProxy};
}
public static class DnsCatalog
{
    public static string Label(string address)
    {
        var entry=Load().Concat(PublicResolvers).FirstOrDefault(e=>e.Address==address);
        return entry==null?address:entry.Name+" • "+entry.Country+" • "+address;
    }
    public static IReadOnlyList<DnsCatalogEntry> Load()
    {
        using var stream=typeof(DnsCatalog).Assembly.GetManifestResourceStream("Sepehr.Core.Data.usa-dns.json")??throw new InvalidOperationException("فهرست DNS همراه برنامه پیدا نشد.");
        var entries=JsonSerializer.Deserialize<List<DnsCatalogEntry>>(stream)!;
        foreach(var e in entries)e.Settings("tcp",false).Validate();
        return entries;
    }
    public static IReadOnlyList<DnsCatalogEntry> PublicResolvers=>[
        new(){Name="Cloudflare",Address="1.1.1.1",Country="جهانی / Anycast",Network="عمومی",Protocol="https",Port=443,ServerName="cloudflare-dns.com"},
        new(){Name="Google",Address="8.8.8.8",Country="جهانی / Anycast",Network="عمومی",Protocol="https",Port=443,ServerName="dns.google"},
        new(){Name="Quad9",Address="9.9.9.9",Country="جهانی / Anycast",Network="عمومی",Protocol="https",Port=443,ServerName="dns.quad9.net"}
    ];
}
