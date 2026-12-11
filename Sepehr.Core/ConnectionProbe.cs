using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
namespace Sepehr.Core;

public sealed record ProbeResult(long ElapsedMilliseconds, string ExitAddress,string CountryCode="");

public static class ConnectionProbe
{
    public static readonly Uri Target = new("https://www.cloudflare.com/cdn-cgi/trace");
    public static ConnectOptions LocalOptions(int port) => new() {
        SystemMode=false,ListenAddress="127.0.0.1",ListenPort=port,
        LocalUsername="test-"+Guid.NewGuid().ToString("N"),
        LocalPassword=Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
    };

    // The caller supplies an explicitly proxied client. The elapsed time includes
    // the proxy connection, destination DNS, TLS and the HTTPS response.
    public static async Task<ProbeResult> MeasureAsync(HttpClient client, CancellationToken cancel)
    {
        var timer=Stopwatch.StartNew();
        var body=await client.GetStringAsync(Target,cancel);
        timer.Stop();
        var address=body.Split('\n').FirstOrDefault(line=>line.StartsWith("ip=",StringComparison.Ordinal))?[3..].Trim();
        if(!IPAddress.TryParse(address,out var parsed) || IPAddress.IsLoopback(parsed) || parsed.Equals(IPAddress.Any) || parsed.Equals(IPAddress.IPv6Any))
            throw new InvalidOperationException("پاسخ آزمون اتصال معتبر نیست؛ IP خروجی دریافت نشد.");
        var country=body.Split('\n').FirstOrDefault(line=>line.StartsWith("loc=",StringComparison.Ordinal))?[4..].Trim();
        return new(timer.ElapsedMilliseconds,parsed.ToString(),CountryInfo.Normalize(country));
    }
}
