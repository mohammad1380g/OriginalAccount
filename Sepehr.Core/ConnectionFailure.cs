using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
namespace Sepehr.Core;

public static class ConnectionFailure
{
    public static string Describe(Exception error,IEnumerable<string> coreErrors,Func<string,string> redact)
    {
        var chain=new List<Exception>();for(var e=error;e!=null;e=e.InnerException)chain.Add(e);
        if(!chain.Any(e=>e is HttpRequestException or SocketException or AuthenticationException or IOException))return redact(error.Message);
        var useful=coreErrors.Where(s=>!s.Contains("no Proxy-Authorization header",StringComparison.OrdinalIgnoreCase)).TakeLast(12).ToArray();
        var detail=string.Join(" | ",chain.Select(e=>e.Message).Distinct());
        var evidence=string.Join("\n",useful)+"\n"+detail;
        bool Has(string value)=>evidence.Contains(value,StringComparison.OrdinalIgnoreCase);
        string? hint=null;
        if(Has("forbidden by its access permissions") || Has("WSAEACCES") || chain.OfType<SocketException>().Any(e=>e.SocketErrorCode==SocketError.AccessDenied))
            hint="ویندوز اجازه اتصال سوکت به سرور را نداد. مسیر شبکه، VPN فعال یا محدودیت فایروال را بررسی کن؛ این پیام به‌تنهایی خطای گواهی SSL نیست.";
        else if(Has("407") || Has("proxy authentication required"))
            hint="احراز هویت پروکسی پذیرفته نشد؛ نام کاربری، رمز و وضعیت اشتراک را بررسی کن.";
        else if(Has("connection refused") || Has("actively refused"))
            hint="سرور اتصال را رد کرد؛ آدرس و پورت کانفیگ را بررسی کن.";
        else if(Has("certificate") || Has("unknown authority"))
            hint="اعتبار گواهی TLS تأیید نشد. نام سرور و ساعت ویندوز را بررسی کن؛ بررسی گواهی همچنان فعال است.";
        var last=useful.LastOrDefault();
        string Limit(string s,int length)=>s.Length>length?s[..length]+"…":s;
        return redact((hint==null?"آزمون HTTPS از پروکسی ناموفق بود.":hint)+"\n"+Limit(detail,900)+(last==null?"":"\nجزئیات اتصال: "+Limit(last,1200)));
    }
}
