using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
namespace Sepehr.Core;

public sealed record DnsProbeResult(long Milliseconds,IReadOnlyList<string> Addresses);
public static class DnsProbe
{
    public const string TestDomain="example.com";
    public static byte[] CreateQuery(string domain,ushort id)
    {
        domain=ProfileEditor.ValidateHost(domain);
        using var stream=new MemoryStream();stream.Write(new byte[12]);
        foreach(var label in domain.Split('.')){var bytes=Encoding.ASCII.GetBytes(label);if(bytes.Length is <1 or >63)throw new FormatException("نام DNS معتبر نیست.");stream.WriteByte((byte)bytes.Length);stream.Write(bytes);}
        stream.Write(new byte[]{0,0,1,0,1});var query=stream.ToArray();BinaryPrimitives.WriteUInt16BigEndian(query,id);query[2]=1;query[5]=1;return query;
    }
    public static IReadOnlyList<string> ParseResponse(byte[] response,byte[] query)
    {
        if(response.Length<12 || response[0]!=query[0] || response[1]!=query[1] || (response[2]&0x80)==0 || (response[2]&0x78)!=0)throw new FormatException("پاسخ DNS نامعتبر یا شناسه نامنطبق است.");
        if((response[2]&2)!=0)throw new FormatException("پاسخ UDP ناقص است؛ با TCP دوباره تست کن.");
        int code=response[3]&15;if(code!=0)throw new InvalidOperationException(code switch {2=>"DNS پاسخ SERVFAIL داد.",3=>"DNS پاسخ NXDOMAIN داد.",5=>"DNS درخواست را رد کرد (REFUSED).",_=>"خطای DNS: "+code});
        int U16(int offset){if(offset+2>response.Length)throw new FormatException("پاسخ DNS ناقص است.");return BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset,2));}
        string Name(ref int pos)
        {
            var parts=new List<string>();int p=pos,resume=-1,hops=0;
            while(true){if(++hops>128 || p>=response.Length)throw new FormatException("نام فشرده DNS نامعتبر است.");int length=response[p++];if(length==0)break;
                if((length&0xc0)==0xc0){if(p>=response.Length)throw new FormatException("پاسخ DNS ناقص است.");if(resume<0)resume=p+1;p=((length&63)<<8)|response[p];continue;}
                if(length>63 || p+length>response.Length)throw new FormatException("نام DNS نامعتبر است.");parts.Add(Encoding.ASCII.GetString(response,p,length));p+=length;
            }
            pos=resume<0?p:resume;return string.Join('.',parts);
        }
        if(U16(4)!=1)throw new FormatException("سؤال DNS پاسخ منطبق نیست.");
        int at=12;var name=Name(ref at);int queryAt=12;var labels=new List<string>();while(query[queryAt]!=0){int n=query[queryAt++];labels.Add(Encoding.ASCII.GetString(query,queryAt,n));queryAt+=n;}
        if(!name.Equals(string.Join('.',labels),StringComparison.OrdinalIgnoreCase) || U16(at)!=1 || U16(at+2)!=1)throw new FormatException("پاسخ مربوط به دامنه یا نوع دیگری است.");at+=4;
        var addresses=new List<string>();int count=U16(6);if(count>4096)throw new FormatException("پاسخ بیش از حد بزرگ است.");
        for(int i=0;i<count;i++){Name(ref at);int type=U16(at),cls=U16(at+2),len=U16(at+8);at+=10;if(at+len>response.Length)throw new FormatException("رکورد DNS ناقص است.");if(type==1 && cls==1 && len==4)addresses.Add(new IPAddress(response.AsSpan(at,4)).ToString());at+=len;}
        if(addresses.Count==0)throw new InvalidOperationException("پاسخ دریافت شد ولی آدرس IPv4 نداشت.");return addresses.Distinct().ToArray();
    }
    public static async Task<Stream> DialDirect(string ip,int port,CancellationToken cancel)
    {
        var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
        try{await socket.ConnectAsync(IPAddress.Parse(ip),port,cancel);return new NetworkStream(socket,true);}catch{socket.Dispose();throw;}
    }
    public static async Task<DnsProbeResult> MeasureAsync(DnsSettings settings,Func<string,int,CancellationToken,Task<Stream>>? proxyDial,CancellationToken cancel)
    {
        settings.Validate();if(settings.UseProxyResolver)throw new InvalidOperationException("برای تست DNS مشخص، یک سرور انتخاب کن.");
        if(settings.ViaProxy && proxyDial==null)throw new InvalidOperationException("مسیر تست پروکسی آماده نیست؛ تست مستقیم جایگزین نمی‌شود.");
        if(settings.ViaProxy && settings.Protocol=="udp")throw new InvalidOperationException("تست از پروکسی با TCP انجام می‌شود؛ UDP مستقیم جایگزین نمی‌شود.");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);timeout.CancelAfter(TimeSpan.FromSeconds(6));var ct=timeout.Token;
        var query=CreateQuery(TestDomain,(ushort)RandomNumberGenerator.GetInt32(65536));byte[] response;var timer=Stopwatch.StartNew();
        var dial=settings.ViaProxy?proxyDial!:DialDirect;
        if(settings.Protocol=="udp") {
            using var udp=new UdpClient(AddressFamily.InterNetwork);udp.Connect(IPAddress.Parse(settings.Server),settings.Port);
            await udp.SendAsync(query,ct);response=(await udp.ReceiveAsync(ct)).Buffer;
        }else if(settings.Protocol=="tcp") {
            using var stream=await dial(settings.Server,settings.Port,ct);var prefix=new byte[2];BinaryPrimitives.WriteUInt16BigEndian(prefix,(ushort)query.Length);
            await stream.WriteAsync(prefix,ct);await stream.WriteAsync(query,ct);await stream.ReadExactlyAsync(prefix,ct);
            int length=BinaryPrimitives.ReadUInt16BigEndian(prefix);if(length<12)throw new FormatException("پاسخ TCP DNS کوتاه است.");response=new byte[length];await stream.ReadExactlyAsync(response,ct);
        }else {
            using var handler=new SocketsHttpHandler {UseProxy=false,AllowAutoRedirect=false,ConnectCallback=async(_,token)=>await dial(settings.Server,settings.Port,token)};
            using var client=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan,MaxResponseContentBufferSize=65536};
            using var request=new HttpRequestMessage(HttpMethod.Post,new UriBuilder("https",settings.ServerName,settings.Port,settings.Path).Uri){Content=new ByteArrayContent(query)};
            request.Content.Headers.ContentType=new MediaTypeHeaderValue("application/dns-message");request.Headers.Accept.ParseAdd("application/dns-message");
            using var reply=await client.SendAsync(request,ct);reply.EnsureSuccessStatusCode();
            if(reply.Content.Headers.ContentType?.MediaType!="application/dns-message")throw new FormatException("پاسخ HTTPS از نوع DNS نیست.");response=await reply.Content.ReadAsByteArrayAsync(ct);
        }
        var addresses=ParseResponse(response,query);return new(timer.ElapsedMilliseconds,addresses);
    }
}
