using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
namespace Sepehr.Core;
public sealed record LogEntry(DateTime Time,string Level,string Domain,string Message,string Route="");
public sealed class SafeLog
{
    private readonly string[] secrets;
    private readonly Dictionary<string,string> contexts=[];
    private readonly Queue<string> order=[];
    public SafeLog(Profile profile,ConnectOptions options,params string[] additionalSecrets)
    {
        var result=new List<string>();
        void Walk(JsonNode? n,string key="") {
            if(n is JsonObject o) foreach(var kv in o) Walk(kv.Value,kv.Key);
            else if(n is JsonArray a) foreach(var v in a) Walk(v,key);
            else if(n is JsonValue v && (key.Contains("password")||key.Contains("key")||key=="username")) {
                if(v.TryGetValue<string>(out var s) && s.Length>0)result.Add(s);
            }
        }
        Walk(profile.Outbound); if(options.LocalPassword.Length>0)result.Add(options.LocalPassword);
        if(options.LocalUsername.Length>0)result.Add(options.LocalUsername);
        result.AddRange(additionalSecrets.Where(s=>s.Length>0));
        secrets=result.Distinct().OrderByDescending(s=>s.Length).ToArray();
    }
    public string Redact(string value)
    {
        value=Regex.Replace(value,@"\x1B\[[0-?]*[ -/]*[@-~]","");
        foreach(var secret in secrets) {value=value.Replace(secret,"[REDACTED]",StringComparison.Ordinal);value=value.Replace(Uri.EscapeDataString(secret),"[REDACTED]",StringComparison.OrdinalIgnoreCase);}
        value=Regex.Replace(value,@"(?i)\b(https?|socks5)://[^\s/@]+@","$1://[REDACTED]@");
        return value;
    }
    public LogEntry Parse(string raw)
    {
        var line=Redact(raw); var level=Regex.IsMatch(line,@"\b(ERROR|FATAL|PANIC)\b",RegexOptions.IgnoreCase)?"خطا":Regex.IsMatch(line,@"\bWARN\b",RegexOptions.IgnoreCase)?"هشدار":"رویداد";
        var context=Regex.Match(line,@"\[(\d+)(?:\s|])");
        var matches=Regex.Matches(line,@"(?<![\w-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})\.)+[A-Za-z]{2,63}\b");
        var domain=matches.Count>0?matches[^1].Value:"";
        if(context.Success) {
            var id=context.Groups[1].Value;
            if(domain.Length>0) {if(!contexts.ContainsKey(id))order.Enqueue(id);contexts[id]=domain;while(order.Count>4096)contexts.Remove(order.Dequeue());}
            else if(contexts.TryGetValue(id,out var d))domain=d;
        }
        var route=line.Contains("[direct]",StringComparison.OrdinalIgnoreCase)?"مستقیم":line.Contains("[proxy]",StringComparison.OrdinalIgnoreCase)?"VPN / پروکسی":"";
        return new(DateTime.Now,level,domain,line.Length>4000?line[..4000]:line,route);
    }
    public static string Csv(string s) {
        if(s.Length>0 && "=+-@\t\r".Contains(s[0]))s="'"+s;
        return "\""+s.Replace("\"","\"\"")+"\"";
    }
}
