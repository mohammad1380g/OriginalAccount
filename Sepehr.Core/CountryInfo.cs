using System.Globalization;
namespace Sepehr.Core;
public static class CountryInfo
{
    public static string Normalize(string? value)
    {
        var code=value?.Trim().ToUpperInvariant()??"";
        if(code.Length!=2 || !code.All(char.IsAsciiLetter) || code is "XX" or "T1")return "";
        try {return new RegionInfo(code).TwoLetterISORegionName==code?code:"";}catch(ArgumentException){return "";}
    }
    public static string Name(string code)
    {
        code=Normalize(code);if(code.Length==0)return "کشور بررسی نشده";
        return code switch {"EG"=>"مصر","US"=>"آمریکا","GB"=>"بریتانیا","DE"=>"آلمان","FR"=>"فرانسه","NL"=>"هلند","CA"=>"کانادا","TR"=>"ترکیه","AE"=>"امارات","IR"=>"ایران","JP"=>"ژاپن","SG"=>"سنگاپور","RU"=>"روسیه","FI"=>"فنلاند","SE"=>"سوئد","CH"=>"سوئیس","IT"=>"ایتالیا","ES"=>"اسپانیا","AU"=>"استرالیا","IN"=>"هند","HK"=>"هنگ‌کنگ",_=>new RegionInfo(code).EnglishName};
    }
}
