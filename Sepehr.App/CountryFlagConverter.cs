using System.Globalization;
using System.Windows.Data;
using System.Windows.Media.Imaging;
using Sepehr.Core;
namespace Sepehr.App;
public sealed class CountryFlagConverter : IValueConverter
{
    readonly Dictionary<string,BitmapImage> cache=[];
    public object? Convert(object value,Type targetType,object parameter,CultureInfo culture)
    {
        string code=CountryInfo.Normalize(value as string);if(code.Length==0)return null;
        if(cache.TryGetValue(code,out var image))return image;
        try {image=new BitmapImage(new Uri("pack://application:,,,/AghaMamadVPN;component/Assets/Flags/"+code.ToLowerInvariant()+".png"));image.Freeze();cache[code]=image;return image;}catch{return null;}
    }
    public object ConvertBack(object value,Type targetType,object parameter,CultureInfo culture)=>throw new NotSupportedException();
}
