using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using Sepehr.Core;
namespace Sepehr.App;

public partial class EditProfileWindow : Window
{
    readonly Profile original;
    readonly List<(TextBox Host,TextBox Port)> rows=[];
    public Profile? EditedProfile {get;private set;}
    public EditProfileWindow(Profile profile)
    {
        original=profile;InitializeComponent();
        ProfileName.Text=profile.Name;ProtocolText.Text="نوع اتصال: "+profile.Kind;
        Username.Text=profile.Outbound["username"]?.GetValue<string>()??"";
        Password.Password=profile.Outbound["password"]?.GetValue<string>()??"";
        CredentialsPanel.Visibility=ProfileEditor.HasCredentials(profile)?Visibility.Visible:Visibility.Collapsed;
        SecurityHint.Text=profile.Kind=="WireGuard"?"کلیدها و تنظیمات WireGuard حفظ می‌شوند؛ اینجا آدرس و پورت سرور را ویرایش کن.":profile.Kind=="OpenVPN"?"گواهی‌ها، کلیدها و نوع ارتباط هر سرور حفظ می‌شوند. تغییرات فقط پس از ذخیره اعمال می‌شوند.":"آدرس را بدون http:// یا پورت وارد کن. نام کاربری و رمز را به صورت عادی بنویس؛ نیازی به کدگذاری کاراکترها نیست.";
        var remotes=profile.Remotes().ToArray();
        for(int i=0;i<remotes.Length;i++) {
            var r=remotes[i];var suffix=remotes.Length>1?" "+(i+1):"";
            RemoteFields.Children.Add(new TextBlock{Text="آدرس سرور"+suffix+" • "+r.Network});
            var host=new TextBox{Text=r.Host,FlowDirection=FlowDirection.LeftToRight,MaxLength=253};
            AutomationProperties.SetName(host,"آدرس سرور"+suffix);RemoteFields.Children.Add(host);
            RemoteFields.Children.Add(new TextBlock{Text="پورت سرور"+suffix});
            var port=new TextBox{Text=r.Port.ToString(),FlowDirection=FlowDirection.LeftToRight,MaxLength=5};
            AutomationProperties.SetName(port,"پورت سرور"+suffix);RemoteFields.Children.Add(port);rows.Add((host,port));
        }
    }
    void SaveClick(object sender,RoutedEventArgs e)
    {
        try {
            var remotes=rows.Select(r=>new EditedRemote(r.Host.Text,int.TryParse(r.Port.Text,out var port)?port:0)).ToArray();
            EditedProfile=ProfileEditor.Apply(original,ProfileName.Text,remotes,Username.Text,Password.Password);
            DialogResult=true;
        }catch(FormatException ex){ErrorText.Text=ex.Message;}
    }
}
