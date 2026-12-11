using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using Sepehr.App;
using Sepehr.Core;
internal static class Program
{
    [STAThread] static int Main()
    {
        // Load the actual WPF resources without showing windows, changing profiles,
        // starting the engine or invoking any network-policy commands.
        var app=new App();app.InitializeComponent();
        int checks=0;
        void Check(bool value,string message){if(!value)throw new Exception(message);Console.WriteLine("PASS: "+message);checks++;}
        var main=new MainWindow(true);
        Check(main.Content!=null && main.Icon!=null,"Main window and native logo resources load");
        Check(main.FindName("ConnectButton") is Button {IsEnabled:false},"Preview cannot start a network connection");
        Check(main.FindName("EditProfileButton") is Button {IsEnabled:false},"Editor is unavailable until a profile is selected");
        ((Button)main.FindName("EditProfileButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        var sample=Importers.Proxy("http://sample-user:sample-password@192.0.2.10:8080");
        var privateMembers=System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance;
        typeof(MainWindow).GetMethod("Add",privateMembers)!.Invoke(main,[sample]);
        var selected=typeof(MainWindow).GetProperty("Selected",privateMembers)!;
        Check(ReferenceEquals(selected.GetValue(main),sample),"Added profile is the actual selected profile");
        Check(main.FindName("EditProfileButton") is Button {IsEnabled:true},"Editor becomes available after adding a profile");
        Check(((TextBlock)main.FindName("ActionMessage")).Text.Length==0,"Adding a profile clears the earlier no-selection error");
        ((ComboBox)main.FindName("ProfileList")).Items.Refresh();
        Check(ReferenceEquals(selected.GetValue(main),sample),"Country refresh preserves selected profile");
        Check(new EditProfileWindow((Profile)selected.GetValue(main)!).Content!=null,"Selected profile can initialize its editor");
        var settings=new NetworkSettingsWindow(new(),new(),true);
        Check(settings.FindName("DefaultRoute") is ComboBox {SelectedValue:"proxy"},"Routing settings preserve protected defaults");
        Check(settings.FindName("DnsViaProxy") is CheckBox {IsChecked:true},"DNS settings preserve proxied default");
        var readOnly=new NetworkSettingsWindow(new(),new(),false);
        Check(readOnly.FindName("SaveButton") is Button {IsEnabled:false},"Active connection settings cannot be saved");
        Check(new RuleEditorWindow(null).Content!=null && new ProcessPickerWindow().Content!=null,"Rule editor and process picker resources load");
        var catalog=new DnsCatalogWindow(null,false);
        Check(catalog.FindName("Results") is DataGrid {Items.Count:53},"DNS catalog displays all 50 USA entries and 3 public DoH services");
        Check(catalog.FindName("TestAll") is Button {IsEnabled:false},"DNS tests stay disabled in the UI-only preview");
        var remoteSettings=new NetworkSettingsWindow(new(){UseProxyResolver=true,Protocol="tcp",Port=53},new(),true);
        Check(remoteSettings.FindName("ProxyDns") is CheckBox {IsChecked:true} && remoteSettings.FindName("DnsProtocol") is ComboBox {SelectedIndex:2},"Proxy-decided DNS and TCP settings survive editor loading");
        var converter=new CountryFlagConverter();
        Check(new[]{"US","EG","DE","GB","IR","JP"}.All(code=>converter.Convert(code,typeof(BitmapImage),null!,CultureInfo.InvariantCulture) is BitmapImage {PixelWidth:>0}),"Country flags load from bundled resources");
        Check(converter.Convert("../US",typeof(BitmapImage),null!,CultureInfo.InvariantCulture)==null,"Invalid country cannot select an asset path");
        Console.WriteLine($"ALL {checks} WPF RESOURCE CHECKS PASSED (no windows shown)");
        app.Shutdown();return 0;
    }
}
