using System.Collections.ObjectModel;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using Sepehr.Core;
namespace Sepehr.App;
public partial class NetworkSettingsWindow : Window
{
    readonly ObservableCollection<TrafficRule> rules=[];
    bool ready;
    readonly Profile? profile;readonly bool testAllowed;
    public DnsSettings? SavedDns {get;private set;}
    public RoutingSettings? SavedRouting {get;private set;}
    public NetworkSettingsWindow(DnsSettings dns,RoutingSettings routing,bool canSave,Profile? selectedProfile=null,bool allowTests=true)
    {
        profile=selectedProfile;testAllowed=canSave&&allowTests;
        InitializeComponent();RulesGrid.ItemsSource=rules;
        foreach(var rule in JsonSerializer.Deserialize<RoutingSettings>(JsonSerializer.Serialize(routing))!.Rules)rules.Add(rule);
        DefaultRoute.SelectedValue=routing.DefaultAction;DetailedLogs.IsChecked=routing.DetailedLogs;
        LoadDns(dns);ready=true;SaveButton.IsEnabled=canSave;
        if(!canSave)ErrorText.Text="برای ذخیره تنظیمات، ابتدا اتصال یا تست جاری را متوقف کن.";
    }
    void LoadDns(DnsSettings dns)
    {
        ready=false;DnsPreset.SelectedIndex=3;DnsProtocol.SelectedIndex=dns.Protocol switch {"https"=>0,"udp"=>1,_=>2};DnsAddress.Text=dns.Server;DnsPort.Text=dns.Port.ToString();DnsServerName.Text=dns.ServerName;DnsPath.Text=dns.Path;DnsViaProxy.IsChecked=dns.ViaProxy;DohFields.Visibility=dns.Protocol=="https"?Visibility.Visible:Visibility.Collapsed;ProxyDns.IsChecked=dns.UseProxyResolver;ready=true;
    }
    void PresetChanged(object sender,SelectionChangedEventArgs e)
    {
        if(!ready || DnsPreset.SelectedIndex is <0 or >2)return;
        var index=DnsPreset.SelectedIndex;
        DnsAddress.Text=new[]{"1.1.1.1","8.8.8.8","9.9.9.9"}[index];DnsServerName.Text=new[]{"cloudflare-dns.com","dns.google","dns.quad9.net"}[index];DnsPath.Text="/dns-query";
    }
    void ProtocolChanged(object sender,SelectionChangedEventArgs e)
    {
        if(!ready)return;bool https=DnsProtocol.SelectedIndex==0;DnsPort.Text=https?"443":"53";DohFields.Visibility=https?Visibility.Visible:Visibility.Collapsed;
    }
    void ResetDns(object sender,RoutedEventArgs e)=>LoadDns(new());
    void OpenCatalog(object sender,RoutedEventArgs e)
    {
        var catalog=new DnsCatalogWindow(profile,testAllowed){Owner=this};if(catalog.ShowDialog()==true && catalog.SelectedDns is {} dns)LoadDns(dns);
    }
    void AddRule(object sender,RoutedEventArgs e){var editor=new RuleEditorWindow(null){Owner=this};if(editor.ShowDialog()==true && editor.EditedRule!=null)rules.Add(editor.EditedRule);}
    void EditRule(object sender,RoutedEventArgs e){if(RulesGrid.SelectedItem is not TrafficRule selected)return;var editor=new RuleEditorWindow(selected){Owner=this};if(editor.ShowDialog()==true && editor.EditedRule!=null)rules[rules.IndexOf(selected)]=editor.EditedRule;}
    void DeleteRule(object sender,RoutedEventArgs e){if(RulesGrid.SelectedItem is TrafficRule selected)rules.Remove(selected);}
    void MoveUp(object sender,RoutedEventArgs e){int i=RulesGrid.SelectedIndex;if(i>0){rules.Move(i,i-1);RulesGrid.SelectedIndex=i-1;}}
    void MoveDown(object sender,RoutedEventArgs e){int i=RulesGrid.SelectedIndex;if(i>=0 && i<rules.Count-1){rules.Move(i,i+1);RulesGrid.SelectedIndex=i+1;}}
    void SaveClick(object sender,RoutedEventArgs e)
    {
        try {
            var dns=new DnsSettings {UseProxyResolver=ProxyDns.IsChecked==true,Protocol=DnsProtocol.SelectedIndex switch {0=>"https",1=>"udp",_=>"tcp"},Server=DnsAddress.Text.Trim(),Port=int.TryParse(DnsPort.Text,out int p)?p:0,ServerName=DnsServerName.Text.Trim(),Path=DnsPath.Text.Trim(),ViaProxy=DnsViaProxy.IsChecked==true};
            var routing=new RoutingSettings {DefaultAction=DefaultRoute.SelectedValue as string??"proxy",Rules=rules.ToList(),DetailedLogs=DetailedLogs.IsChecked==true};dns.Validate();routing.Validate();SavedDns=dns;SavedRouting=routing;DialogResult=true;
        }catch(Exception ex){ErrorText.Text=ex.Message;}
    }
}
