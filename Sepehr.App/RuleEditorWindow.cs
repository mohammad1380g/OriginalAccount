using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Sepehr.Core;
namespace Sepehr.App;
public sealed class RuleEditorWindow : Window
{
    readonly ComboBox kind=new(),action=new();readonly TextBox target=new(){FlowDirection=FlowDirection.LeftToRight};
    readonly CheckBox enabled=new(){Content="قانون فعال باشد"},subdomains=new(){Content="زیردامنه‌ها را هم شامل شود"};readonly TextBlock error=new();
    readonly string id;
    public TrafficRule? EditedRule {get;private set;}
    public RuleEditorWindow(TrafficRule? original)
    {
        var rule=original==null?new TrafficRule():JsonSerializer.Deserialize<TrafficRule>(JsonSerializer.Serialize(original))!;id=rule.Id;
        Title="قانون برنامه یا دامنه";Width=700;Height=580;MinHeight=450;MinWidth=550;WindowStartupLocation=WindowStartupLocation.CenterOwner;FlowDirection=FlowDirection.RightToLeft;ShowInTaskbar=false;Style=(Style)FindResource(typeof(Window));
        var panel=new StackPanel{Margin=new Thickness(24)};Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        panel.Children.Add(new TextBlock{Text="قانون برنامه یا دامنه",FontSize=23,FontWeight=FontWeights.SemiBold});
        kind.ItemsSource=new[]{"برنامه (.exe)","دامنه"};kind.SelectedIndex=rule.Kind=="process"?0:1;panel.Children.Add(kind);
        panel.Children.Add(new TextBlock{Text="مسیر کامل برنامه یا نام دامنه"});target.Text=rule.Target;panel.Children.Add(target);
        var buttons=new WrapPanel();var running=new Button{Content="انتخاب از برنامه‌های باز"};var browse=new Button{Content="انتخاب فایل .exe"};buttons.Children.Add(running);buttons.Children.Add(browse);panel.Children.Add(buttons);
        running.Click+=(_,_)=>{var picker=new ProcessPickerWindow{Owner=this};if(picker.ShowDialog()==true){kind.SelectedIndex=0;target.Text=picker.SelectedPath??"";}};
        browse.Click+=(_,_)=>{var picker=new OpenFileDialog{Filter="برنامه Windows (*.exe)|*.exe"};if(picker.ShowDialog(this)==true){kind.SelectedIndex=0;target.Text=picker.FileName;}};
        subdomains.IsChecked=rule.IncludeSubdomains;panel.Children.Add(subdomains);kind.SelectionChanged+=(_,_)=>{buttons.IsEnabled=kind.SelectedIndex==0;subdomains.Visibility=kind.SelectedIndex==1?Visibility.Visible:Visibility.Collapsed;};buttons.IsEnabled=kind.SelectedIndex==0;subdomains.Visibility=kind.SelectedIndex==1?Visibility.Visible:Visibility.Collapsed;
        panel.Children.Add(new TextBlock{Text="مسیر ترافیک"});action.ItemsSource=new[]{"از VPN / پروکسی فعلی","مستقیم (IP اصلی)","مسدود"};action.SelectedIndex=rule.Action switch{"proxy"=>0,"direct"=>1,_=>2};panel.Children.Add(action);enabled.IsChecked=rule.Enabled;panel.Children.Add(enabled);
        error.Foreground=System.Windows.Media.Brushes.Firebrick;panel.Children.Add(error);var save=new Button{Content="ذخیره قانون",Style=(Style)FindResource("Primary"),Margin=new Thickness(0,14,0,0)};panel.Children.Add(save);
        save.Click+=(_,_)=>{try{var value=target.Text.Trim().Trim('"');if(kind.SelectedIndex==0){if(!Path.IsPathFullyQualified(value))throw new FormatException("مسیر کامل فایل اجرایی لازم است.");value=Path.GetFullPath(value);}else value=ProfileEditor.ValidateHost(value);var edited=new TrafficRule {Id=id,Kind=kind.SelectedIndex==0?"process":"domain",Target=value,Action=new[]{"proxy","direct","block"}[action.SelectedIndex],Enabled=enabled.IsChecked==true,IncludeSubdomains=subdomains.IsChecked==true};edited.Validate();EditedRule=edited;DialogResult=true;}catch(Exception ex){error.Text=ex.Message;}};
    }
}
