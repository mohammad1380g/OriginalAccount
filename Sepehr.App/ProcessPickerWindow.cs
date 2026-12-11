using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
namespace Sepehr.App;
public sealed record RunningApplication(string Name,string Path);
public sealed class ProcessPickerWindow : Window
{
    readonly TextBox search=new();readonly DataGrid list=new(){IsReadOnly=true,AutoGenerateColumns=false,CanUserAddRows=false,SelectionMode=DataGridSelectionMode.Single};readonly TextBlock status=new();
    public string? SelectedPath {get;private set;}
    public ProcessPickerWindow()
    {
        Title="انتخاب برنامه باز";Width=780;Height=620;MinWidth=600;MinHeight=440;WindowStartupLocation=WindowStartupLocation.CenterOwner;FlowDirection=FlowDirection.RightToLeft;ShowInTaskbar=false;Style=(Style)FindResource(typeof(Window));
        var grid=new Grid{Margin=new Thickness(24)};Content=grid;grid.RowDefinitions.Add(new(){Height=GridLength.Auto});grid.RowDefinitions.Add(new(){Height=GridLength.Auto});grid.RowDefinitions.Add(new());grid.RowDefinitions.Add(new(){Height=GridLength.Auto});
        var title=new TextBlock{Text="انتخاب از برنامه‌های باز",FontSize=23,FontWeight=FontWeights.SemiBold};grid.Children.Add(title);Grid.SetRow(search,1);grid.Children.Add(search);search.ToolTip="جست‌وجوی نام یا مسیر برنامه";
        list.Columns.Add(new DataGridTextColumn{Header="برنامه",Binding=new Binding("Name"),Width=190});list.Columns.Add(new DataGridTextColumn{Header="مسیر فایل",Binding=new Binding("Path"),Width=new(1,DataGridLengthUnitType.Star)});Grid.SetRow(list,2);grid.Children.Add(list);
        var footer=new StackPanel{Margin=new Thickness(0,12,0,0)};Grid.SetRow(footer,3);grid.Children.Add(footer);footer.Children.Add(status);var buttons=new WrapPanel();footer.Children.Add(buttons);var choose=new Button{Content="افزودن برنامه انتخاب‌شده",Style=(Style)FindResource("Primary")};var refresh=new Button{Content="تازه‌سازی فهرست"};buttons.Children.Add(choose);buttons.Children.Add(refresh);
        choose.Click+=(_,_)=>Select();list.MouseDoubleClick+=(_,_)=>Select();search.TextChanged+=(_,_)=>CollectionViewSource.GetDefaultView(list.ItemsSource)?.Refresh();refresh.Click+=async(_,_)=>await RefreshList();Loaded+=async(_,_)=>await RefreshList();
    }
    void Select(){if(list.SelectedItem is RunningApplication app){SelectedPath=app.Path;DialogResult=true;}}
    async Task RefreshList()
    {
        status.Text="در حال خواندن برنامه‌های باز…";
        var apps=await Task.Run(()=>{
            var result=new List<RunningApplication>();foreach(var process in Process.GetProcesses())using(process){try{var path=process.MainModule?.FileName;if(!string.IsNullOrEmpty(path)&&path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))result.Add(new(process.ProcessName,path));}catch{}}
            return result.DistinctBy(a=>a.Path,StringComparer.OrdinalIgnoreCase).OrderBy(a=>a.Name,StringComparer.OrdinalIgnoreCase).ToArray();
        });
        list.ItemsSource=apps;CollectionViewSource.GetDefaultView(apps).Filter=value=>value is RunningApplication app&&(app.Name.Contains(search.Text,StringComparison.OrdinalIgnoreCase)||app.Path.Contains(search.Text,StringComparison.OrdinalIgnoreCase));status.Text=$"{apps.Length} برنامه پیدا شد. اگر برنامه‌ای اینجا نیست، مسیر فایل آن را دستی وارد کن.";
    }
}
