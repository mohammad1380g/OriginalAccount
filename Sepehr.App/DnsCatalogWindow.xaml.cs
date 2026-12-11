using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Microsoft.Win32;
using Sepehr.Core;
namespace Sepehr.App;
public sealed class DnsCatalogRow(DnsCatalogEntry entry) : INotifyPropertyChanged
{
    public DnsCatalogEntry Entry {get;}=entry;
    public string Marker=>Entry.Name.Contains("Optimum",StringComparison.OrdinalIgnoreCase) || Entry.Name.StartsWith("T-Mobile",StringComparison.OrdinalIgnoreCase) || Entry.Name=="AT&T" || Entry.Name.Contains("Spectrum",StringComparison.OrdinalIgnoreCase) || Entry.Name.StartsWith("Comcast",StringComparison.OrdinalIgnoreCase)?"●":"";
    public string MarkerNote=>Marker.Length==0?"":"نشان انتخابی شما؛ بیانگر نتیجه تست یا ناموفق‌بودن DNS نیست.";
    public string NetworkLabel=>Entry.Private?"موبایل / خصوصی":Entry.Network.Contains("موبایل")?"موبایل":Entry.Network=="عمومی"?"عمومی":"ثابت";
    string status="بررسی نشده",details=entry.Notes,protocolLabel=entry.Protocol=="https"?"HTTPS / DoH":"UDP/TCP :53";
    public string Status {get=>status;set{status=value;Changed(nameof(Status));}}
    public string Details {get=>details;set{details=value;Changed(nameof(Details));}}
    public string ProtocolLabel {get=>protocolLabel;set{protocolLabel=value;Changed(nameof(ProtocolLabel));}}
    public event PropertyChangedEventHandler? PropertyChanged;
    void Changed(string name)=>PropertyChanged?.Invoke(this,new(name));
}
public partial class DnsCatalogWindow : Window
{
    readonly ObservableCollection<DnsCatalogRow> rows=new(DnsCatalog.Load().Concat(DnsCatalog.PublicResolvers).Select(e=>new DnsCatalogRow(e)));
    readonly Profile? profile;readonly bool allowed;CancellationTokenSource? cancel;bool closeAfter;
    public DnsSettings? SelectedDns {get;private set;}
    public DnsCatalogWindow(Profile? selected,bool allowTests=true)
    {
        profile=selected;allowed=allowTests;InitializeComponent();Results.ItemsSource=rows;SetBusy(false);RouteChanged(null,null);
        if(!allowed)Progress.Text="تست در پیش‌نمایش یا هنگام اتصال جاری غیرفعال است.";
    }
    void RouteChanged(object? sender,SelectionChangedEventArgs? e)
    {
        if(RouteNote==null)return;
        RouteNote.Text=TestRoute.SelectedIndex==0?"تست از کانفیگ انتخاب‌شده عبور می‌کند؛ شکست آن باعث تست مستقیم نمی‌شود. DNSهای ISP ممکن است از این خروجی قابل دسترسی نباشند.":"درخواست تست از مسیر فعلی ویندوز می‌رود و ممکن است مستقیم از اینترنت شما خارج شود. پاسخ یک IP خصوصی، هویت اپراتور آمریکایی را ثابت نمی‌کند.";
    }
    void SearchChanged(object sender,TextChangedEventArgs e)
    {
        if(Results?.ItemsSource==null)return;CollectionViewSource.GetDefaultView(rows).Filter=value=>value is DnsCatalogRow row&&(row.Entry.Name+" "+row.Entry.Address+" "+row.Entry.Network).Contains(Search.Text,StringComparison.OrdinalIgnoreCase);
    }
    void SetBusy(bool busy){TestAll.IsEnabled=TestSelected.IsEnabled=ApplyDns.IsEnabled=allowed&&!busy;TestRoute.IsEnabled=IncludePrivate.IsEnabled=!busy;CancelTest.IsEnabled=busy;}
    async void TestAllClick(object sender,RoutedEventArgs e)=>await Run(rows.ToArray());
    async void TestSelectedClick(object sender,RoutedEventArgs e){if(Results.SelectedItem is DnsCatalogRow row)await Run([row]);else Progress.Text="اول یک DNS از جدول انتخاب کن.";}
    async Task Run(DnsCatalogRow[] targets)
    {
        if(cancel!=null || !allowed)return;
        bool throughProxy=TestRoute.SelectedIndex==0,privateAllowed=IncludePrivate.IsChecked==true;string transport=TestRoute.SelectedIndex==1?"udp":"tcp";
        if(throughProxy && profile==null){Progress.Text="اول در صفحه اتصال‌ها یک کانفیگ انتخاب کن.";return;}
        using var cts=new CancellationTokenSource();cancel=cts;SetBusy(true);int done=0,success=0;using var session=new DnsTestSession();
        try {
            Progress.Text="آماده‌سازی مسیر تست…";
            if(throughProxy)await session.Start(profile!,cts.Token);
            using var gate=new SemaphoreSlim(4);
            await Task.WhenAll(targets.Select(async row=>{
                try {
                    await gate.WaitAsync(cts.Token);
                    try {
                        if(row.Entry.Private&&!privateAllowed){row.Status="خصوصی؛ تست نشد";row.Details=row.Entry.Notes+"\nبرای تست آدرس خصوصی، گزینه مربوط را روشن کن.";return;}
                        var settings=row.Entry.Settings(transport,throughProxy);row.ProtocolLabel=settings.Protocol.ToUpperInvariant()+" :"+settings.Port;row.Status="در حال تست…";
                        var result=await DnsProbe.MeasureAsync(settings,throughProxy?session.Dial:null,cts.Token);
                        row.Status="پاسخ معتبر • "+result.Milliseconds+" ms";row.Details=$"{DateTime.Now:yyyy-MM-dd HH:mm:ss} • "+(throughProxy?"از کانفیگ انتخاب‌شده":"از مسیر ویندوز")+"\nپاسخ "+DnsProbe.TestDomain+": "+string.Join(", ",result.Addresses)+"\n"+row.Entry.Notes;success++;
                    }catch(OperationCanceledException){row.Status=cts.IsCancellationRequested?"لغو شد":"مهلت ۶ ثانیه تمام شد";row.Details=row.Status+" • "+(throughProxy?"پروکسی":"مسیر ویندوز")+"\n"+row.Entry.Notes;}
                    catch(Exception ex){row.Status="ناموفق";row.Details=ex.Message+"\n"+row.Entry.Notes;}
                    finally{gate.Release();done++;Progress.Text=$"{done} از {targets.Length} بررسی شد • {success} پاسخ معتبر";}
                }catch(OperationCanceledException){row.Status="لغو شد";}
            }));
        }catch(OperationCanceledException){Progress.Text="تست لغو شد.";}
        catch(Exception ex){Progress.Text=ex.Message;}
        finally{cancel=null;SetBusy(false);if(closeAfter)Close();}
    }
    void CancelClick(object sender,RoutedEventArgs e)=>cancel?.Cancel();
    void OnClosing(object? sender,CancelEventArgs e){if(cancel!=null){e.Cancel=true;closeAfter=true;cancel.Cancel();}}
    void ApplyClick(object sender,RoutedEventArgs e)
    {
        if(Results.SelectedItem is not DnsCatalogRow row){Progress.Text="اول یک DNS انتخاب کن.";return;}
        SelectedDns=row.Entry.Settings(TestRoute.SelectedIndex==1?"udp":"tcp",TestRoute.SelectedIndex==0);SelectedDns.Validate();DialogResult=true;
    }
    void ExportClick(object sender,RoutedEventArgs e)
    {
        var dialog=new SaveFileDialog{FileName="USA-DNS-results.csv",Filter="CSV (*.csv)|*.csv"};if(dialog.ShowDialog(this)!=true)return;
        try{File.WriteAllLines(dialog.FileName,new[]{"Name,Country,Network,IP,Protocol,Status,Details"}.Concat(rows.Select(r=>string.Join(",",new[]{r.Entry.Name,r.Entry.Country,r.Entry.Network,r.Entry.Address,r.ProtocolLabel,r.Status,r.Details}.Select(SafeLog.Csv)))),new UTF8Encoding(true));}catch(Exception ex){Progress.Text=ex.Message;}
    }
}
