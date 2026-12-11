using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Threading;
using Microsoft.Win32;
using Sepehr.Core;
namespace Sepehr.App;
public partial class MainWindow : Window
{
    readonly ObservableCollection<Profile> profiles=[];
    readonly ObservableCollection<LogEntry> logs=[];
    readonly Engine engine=new();
    DnsSettings dnsOptions=new();
    RoutingSettings routingOptions=new();
    readonly bool preview;
    CancellationTokenSource? connectCancel;
    bool busy, initialized, closing, monitorBusy, testing;
    readonly DispatcherTimer monitor=new(){Interval=TimeSpan.FromSeconds(15)};
    readonly object logLock=new();
    readonly string logPath;
    bool protectionVerified;
    public MainWindow(bool previewMode=false)
    {
        preview=previewMode;InitializeComponent();
        ReleaseBadge.Text="نسخه آزمایشی "+typeof(MainWindow).Assembly.GetName().Version?.ToString(3);
        AdminBadge.Text=Engine.IsAdmin?"دسترسی Administrator":"اجرای عادی • محلی";
        logPath=Path.Combine(PrivateStore.Root,"events.log");
        ProfileList.ItemsSource=profiles;LogGrid.ItemsSource=CollectionViewSource.GetDefaultView(logs);
        if(!preview) {
            try {
                var state=PrivateStore.Load();
                foreach(var p in state.Profiles)profiles.Add(p);
                var o=state.Options;dnsOptions=o.Dns;routingOptions=o.Routing;ListenAddress.Text=o.ListenAddress;ListenPort.Text=o.ListenPort.ToString();LocalUser.Text=o.LocalUsername;LocalPassword.Password=o.LocalPassword;LanClients.Text=o.LanClients;ManagementPeers.Text=o.ManagementPeers;
                SystemMode.IsChecked=o.SystemMode;LocalMode.IsChecked=!o.SystemMode;
                ProfileList.SelectedItem=profiles.FirstOrDefault(p=>p.Id==state.Selected)??profiles.FirstOrDefault();
                // Do not remember console readiness across sessions.
                ConsoleCheck.IsChecked=false;
                foreach(var file in Directory.Exists(PrivateStore.Root)?Directory.GetFiles(PrivateStore.Root,"runtime-*.json"):[])File.Delete(file);
            }catch(Exception){ActionMessage.Text="پروفایل ذخیره‌شده خوانده نشد؛ ممکن است متعلق به حساب ویندوز دیگری باشد. فایل قبلی تا ذخیره جدید حفظ می‌شود.";}
        }
        engine.Log+=entry=>Dispatcher.BeginInvoke(()=>AddLog(entry));
        engine.TrafficChanged+=()=>{if(Dispatcher.CheckAccess())RefreshTraffic();else Dispatcher.BeginInvoke(RefreshTraffic);};
        engine.Status+=s=>{if(Dispatcher.CheckAccess())StatusText.Text=s;else Dispatcher.BeginInvoke(()=>StatusText.Text=s);};
        engine.Stopped+=()=>Dispatcher.BeginInvoke(()=>{protectionVerified=false;RefreshProtection();if(!busy)SetBusy(false);});
        monitor.Tick+=async(_,_)=>{
            if(!engine.Running || !engine.SystemMode || monitorBusy)return;
            monitorBusy=true;
            try{await Engine.Network("Verify");protectionVerified=true;}
            catch(Exception e){protectionVerified=false;engine.Stop();AddLog(new(DateTime.Now,"خطا","",e.Message));StatusText.Text="سیاست فایروال تغییر کرده؛ حفاظت تأیید نیست.";RefreshProtection();SetBusy(false);}
            finally{monitorBusy=false;}
        };
        monitor.Start();initialized=true;ModeChanged(null,null);RefreshProtection();
        if(preview) {
            StatusText.Text="پیش‌نمایش رابط • اتصال و ذخیره غیرفعال";
            ImportMessage.Text="نمایش رابط • هیچ اتصال یا تغییری در شبکه انجام نمی‌شود.";
            ConnectButton.IsEnabled=false;
            TestConnectionButton.IsEnabled=false;
        }
        ImportExpander.IsExpanded=profiles.Count==0;SetBusy(false);RefreshTraffic();FilterLogs(null,null);
    }
    Profile? Selected => ProfileList.SelectedItem as Profile;
    void ApplyCountry(Profile profile,ProbeResult result)
    {
        profile.CountryCode=result.CountryCode;profile.CountryCheckedAt=DateTimeOffset.Now;
        ProfileList.Items.Refresh();Save();
    }
    void RefreshTraffic()
    {
        var reading=engine.Usage;var totals=reading?.Totals;
        DownloadUsage.Text=totals==null?"—":TrafficTotals.Format(totals.Download);
        UploadUsage.Text=totals==null?"—":TrafficTotals.Format(totals.Upload);
        TotalUsage.Text=totals==null?"—":TrafficTotals.Format(totals.Total);
        UsageCaption.Text=engine.UsageIsProbe?"مجموع مصرف تست":engine.Running?"مجموع اتصال جاری":"مجموع آخرین اتصال";
        UsageNote.Text=reading==null?"با شروع اتصال یا تست، شمارنده از صفر آغاز می‌شود.":reading.Available?"آمار ترافیک عبوری از هسته • واحدها بر پایه ۱۰۰۰ • با مصرف صورتحساب سرویس‌دهنده ممکن است متفاوت باشد.":"آمار فعلاً به‌روز نیست؛ آخرین مقدار دریافت‌شده نمایش داده می‌شود.";
    }
    void PolicyClick(object sender,RoutedEventArgs e)
    {
        var editor=new NetworkSettingsWindow(dnsOptions,routingOptions,!busy&&!engine.Running,Selected,!preview){Owner=this};
        if(editor.ShowDialog()!=true || editor.SavedDns==null || editor.SavedRouting==null)return;
        try {
            var next=Options();next.Dns=editor.SavedDns;next.Routing=editor.SavedRouting;next.Validate();
            if(!preview)PrivateStore.Save(new(){Profiles=profiles.ToList(),Options=next,Selected=Selected?.Id});
            dnsOptions=next.Dns;routingOptions=next.Routing;ModeChanged(null,null);ActionMessage.Text="تنظیمات شبکه ذخیره شد؛ در اتصال بعدی اعمال می‌شود.";
        }catch(Exception ex){ActionMessage.Text=ex.Message;}
    }
    void RefreshProtection()
    {
        if(preview){ProtectionText.Text="این پنجره فقط برای بررسی ظاهر است؛ برای استفاده، نسخه اصلی را اجرا کن.";return;}
        bool locked=File.Exists(Engine.StatePath);
        ProtectionText.Text=locked?(protectionVerified?"حفاظت ماندگار بررسی شد؛ آزادسازی فقط با «بازگردانی اینترنت مستقیم».":"تنظیمات حفاظت قبلی وجود دارد؛ وضعیت فعلی هنوز تأیید نشده است."):LocalMode.IsChecked==true?"این حالت فقط برنامه‌های تنظیم‌شده روی پروکسی را پوشش می‌دهد.":"حفاظت کل سیستم پس از زدن اتصال فعال می‌شود.";
    }
    ConnectOptions Options()=>new(){Dns=dnsOptions,Routing=routingOptions,SystemMode=SystemMode.IsChecked==true,ListenAddress=ListenAddress.Text.Trim(),ListenPort=int.TryParse(ListenPort.Text,out int p)?p:0,LocalUsername=LocalUser.Text.Trim(),LocalPassword=LocalPassword.Password,LanClients=LanClients.Text.Trim(),ManagementPeers=ManagementPeers.Text.Trim(),ConsoleAvailable=ConsoleCheck.IsChecked==true};
    void Save()
    {
        if(preview)return;
        PrivateStore.Save(new(){Profiles=profiles.ToList(),Options=Options(),Selected=Selected?.Id});
    }
    void Add(Profile profile)
    {
        if(engine.Running||busy)throw new InvalidOperationException("برای افزودن پروفایل، اتصال را متوقف کن.");
        profiles.Add(profile);ProfileList.SelectedItem=profile;Save();LinkInput.Clear();
        ActionMessage.Text="";SetBusy(false);
        ImportMessage.Text="اتصال اضافه شد. "+profile.Name;ImportExpander.IsExpanded=false;
    }
    async void AddLink(object sender,RoutedEventArgs e) {try{Add(Importers.Proxy(LinkInput.Password));await ProbeSelectedAsync(true);}catch(Exception ex){ImportMessage.Text=ex.Message;}}
    async void PasteLink(object sender,RoutedEventArgs e) {try{if(!Clipboard.ContainsText())throw new FormatException("کلیپ‌بورد متن ندارد.");Add(Importers.Proxy(Clipboard.GetText()));await ProbeSelectedAsync(true);}catch(Exception ex){ImportMessage.Text=ex.Message;}}
    async void ImportFile(object sender,RoutedEventArgs e)
    {
        var picker=new OpenFileDialog{Filter="VPN profiles (*.conf;*.ovpn)|*.conf;*.ovpn",Multiselect=false};
        if(picker.ShowDialog()!=true)return;
        try {
            if(new FileInfo(picker.FileName).Length>1024*1024)throw new FormatException("فایل بزرگ‌تر از ۱ مگابایت پذیرفته نیست.");
            var text=File.ReadAllText(picker.FileName);var name=Path.GetFileNameWithoutExtension(picker.FileName);
            Add(Path.GetExtension(picker.FileName).Equals(".ovpn",StringComparison.OrdinalIgnoreCase)?Importers.OpenVpn(text,name,Path.GetDirectoryName(picker.FileName)):Importers.WireGuard(text,name));
            await ProbeSelectedAsync(true);
        }catch(Exception ex){ImportMessage.Text=ex.Message;}
    }
    void ProfileChanged(object sender,SelectionChangedEventArgs e)
    {
        if(ProfileNotes==null)return;
        if(ProbeResultText!=null)ProbeResultText.Text="";
        if(ActionMessage!=null)ActionMessage.Text="";
        var p=Selected;ProfileNotes.Text=p==null?"هنوز اتصالی اضافه نکرده‌ای.":string.Join("\n",p.Notes);
        AuthPanel.Visibility=p?.Kind=="OpenVPN" && (p.NeedsCredentials||p.Outbound["username"]!=null)?Visibility.Visible:Visibility.Collapsed;
        VpnUsername.Text=p?.Outbound["username"]?.GetValue<string>()??"";VpnPassword.Password=p?.Outbound["password"]?.GetValue<string>()??"";
        if(initialized)SetBusy(busy);
    }
    void RemoveProfile(object sender,RoutedEventArgs e)
    {
        if(Selected==null||busy||engine.Running)return;
        if(MessageBox.Show("پروفایل انتخاب‌شده از این حساب حذف شود؟","حذف پروفایل",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
        profiles.Remove(Selected);ProfileList.SelectedItem=profiles.FirstOrDefault();Save();
    }
    async void EditProfileClick(object sender,RoutedEventArgs e)
    {
        if(busy||engine.Running)return;
        try {
            var original=Selected??throw new InvalidOperationException("اول یک کانفیگ انتخاب کن.");
            var editor=new EditProfileWindow(original){Owner=this};
            if(editor.ShowDialog()!=true || editor.EditedProfile is not Profile edited)return;
            var index=profiles.IndexOf(original);var next=profiles.ToList();next[index]=edited;
            // Persist first: a storage failure leaves the existing profile unchanged.
            if(!preview)PrivateStore.Save(new(){Profiles=next,Options=Options(),Selected=edited.Id});
            profiles[index]=edited;ProfileList.SelectedItem=edited;
            ActionMessage.Text="تغییرات ذخیره شد؛ در حال بررسی کشور و اتصال…";await ProbeSelectedAsync(true);
        }catch(Exception ex){ActionMessage.Text=ex.Message;}
    }
    void ModeChanged(object? sender,RoutedEventArgs? e)
    {
        if(!initialized)return;
        bool system=SystemMode.IsChecked==true;
        ConsoleCheck.Visibility=system?Visibility.Visible:Visibility.Collapsed;
        ModeHint.Text=system?"DNS داخل تونل است؛ IPv6 خروجی مسدود می‌شود. اتصال RDP استثنای مدیریت خواهد بود.":"آدرس پیش‌فرض 127.0.0.1:2080 است. این حالت، ترافیک سایر برنامه‌ها را تغییر نمی‌دهد.";
        if(system)ModeHint.Text="DNS: "+(dnsOptions.ViaProxy?"از داخل اتصال":"مستقیم")+" • "+(dnsOptions.Protocol=="https"?"رمزگذاری‌شده":"بدون رمزگذاری")+" • "+(routingOptions.AllowsDirect?"مسیردهی با استثناهای مستقیم":"مسیر پیش‌فرض محافظت‌شده")+". RDP مستقل حفظ می‌شود.";
        DnsStatus.Text=dnsOptions.UseProxyResolver?"DNS مسیر پروکسی: تصمیم با ارائه‌دهنده • نام DNS داخلی اعلام نمی‌شود و نامشخص است.":"DNS انتخابی: "+DnsCatalog.Label(dnsOptions.Server)+" • "+dnsOptions.Protocol.ToUpperInvariant()+":"+dnsOptions.Port+" • "+(dnsOptions.ViaProxy?"از داخل اتصال":"از مسیر مستقیم");
        if(system && dnsOptions.UseProxyResolver)ModeHint.Text="نام دامنه به خود پروکسی سپرده می‌شود؛ DNS مسیرهای مستقیم جداست. IPv6 خروجی مسدود و RDP مستقل است.";
        RefreshProtection();
    }
    bool ElevateIfNeeded()
    {
        if(Engine.IsAdmin)return false;
        Save();
        var start=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=true,Verb="runas"};
        // Release the application mutex by exiting; a short delayed child handles the handoff.
        start.ArgumentList.Add("--elevated");
        App.ReleaseMutexForElevation();
        try{Process.Start(start);closing=true;Close();return true;}
        catch{App.ReacquireMutex();throw new InvalidOperationException("دسترسی Administrator داده نشد؛ شبکه تغییر نکرد.");}
    }
    async void TestConnectionClick(object sender,RoutedEventArgs e)=>await ProbeSelectedAsync(false);
    async Task ProbeSelectedAsync(bool automatic)
    {
        if(preview||busy||engine.Running)return;
        try {
            var p=Selected??throw new InvalidOperationException("اول یک پروفایل اضافه کن.");
            if(AuthPanel.Visibility==Visibility.Visible){p.Outbound["username"]=VpnUsername.Text;p.Outbound["password"]=VpnPassword.Password;}
            testing=true;ActionMessage.Text="";ProbeResultText.Text="در حال تست پروکسی؛ تنظیمات شبکه ویندوز تغییر نمی‌کند…";
            SetBusy(true);connectCancel=new();
            var result=await engine.Test(p,connectCancel.Token,dnsOptions);
            ApplyCountry(p,result);
            ProbeResultText.Text=$"موفق • {CountryInfo.Name(result.CountryCode)} • تأخیر HTTPS: {result.ElapsedMilliseconds} ms • IP خروجی: {result.ExitAddress}";
            AddLog(new(DateTime.Now,"رویداد",ConnectionProbe.Target.Host,ProbeResultText.Text));
            StatusText.Text="تست موفق • اتصال کل سیستم فعال نشده است";
        } catch(OperationCanceledException) {
            ProbeResultText.Text=connectCancel?.IsCancellationRequested==true?"تست لغو شد.":"زمان تست تمام شد؛ پاسخی دریافت نشد.";
            StatusText.Text="تست پایان یافت • اتصال فعال نیست";
        } catch(Exception ex) {
            ProbeResultText.Text="تست ناموفق؛ اتصال کل سیستم فعال نشده است.";
            var message=engine.ExplainFailure(ex);ActionMessage.Text=message;AddLog(new(DateTime.Now,"خطا","",message));StatusText.Text="تست اتصال ناموفق";
        } finally {
            testing=false;connectCancel?.Dispose();connectCancel=null;RefreshProtection();SetBusy(false);
        }
    }
    async void ConnectClick(object sender,RoutedEventArgs e)
    {
        if(preview||busy||engine.Running)return;
        try {
            var p=Selected??throw new InvalidOperationException("اول یک پروفایل اضافه کن.");
            if(AuthPanel.Visibility==Visibility.Visible){p.Outbound["username"]=VpnUsername.Text;p.Outbound["password"]=VpnPassword.Password;}
            var options=Options();options.Validate();
            if((options.SystemMode||options.ListenAddress!="127.0.0.1")&&ElevateIfNeeded())return;
            Save();ActionMessage.Text="";SetBusy(true);connectCancel=new();
            await engine.Start(p,options,connectCancel.Token);
            if(engine.LastProbe is {} result)ApplyCountry(p,result);
            protectionVerified=options.SystemMode;
            RefreshProtection();SetBusy(false);
        }catch(OperationCanceledException){engine.Stop();StatusText.Text="اتصال متوقف شد.";RefreshProtection();SetBusy(false);}
        catch(Exception ex){engine.Stop();protectionVerified=false;var message=engine.ExplainFailure(ex);ActionMessage.Text=message;AddLog(new(DateTime.Now,"خطا","",message));StatusText.Text="اتصال برقرار نشد";RefreshProtection();SetBusy(false);}
    }
    void SetBusy(bool value)
    {
        busy=value;bool selected=Selected!=null;
        ConnectButton.IsEnabled=selected&&!value&&!engine.Running&&!preview;StopButton.IsEnabled=value||engine.Running;
        TestConnectionButton.IsEnabled=selected&&!value&&!engine.Running&&!preview;
        EditProfileButton.IsEnabled=selected&&!value&&!engine.Running;
        ProfileList.IsEnabled=!value&&!engine.Running;SystemMode.IsEnabled=!value&&!engine.Running;LocalMode.IsEnabled=!value&&!engine.Running;RemoveButton.IsEnabled=selected&&!value&&!engine.Running;
        ConnectButtonLabel.Text=value?(testing?"آزمون در حال اجرا…":"در حال اتصال…"):"اتصال";
        TestConnectionButtonLabel.Text=value&&testing?"در حال تست…":"تست اتصال / پینگ";
        StopButtonLabel.Text=value&&testing?"لغو تست":"توقف اتصال";
    }
    async void StopClick(object sender,RoutedEventArgs e)
    {
        if(busy){connectCancel?.Cancel();StopButton.IsEnabled=false;StatusText.Text="در حال پایان عملیات و توقف اتصال…";return;}
        connectCancel?.Cancel();SetBusy(true);await engine.StopAsync();
        if(Engine.IsAdmin&&!File.Exists(Engine.StatePath))try{await Engine.Network("LanRemove");}catch{}
        StatusText.Text="قطع • اتصال متوقف شد";RefreshProtection();SetBusy(false);
    }
    async void RestoreClick(object sender,RoutedEventArgs e)
    {
        if(preview)return;
        if(busy){ActionMessage.Text="ابتدا عملیات اتصال را متوقف کن.";return;}
        try {
            if(MessageBox.Show("حفاظت فایروال آزاد و تنظیمات قبلی شبکه برگردانده شود؟ پس از آن برنامه‌ها می‌توانند مستقیم به اینترنت وصل شوند.","بازگردانی اینترنت مستقیم",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
            if(ElevateIfNeeded())return;
            engine.Stop();SetBusy(true);await Engine.Network("Restore");protectionVerified=false;StatusText.Text="تنظیمات قبلی شبکه بازگردانده شد";ActionMessage.Text="";RefreshProtection();
        }catch(Exception ex){ActionMessage.Text=ex.Message;}
        finally{SetBusy(false);}
    }
    async void InspectClick(object sender,RoutedEventArgs e)
    {
        try{NetworkInfo.Text="در حال بررسی…";var result=await Engine.Network("Inspect");NetworkInfo.Text=result.ToJsonString(JsonTools.Options);}
        catch(Exception ex){NetworkInfo.Text=ex.Message;}
    }
    void AddLog(LogEntry entry)
    {
        logs.Add(entry);while(logs.Count>2000)logs.RemoveAt(0);
        if(preview)return;
        try {
            lock(logLock) {
                PrivateStore.SecureDirectory(PrivateStore.Root);
                if(File.Exists(logPath)&&new FileInfo(logPath).Length>2*1024*1024)File.Move(logPath,logPath+".previous",true);
                File.AppendAllText(logPath,JsonSerializer.Serialize(entry)+Environment.NewLine,new UTF8Encoding(false));
            }
        }catch{}
    }
    void FilterLogs(object? sender,RoutedEventArgs? e)
    {
        if(LogGrid==null||SearchLog==null||ErrorsOnly==null)return;
        var view=CollectionViewSource.GetDefaultView(logs);
        view.Filter=o=>o is LogEntry l && (ErrorsOnly.IsChecked!=true||l.Level is "خطا" or "هشدار") && (SearchLog.Text.Length==0||(l.Domain+" "+l.Message).Contains(SearchLog.Text,StringComparison.OrdinalIgnoreCase));
    }
    void ExportLogs(object sender,RoutedEventArgs e)
    {
        var picker=new SaveFileDialog{FileName="OriginalAccount-errors.csv",Filter="CSV (*.csv)|*.csv"};
        if(picker.ShowDialog()!=true)return;
        try{var rows=CollectionViewSource.GetDefaultView(logs).Cast<LogEntry>().Select(l=>string.Join(",",new[]{l.Time.ToString("O"),l.Level,l.Domain,l.Route,l.Message}.Select(SafeLog.Csv)));File.WriteAllLines(picker.FileName,new[]{"Time,Level,Domain,Route,Message"}.Concat(rows),new UTF8Encoding(true));}
        catch(Exception ex){MessageBox.Show(ex.Message);}
    }
    void Page(StackPanel target,string title){ConnectPage.Visibility=SettingsPage.Visibility=LogsPage.Visibility=HelpPage.Visibility=Visibility.Collapsed;target.Visibility=Visibility.Visible;PageTitle.Text=title;NavConnect.Tag=target==ConnectPage?"active":"";NavSettings.Tag=target==SettingsPage?"active":"";NavLogs.Tag=target==LogsPage?"active":"";NavHelp.Tag=target==HelpPage?"active":"";}
    void ShowConnect(object sender,RoutedEventArgs e)=>Page(ConnectPage,"اتصال‌ها");
    void ShowSettings(object sender,RoutedEventArgs e)=>Page(SettingsPage,"آدرس محلی و RDP");
    void ShowLogs(object sender,RoutedEventArgs e)=>Page(LogsPage,"گزارش شبکه");
    void ShowHelp(object sender,RoutedEventArgs e)=>Page(HelpPage,"راهنمای استفاده");
    async void WindowClosing(object? sender,CancelEventArgs e)
    {
        if(closing)return;
        if(busy){e.Cancel=true;ActionMessage.Text="عملیات اتصال را ابتدا متوقف کن.";return;}
        if(engine.Running && MessageBox.Show("با خروج، اتصال متوقف می‌شود. حفاظت کل سیستم تا بازگردانی دستی باقی می‌ماند. خارج شوی؟","خروج",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes){e.Cancel=true;return;}
        if(!engine.SystemMode && Engine.IsAdmin && !preview) {
            e.Cancel=true;monitor.Stop();engine.Dispose();
            try{await Engine.Network("LanRemove");}catch{}
            try{Save();}catch{};closing=true;Close();return;
        }
        monitor.Stop();engine.Dispose();try{Save();}catch{};closing=true;
    }
}
