using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Media;
namespace Sepehr.App;
public partial class App : Application
{
    private static Mutex? mutex;
    public static void ReleaseMutexForElevation(){mutex?.Dispose();mutex=null;}
    public static void ReacquireMutex(){mutex=new Mutex(true,@"Global\SepehrConnect-Application",out _);}
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        bool previewMode=e.Args.Contains("--preview");
        bool created=true;
        try{if(!previewMode)mutex=new Mutex(true,@"Global\SepehrConnect-Application",out created);}
        catch(UnauthorizedAccessException){MessageBox.Show("نسخه دیگری از فیلترشکن آقا ممد در یک نشست ویندوز باز است.","فیلترشکن آقا ممد");Shutdown();return;}
        if(!created){MessageBox.Show("یک نسخه از فیلترشکن آقا ممد باز است.","فیلترشکن آقا ممد");Shutdown();return;}
        if(SystemParameters.HighContrast) {
            Resources["Ink"]=SystemColors.WindowTextBrush;Resources["Muted"]=SystemColors.WindowTextBrush;
            Resources["Surface"]=SystemColors.WindowBrush;Resources["Canvas"]=SystemColors.WindowBrush;
            Resources["Accent"]=SystemColors.HighlightBrush;Resources["Line"]=SystemColors.WindowTextBrush;
        }
        DispatcherUnhandledException+=(_,args)=> {MessageBox.Show("عملیات کامل نشد. گزارش خطا را بررسی کن؛ حفاظت شبکه خودکار آزاد نمی‌شود.","فیلترشکن آقا ممد");args.Handled=true;};
        var window=new MainWindow(previewMode);if(previewMode)window.Title+=" • نمایش آزمایشی";MainWindow=window;window.Show();
    }
    protected override void OnExit(ExitEventArgs e){mutex?.Dispose();base.OnExit(e);}
}
