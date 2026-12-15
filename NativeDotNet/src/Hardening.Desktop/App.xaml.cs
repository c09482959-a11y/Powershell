using System.Windows;
using Hardening.Domain;
namespace Hardening.Desktop;
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try
        {
            var records=Catalog.LoadEmbedded();
            if(e.Args.SequenceEqual(new[]{"--catalog-self-check"}))
            { Shutdown(records.Count==342 ? 0 : 1); return; }
            ShutdownMode=ShutdownMode.OnMainWindowClose;
            MainWindow=new MainWindow(records);
            MainWindow.Show();
        }
        catch(Exception ex) { if(!e.Args.Contains("--catalog-self-check",StringComparer.Ordinal)) MessageBox.Show(ex.Message,"Catalog startup failed"); Shutdown(1); }
    }
}