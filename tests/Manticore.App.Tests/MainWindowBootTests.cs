using System.Windows;
using System.Windows.Threading;
using Xunit;

namespace Manticore.App.Tests;

/// <summary>
/// بازسازی خطای راه‌اندازی واقعی: ساخت MainWindow روی یک نخ STA.
/// اگر اینجا NullReferenceException بدهد، ریشه در خود سازندهٔ پنجره است
/// (نه در محیط غیرتعاملی یا requireAdministrator).
/// </summary>
public class MainWindowBootTests
{
    private static Exception? RunOnSta(Action action)
    {
        Exception? captured = null;
        var thread = new Thread(() =>
        {
            try { action(); }
            catch (Exception ex) { captured = ex; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join(60_000);
        return captured;
    }

    [Fact]
    public void MainWindow_Constructor_OnStaThread_DoesNotThrow()
    {
        var ex = RunOnSta(() =>
        {
            var app = new Manticore.App.App();
            app.InitializeComponent();
            var w = new MainWindow();
            w.Close();
        });
        Assert.Null(ex);
    }
}
