using System.Windows;

namespace HotspotGuard;

public partial class App : Application
{
    public App()
    {
        DispatcherUnhandledException += (_, e) =>
        {
            MessageBox.Show($"HotspotGuard encountered an unexpected error:\n\n{e.Exception.Message}", "HotspotGuard", MessageBoxButton.OK, MessageBoxImage.Error);
            e.Handled = true;
        };
    }
}
