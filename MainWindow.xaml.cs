using System.Globalization;
using System.Net;
using System.Windows;
using System.Windows.Threading;

namespace HotspotGuard;

public partial class MainWindow : Window
{
    private readonly HotspotService _service = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private bool _refreshing;
    private bool _allowClose;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _service;
        _timer.Tick += Timer_Tick;
        _service.Updated += UpdateDashboard;
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        LoadSettingsIntoForm();
        await _service.StartAsync();
        UpdateDashboard();
        _timer.Start();
    }

    private async void Timer_Tick(object? sender, EventArgs e)
    {
        if (_refreshing) return;
        _refreshing = true;
        try { await _service.RefreshAsync(); }
        catch (Exception ex) { CaptureStatusText.Text = $"Refresh warning: {ex.Message}"; }
        finally { _refreshing = false; }
        UpdateDashboard();
    }

    private void LoadSettingsIntoForm()
    {
        var settings = _service.Settings;
        GatewayBox.Text = settings.GatewayIp;
        MaxDevicesBox.Text = settings.MaxDevices.ToString(CultureInfo.InvariantCulture);
        SessionLimitBox.Text = settings.SessionLimitMinutes.ToString(CultureInfo.InvariantCulture);
        CooldownBox.Text = settings.CooldownMinutes.ToString(CultureInfo.InvariantCulture);
        TotalCapBox.Text = settings.DailyTotalCapGb.ToString("0.##", CultureInfo.InvariantCulture);
        DeviceCapBox.Text = settings.DefaultDeviceDailyCapGb.ToString("0.##", CultureInfo.InvariantCulture);
        AllowListBox.Text = string.Join(", ", settings.AllowedMacs);
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!IPAddress.TryParse(GatewayBox.Text.Trim(), out var gateway) || gateway.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            ShowValidation("Enter a valid IPv4 address for the hotspot gateway.");
            return;
        }
        if (!int.TryParse(MaxDevicesBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var maxDevices) || maxDevices < 1 || maxDevices > 253)
        {
            ShowValidation("Maximum devices must be a whole number from 1 to 253.");
            return;
        }
        if (!int.TryParse(SessionLimitBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sessionMinutes) || sessionMinutes < 0)
        {
            ShowValidation("Session limit must be 0 or a positive whole number of minutes.");
            return;
        }
        if (!int.TryParse(CooldownBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var cooldownMinutes) || cooldownMinutes < 0)
        {
            ShowValidation("Cooldown must be 0 or a positive whole number of minutes.");
            return;
        }
        if (!double.TryParse(TotalCapBox.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out var totalCap) || totalCap < 0 || double.IsInfinity(totalCap) || double.IsNaN(totalCap))
        {
            ShowValidation("Total daily cap must be 0 or a positive number of GB.");
            return;
        }
        if (!double.TryParse(DeviceCapBox.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out var deviceCap) || deviceCap < 0 || double.IsInfinity(deviceCap) || double.IsNaN(deviceCap))
        {
            ShowValidation("Default per-device daily cap must be 0 or a positive number of GB.");
            return;
        }

        var priorGateway = _service.Settings.GatewayIp;
        var settings = _service.Settings;
        settings.GatewayIp = gateway.ToString();
        settings.MaxDevices = maxDevices;
        settings.SessionLimitMinutes = sessionMinutes;
        settings.CooldownMinutes = cooldownMinutes;
        settings.DailyTotalCapGb = totalCap;
        settings.DefaultDeviceDailyCapGb = deviceCap;
        settings.AllowedMacs = AllowListBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        await _service.SaveSettingsAsync(settings, priorGateway != settings.GatewayIp);
        UpdateDashboard();
        MessageBox.Show("Your settings have been saved and applied.", "HotspotGuard", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void DevicesGrid_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (DevicesGrid.SelectedItem is not DeviceRow row)
        {
            SelectedDeviceLabel.Text = "No device selected";
            SelectedDeviceCapBox.IsEnabled = false;
            SetDeviceCapButton.IsEnabled = false;
            SelectedDeviceCapBox.Text = "0";
            return;
        }

        SelectedDeviceLabel.Text = $"Daily cap for {row.Mac}";
        SelectedDeviceCapBox.IsEnabled = true;
        SetDeviceCapButton.IsEnabled = true;
        SelectedDeviceCapBox.Text = row.DeviceCapGb.ToString("0.##", CultureInfo.InvariantCulture);
    }

    private async void SetDeviceCap_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesGrid.SelectedItem is not DeviceRow row)
        {
            ShowValidation("Select a device row first.");
            return;
        }
        if (!double.TryParse(SelectedDeviceCapBox.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out var cap) || cap < 0 || double.IsInfinity(cap) || double.IsNaN(cap))
        {
            ShowValidation("Per-device daily cap must be 0 or a positive number of GB.");
            return;
        }
        _service.SetDeviceCap(row.Mac, cap);
        await _service.RefreshAsync();
        UpdateDashboard();
    }

    private async void ProtectionButton_Click(object sender, RoutedEventArgs e)
    {
        if (_service.IsRunning) _service.PauseProtection();
        else await _service.StartAsync();
        UpdateDashboard();
    }

    private void UpdateDashboard()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(UpdateDashboard);
            return;
        }
        DeviceCountText.Text = _service.Devices.Count.ToString(CultureInfo.InvariantCulture);
        TodayUsageText.Text = _service.TodayDataText;
        GatewayStatusText.Text = _service.GatewayStatus;
        CaptureStatusText.Text = _service.CaptureStatus;
        CaptureHeadlineText.Text = _service.CaptureAvailable ? "Usage accounting active" : "Packet capture unavailable";
        CaptureHeadlineText.Foreground = _service.CaptureAvailable ? (System.Windows.Media.Brush)FindResource("Accent") : (System.Windows.Media.Brush)FindResource("Warning");
        ProtectionStatusText.Text = _service.OverallStatus.ToUpperInvariant();
        ProtectionStatusText.Foreground = _service.IsRunning ? (System.Windows.Media.Brush)FindResource("Accent") : (System.Windows.Media.Brush)FindResource("MutedText");
        ProtectionButton.Content = _service.IsRunning ? "Pause protection" : "Start protection";
        var cap = _service.Settings.DailyTotalCapGb;
        TotalCapSummaryText.Text = cap > 0 ? $"{_service.TodayDataText} of {cap:0.##} GB daily total cap" : "No daily total cap configured";
    }

    private void ShowValidation(string message) => MessageBox.Show(message, "Check settings", MessageBoxButton.OK, MessageBoxImage.Warning);

    private void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_allowClose) return;
        e.Cancel = true;
        _timer.Stop();
        _service.Dispose();
        _allowClose = true;
        Close();
    }
}
