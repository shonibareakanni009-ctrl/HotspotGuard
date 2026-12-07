using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace HotspotGuard;

public enum ClientState { Pending, Allowed, DeviceLimit, SessionLimit, DataLimit }

internal sealed class ClientSession
{
    public required string Mac { get; init; }
    public required string Ip { get; set; }
    public DateTime FirstSeen { get; init; }
    public DateTime LastSeen { get; set; }
    public DateTime SessionStarted { get; set; }
    public DateTime BlockedAt { get; set; }
    public ClientState State { get; set; } = ClientState.Pending;
    public bool Exempt { get; set; }
}

public sealed class DeviceRow : INotifyPropertyChanged
{
    private readonly Action<string, double> _setCap;
    private string _ip = "";
    private string _status = "Waiting";
    private string _connectedFor = "—";
    private string _timeLeft = "—";
    private string _dataUsed = "0 KB";
    private string _effectiveCap = "Unlimited";
    private double _capOverrideGb;

    public event PropertyChangedEventHandler? PropertyChanged;
    public string Mac { get; }
    public string Ip { get => _ip; private set => Set(ref _ip, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public string ConnectedFor { get => _connectedFor; private set => Set(ref _connectedFor, value); }
    public string TimeLeft { get => _timeLeft; private set => Set(ref _timeLeft, value); }
    public long UsageBytes { get; private set; }
    public string DataUsed { get => _dataUsed; private set => Set(ref _dataUsed, value); }
    public string EffectiveCap { get => _effectiveCap; private set => Set(ref _effectiveCap, value); }
    public double DeviceCapGb
    {
        get => _capOverrideGb;
        set
        {
            if (double.IsNaN(value) || double.IsInfinity(value) || value < 0) return;
            _capOverrideGb = value;
            OnPropertyChanged();
            _setCap(Mac, value);
        }
    }

    public DeviceRow(string mac, Action<string, double> setCap) { Mac = mac; _setCap = setCap; }

    internal void Update(ClientSession session, AppSettings settings, long bytes, DateTime now)
    {
        Ip = session.Ip;
        Status = session.Exempt ? "Always allowed" : session.State switch
        {
            ClientState.Allowed => "Connected / allowed",
            ClientState.DeviceLimit => "Blocked — device limit",
            ClientState.SessionLimit => "Blocked — session limit",
            ClientState.DataLimit => "Blocked — data limit",
            _ => "Waiting for a slot"
        };
        ConnectedFor = FriendlyDuration(now - session.SessionStarted);
        if (settings.SessionLimitMinutes > 0 && session.State == ClientState.Allowed && !session.Exempt)
        {
            var remaining = TimeSpan.FromMinutes(settings.SessionLimitMinutes) - (now - session.SessionStarted);
            TimeLeft = remaining <= TimeSpan.Zero ? "Expired" : FriendlyDuration(remaining) + " left";
        }
        else TimeLeft = session.Exempt || settings.SessionLimitMinutes == 0 ? "No limit" : "—";

        UsageBytes = bytes;
        DataUsed = Units.Bytes(bytes);
        var overrideGb = settings.DeviceDailyCapsGb.TryGetValue(Mac, out var specific) ? specific : 0;
        var cap = overrideGb > 0 ? overrideGb : settings.DefaultDeviceDailyCapGb;
        EffectiveCap = cap > 0 ? $"{cap:0.##} GB/day" : "Unlimited";
        if (overrideGb != _capOverrideGb)
        {
            _capOverrideGb = overrideGb;
            OnPropertyChanged(nameof(DeviceCapGb));
        }
        OnPropertyChanged(nameof(UsageBytes));
    }

    private static string FriendlyDuration(TimeSpan value)
    {
        if (value < TimeSpan.Zero) value = TimeSpan.Zero;
        if (value.TotalDays >= 1) return $"{(int)value.TotalDays}d {value.Hours}h";
        if (value.TotalHours >= 1) return $"{(int)value.TotalHours}h {value.Minutes}m";
        if (value.TotalMinutes >= 1) return $"{(int)value.TotalMinutes}m {value.Seconds}s";
        return $"{Math.Max(0, value.Seconds)}s";
    }

    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        OnPropertyChanged(name);
    }
    private void OnPropertyChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public sealed class HotspotService : IDisposable
{
    private static readonly TimeSpan GoneAfter = TimeSpan.FromMinutes(2);
    private readonly Dictionary<string, ClientSession> _sessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DeviceRow> _rows = new(StringComparer.OrdinalIgnoreCase);
    private readonly SettingsStore _settingsStore = new();
    private readonly UsageStore _usage;
    private readonly TrafficCapture _capture = new();
    private DateOnly _lastDay = DateOnly.FromDateTime(DateTime.Now);
    private bool _started;
    private bool _disposed;
    private DateTime _lastCaptureAttempt = DateTime.MinValue;

    public AppSettings Settings { get; private set; }
    public ObservableCollection<DeviceRow> Devices { get; } = new();
    public ObservableCollection<HistoryRecord> History { get; } = new();
    public long TodayBytes => _usage.TodayTotalBytes;
    public string TodayDataText => Units.Bytes(TodayBytes);
    public string CaptureStatus => _capture.Status;
    public bool CaptureAvailable => _capture.Status.StartsWith("Capturing", StringComparison.OrdinalIgnoreCase);
    public string GatewayStatus { get; private set; } = "Waiting for hotspot";
    public string OverallStatus { get; private set; } = "Starting";
    public event Action? Updated;

    public HotspotService()
    {
        Settings = _settingsStore.Load();
        _usage = new UsageStore(_settingsStore.DirectoryPath);
        foreach (var entry in _usage.RecentHistory()) History.Add(entry);
        _capture.DeviceTraffic += (mac, bytes) => _usage.RecordTraffic(mac, bytes);
        _capture.TotalTraffic += bytes => _usage.RecordTotalTraffic(bytes);
    }

    public bool IsRunning => _started;

    public async Task StartAsync()
    {
        if (_started) return;
        _started = true;
        Sys.RemoveAllRules();
        foreach (var session in _sessions.Values) session.State = ClientState.Pending;
        AddHistory("Protection started");
        _lastCaptureAttempt = DateTime.Now;
        await _capture.StartAsync(Settings.GatewayIp);
        OverallStatus = CaptureAvailable ? "Protection active" : "Protection active — data caps unavailable";
        await RefreshAsync();
    }

    public async Task RefreshAsync()
    {
        if (!_started) return;
        var today = DateOnly.FromDateTime(DateTime.Now);
        if (today != _lastDay)
        {
            foreach (var s in _sessions.Values.Where(x => x.State == ClientState.DataLimit))
            {
                Sys.Unblock(s.Ip);
                s.State = ClientState.Pending;
            }
            _lastDay = today;
            AddHistory("Daily usage period reset");
        }

        if (!Sys.HasAddress(Settings.GatewayIp))
        {
            GatewayStatus = $"Hotspot not found at {Settings.GatewayIp}. Turn on Windows Mobile Hotspot or adjust the gateway setting.";
            OverallStatus = "Waiting for hotspot";
            Publish();
            return;
        }
        GatewayStatus = $"Hotspot adapter found · {Settings.GatewayIp}";

        var now = DateTime.Now;
        var pings = _sessions.Values.Where(x => x.State == ClientState.Allowed).Select(x => Sys.PingAsync(x.Ip)).ToList();
        await Task.WhenAll(pings);
        if (!CaptureAvailable && now - _lastCaptureAttempt >= TimeSpan.FromSeconds(30))
        {
            _lastCaptureAttempt = now;
            await _capture.StartAsync(Settings.GatewayIp);
        }
        var seen = await Task.Run(() => Sys.ReadArp(Settings.GatewayIp));
        foreach (var (mac, ip) in seen)
        {
            if (!_sessions.TryGetValue(mac, out var session))
            {
                session = new ClientSession { Mac = mac, Ip = ip, FirstSeen = now, LastSeen = now, SessionStarted = now, Exempt = Settings.AllowedMacs.Contains(mac, StringComparer.OrdinalIgnoreCase) };
                _sessions[mac] = session;
                AddHistory($"Device observed: {mac} ({ip})");
            }
            else
            {
                if (session.Ip != ip)
                {
                    if (session.State is ClientState.DataLimit or ClientState.DeviceLimit or ClientState.SessionLimit) { Sys.Unblock(session.Ip); Sys.Block(ip); }
                    session.Ip = ip;
                }
                session.LastSeen = now;
                session.Exempt = Settings.AllowedMacs.Contains(mac, StringComparer.OrdinalIgnoreCase);
            }
        }

        _capture.UpdateKnownClients(_sessions.Values.Where(x => now - x.LastSeen <= GoneAfter).Select(x => (x.Mac, x.Ip)));
        foreach (var session in _sessions.Values.Where(x => now - x.LastSeen > GoneAfter).ToList())
        {
            if (session.State is ClientState.DataLimit or ClientState.DeviceLimit or ClientState.SessionLimit) Sys.Unblock(session.Ip);
            _sessions.Remove(session.Mac);
            AddHistory($"Device left: {session.Mac}");
        }

        var totalCap = Units.GbToBytes(Settings.DailyTotalCapGb);
        var totalExceeded = CaptureAvailable && totalCap > 0 && TodayBytes >= totalCap;
        if (totalExceeded) AddHistoryOncePerDay("Daily hotspot data limit reached");

        foreach (var session in _sessions.Values.Where(x => x.Exempt))
        {
            if (totalExceeded) Block(session, ClientState.DataLimit, now, "Total daily data limit reached");
            else if (session.State != ClientState.Allowed) Allow(session, now);
        }

        foreach (var session in _sessions.Values.Where(x => !x.Exempt && x.State == ClientState.Allowed).ToList())
        {
            var cap = DeviceCapBytes(session.Mac);
            if (totalExceeded || (CaptureAvailable && cap > 0 && _usage.TodayDeviceBytes(session.Mac) >= cap))
            {
                Block(session, ClientState.DataLimit, now, totalExceeded ? "Total daily data limit reached" : $"Daily data limit reached for {session.Mac}");
                continue;
            }
            if (Settings.SessionLimitMinutes > 0 && now - session.SessionStarted >= TimeSpan.FromMinutes(Settings.SessionLimitMinutes))
            {
                Block(session, ClientState.SessionLimit, now, $"Session time limit reached for {session.Mac}");
            }
        }

        int active = _sessions.Values.Count(x => x.State == ClientState.Allowed && !x.Exempt);
        foreach (var session in _sessions.Values.Where(x => !x.Exempt && x.State is ClientState.Pending or ClientState.DeviceLimit or ClientState.SessionLimit or ClientState.DataLimit).OrderBy(x => x.FirstSeen))
        {
            var hasDataBlock = totalExceeded || (CaptureAvailable && DeviceCapBytes(session.Mac) > 0 && _usage.TodayDeviceBytes(session.Mac) >= DeviceCapBytes(session.Mac));
            var hasTimeBlock = session.State == ClientState.SessionLimit && Settings.SessionLimitMinutes > 0 && now - session.SessionStarted < TimeSpan.FromMinutes(Settings.SessionLimitMinutes + Settings.CooldownMinutes);
            if (hasDataBlock)
            {
                if (session.State != ClientState.DataLimit) Block(session, ClientState.DataLimit, now, totalExceeded ? "Total daily data limit reached" : $"Daily data limit reached for {session.Mac}");
                continue;
            }
            if (hasTimeBlock) continue;
            if (active < Math.Max(1, Settings.MaxDevices))
            {
                Allow(session, now);
                active++;
            }
            else if (session.State != ClientState.DeviceLimit)
            {
                Block(session, ClientState.DeviceLimit, now, $"Device limit reached; queued {session.Mac}");
            }
        }

        UpdateRows(now);
        OverallStatus = CaptureAvailable ? "Protection active" : "Protection active — install Npcap to enable data tracking and caps";
        _usage.Save();
        Publish();
    }

    public async Task SaveSettingsAsync(AppSettings updated, bool gatewayChanged)
    {
        Settings = updated;
        Settings.GatewayIp = IPAddress.TryParse(Settings.GatewayIp, out var address) ? address.ToString() : "192.168.137.1";
        Settings.MaxDevices = Math.Clamp(Settings.MaxDevices, 1, 253);
        Settings.SessionLimitMinutes = Math.Clamp(Settings.SessionLimitMinutes, 0, 100000);
        Settings.CooldownMinutes = Math.Clamp(Settings.CooldownMinutes, 0, 100000);
        Settings.DailyTotalCapGb = Math.Max(0, Settings.DailyTotalCapGb);
        Settings.DefaultDeviceDailyCapGb = Math.Max(0, Settings.DefaultDeviceDailyCapGb);
        Settings.AllowedMacs = Settings.AllowedMacs.Select(Sys.NormalizeMac).Where(x => x is not null).Cast<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        _settingsStore.Save(Settings);
        if (gatewayChanged && _started)
        {
            await _capture.StopAsync();
            _lastCaptureAttempt = DateTime.Now;
            await _capture.StartAsync(Settings.GatewayIp);
        }
        AddHistory("Settings saved");
        await RefreshAsync();
        Publish();
    }

    public void SetDeviceCap(string mac, double value)
    {
        if (value <= 0) Settings.DeviceDailyCapsGb.Remove(mac);
        else Settings.DeviceDailyCapsGb[mac] = value;
        _settingsStore.Save(Settings);
        UpdateRows(DateTime.Now);
        Publish();
    }

    public void PauseProtection()
    {
        if (!_started) return;
        _started = false;
        Sys.RemoveAllRules();
        _capture.StopAsync().GetAwaiter().GetResult();
        _usage.Save();
        AddHistory("Protection paused; firewall blocks cleared");
        OverallStatus = "Protection paused";
        Publish();
    }

    private long DeviceCapBytes(string mac)
    {
        var gb = Settings.DeviceDailyCapsGb.TryGetValue(mac, out var custom) && custom > 0 ? custom : Settings.DefaultDeviceDailyCapGb;
        return Units.GbToBytes(gb);
    }

    private void UpdateRows(DateTime now)
    {
        foreach (var session in _sessions.Values.OrderByDescending(x => x.LastSeen))
        {
            if (!_rows.TryGetValue(session.Mac, out var row))
            {
                row = new DeviceRow(session.Mac, SetDeviceCap);
                _rows[session.Mac] = row;
                Devices.Add(row);
            }
            row.Update(session, Settings, _usage.TodayDeviceBytes(session.Mac), now);
        }
        foreach (var mac in _rows.Keys.Where(k => !_sessions.ContainsKey(k)).ToList())
        {
            var row = _rows[mac];
            Devices.Remove(row);
            _rows.Remove(mac);
        }
    }

    private void Allow(ClientSession session, DateTime now)
    {
        if (session.State is ClientState.DeviceLimit or ClientState.SessionLimit or ClientState.DataLimit) Sys.Unblock(session.Ip);
        var wasPending = session.State != ClientState.Allowed;
        session.State = ClientState.Allowed;
        if (wasPending) session.SessionStarted = now;
    }

    private void Block(ClientSession session, ClientState state, DateTime now, string reason)
    {
        if (session.State == state) return;
        if (!Sys.Block(session.Ip)) AddHistory($"WARNING: could not block {session.Ip}; run as Administrator");
        session.State = state;
        session.BlockedAt = now;
        AddHistory(reason);
    }

    private string _lastDailyLimitMessage = "";
    private void AddHistoryOncePerDay(string message)
    {
        var key = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd") + message;
        if (_lastDailyLimitMessage == key) return;
        _lastDailyLimitMessage = key;
        AddHistory(message);
    }

    private void AddHistory(string message)
    {
        _usage.AddHistory(message);
        var entry = _usage.RecentHistory(1).FirstOrDefault();
        if (entry is not null)
        {
            History.Insert(0, entry);
            while (History.Count > 100) History.RemoveAt(History.Count - 1);
        }
        _usage.Save();
    }

    private void Publish() => Updated?.Invoke();

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_started)
        {
            Sys.RemoveAllRules();
            _capture.StopAsync().GetAwaiter().GetResult();
            _usage.Save();
        }
        _capture.Dispose();
    }

    private static class Sys
    {
        private static readonly Regex ArpLine = new(@"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)", RegexOptions.Multiline | RegexOptions.Compiled);

        public static (int Code, string Output) Run(string file, params string[] args)
        {
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo(file) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
                foreach (var a in args) psi.ArgumentList.Add(a);
                using var p = System.Diagnostics.Process.Start(psi)!;
                var stdout = p.StandardOutput.ReadToEndAsync();
                var stderr = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(15000)) { try { p.Kill(); } catch { } return (-1, "timeout"); }
                return (p.ExitCode, stdout.Result + stderr.Result);
            }
            catch (Exception ex) { return (-1, ex.Message); }
        }

        public static string? NormalizeMac(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var mac = value.Trim().ToLowerInvariant().Replace(':', '-');
            return Regex.IsMatch(mac, @"^[0-9a-f]{2}(-[0-9a-f]{2}){5}$") ? mac : null;
        }

        public static bool HasAddress(string ip) => NetworkInterface.GetAllNetworkInterfaces().Any(n => n.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork && a.Address.ToString() == ip));

        public static Dictionary<string, string> ReadArp(string gateway)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var (_, output) = Run("arp", "-a", "-N", gateway);
            var dot = gateway.LastIndexOf('.');
            if (dot < 0) return result;
            var prefix = gateway[..(dot + 1)];
            foreach (Match match in ArpLine.Matches(output))
            {
                if (!match.Groups[3].Value.Equals("dynamic", StringComparison.OrdinalIgnoreCase)) continue;
                var ip = match.Groups[1].Value;
                var mac = match.Groups[2].Value.ToLowerInvariant();
                if (ip == gateway || !ip.StartsWith(prefix, StringComparison.Ordinal) || !IPAddress.TryParse(ip, out _)) continue;
                if (mac.StartsWith("ff-ff", StringComparison.OrdinalIgnoreCase) || mac.StartsWith("01-00-5e", StringComparison.OrdinalIgnoreCase)) continue;
                result[mac] = ip;
            }
            return result;
        }

        public static async Task<bool> PingAsync(string ip)
        {
            try
            {
                using var ping = new Ping();
                var response = await ping.SendPingAsync(ip, 800);
                return response.Status == IPStatus.Success;
            }
            catch { return false; }
        }

        public static bool Block(string ip)
        {
            if (!ValidIp(ip)) return false;
            Unblock(ip);
            var inbound = Run("netsh", "advfirewall", "firewall", "add", "rule", $"name=HotspotGuard-IN-{ip}", "dir=in", "action=block", $"remoteip={ip}", "enable=yes").Code == 0;
            var outbound = Run("netsh", "advfirewall", "firewall", "add", "rule", $"name=HotspotGuard-OUT-{ip}", "dir=out", "action=block", $"remoteip={ip}", "enable=yes").Code == 0;
            if (!inbound || !outbound) Unblock(ip);
            return inbound && outbound;
        }

        public static void Unblock(string ip)
        {
            if (!ValidIp(ip)) return;
            Run("netsh", "advfirewall", "firewall", "delete", "rule", $"name=HotspotGuard-IN-{ip}");
            Run("netsh", "advfirewall", "firewall", "delete", "rule", $"name=HotspotGuard-OUT-{ip}");
        }

        public static void RemoveAllRules() => Run("powershell", "-NoProfile", "-NonInteractive", "-Command", "Remove-NetFirewallRule -DisplayName 'HotspotGuard-*' -ErrorAction SilentlyContinue");
        private static bool ValidIp(string ip) => IPAddress.TryParse(ip, out var parsed) && parsed.AddressFamily == AddressFamily.InterNetwork;
    }
}
