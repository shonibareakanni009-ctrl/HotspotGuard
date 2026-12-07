using System.Collections.ObjectModel;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace HotspotGuard;

public sealed class AppSettings
{
    public string GatewayIp { get; set; } = "192.168.137.1";
    public int MaxDevices { get; set; } = 5;
    public int SessionLimitMinutes { get; set; } = 60;
    public int CooldownMinutes { get; set; } = 30;
    public double DailyTotalCapGb { get; set; }
    public double DefaultDeviceDailyCapGb { get; set; }
    public List<string> AllowedMacs { get; set; } = new();
    public Dictionary<string, double> DeviceDailyCapsGb { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    public string DirectoryPath { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HotspotGuard");
    public string FilePath => Path.Combine(DirectoryPath, "settings.json");

    public AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var loaded = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath));
                if (loaded is not null)
                {
                    loaded.AllowedMacs ??= new();
                    loaded.DeviceDailyCapsGb ??= new(StringComparer.OrdinalIgnoreCase);
                    return loaded;
                }
            }
        }
        catch { }
        return new AppSettings();
    }

    public void Save(AppSettings settings)
    {
        Directory.CreateDirectory(DirectoryPath);
        WriteAtomically(FilePath, JsonSerializer.Serialize(settings, JsonOptions));
    }

    internal static void WriteAtomically(string path, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        File.WriteAllText(temp, content);
        File.Move(temp, path, true);
    }
}

public sealed class DayUsage
{
    public long TotalBytes { get; set; }
    public Dictionary<string, long> Devices { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class HistoryRecord
{
    public DateTime TimestampLocal { get; set; }
    public string Message { get; set; } = "";
    [JsonIgnore]
    public string Display => $"{TimestampLocal:HH:mm:ss}  {Message}";
}

public sealed class UsageDocument
{
    public Dictionary<string, DayUsage> Days { get; set; } = new();
    public List<HistoryRecord> History { get; set; } = new();
}

public sealed class UsageStore
{
    private readonly object _gate = new();
    private readonly string _filePath;
    private UsageDocument _data;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public UsageStore(string directoryPath)
    {
        _filePath = Path.Combine(directoryPath, "usage.json");
        try
        {
            _data = File.Exists(_filePath)
                ? JsonSerializer.Deserialize<UsageDocument>(File.ReadAllText(_filePath)) ?? new UsageDocument()
                : new UsageDocument();
        }
        catch { _data = new UsageDocument(); }
        _data.Days ??= new();
        _data.History ??= new();
        foreach (var day in _data.Days.Values) day.Devices ??= new(StringComparer.OrdinalIgnoreCase);
    }

    public void RecordTraffic(string mac, long bytes)
    {
        if (bytes <= 0) return;
        lock (_gate)
        {
            var today = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
            if (!_data.Days.TryGetValue(today, out var day)) _data.Days[today] = day = new DayUsage();
            day.Devices.TryGetValue(mac, out var previous);
            day.Devices[mac] = SaturatingAdd(previous, bytes);
        }
    }

    public void RecordTotalTraffic(long bytes)
    {
        if (bytes <= 0) return;
        lock (_gate)
        {
            var today = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
            if (!_data.Days.TryGetValue(today, out var day)) _data.Days[today] = day = new DayUsage();
            day.TotalBytes = SaturatingAdd(day.TotalBytes, bytes);
        }
    }

    public long TodayTotalBytes
    {
        get
        {
            lock (_gate)
                return _data.Days.TryGetValue(DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd"), out var d) ? d.TotalBytes : 0;
        }
    }

    public long TodayDeviceBytes(string mac)
    {
        lock (_gate)
        {
            var key = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
            return _data.Days.TryGetValue(key, out var d) && d.Devices.TryGetValue(mac, out var bytes) ? bytes : 0;
        }
    }

    public ObservableCollection<HistoryRecord> RecentHistory(int count = 100)
    {
        lock (_gate)
            return new ObservableCollection<HistoryRecord>(_data.History.OrderByDescending(x => x.TimestampLocal).Take(count));
    }

    public void AddHistory(string message)
    {
        lock (_gate)
        {
            _data.History.Add(new HistoryRecord { TimestampLocal = DateTime.Now, Message = message });
            if (_data.History.Count > 500) _data.History.RemoveRange(0, _data.History.Count - 500);
        }
    }

    public void Save()
    {
        lock (_gate)
        {
            var cutoff = DateOnly.FromDateTime(DateTime.Now.AddDays(-90)).ToString("yyyy-MM-dd");
            foreach (var day in _data.Days.Keys.Where(k => string.CompareOrdinal(k, cutoff) < 0).ToList()) _data.Days.Remove(day);
            SettingsStore.WriteAtomically(_filePath, JsonSerializer.Serialize(_data, JsonOptions));
        }
    }

    private static long SaturatingAdd(long left, long right) => left > long.MaxValue - right ? long.MaxValue : left + right;
}

public static class Units
{
    public static long GbToBytes(double gb)
    {
        if (double.IsNaN(gb) || double.IsInfinity(gb) || gb <= 0) return 0;
        var value = gb * 1_000_000_000d;
        return value >= long.MaxValue ? long.MaxValue : (long)value;
    }

    public static string Bytes(long value)
    {
        if (value < 1_000_000) return $"{value / 1000d:0} KB";
        if (value < 1_000_000_000) return $"{value / 1_000_000d:0.##} MB";
        return $"{value / 1_000_000_000d:0.##} GB";
    }
}
