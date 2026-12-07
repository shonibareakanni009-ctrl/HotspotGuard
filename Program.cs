using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

Console.Title = "HotspotGuard";
bool interactive = args.Length == 0;

var opts = Options.FromArgs(args);
if (opts is null)
{
    return Finish(interactive, 0);
}

if (!Sys.HasAddress(opts.Gateway))
{
    Console.WriteLine($"Could not find the hotspot adapter (expected IP {opts.Gateway}).");
    Console.WriteLine("Turn on Settings > Network & internet > Mobile hotspot first.");
    Console.WriteLine("If your hotspot uses a different address, run with --gateway <ip>.");
    Console.WriteLine();
    Console.WriteLine("IPv4 addresses on this PC:");
    foreach (var a in Sys.LocalIPv4()) Console.WriteLine($"  {a}");
    return Finish(interactive, 1);
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

Console.WriteLine("HotspotGuard running. Press Ctrl+C to stop (this removes all blocks).");
Console.WriteLine($"  Hotspot gateway : {opts.Gateway}");
Console.WriteLine($"  Max devices     : {opts.MaxDevices}");
Console.WriteLine($"  Session limit   : {(opts.SessionMinutes > 0 ? opts.SessionMinutes + " min" : "none")}");
Console.WriteLine($"  Cooldown        : {opts.CooldownMinutes} min after a session expires");
Console.WriteLine($"  Always allowed  : {(opts.Allow.Count > 0 ? string.Join(", ", opts.Allow) : "none")}");
Console.WriteLine();

var guard = new Guard(opts);
try
{
    await guard.RunAsync(cts.Token);
}
finally
{
    Console.WriteLine("Stopping, removing firewall blocks...");
    guard.Shutdown();
}

return Finish(interactive, 0);

static int Finish(bool pause, int code)
{
    if (pause)
    {
        Console.WriteLine();
        Console.Write("Press Enter to close...");
        Console.ReadLine();
    }
    return code;
}

// ---------------------------------------------------------------------------

sealed class Options
{
    public int MaxDevices = 5;
    public int SessionMinutes = 60;
    public int CooldownMinutes = 30;
    public int IntervalSeconds = 5;
    public string Gateway = "192.168.137.1";
    public HashSet<string> Allow = new();

    public static Options? FromArgs(string[] args)
    {
        var o = new Options();

        if (args.Length == 0)
        {
            Console.WriteLine("HotspotGuard - limit devices on your Windows Mobile Hotspot");
            Console.WriteLine("Press Enter to accept the value in [brackets].");
            Console.WriteLine();
            o.MaxDevices = Ask("Max devices allowed at once", 5, 1, 253);
            o.SessionMinutes = Ask("Minutes each device may stay connected (0 = no limit)", 60, 0, 100000);
            if (o.SessionMinutes > 0)
                o.CooldownMinutes = Ask("Minutes a device is blocked after its time is up", 30, 0, 100000);
            Console.WriteLine();
            return o;
        }

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i].ToLowerInvariant();
            string? Next()
            {
                if (i + 1 >= args.Length) return null;
                return args[++i];
            }

            switch (a)
            {
                case "-h":
                case "--help":
                case "/?":
                    PrintHelp();
                    return null;
                case "--max":
                    if (!int.TryParse(Next(), out o.MaxDevices) || o.MaxDevices < 1) return Bad(a);
                    break;
                case "--minutes":
                    if (!int.TryParse(Next(), out o.SessionMinutes) || o.SessionMinutes < 0) return Bad(a);
                    break;
                case "--cooldown":
                    if (!int.TryParse(Next(), out o.CooldownMinutes) || o.CooldownMinutes < 0) return Bad(a);
                    break;
                case "--interval":
                    if (!int.TryParse(Next(), out o.IntervalSeconds) || o.IntervalSeconds < 1) return Bad(a);
                    break;
                case "--gateway":
                    var g = Next();
                    if (g is null || !IPAddress.TryParse(g, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
                        return Bad(a);
                    o.Gateway = ip.ToString();
                    break;
                case "--allow":
                    var list = Next();
                    if (list is null) return Bad(a);
                    foreach (var m in list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        var mac = Sys.NormalizeMac(m);
                        if (mac is null) { Console.WriteLine($"Invalid MAC address: {m}"); return null; }
                        o.Allow.Add(mac);
                    }
                    break;
                default:
                    Console.WriteLine($"Unknown option: {args[i]}");
                    PrintHelp();
                    return null;
            }
        }
        return o;
    }

    static Options? Bad(string opt)
    {
        Console.WriteLine($"Missing or invalid value for {opt}");
        PrintHelp();
        return null;
    }

    static int Ask(string prompt, int def, int min, int max)
    {
        while (true)
        {
            Console.Write($"{prompt} [{def}]: ");
            var s = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(s)) return def;
            if (int.TryParse(s, out int v) && v >= min && v <= max) return v;
            Console.WriteLine($"  Enter a number from {min} to {max}.");
        }
    }

    static void PrintHelp()
    {
        Console.WriteLine(@"
HotspotGuard.exe [options]
(run with no options for interactive prompts)

  --max <n>         Max devices allowed at once            (default 5)
  --minutes <n>     Minutes per device session, 0 = none   (default 60)
  --cooldown <n>    Minutes blocked after session ends     (default 30)
  --interval <n>    Seconds between checks                 (default 5)
  --gateway <ip>    Hotspot adapter IP                     (default 192.168.137.1)
  --allow <macs>    Comma-separated MACs never limited, e.g. aa-bb-cc-dd-ee-ff
  --help            Show this help
");
    }
}

enum DeviceState { Pending, Allowed, BlockedOverLimit, BlockedExpired }

sealed class Device
{
    public string Mac;
    public string Ip;
    public DateTime FirstSeen;
    public DateTime LastSeen;
    public DateTime SessionStart;
    public DateTime QueuedAt;
    public DateTime BlockedAt;
    public bool Exempt;
    public DeviceState State = DeviceState.Pending;

    public Device(string mac, string ip, DateTime now)
    {
        Mac = mac;
        Ip = ip;
        FirstSeen = LastSeen = SessionStart = QueuedAt = now;
    }

    public bool IsBlocked => State == DeviceState.BlockedOverLimit || State == DeviceState.BlockedExpired;
}

sealed class Guard
{
    readonly Options o;
    readonly Dictionary<string, Device> devices = new();
    DateTime lastStatus = DateTime.MinValue;
    static readonly TimeSpan GoneAfter = TimeSpan.FromMinutes(2);

    public Guard(Options options) => o = options;

    public async Task RunAsync(CancellationToken ct)
    {
        Sys.RemoveAllRules(); // clear anything left over from a previous run
        while (!ct.IsCancellationRequested)
        {
            try { await TickAsync(); }
            catch (Exception ex) { Log($"Error: {ex.Message}"); }

            try { await Task.Delay(TimeSpan.FromSeconds(o.IntervalSeconds), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    public void Shutdown() => Sys.RemoveAllRules();

    async Task TickAsync()
    {
        var now = DateTime.Now;

        // 1. Ping devices we are allowing so their ARP entries stay fresh.
        var pings = devices.Values
            .Where(d => d.State == DeviceState.Allowed)
            .Select(d => Sys.PingAsync(d.Ip))
            .ToList();
        await Task.WhenAll(pings);

        // 2. Discover devices from the ARP table.
        var seen = Sys.ReadArp(o.Gateway);
        foreach (var (mac, ip) in seen)
        {
            if (!devices.TryGetValue(mac, out var d))
            {
                d = new Device(mac, ip, now) { Exempt = o.Allow.Contains(mac) };
                devices[mac] = d;
                Log($"New device {mac} ({ip}){(d.Exempt ? " [always allowed]" : "")}");
            }
            else if (d.Ip != ip)
            {
                // Device got a new IP: move its block rule if it has one.
                if (d.IsBlocked) { Sys.Unblock(d.Ip); Sys.Block(ip); }
                d.Ip = ip;
            }
            d.LastSeen = now;
        }

        // 3. Forget devices that have left. Keep recently expired ones for the
        //    cooldown so disconnecting and reconnecting does not reset the timer.
        foreach (var d in devices.Values.Where(d => now - d.LastSeen > GoneAfter).ToList())
        {
            bool inCooldown = d.State == DeviceState.BlockedExpired &&
                              now - d.BlockedAt < TimeSpan.FromMinutes(o.CooldownMinutes);
            if (inCooldown) continue;
            if (d.IsBlocked) Sys.Unblock(d.Ip);
            devices.Remove(d.Mac);
            Log($"Device left {d.Mac} ({d.Ip})");
        }

        // 4. Always-allowed devices.
        foreach (var d in devices.Values.Where(d => d.Exempt && d.State != DeviceState.Allowed))
            AllowDevice(d, now);

        // 5. Expire sessions.
        if (o.SessionMinutes > 0)
        {
            var limit = TimeSpan.FromMinutes(o.SessionMinutes);
            foreach (var d in devices.Values.Where(d => d.State == DeviceState.Allowed && !d.Exempt && now - d.SessionStart >= limit))
            {
                BlockDevice(d, DeviceState.BlockedExpired, now);
                Log($"Time is up for {d.Mac} ({d.Ip}). Blocked for {o.CooldownMinutes} min.");
            }
        }

        // 6. Hand out free slots in the order devices joined the queue.
        int active = devices.Values.Count(d => d.State == DeviceState.Allowed && !d.Exempt);
        var cooldown = TimeSpan.FromMinutes(o.CooldownMinutes);
        var waiting = devices.Values
            .Where(d => !d.Exempt && (
                d.State == DeviceState.Pending ||
                d.State == DeviceState.BlockedOverLimit ||
                (d.State == DeviceState.BlockedExpired && now - d.BlockedAt >= cooldown)))
            .OrderBy(d => d.QueuedAt)
            .ToList();

        foreach (var d in waiting)
        {
            if (active < o.MaxDevices)
            {
                AllowDevice(d, now);
                active++;
            }
            else if (d.State == DeviceState.Pending)
            {
                BlockDevice(d, DeviceState.BlockedOverLimit, now);
                Log($"Over the {o.MaxDevices}-device limit: blocked {d.Mac} ({d.Ip})");
            }
            else if (d.State == DeviceState.BlockedExpired)
            {
                d.State = DeviceState.BlockedOverLimit;
                d.QueuedAt = now;
            }
        }

        // 7. Periodic status.
        if (now - lastStatus > TimeSpan.FromSeconds(30))
        {
            lastStatus = now;
            PrintStatus(now);
        }
    }

    void AllowDevice(Device d, DateTime now)
    {
        bool wasBlocked = d.IsBlocked;
        if (wasBlocked) Sys.Unblock(d.Ip);
        d.State = DeviceState.Allowed;
        d.SessionStart = now;
        if (wasBlocked || d.FirstSeen == now)
        {
            string lim = d.Exempt || o.SessionMinutes == 0 ? "no time limit" : $"{o.SessionMinutes} min session";
            Log($"Allowed {d.Mac} ({d.Ip}), {lim}");
        }
    }

    void BlockDevice(Device d, DeviceState reason, DateTime now)
    {
        if (!Sys.Block(d.Ip))
            Log($"WARNING: could not add firewall rule for {d.Ip}. Are you running as Administrator?");
        d.State = reason;
        d.BlockedAt = now;
        d.QueuedAt = now;
    }

    void PrintStatus(DateTime now)
    {
        int allowed = devices.Values.Count(d => d.State == DeviceState.Allowed);
        Log($"Status: {allowed} allowed, {devices.Count - allowed} blocked, {devices.Count} seen");
        foreach (var d in devices.Values.OrderBy(d => d.FirstSeen))
        {
            string info = d.State switch
            {
                DeviceState.Allowed when d.Exempt || o.SessionMinutes == 0 => "ALLOWED",
                DeviceState.Allowed => $"ALLOWED  {Math.Max(0, (int)(o.SessionMinutes - (now - d.SessionStart).TotalMinutes))} min left",
                DeviceState.BlockedOverLimit => "BLOCKED  waiting for a free slot",
                DeviceState.BlockedExpired => $"BLOCKED  cooldown {Math.Max(0, (int)(o.CooldownMinutes - (now - d.BlockedAt).TotalMinutes))} min left",
                _ => "PENDING"
            };
            Console.WriteLine($"    {d.Mac}  {d.Ip,-15}  {info}");
        }
    }

    static void Log(string msg) => Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {msg}");
}

static class Sys
{
    static readonly Regex ArpLine = new(
        @"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)",
        RegexOptions.Multiline | RegexOptions.Compiled);

    public static (int Code, string Output) Run(string file, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(file)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(15000))
            {
                try { p.Kill(); } catch { }
                return (-1, "timeout");
            }
            return (p.ExitCode, stdout.Result + stderr.Result);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    public static string? NormalizeMac(string s)
    {
        s = s.Trim().ToLowerInvariant().Replace(':', '-');
        return Regex.IsMatch(s, @"^[0-9a-f]{2}(-[0-9a-f]{2}){5}$") ? s : null;
    }

    public static IEnumerable<string> LocalIPv4()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                    yield return $"{ua.Address}  ({nic.Name})";
    }

    public static bool HasAddress(string ip)
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                if (ua.Address.ToString() == ip)
                    return true;
        return false;
    }

    /// <summary>MAC -> IP for dynamic ARP entries on the hotspot subnet.</summary>
    public static Dictionary<string, string> ReadArp(string gateway)
    {
        var result = new Dictionary<string, string>();
        var (_, output) = Run("arp", "-a", "-N", gateway);
        string prefix = gateway[..(gateway.LastIndexOf('.') + 1)];

        foreach (Match m in ArpLine.Matches(output))
        {
            if (!m.Groups[3].Value.Equals("dynamic", StringComparison.OrdinalIgnoreCase)) continue;

            string ip = m.Groups[1].Value;
            string mac = m.Groups[2].Value.ToLowerInvariant();

            if (ip == gateway || !ip.StartsWith(prefix)) continue;
            if (mac.StartsWith("ff-ff") || mac.StartsWith("01-00-5e")) continue;
            if (!IPAddress.TryParse(ip, out _)) continue;

            result[mac] = ip;
        }
        return result;
    }

    public static async Task<bool> PingAsync(string ip)
    {
        try
        {
            using var p = new Ping();
            var reply = await p.SendPingAsync(ip, 800);
            return reply.Status == IPStatus.Success;
        }
        catch
        {
            return false;
        }
    }

    static bool ValidIp(string ip) =>
        IPAddress.TryParse(ip, out var a) && a.AddressFamily == AddressFamily.InterNetwork;

    public static bool Block(string ip)
    {
        if (!ValidIp(ip)) return false;
        Unblock(ip); // avoid duplicate rules
        bool a = Run("netsh", "advfirewall", "firewall", "add", "rule",
            $"name=HotspotGuard-IN-{ip}", "dir=in", "action=block", $"remoteip={ip}", "enable=yes").Code == 0;
        bool b = Run("netsh", "advfirewall", "firewall", "add", "rule",
            $"name=HotspotGuard-OUT-{ip}", "dir=out", "action=block", $"remoteip={ip}", "enable=yes").Code == 0;
        return a && b;
    }

    public static void Unblock(string ip)
    {
        if (!ValidIp(ip)) return;
        Run("netsh", "advfirewall", "firewall", "delete", "rule", $"name=HotspotGuard-IN-{ip}");
        Run("netsh", "advfirewall", "firewall", "delete", "rule", $"name=HotspotGuard-OUT-{ip}");
    }

    public static void RemoveAllRules()
    {
        Run("powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Remove-NetFirewallRule -DisplayName 'HotspotGuard-*' -ErrorAction SilentlyContinue");
    }
}
