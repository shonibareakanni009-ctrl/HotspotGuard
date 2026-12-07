using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;

namespace HotspotGuard;

/// <summary>
/// Counts layer-3 bytes on the Windows hotspot adapter. Npcap (WinPcap-compatible mode)
/// is an optional runtime dependency; no traffic is fabricated when capture is unavailable.
/// </summary>
public sealed class TrafficCapture : IDisposable
{
    private const string PcapDll = "wpcap.dll";
    private const int EthernetDatalink = 1;
    private const int SnapLength = 65535;
    private IntPtr _handle;
    private CancellationTokenSource? _cancellation;
    private Task? _captureTask;
    private readonly object _macGate = new();
    private HashSet<string> _knownMacs = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, string> _knownIps = new(StringComparer.OrdinalIgnoreCase);
    private int _disposed;

    public event Action<string, long>? DeviceTraffic;
    public event Action<long>? TotalTraffic;
    public string Status { get; private set; } = "Traffic monitor not started";

    public async Task<string> StartAsync(string gatewayIp)
    {
        if (!OperatingSystem.IsWindows()) return Status = "Windows packet capture is required";
        try
        {
            if (_handle != IntPtr.Zero && _captureTask is { IsCompleted: true }) await StopAsync();
            if (_handle != IntPtr.Zero) return Status;
            var result = await Task.Run(() => OpenDevice(gatewayIp));
            Status = result;
            if (_handle != IntPtr.Zero)
            {
                _cancellation = new CancellationTokenSource();
                _captureTask = Task.Run(() => CaptureLoop(_cancellation.Token));
            }
        }
        catch (DllNotFoundException)
        {
            Status = "Npcap is not installed. Install Npcap with WinPcap-compatible API enabled, then restart HotspotGuard.";
        }
        catch (Exception ex)
        {
            Status = $"Packet capture unavailable: {ex.Message}";
        }
        return Status;
    }

    public void UpdateKnownClients(IEnumerable<(string Mac, string Ip)> clients)
    {
        lock (_macGate)
        {
            _knownMacs = new HashSet<string>(clients.Select(x => x.Mac), StringComparer.OrdinalIgnoreCase);
            _knownIps = clients.GroupBy(x => x.Ip, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Last().Mac, StringComparer.OrdinalIgnoreCase);
        }
    }

    public async Task StopAsync()
    {
        try
        {
            _cancellation?.Cancel();
            if (_handle != IntPtr.Zero) pcap_breakloop(_handle);
            if (_captureTask is not null) await _captureTask.WaitAsync(TimeSpan.FromSeconds(3));
        }
        catch { }
        if (_handle != IntPtr.Zero)
        {
            pcap_close(_handle);
            _handle = IntPtr.Zero;
        }
        _cancellation?.Dispose();
        _cancellation = null;
        _captureTask = null;
        Status = "Packet capture stopped";
    }

    private string OpenDevice(string gatewayIp)
    {
        var nic = NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(n => n.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && a.Address.ToString() == gatewayIp));
        if (nic is null) return $"Hotspot adapter {gatewayIp} was not found";

        var interfaces = NetworkInterfaceList();
        var guid = nic.Id.Trim('{', '}');
        var matching = interfaces.FirstOrDefault(i => i.Name.Contains(guid, StringComparison.OrdinalIgnoreCase));
        if (matching is null) return $"Npcap could not find a capture device for {nic.Name}. Install Npcap and enable WinPcap-compatible API.";

        var error = new StringBuilder(512);
        _handle = pcap_open_live(matching.Name, SnapLength, 1, 1000, error);
        if (_handle == IntPtr.Zero) return $"Could not open {nic.Name} for capture: {error}";
        var dataLink = pcap_datalink(_handle);
        if (dataLink != EthernetDatalink)
        {
            pcap_close(_handle);
            _handle = IntPtr.Zero;
            return $"Unsupported hotspot capture link type ({dataLink}); Ethernet capture is required.";
        }
        return $"Capturing client traffic on {nic.Name}";
    }

    private static List<PcapDevice> NetworkInterfaceList()
    {
        var error = new StringBuilder(512);
        if (pcap_findalldevs(out var head, error) != 0) throw new InvalidOperationException(error.ToString());
        var result = new List<PcapDevice>();
        try
        {
            for (var current = head; current != IntPtr.Zero;)
            {
                var item = Marshal.PtrToStructure<PcapInterface>(current);
                result.Add(new PcapDevice(Marshal.PtrToStringAnsi(item.Name) ?? "", Marshal.PtrToStringAnsi(item.Description) ?? ""));
                current = item.Next;
            }
        }
        finally { pcap_freealldevs(head); }
        return result;
    }

    private void CaptureLoop(CancellationToken token)
    {
        while (!token.IsCancellationRequested && _handle != IntPtr.Zero)
        {
            var result = pcap_next_ex(_handle, out var headerPtr, out var packetPtr);
            if (result == 0) continue;
            if (result < 0)
            {
                if (!token.IsCancellationRequested) Status = "Packet capture stopped or the hotspot adapter disconnected";
                break;
            }
            try
            {
                var header = Marshal.PtrToStructure<PcapPacketHeader>(headerPtr);
                if (header.CapturedLength > 0 && header.CapturedLength <= SnapLength)
                {
                    var packet = ParsePacket(packetPtr, (int)header.CapturedLength);
                    if (packet is not null) CountPacket(packet);
                }
            }
            catch { /* Ignore malformed/truncated packets and keep the monitor alive. */ }
        }
    }

    private void CountPacket(PacketInfo packet)
    {
        HashSet<string> knownMacs;
        Dictionary<string, string> knownIps;
        lock (_macGate) { knownMacs = _knownMacs; knownIps = _knownIps; }

        var clients = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (knownMacs.Contains(packet.SourceMac)) clients.Add(packet.SourceMac);
        if (knownMacs.Contains(packet.DestinationMac)) clients.Add(packet.DestinationMac);
        if (packet.SourceIp is not null && knownIps.TryGetValue(packet.SourceIp, out var sourceMac)) clients.Add(sourceMac);
        if (packet.DestinationIp is not null && knownIps.TryGetValue(packet.DestinationIp, out var destinationMac)) clients.Add(destinationMac);
        if (clients.Count == 0) return;

        TotalTraffic?.Invoke(packet.IpBytes);
        foreach (var mac in clients) DeviceTraffic?.Invoke(mac, packet.IpBytes);
    }

    private static PacketInfo? ParsePacket(IntPtr data, int length)
    {
        if (length < 14) return null;
        var sourceMac = ReadMac(data, 6);
        var destinationMac = ReadMac(data, 0);
        int offset = 14;
        ushort etherType = ReadUInt16(data, 12);
        // Handle one or two 802.1Q/802.1ad VLAN tags.
        for (int i = 0; i < 2 && (etherType == 0x8100 || etherType == 0x88A8); i++)
        {
            if (length < offset + 4) return null;
            etherType = ReadUInt16(data, offset + 2);
            offset += 4;
        }

        int ipBytes;
        string? sourceIp = null;
        string? destinationIp = null;
        if (etherType == 0x0800)
        {
            if (length < offset + 20) return null;
            int versionAndLength = Marshal.ReadByte(data, offset);
            if ((versionAndLength >> 4) != 4) return null;
            ipBytes = ReadUInt16(data, offset + 2);
            if (ipBytes < 20 || length < offset + Math.Min(ipBytes, 20)) return null;
            sourceIp = ReadIp(data, offset + 12, 4);
            destinationIp = ReadIp(data, offset + 16, 4);
        }
        else if (etherType == 0x86DD)
        {
            if (length < offset + 40 || (Marshal.ReadByte(data, offset) >> 4) != 6) return null;
            ipBytes = 40 + ReadUInt16(data, offset + 4);
        }
        else return null;

        return new PacketInfo(sourceMac, destinationMac, sourceIp, destinationIp, ipBytes);
    }

    private static string ReadMac(IntPtr data, int offset)
    {
        var parts = new string[6];
        for (int i = 0; i < 6; i++) parts[i] = Marshal.ReadByte(data, offset + i).ToString("x2");
        return string.Join('-', parts);
    }

    private static ushort ReadUInt16(IntPtr data, int offset) => (ushort)((Marshal.ReadByte(data, offset) << 8) | Marshal.ReadByte(data, offset + 1));
    private static string ReadIp(IntPtr data, int offset, int byteCount)
    {
        var bytes = new byte[byteCount];
        Marshal.Copy(IntPtr.Add(data, offset), bytes, 0, byteCount);
        return new IPAddress(bytes).ToString();
    }
    private sealed record PacketInfo(string SourceMac, string DestinationMac, string? SourceIp, string? DestinationIp, int IpBytes);
    private sealed record PcapDevice(string Name, string Description);
    [StructLayout(LayoutKind.Sequential)] private struct PcapInterface { public IntPtr Next; public IntPtr Name; public IntPtr Description; public IntPtr Addresses; public uint Flags; }
    [StructLayout(LayoutKind.Sequential)] private struct PcapPacketHeader { public int Seconds; public int Microseconds; public uint CapturedLength; public uint OriginalLength; }

    [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)] private static extern int pcap_findalldevs(out IntPtr allDevices, StringBuilder errorBuffer);
    [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] private static extern void pcap_freealldevs(IntPtr allDevices);
    [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)] private static extern IntPtr pcap_open_live(string device, int snapshotLength, int promiscuous, int timeoutMilliseconds, StringBuilder errorBuffer);
    [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] private static extern int pcap_datalink(IntPtr handle);
    [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] private static extern int pcap_next_ex(IntPtr handle, out IntPtr packetHeader, out IntPtr packetData);
    [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] private static extern void pcap_breakloop(IntPtr handle);
    [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] private static extern void pcap_close(IntPtr handle);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0) StopAsync().GetAwaiter().GetResult();
    }
}
