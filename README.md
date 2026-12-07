# HotspotGuard

HotspotGuard is a Windows desktop app for monitoring and limiting devices connected to Windows Mobile Hotspot. The app has a live dashboard for observed devices, session time, packet-captured traffic, daily data limits, and recent connection history.

## Requirements

- Windows 10 or Windows 11, x64
- Administrator approval (the app manages Windows Firewall rules)
- Npcap installed with its WinPcap-compatible API enabled to measure traffic and enforce data caps. Get it from [npcap.com](https://npcap.com/#download).

HotspotGuard can still show observed devices and apply device-count and session-time rules if Npcap is missing, but it cannot measure traffic or enforce data caps. The dashboard reports this state instead of inventing usage values.

## Get HotspotGuard.exe

1. Open the **Actions** tab in this repository.
2. Open the latest **Build HotspotGuard** run.
3. Download the **HotspotGuard** artifact and unzip it.
4. Install Npcap with the WinPcap-compatible API option enabled.
5. Run `HotspotGuard.exe` and accept the Administrator prompt.

The executable is published as a self-contained .NET 8 Windows app; a separate .NET installation is not needed.

## Use the app

1. Turn on **Settings > Network & internet > Mobile hotspot**.
2. Open HotspotGuard. It looks for the default gateway `192.168.137.1`; change the gateway field if your hotspot uses another IPv4 address.
3. Set the device-count limit, session duration, cooldown, total daily data cap, and default per-device daily cap.
4. Select a device in the table, enter its custom daily cap in the settings panel, then select **Set selected device cap**. Enter `0` to inherit the default per-device cap.
5. Keep HotspotGuard open while its limits should be enforced. Closing the app clears its firewall blocks.

A cap of `0` means unlimited. Data caps reset at local midnight. The total daily cap is the combined traffic observed for recognized hotspot clients. The per-device cap is measured independently for each observed client. Usage is stored in `%LOCALAPPDATA%\HotspotGuard\usage.json`; configuration is in `%LOCALAPPDATA%\HotspotGuard\settings.json`. Usage samples are retained for 90 days and recent events are kept in the history view.

## How monitoring works

HotspotGuard discovers clients from the Windows ARP table, then uses Npcap to observe packets on the network interface that owns the configured hotspot gateway. It attributes layer-3 IP bytes to recognized client MAC addresses on the Ethernet capture. Individual totals and the combined total are only counted while the app is running and packet capture is available. Adapter visibility and forwarding behavior can vary by Windows and Wi-Fi driver, so verify capture on the target PC before relying on caps.

Windows Mobile Hotspot does not expose a supported API for directly rejecting a Wi-Fi association. HotspotGuard enforces limits by adding Windows Firewall rules for a client's IPv4 address. A blocked device may remain associated with Wi-Fi while its traffic is blocked. Device discovery uses ARP observations, so displayed session time is observed time, not guaranteed Wi-Fi association time. Devices using private/randomized MAC addresses may appear as new devices after reconnecting.

The app only accounts traffic visible at its selected hotspot adapter. A device must have been observed by ARP to be attributed. IPv6 packets may be counted when the capture exposes the client's Ethernet MAC, but firewall enforcement currently targets client IPv4 addresses, so an IPv6 path may bypass a data cap. Traffic capture can also be incomplete if the driver or adapter does not expose forwarded client packets. Test both accounting and blocking on the target PC before relying on the caps.

## Build

On Windows with the .NET 8 SDK:

```powershell
dotnet publish HotspotGuard.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish
```

GitHub Actions runs the same publish command on Windows and uploads `HotspotGuard.exe` as a workflow artifact. Tag a release (`git tag v0.2.0 && git push --tags`) to attach the executable to a GitHub Release.
