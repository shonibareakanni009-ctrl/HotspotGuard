# HotspotGuard

Native Windows app that limits how many devices can use your PC's Mobile Hotspot and how long each device stays connected. Written in C# (.NET 8) and built as a single self-contained `HotspotGuard.exe` with GitHub Actions.

## Features

- Max connected devices limit (extra devices are blocked until a slot frees up)
- Per-device session timer, with a cooldown before the device can rejoin
- Always-allowed list of MAC addresses (your own phone, for example)
- Removes all its firewall rules when you stop it

## Get the exe

1. Push this repo to GitHub.
2. Open the **Actions** tab, then the latest **Build HotspotGuard** run.
3. Download **HotspotGuard** from the Artifacts section and unzip it.

Tag a release (`git tag v0.1.0 && git push --tags`) to attach the exe to a GitHub Release instead.

## Use it

1. Turn on **Settings > Network & internet > Mobile hotspot**.
2. Double-click `HotspotGuard.exe` and accept the Administrator prompt.
3. Answer the two questions (max devices, minutes per device), or pass options:

```
HotspotGuard.exe --max 3 --minutes 90 --cooldown 30 --allow aa-bb-cc-dd-ee-ff
```

| Option | Meaning | Default |
|---|---|---|
| `--max <n>` | Max devices at once | 5 |
| `--minutes <n>` | Minutes per session, 0 = no limit | 60 |
| `--cooldown <n>` | Minutes blocked after a session ends | 30 |
| `--interval <n>` | Seconds between checks | 5 |
| `--gateway <ip>` | Hotspot adapter IP | 192.168.137.1 |
| `--allow <macs>` | Comma-separated MACs never limited | none |

Stop with **Ctrl+C**. If you close the window instead, run the exe again once and it clears leftover rules on startup.

## How it works

Devices are found through the ARP table on the hotspot adapter. Each device is tracked by MAC address. Blocking adds Windows Firewall rules (inbound and outbound) for the device's IP.

## Known limitations

- Blocking is by IP. Phones with random/private MAC addresses can look like a new device after reconnecting.
- Windows does not offer a public way to kick a client off the hotspot, so blocking relies on firewall rules. Test that a blocked phone really loses internet on your setup.
- Data caps and speed limits are not included.
- Windows 10/11 and Administrator rights required.
