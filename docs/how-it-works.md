# How it works

```
            ┌──────────────────────── Home Assistant ────────────────────────┐
            │                                                                 │
 Hub API ◄──┤ HubCoordinator (5 min) ── login · read · logout                 │
 (REST)     │      host table, settings, DOCSIS, event log, WAN               │
            │                     │                                           │
 LAN ◄──────┤ ScanCoordinator (6 h) ── nmap ─► probes (titles, certs,         │
            │                     │            banners, SOCKS)                │
 mDNS/SSDP ◄┤ discovery (hourly) ───┤                                         │
            │                     ▼                                           │
 Shodan  ◄──┤ exposure (12 h) ──► InventoryCoordinator ── merge per MAC       │
            │                     │  names · types · risk · score · history   │
            │                     │  events · notifications · storage         │
            │        ┌────────────┼──────────────┐                            │
            │     entities    websocket API   daily report                    │
            │                     │                                           │
            │              homenet-guard-card                                 │
            └─────────────────────────────────────────────────────────────────┘
```

## Hub polling

- Every **5 minutes** the integration logs in to the Hub's local REST API (`https://<hub>/rest/v1`), reads everything it needs and **logs out straight away**. The Hub allows only one admin session; holding it would lock you out of the Hub's web page.
- If the web page is open (session busy), the last data is replayed for two polls, then entities go unavailable until it's free again.
- Wrong passwords trigger the Hub's lockout, so authentication failures raise a re-auth prompt instead of retrying.
- The host table can take up to a minute on busy networks; if it fails, the previous table is kept.
- Setup never waits for the Hub: entities load from the last saved snapshot and the first poll runs in the background, so Home Assistant starts quickly.

## Port scanning

- `nmap -sS --top-ports 200 -T4` over the subnet, every 6 hours, in the background (5–15 minutes for ~60 hosts).
- Home Assistant's nmap has no script engine (NSE), and `-sV` needs NSE too. On the first "could not locate nse_main.lua" error the integration retries without scripts and version detection, and remembers the options that work. It also falls back to `-sT` without raw-socket rights, and to a fixed port list if `nmap-services` is missing.
- After nmap, built-in **probes** connect to open ports (24 at a time, 4 s timeout): HTTP `GET /` for title and `Server`, TLS handshake for the certificate, first line for SSH/FTP/SMTP banners, a SOCKS5 greeting offering "no auth".
- Hosts nmap sees without a MAC (the scanning machine itself) are matched to Hub hosts by IP.

## Device identification

For each MAC, data is merged from:

1. **Your settings** (name, type, trusted, watch).
2. **Home Assistant devices** from other integrations — name, area, model, firmware, update entities. Matched, strongest first, by:
   - the same MAC as a device connection;
   - the MAC (with or without separators) inside a device identifier or name, e.g. MQTT devices such as `eMotion Pro (e04b41012219)`;
   - a Bluetooth connection one or two above the Wi-Fi MAC (ESP32 chips registered by BLE integrations);
   - a Tuya or Govee device id announced on the LAN that is a device identifier (e.g. the Tuya cloud integration);
   - exactly one config entry set up against the device's IP (`host` / `ip_address`). An IP match only names a host the Hub has no name for, since DHCP can move IPs.

   The device panel shows how a device was matched; trackers carry it as `identified_by`.
3. **Tuya LAN broadcasts** (UDP 6666/6667, listened to for 12 seconds each hour) — device id, product key, protocol version. Tuya 3.5 devices are not decoded.
4. **Govee LAN API** (multicast scan, UDP 4001/4002) — model (SKU) and device id. Needs *LAN Control* turned on per device in the Govee app.
5. **mDNS/Bonjour** — 21 service types (Google Cast, AirPlay, HomeKit, ESPHome, Sonos, Shelly, WLED, printers, Matter …) browsed for 6 seconds every hour using Home Assistant's shared zeroconf instance; TXT records give friendly names, models and HomeKit categories.
6. **SSDP/UPnP** — Home Assistant's SSDP cache: friendly name, manufacturer, model name/number, serial.
7. **The Hub** — device name, hostname, Wi-Fi band, SSID, RSSI, link speed, connected state.
8. **nmap's MAC vendor database** (`nmap-mac-prefixes`).

Name priority: your name → Home Assistant name → mDNS/UPnP name → Hub name → hostname → mDNS instance name → Home Assistant name matched by IP → "Govee H618E abcd" / "Vendor abcd". Randomised MACs are named "Private MAC abcd"; makers registered as "Private" in the IEEE list are named "Unlisted maker abcd". Device **type** comes from your setting, a HomeKit category, pattern matching on vendor/name/model/services, then open ports (RTSP → camera, ADB + Cast → TV, Sonos 1400, Cast 8008/8009 → speaker, printer ports, iOS 62078 → phone, Tuya 6668 → IoT, Squid 3128 / SSH → server).

Discovery results are stored **per MAC**, so they survive IP changes.

### Identify (on demand)

The **Identify** button in a device's panel runs a one-off deep check of that device only:

- nmap on all 65,535 TCP ports, with an OS fingerprint (`-O`) when Home Assistant's nmap supports it;
- mDNS asked of the device itself (its `.local` name and the services it offers);
- NetBIOS name (Windows/Samba), SNMP v1 `public` system description (often the full firmware string);
- SSDP/UPnP description (friendly name, maker, model, firmware);
- info pages for WLED, Shelly, Tasmota, Hue, Google Cast, Sonos and Roku when their ports are open;
- the usual web title, server header, TLS certificate and banner probes on every open port.

It takes up to 5 minutes and never runs on a schedule. What it finds overrides hourly discovery for name, maker, model, firmware, OS and type; the panel lists the evidence and all open ports. Generic names such as `espressif` are ignored.

## Egress (DNS lookups)

If you run [AdGuard Home](configuration.md#egress-dns-lookups) as your network's DNS resolver and point the integration at it (options → AdGuard Home URL + credentials), the **Show egress** button on a device reads back the domains that device has recently looked up, straight from AdGuard's query log for its IP. It's a single read-only API call — nothing is sent to the device and no traffic is intercepted. A device only appears if it actually uses AdGuard for DNS (set at the Hub's DHCP, or manually on the device), and encrypted-DNS features such as iCloud Private Relay bypass it. Turn on **Watch egress** in the options to have it check each connected device hourly and alert (`vm_homenet_guard_new_egress`) the first time a device contacts a new domain; domains AdGuard blocked show as a low finding.

## Presence

Presence (`home`/`not_home`) comes from the Hub's host table. Trackers go unavailable when the Hub can't be reached rather than reporting stale state. History for the presence bars comes from Home Assistant's recorder.

## Storage

Everything the integration learns is kept in `/config/.storage/vm_homenet_guard.<entry_id>`:

- first/last seen, known open ports and last risk per MAC (for change detection)
- your per-device settings and accepted findings
- the last port scan and the nmap options that work
- the last Hub snapshot (for fast start-up)
- discovery results, the last exposure check, the last deep-identify and egress results per device
- the activity log (last 300 entries), last report time, Hub settings/event-log baselines

Diagnostics (*Settings → Devices & services → VM HomeNet Guard → ⋮ → Download diagnostics*) include all of this with the password redacted.

## Privacy

- All polling, scanning, discovery and the AdGuard egress read stay on your LAN.
- The **only** outbound (internet) request is your public IP to `internetdb.shodan.io` every 12 hours — turn off *Check what the internet can see* to stop it.
- No telemetry, no cloud account, no traffic inspection — egress reads AdGuard's own DNS log, it does not sniff packets.
- The Hub password, and the AdGuard credentials if set, live in the config entry (Home Assistant's standard credential storage).
