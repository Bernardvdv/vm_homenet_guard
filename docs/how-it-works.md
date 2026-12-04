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
2. **Home Assistant devices** with the same MAC from other integrations — name, area, model, firmware, update entities.
3. **mDNS/Bonjour** — 21 service types (Google Cast, AirPlay, HomeKit, ESPHome, Sonos, Shelly, WLED, printers, Matter …) browsed for 6 seconds every hour using Home Assistant's shared zeroconf instance; TXT records give friendly names, models and HomeKit categories.
4. **SSDP/UPnP** — Home Assistant's SSDP cache: friendly name, manufacturer, model name/number, serial.
5. **The Hub** — device name, hostname, Wi-Fi band, SSID, RSSI, link speed, connected state.
6. **nmap's MAC vendor database** (`nmap-mac-prefixes`).

Name priority: your name → Home Assistant name → mDNS/UPnP name → Hub name → hostname → mDNS instance name → "Vendor abcd". Randomised (private) MAC addresses are detected and labelled. Device **type** comes from your setting, a HomeKit category, or pattern matching on vendor/name/model/services/ports.

Discovery results are stored **per MAC**, so they survive IP changes.

## Presence

Presence (`home`/`not_home`) comes from the Hub's host table. Trackers go unavailable when the Hub can't be reached rather than reporting stale state. History for the presence bars comes from Home Assistant's recorder.

## Storage

Everything the integration learns is kept in `/config/.storage/vm_homenet_guard.<entry_id>`:

- first/last seen, known open ports and last risk per MAC (for change detection)
- your per-device settings and accepted findings
- the last port scan and the nmap options that work
- the last Hub snapshot (for fast start-up)
- discovery results, the last exposure check
- the activity log (last 300 entries), last report time, Hub settings/event-log baselines

Diagnostics (*Settings → Devices & services → VM HomeNet Guard → ⋮ → Download diagnostics*) include all of this with the password redacted.

## Privacy

- All polling, scanning and discovery stay on your LAN.
- The **only** outbound request is your public IP to `internetdb.shodan.io` every 12 hours — turn off *Check what the internet can see* to stop it.
- No telemetry, no cloud account, no traffic inspection.
- The Hub password lives in the config entry (Home Assistant's standard credential storage).
