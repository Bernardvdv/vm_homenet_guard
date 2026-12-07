# Dashboard card

The card ships with the integration and is registered automatically (`/vm_homenet_guard/homenet-guard-card.js`). Add it with:

```yaml
type: custom:homenet-guard-card
```

## Create a network dashboard (step by step)

The card needs the full width of the screen, so give it its own **panel** view.

**Option A — a new dashboard just for the network**

1. *Settings → Dashboards → + Add dashboard → New dashboard from scratch*.
2. Title `Network`, icon `mdi:lan`, tick *Show in sidebar* → **Create**.
3. Open the new dashboard from the sidebar and click the **pencil** (top right) to edit.
4. Click the **pencil next to the view's name** ("Home"), set **View type** to **Panel (single card)**, title `Network` → **Save**.
5. Click **+ Add card**, search for **VM HomeNet Guard**, select it → **Save**.

**Option B — a new tab on an existing dashboard**

1. Open the dashboard and click the **pencil** (top right).
2. Click **+** at the end of the view tabs.
3. Title `Network`, **View type: Panel (single card)** → **Save**.
4. In the new tab: **+ Add card → VM HomeNet Guard → Save**.

**Optional: change the card's settings**

Edit the card, switch to the **code editor** (*Show code editor*) and add options, e.g.:

```yaml
type: custom:homenet-guard-card
title: Network
height: 720
```

**Optional: a wallboard tab** for a wall tablet — repeat Option B with a second panel view and use:

```yaml
type: custom:homenet-guard-card
wallboard: true
height: 700
refresh: 20
```

> **Card not in the list, or "Custom element doesn't exist"?** Refresh the browser with Ctrl+F5 (Companion app: *Settings → Companion app → Debugging → Reset frontend cache*). The card loads automatically once the integration is set up, so make sure you've added the integration and restarted.

## Options

| Option | Default | Description |
|---|---|---|
| `title` | `Network` | Card title. |
| `height` | `600` | Height in pixels of the map, list and panels. |
| `view` | `overview` | Tab to open on: `overview`, `map`, `list`, `internet`. |
| `group_by` | `type` | Initial map grouping: `type`, `risk`, `area` (room), or `link` (Wi-Fi band / wired — only useful if the Hub reports per-client band). |
| `show_offline` | `false` | Show offline devices on the map and list. |
| `refresh` | `30` | Seconds between refreshes. |
| `wallboard` | `false` | Dark, full-screen overview with no controls — for a wall tablet. |
| `entry_id` | first entry | Only needed if you have more than one Hub configured. |

Recommended dashboard layout:

```yaml
views:
  - title: Network
    path: network
    type: panel
    cards:
      - type: custom:homenet-guard-card
        height: 720
  - title: Wallboard
    path: wallboard
    type: panel
    cards:
      - type: custom:homenet-guard-card
        wallboard: true
        height: 700
        refresh: 20
```

## Header

Always visible: online / high / medium / untrusted counts, the tabs, **Scan now** (disabled while a scan runs) and scan status — "ports scanned 2 h ago", "port scan running", or the reason the last scan failed.

## Overview tab

![Overview](images/overview.png)

- **Security score** ring with grade (see [Security checks → Score](security-checks.md#security-score)).
- **Tiles**: online, untrusted, high risk, medium risk, weak Wi-Fi, watched offline. Click a tile to jump to the list filtered to those devices.
- **Fix list**: every open issue, worst first. Each has:
  - **How to fix** — expands concrete steps.
  - **Accept risk** — acknowledges the finding (stays listed, no longer counts).
  - **Trust** — for untrusted devices.
  - **Turn UPnP off** — for the UPnP issue (asks first).
  - **Show** — opens the device on the map.
- **Trust all online** — baseline: marks every device online now as trusted (asks first).
- **Recent activity** — new devices, offline/online, new ports, risk changes, Hub setting changes, failed Hub logins, new internet exposure.

## Map tab

![Map by room](images/map-by-room.png)

- **By type / By risk / By room / By link** groupings (defaults to *By type*). Rooms come from Home Assistant areas; *By risk* clusters devices by finding severity with the cluster hubs coloured by risk. *By link* groups by Wi-Fi band (2.4 / 5 / 6 GHz) or wired, and only works if the Hub reports per-client band — some hubs (including many Virgin Media Hubs) don't, in which case everything wireless falls under "Wired / other".
- Node colour = risk (green ok, blue low, orange medium, red high). Size grows with open ports. Icon = device type.
- **Dashed glowing ring** = untrusted. **Hollow dashed** = offline. **Pulse** = just joined or left.
- In *By link*, links are coloured and thickened by Wi-Fi signal (green > −60 dBm, orange > −72, red weaker).
- Search box dims everything that doesn't match (name, IP, MAC, vendor, model, type, risk, port).
- Filter chips: **Untrusted**, **Risky**, **Weak Wi-Fi**, **Watched**; **offline** checkbox.
- Drag nodes, scroll to zoom, drag the background to pan, click a node for its panel.

## List tab

![List](images/list.png)

Sortable columns (click a header): name (with *untrusted*, *watched*, *update* tags), IP, type (`?` = guessed), maker/model, link, signal (orange when weak), open ports, risk, last seen and a **24-hour presence bar** (green online, grey offline). Same search and filters as the map. Click a row for the panel.

## Device panel

![Device panel](images/device-panel.png)

- Risk, online/offline (with "offline since"), whether it's matched to a Home Assistant device (and how it was matched — same MAC, MAC in device id, Bluetooth MAC, LAN device id or same IP).
- **Edit**: name, type, trusted, watch + minutes → **Save**.
- **Entity** opens the presence tracker; **Accept risks** / **Un-accept**.
- **Identify** — runs the on-demand deep scan (see [`identify` action](actions.md#identify)); when it finishes, the panel lists the OS, all open ports and the evidence gathered.
- **Show egress** — appears when AdGuard Home is configured in the options; lists the domains this device has recently looked up (total, unique, blocked), with blocked ones flagged. See [`egress` action](actions.md#egress).
- Model, firmware (with pending update), IP, MAC (marks private/randomised addresses), network-chip vendor, mDNS services it announces, link and signal, first and last seen.
- **Presence** bar for 24 h or 7 d with "online X %, dropped off N times".
- **Findings** and **open ports** with probe details: product/version banner, web page title, server header, certificate subject and expiry, open-SOCKS result. Findings include posture checks (cleartext logins, legacy TLS, reachable admin interfaces) — see [Security checks](security-checks.md).

## Internet tab

![Internet](images/internet.png)

- **Connection**: Hub reachable, public IP, gateway, DNS, firmware, UPnP (with *Turn off*), DMZ, port forwards.
- **Seen from the internet**: ports and known vulnerabilities Shodan has recorded for your public IP, reverse DNS name, when it was checked.
- **Measured speed**: any `sensor.speedtest_*` entities (install the *Speedtest.net* integration) with history.
- **Charts** (24 h / 7 d): downstream SNR (healthy ≥ 35 dB), downstream power (healthy −6 to +10 dBmV), uncorrected errors (rising = packet loss), T3 timeouts (each one a dropped contact with Virgin's network).
- **Hub event log**.

History comes from Home Assistant's recorder, so charts fill in over time.

## Wallboard

![Wallboard](images/wallboard.png)

`wallboard: true` shows a dark overview — score, tiles, top fixes and recent activity — with no buttons, filters or tabs.
