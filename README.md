# VM HomeNet Guard

**Know what's on your home network, how risky it is, and how healthy your line is — for Virgin Media Hubs, in Home Assistant.**

[![HACS Custom](https://img.shields.io/badge/HACS-Custom-41BDF5.svg)](https://hacs.xyz/)
[![Validate](https://github.com/Bernardvdv/vm_homenet_guard/actions/workflows/validate.yml/badge.svg)](https://github.com/Bernardvdv/vm_homenet_guard/actions/workflows/validate.yml)
[![Tests](https://github.com/Bernardvdv/vm_homenet_guard/actions/workflows/tests.yml/badge.svg)](https://github.com/Bernardvdv/vm_homenet_guard/actions/workflows/tests.yml)
![Home Assistant 2026.10+](https://img.shields.io/badge/Home%20Assistant-2026.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

![Overview](docs/images/overview.png)

**[▶ Try the live demo](https://bernardvdv.github.io/vm_homenet_guard/docs/demo/)** — the real card running on sample data, no Home Assistant needed.

VM HomeNet Guard turns your Virgin Media Hub's device list into a live, security-aware inventory. It polls the Hub, port-scans your LAN from Home Assistant, asks devices what they are, checks what the internet can see, and rolls it all into a **security score with a fix list** — plus a map, a sortable device list, alerts, a daily report and a line-health dashboard.

> Not affiliated with or endorsed by Virgin Media. "Virgin Media" is a trademark of its owner and is used here only to describe compatible hardware.

---

## Features

| | |
|---|---|
| 🛡️ **Security score & fix list** | 0–100 score with a grade, every problem explained with a concrete "how to fix", one-click *accept*, *trust* or *turn UPnP off*. |
| 🗺️ **Network map** | Force-directed map grouped **by device type, risk, room or Wi-Fi band**, coloured by risk, pulsing when devices join or leave, links coloured by signal. |
| 📋 **Device list** | Sortable table with maker/model, signal, open ports, risk, last seen and a 24-hour presence bar. |
| 🔍 **Port scanning & posture** | nmap from Home Assistant (auto-adapts to HA's stripped-down nmap) plus built-in probes for web titles, TLS certificates, SSH/FTP banners and open SOCKS proxies — and posture checks that flag cleartext logins, legacy TLS and reachable admin interfaces. |
| 🧾 **Device identification** | Names and models from Home Assistant's own devices (matched by MAC, device id, Bluetooth MAC or IP), mDNS/Bonjour, UPnP/SSDP, Tuya/Govee LAN discovery and the MAC vendor database; type icons auto-guessed. |
| 🔬 **Deep identify** | One-click per-device deep scan: every TCP port, OS fingerprint, and direct mDNS / NetBIOS / SNMP / UPnP and WLED/Shelly/Hue/Cast queries — run only when you press it. |
| 📡 **Egress visibility & alerts** | With AdGuard Home as your resolver, see the domains any device has been looking up — and optionally get alerted when a device contacts a brand-new domain or a blocked one. |
| 🔔 **Change alerts & Repairs** | Fires events (and optional notifications) for new devices, new open ports, risk increases, Hub config changes and failed Hub logins; raises Home Assistant Repairs for cleartext logins. Ready-made automation blueprints included. |
| 🔄 **Firmware awareness** | Links Home Assistant update entities to devices: "Firmware update available" counts as a finding. |
| 🌍 **Internet exposure** | Checks your public IP against Shodan InternetDB: which ports the world can see, and known vulnerabilities. |
| ✅ **Trust & watch** | Mark known devices as trusted; anything new is flagged. Watch important devices and get told if they drop off. |
| 🔔 **Alerts & report** | Notifications for new devices, new open ports, high risks, watched devices offline, Hub setting changes and failed Hub logins. Daily or weekly digest to your phone. |
| 📡 **Line health** | DOCSIS SNR, power, uncorrected errors, T3 timeouts with history, Hub event log, public IP, port forwards, UPnP/DMZ, Speedtest results. |
| 🖥️ **Wallboard** | Dark full-screen overview for a wall tablet. |

## Screenshots

| Map by room, with device panel | Map by risk |
|---|---|
| ![Map by room](docs/images/map-by-room.png) | ![Map by risk](docs/images/map-by-risk.png) |
| **Map by type (dark theme)** | **Device list** |
| ![Map by type](docs/images/map-by-type-dark.png) | ![List](docs/images/list.png) |
| **Device panel (with egress & identify)** | **Internet & line health** |
| ![Device panel](docs/images/device-panel.png) | ![Internet](docs/images/internet.png) |
| **Wallboard** | |
| ![Wallboard](docs/images/wallboard.png) | |

*Screenshots use anonymised demo data ([`docs/demo`](docs/demo)).*

## Quick start

1. **Install** with HACS (*Settings → Marketplace → ⋮ → Custom repositories →* this repo, category *Integration*) or copy `custom_components/vm_homenet_guard` into `/config/custom_components/`. Restart Home Assistant.
2. **Close the Hub's web page** (it allows one login at a time), then *Settings → Devices & services → Add integration → VM HomeNet Guard* and enter the Hub address (`192.168.0.1`) and admin password.
3. **Add the card** — it's loaded automatically. Create a dashboard view with **View type: Panel (single card)**, then *Add card → VM HomeNet Guard* ([step by step](docs/card.md#create-a-network-dashboard-step-by-step)). In YAML:
   ```yaml
   type: custom:homenet-guard-card
   ```
4. Open the **Overview** tab, review the fix list, press **Trust all online** once you've looked through the untrusted devices, and tick **Watch** on the devices you care about.

The first port scan starts automatically and takes 5–15 minutes for ~60 devices.

## Documentation

| | |
|---|---|
| [Installation](docs/installation.md) | HACS and manual install, requirements, supported Hubs, upgrading |
| [Configuration](docs/configuration.md) | Setup and every option |
| [Dashboard card](docs/card.md) | Card options, every tab and control, wallboard |
| [Entities](docs/entities.md) | Every sensor, binary sensor, switch, button and tracker |
| [Actions](docs/actions.md) | `scan`, `set_device`, `trust_all`, `acknowledge`, `send_digest`, `set_upnp` … |
| [Events & automations](docs/events-and-automations.md) | Event payloads and ready-to-use automation examples |
| [Security checks](docs/security-checks.md) | Risk rules, score formula, probes, exposure check, what's *not* checked |
| [How it works](docs/how-it-works.md) | Architecture, polling, scanning, discovery, storage, privacy |
| [Troubleshooting & FAQ](docs/troubleshooting.md) | Common problems and answers |
| [Migrating from Network Inventory](docs/migrating.md) | For users of the earlier `network_inventory` builds |
| [Development](docs/development.md) | Code layout, tests, demo and screenshots, contributing |
| [Changelog](CHANGELOG.md) | Release history |

## Privacy

Everything runs locally. The only thing that leaves your network is your **public IP**, sent to Shodan's free InternetDB for the exposure check — you can switch that off in the options. Your Hub password is stored in Home Assistant's config entry like any other integration credential. See [How it works → Privacy](docs/how-it-works.md#privacy).

## Credits

- Hub API client: [`liberty-global-gateway`](https://github.com/AboveColin/liberty-global-gateway) (MIT) by @AboveColin.
- Port scanning: [nmap](https://nmap.org/). Internet exposure data: [Shodan InternetDB](https://internetdb.shodan.io/).

## License

[MIT](LICENSE)
