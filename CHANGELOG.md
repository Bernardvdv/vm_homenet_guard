# Changelog

## 1.0.0 — 2026-12-04

First public release as **VM HomeNet Guard** (previously the private "Network Inventory" builds).

- Renamed integration to `vm_homenet_guard`, card to `custom:homenet-guard-card`.
- One-off import of settings and history from `network_inventory` storage.
- Option to turn off the internet exposure check.

### Included from the Network Inventory builds

**0.4** — Device enrichment: Home Assistant device models, firmware and update entities; mDNS/Bonjour and SSDP/UPnP identification; built-in service probes (web titles, TLS certificates, banners, SOCKS); distro-aware OpenSSH check; Shodan InternetDB exposure check.

**0.3** — Security score and fix list with remediation; activity log; daily/weekly report; UPnP switch; public IP; map by room; join/leave animations and signal-coloured links; presence timelines; Internet tab with DOCSIS history and Hub event log; wallboard mode.

**0.2** — Trusted devices and alerts; rename/type devices from the card; watch list with offline alerts; Wi-Fi health; Hub setting-change and failed-login alerts; list view; non-blocking start-up; nmap fallback for Home Assistant's NSE-less nmap; tracker device info.

**0.1** — Hub host table + nmap merged per MAC; per-device tracker and risk sensor; risk rules; new device / new port / risk events; map card.
