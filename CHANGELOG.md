# Changelog

## 1.6.0 — 2026-12-07

Attractiveness / adoption release.

- **Egress alerts:** optional hourly egress watch raises `vm_homenet_guard_new_egress` when a device contacts a brand-new domain, and flags AdGuard-blocked lookups as a finding. Turn on *Watch egress* in the options.
- **Repairs:** cleartext-login findings now surface as Home Assistant Repairs issues.
- **Discovery:** the Virgin Media / Sagemcom Hub is auto-discovered over SSDP, so setup is one click + password.
- **Blueprints:** ready-made *New device alert* and *New egress domain alert* automation blueprints, plus an example dashboard (`docs/example-dashboard.yaml`).
- **CI:** hassfest + HACS validation and a pytest/ruff workflow under `.github/workflows`.
- **Brand assets:** shield logo/icon in `brand/` with home-assistant/brands submission steps (`docs/brand-submission.md`).
- **Fix:** diagnostics no longer include the AdGuard credentials (now redacted).


## 1.5.1 — 2026-12-07

- Fix the **By risk** map cluster hubs not showing their severity colour (an SVG `fill` precedence issue).
- Docs refreshed for posture checks, Identify, egress and the new map groupings; demo and screenshots updated to showcase them.


## 1.5.0 — 2026-12-07

- Map grouping now defaults to **By type** instead of **By link**. The Virgin Hub doesn't report per-client Wi-Fi band, so "By link" collapsed every wireless device into one "Wired / other" blob; it's still available for hubs that do provide band.
- New **By risk** map grouping (High / Medium / Low / No findings), with the cluster hubs coloured by severity — a quick security view of where the findings are.


## 1.4.1 — 2026-12-07

- Fix **Show egress** returning no domains: AdGuard labels the query-log domain field `name` (older builds used `host`); the parser now reads `name` with `host` as a fallback.


## 1.4.0 — 2026-12-07

Per-device egress view, from AdGuard Home.

- **Show egress** button in the device panel (and `vm_homenet_guard.egress` action): lists the domains a device has recently looked up, read from AdGuard Home's query log for that device's IP. Read-only — nothing is sent to the device and no traffic is intercepted.
- New options: **AdGuard Home URL**, **username** and **password**. The button appears only when a URL is set.
- Shows total lookups, unique domains and how many were blocked, with per-domain counts and a block marker.


## 1.3.0 — 2026-12-07

Per-device posture checks — how each reachable service is configured, flagged alongside the existing risk findings.

- **Cleartext logins:** a login form or HTTP auth challenge served over plain HTTP (credentials sent unencrypted) → medium.
- **Admin interfaces:** a reachable management UI (router, NAS, camera, printer, etc.) → low, informational.
- **TLS posture:** legacy TLS (1.1 or older) and certificates expiring within 21 days → low.
- All checks are pure analysis of the scan/probe data already collected: no logins, no payloads, nothing extra sent to the device. Probes now also record the negotiated TLS version, HTTP auth scheme and whether a page serves a password field.

## 1.2.0 — 2026-12-06

- **Identify** button in the device panel (and `vm_homenet_guard.identify` action): a one-off deep check of a single device, run only when pressed. Scans every TCP port with an OS fingerprint (when nmap allows), asks the device directly over mDNS, NetBIOS, SNMP (`public`) and SSDP/UPnP, and reads WLED, Shelly, Tasmota, Hue, Google Cast, Sonos and Roku info pages. Takes up to 5 minutes.
- Results fill in name, maker, model, firmware/OS and type, and the panel lists the evidence and every open port.

## 1.1.1 — 2026-12-06

- Fix setup failing with "too many values to unpack" when another integration registers 3-part device identifiers.
- A failure while matching Home Assistant devices is logged and skipped instead of stopping the integration.

## 1.1.0 — 2026-12-06

Better identification of unnamed devices.

- Matches Home Assistant devices from other integrations by MAC inside device identifiers and names (MQTT devices such as LinknLink eMotion), by Bluetooth MAC (+1/+2, ESP32), by Tuya/Govee LAN device id, and by a config entry's IP. Works on Home Assistant versions without `async_get_devices`.
- Listens for Tuya LAN broadcasts (3.1/3.3/3.4) and runs a Govee LAN scan during hourly discovery.
- Device type from open ports: ADB + Cast → TV, Android TV remote, Samsung TV, Sonos, single Cast port, printers, iOS, Tuya local, HTTP proxy.
- Clearer fallback names: "Private MAC" for randomised addresses, "Unlisted maker" for IEEE-private vendors, maker + model when discovery knows them.
- Device panel shows how a device was matched; trackers have an `identified_by` attribute.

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
