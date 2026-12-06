# Troubleshooting & FAQ

## Troubleshooting

### "Action vm_homenet_guard.scan not found" (or the switch / score sensor is missing)

Files from different versions are mixed. Delete `/config/custom_components/vm_homenet_guard`, copy the **whole** folder from the release, and **restart** Home Assistant (a reload isn't enough).

### "Someone is logged in to the Hub" / Hub reachable is off

The Hub allows one admin session. Close its web page everywhere, or wait ~15 minutes for the session to time out. The integration keeps showing the last data for two polls (10 minutes) before going unavailable.

### "Last scan failed: nmap binary not found"

Settings → Repairs shows *nmap not available*. Home Assistant OS and the official container include nmap; custom Core installs may not — install it on the host (`apt install nmap`). Everything except ports and port-based risks still works.

### Last scan failed with another error

Check *Settings → System → Logs* for `vm_homenet_guard`. A scan has a 45-minute limit; if you scan a large subnet or 1000 ports per host, lower *Ports per host* or narrow *Subnet to scan*.

### Few open ports / no versions

Home Assistant's nmap has no script engine, so `-sV` and NSE scripts are skipped. The built-in probes add titles, certificates, banners and the SOCKS check after each scan. Press **Scan now** after upgrading to fill them in.

### Lots of devices called "Espressif 1a2b", "Private MAC 9c3d" or "Unlisted maker 5f58"

- Press **Identify** in the device panel for a one-off deep check (every port, OS fingerprint, mDNS, NetBIOS, SNMP, UPnP and device info pages).
- *Espressif/Tuya/…* — the network chip maker. Add the device to Home Assistant via its own integration and the name is picked up (by MAC, MAC in its identifiers, Bluetooth MAC, Tuya/Govee LAN id, or IP). Otherwise set a name and type in the device panel; switching a suspect device off and watching which entry goes away also works.
- *Govee* lights show up as "Shenzhen Intellirocks" or "Unlisted maker"; turn on *LAN Control* for each light in the Govee app to get its model.
- *Private MAC* — a phone, tablet or watch using a randomised Wi-Fi address. On iPhone/Apple Watch set *Private Wi-Fi Address* to *Fixed* (or Off) for your home network so it stays one entry, then name it once.
- *Unlisted maker* — the manufacturer registered its MAC prefix as "Private" in the IEEE list.

### The map is slow or cluttered

Use *By type* or *By room*, filter with the chips, or switch to the List tab. Offline devices are hidden unless you tick *offline*.

### Presence bars or charts are empty

They come from Home Assistant's recorder. They fill in as history accumulates, and stay empty if you've excluded these entities from the recorder.

### "Seen from the internet" shows a port I've closed

Shodan rescans every few days. It will clear after their next scan.

### Diagnostics

*Settings → Devices & services → VM HomeNet Guard → ⋮ → Download diagnostics* — attach this (it redacts the password) to any issue you open. To get debug logs: *⋮ → Enable debug logging*, reproduce, then disable to download the log.

## FAQ

**Does it slow my network down?**
No. A Hub poll every 5 minutes, a port scan every 6 hours (a few thousand small packets spread over minutes), a 6-second mDNS browse, a 12-second listen for Tuya broadcasts and one Govee multicast query each hour.

**Can a scan break devices?**
Only gentle checks run — no exploit, brute-force or denial-of-service scripts. Some very cheap IoT devices log or briefly hiccup on any port scan; if one misbehaves, exclude it by narrowing *Subnet to scan* or lower the scan frequency.

**Can it block a device?**
Not yet. The Hub's MAC-filter API isn't supported by the client library. A future version may add it, or blocking via AdGuard Home.

**Can it show bandwidth per device?**
No — the Hub doesn't report traffic counters. Measured whole-connection speed is shown if you add the Speedtest.net integration.

**Does it work in modem mode?**
No. In modem mode the Hub doesn't see your LAN; use your own router's integration instead.

**Will my Hub password leave my network?**
No. It's only sent to the Hub over HTTPS (the Hub's certificate is self-signed, so it isn't verified).

**Why is my score so low?**
Untrusted devices and UPnP add up quickly. Review untrusted devices and press *Trust all online*, turn UPnP off if no games console needs it, then work down the fix list — the first few fixes move the score the most.
