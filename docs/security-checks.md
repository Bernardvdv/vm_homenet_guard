# Security checks

VM HomeNet Guard is a **monitoring** tool: it reads, scans gently and reports. It never attacks devices, tries passwords or changes anything except the two Hub settings you explicitly control (UPnP on/off).

## Where findings come from

| Source | What it finds |
|---|---|
| **Port scan** (nmap) | Which TCP ports are open on each device. |
| **Service probes** (built in) | Web page titles and server headers, whether a page serves a login form or HTTP auth challenge, TLS certificate subject/expiry and negotiated TLS version, SSH/FTP/SMTP banners, whether a SOCKS proxy accepts connections without a password. |
| **Posture checks** (built in) | How a reachable service is configured: cleartext logins, legacy TLS, admin interfaces, certificates near expiry. Pure analysis of the probe data above — nothing extra is sent to the device. |
| **Hub settings** | Port forwards, UPnP, DMZ. |
| **Home Assistant** | Pending firmware updates (update entities on the matched device). |
| **Shodan InternetDB** | Ports and known vulnerabilities visible on your public IP. |
| **Your choices** | Untrusted devices, watched devices offline. |

## Port rules

| Port | Level | Finding |
|---|---|---|
| 23 | high | Telnet (cleartext remote shell) |
| 1080 | high | SOCKS proxy — *Unauthenticated SOCKS proxy* when the probe confirms no password |
| 2375 | high | Docker API without TLS |
| 5555 | high | Android ADB over network |
| 6379 | high | Redis |
| 9200 | high | Elasticsearch |
| 27017 | high | MongoDB |
| 21 | medium | FTP (cleartext credentials) |
| 1433 | medium | MS SQL Server |
| 3128 | medium | HTTP proxy |
| 3306 | medium | MySQL |
| 3389 | medium | Remote Desktop |
| 5432 | medium | PostgreSQL |
| 5900 | medium | VNC |
| 7547 | medium | TR-069 management |
| 8291 | medium | MikroTik Winbox |
| 11211 | medium | Memcached |
| any | medium | *Portainer over plain HTTP* (page title "Portainer" without TLS) |
| 111 | low | RPC portmapper |
| 139 | low | NetBIOS/SMB |
| 445 | low | SMB file sharing |
| 2049 | low | NFS |

## Other findings

| Finding | Level | Notes |
|---|---|---|
| Port forward from internet | medium | Any enabled Hub port forward to the device. A port-rule finding on the **same port** goes up one level and is marked *(internet-exposed)*. |
| DMZ host | high | The device is the Hub's DMZ target. |
| Firmware update available | low | From the matched Home Assistant device's update entities. |
| Login form served over plain HTTP | medium | The page on a non-TLS port contains a password field, so anything typed is sent unencrypted across the LAN. |
| HTTP authentication over plain HTTP | medium | A non-TLS port answers with an HTTP auth challenge (Basic/Digest); credentials are sent unencrypted. |
| Admin interface reachable | low | A management UI (router, NAS, camera, printer, etc.) answers on the device. Informational — it tells you what is exposed on the LAN. |
| Legacy TLS | low | The service negotiated TLS 1.1 or older (or SSL). |
| TLS certificate expires soon | low | The certificate expires within 21 days. |
| TLS certificate expired | low | From the certificate probe. |
| OpenSSH regreSSHion (CVE-2024-6387) | high | Only for **standalone** OpenSSH 8.5–9.7 builds. Debian/Ubuntu/RHEL/Fedora builds are skipped because they backport the fix without changing the version number — version-only matching on distro packages produces false alarms. |

Hub-level issues (not tied to one device): **UPnP enabled** (medium), **visible from the internet** (medium; high if Shodan lists known vulnerabilities), plus one low issue per **untrusted** online device, **weak Wi-Fi** device and **watched device offline**.

Each issue in the card's fix list includes specific remediation steps.

## Security score

```
penalty = 10 × high + 4 × medium + 1 × low            (unaccepted device findings)
        + min(untrusted online devices, 10)
        + 5 if UPnP is on
        + 5 if ports are visible from the internet (15 if Shodan lists vulnerabilities)
        + min(weak Wi-Fi devices, 3)
        + 1 per watched device offline

score = round(100 × e^(−penalty / 80))
```

The curve is deliberately diminishing: the first problems cost the most, so fixing them moves the score visibly, and a network is never "0" just because it has many devices.

| Score | Grade |
|---|---|
| 90–100 | A |
| 75–89 | B |
| 60–74 | C |
| 40–59 | D |
| 0–39 | F |

## Internet exposure check

Every 12 hours (and at start-up) your public IP is looked up on [Shodan InternetDB](https://internetdb.shodan.io/), a free, keyless service built from Shodan's internet-wide scans. It reports ports Shodan has seen open, CVEs associated with what's running on them, reverse DNS names and tags. Shodan rescans every few days, so a port you've just closed may linger for a while. The check sends **only your public IP** and can be turned off in the options.

## What is *not* checked

- **Software versions from nmap** (`-sV`) and nmap scripts — Home Assistant's nmap build lacks the script engine. The built-in probes cover the most useful parts (banners, titles, certificates, SOCKS).
- **Default or weak passwords** — no logins are attempted. The posture checks note *where* a login exists and whether it is encrypted, but never try credentials.
- **Wi-Fi security** (WPA mode, WPS) beyond what the Hub reports.
- **Per-device bandwidth** — the Hub API doesn't expose traffic counters.
- **Traffic content** — nothing is sniffed or intercepted.
- **IPv6** — scanning is IPv4 only (the Hub was IPv4-only in testing).
