"""Security score and fix list. Pure functions, no Home Assistant imports."""

from __future__ import annotations

import math
from typing import Any

FIXES: dict[str, str] = {
    "5555": "Turn off network ADB: Settings > My Fire TV (or Device Preferences) > Developer options > ADB debugging. "
            "Malware such as ADB.Miner spreads through this port.",
    "1080": "Find out what this device is. If it isn't yours, remove 'free VPN', IPTV or 'earn from your bandwidth' apps "
            "or factory-reset it. If it is yours, require a password or bind the proxy to localhost.",
    "23": "Disable Telnet in the device's settings and update its firmware; replace it if Telnet can't be turned off.",
    "21": "Disable FTP or switch to SFTP; FTP sends passwords in clear text.",
    "3128": "Restrict the proxy to your LAN (Squid: http_access allow localnet, deny all) and add authentication.",
    "5432": "Bind PostgreSQL to localhost (listen_addresses = 'localhost') or limit pg_hba.conf to the hosts that need it.",
    "3306": "Bind MySQL to localhost (bind-address = 127.0.0.1) or firewall it to the hosts that need it.",
    "1433": "Firewall SQL Server to the hosts that need it and disable the sa login.",
    "6379": "Enable Redis authentication (requirepass) and bind to localhost; exposed Redis is routinely hijacked.",
    "27017": "Enable MongoDB authentication and bind to localhost.",
    "9200": "Enable Elasticsearch security (xpack.security) and bind to localhost.",
    "11211": "Bind Memcached to localhost (-l 127.0.0.1).",
    "2375": "Disable the plain Docker TCP socket, or switch it to TLS on 2376.",
    "3389": "Disable Remote Desktop if unused, or require Network Level Authentication and a strong password.",
    "5900": "Disable VNC if unused, or set a strong password and limit it to your LAN.",
    "445": "Require SMB signing and disable SMB1; share only the folders you need.",
    "139": "Disable NetBIOS over TCP/IP if nothing on your network needs it.",
    "2049": "Disable NFS if unused, or restrict exports to specific IPs.",
    "111": "Disable rpcbind if you don't use NFS.",
    "7547": "TR-069 belongs on your ISP's equipment only; disable it on this device.",
    "8291": "Restrict Winbox to a management IP list.",
    "portainer": "Use Portainer's HTTPS port (9443) and a strong admin password.",
    "dmz": "Turn off DMZ on the Hub and forward only the ports you actually need.",
    "fw": "Install the update: Settings > System > Updates in Home Assistant, or the device's own app.",
    "cert": "Renew or regenerate the device's certificate; for cameras and NAS boxes a firmware update usually does it.",
    "cve": "Update the device's OS packages (apt full-upgrade) or its firmware.",
    "fwd": "Check this port forward is still needed: Hub web page > Advanced settings > Security > Port forwarding.",
}

PENALTY = {"high": 10, "medium": 4, "low": 1}


def _fix_for(key: str, label: str) -> str:
    if key.startswith("fwd"):
        return FIXES["fwd"]
    for suffix in ("cert", "cve"):
        if key.endswith(suffix):
            return FIXES[suffix]
    if "Portainer" in label:
        return FIXES["portainer"]
    return FIXES.get(key, "Close the port if you don't use it, or restrict it to the devices that need it.")


def compute(
    devices: list[dict[str, Any]], hub: dict[str, Any], exposure: dict[str, Any] | None = None
) -> tuple[int, str, list[dict[str, Any]]]:
    """Return (score 0-100, grade, issues sorted worst first)."""
    issues: list[dict[str, Any]] = []
    penalty = 0

    for d in devices:
        for f in d.get("findings", []):
            if f["acknowledged"]:
                continue
            penalty += PENALTY.get(f["level"], 0)
            issues.append(
                {
                    "id": f"{d['mac']}:{f['key']}", "level": f["level"], "mac": d["mac"], "finding": f["key"],
                    "title": f"{d['name']}: {f['label']}", "detail": f"{d['ip'] or ''} {d.get('vendor') or ''}".strip(),
                    "fix": _fix_for(f["key"], f["label"]), "action": "ack",
                }
            )

    untrusted = [d for d in devices if d["connected"] and not d.get("trusted")]
    penalty += min(len(untrusted), 10)
    for d in untrusted:
        issues.append(
            {
                "id": f"{d['mac']}:untrusted", "level": "low", "mac": d["mac"],
                "title": f"Untrusted: {d['name']}",
                "detail": f"{d['ip'] or ''} {d.get('vendor') or 'unknown vendor'}"
                          + (" (private MAC: a phone or tablet)" if d.get("randomized_mac") else ""),
                "fix": "If you recognise it, mark it trusted. If not, find it (unplug devices one at a time) "
                       "and change your Wi-Fi password if it can't be explained.",
                "action": "trust",
            }
        )

    if hub.get("upnp"):
        penalty += 5
        issues.append(
            {
                "id": "hub:upnp", "level": "medium", "title": "UPnP is enabled on the Hub",
                "detail": "Any device on your network can open ports to the internet without asking.",
                "fix": "Turn UPnP off unless a games console needs it for online play.", "action": "upnp_off",
            }
        )

    if exposure and exposure.get("ports"):
        vulns = exposure.get("vulns") or []
        penalty += 15 if vulns else 5
        issues.append(
            {
                "id": "hub:exposure", "level": "high" if vulns else "medium",
                "title": f"Visible from the internet: port{'s' if len(exposure['ports']) > 1 else ''} "
                         + ", ".join(map(str, exposure["ports"])),
                "detail": (f"Known vulnerabilities: {', '.join(vulns[:5])}. " if vulns else "")
                          + f"As last seen by Shodan on {exposure.get('ip')}.",
                "fix": "Remove port forwards you don't need and turn off UPnP. If a port must stay open, "
                       "keep the device behind it fully updated.",
                "action": "upnp_off" if hub.get("upnp") else None,
            }
        )

    weak = [d for d in devices if d.get("weak_signal")]
    penalty += min(len(weak), 3)
    for d in weak:
        issues.append(
            {
                "id": f"{d['mac']}:weak", "level": "low", "mac": d["mac"],
                "title": f"Weak Wi-Fi: {d['name']} ({d['rssi']} dBm)", "detail": f"{d.get('band') or ''}",
                "fix": "Move the device or the Hub, add a mesh point, or move it to 5 GHz if it supports it.",
                "action": None,
            }
        )

    for d in devices:
        if d.get("watch") and not d["connected"]:
            penalty += 1
            issues.append(
                {
                    "id": f"{d['mac']}:offline", "level": "low", "mac": d["mac"],
                    "title": f"Watched device offline: {d['name']}", "detail": d.get("ip") or "",
                    "fix": "Check its power and Wi-Fi.", "action": None,
                }
            )

    # Diminishing: the first problems cost most, so fixing them visibly moves the needle.
    score = round(100 * math.exp(-penalty / 80))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    order = {"high": 0, "medium": 1, "low": 2}
    issues.sort(key=lambda i: (order.get(i["level"], 3), i["action"] == "trust", i["title"]))
    return score, grade, issues
