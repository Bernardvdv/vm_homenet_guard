"""Risk rules: pure functions, no Home Assistant imports."""

from __future__ import annotations

from typing import Any

LEVELS = ("ok", "low", "medium", "high")
_RANK = {name: i for i, name in enumerate(LEVELS)}

# port -> (level, label)
PORT_RULES: dict[int, tuple[str, str]] = {
    21: ("medium", "FTP (cleartext credentials)"),
    23: ("high", "Telnet (cleartext remote shell)"),
    111: ("low", "RPC portmapper"),
    139: ("low", "NetBIOS/SMB"),
    445: ("low", "SMB file sharing"),
    1080: ("high", "SOCKS proxy"),
    1433: ("medium", "MS SQL Server"),
    2049: ("low", "NFS"),
    2375: ("high", "Docker API without TLS"),
    3128: ("medium", "HTTP proxy"),
    3306: ("medium", "MySQL"),
    3389: ("medium", "Remote Desktop"),
    5432: ("medium", "PostgreSQL"),
    5555: ("high", "Android ADB over network"),
    5900: ("medium", "VNC"),
    6379: ("high", "Redis"),
    7547: ("medium", "TR-069 management"),
    8291: ("medium", "MikroTik Winbox"),
    9200: ("high", "Elasticsearch"),
    11211: ("medium", "Memcached"),
    27017: ("high", "MongoDB"),
}


def rank(level: str) -> int:
    return _RANK.get(level, 0)


def is_randomized_mac(mac: str) -> bool:
    """Locally administered bit set: phones/tablets with private Wi-Fi addresses."""
    try:
        return bool(int(mac.replace("-", ":").split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def _port_finding(p: dict[str, Any]) -> tuple[str, str] | None:
    port, scripts = p["port"], p.get("scripts") or {}
    title = (scripts.get("http-title") or "").lower()
    if port == 1080 and "no authentication" in (scripts.get("socks-auth-info") or "").lower():
        return "high", "Unauthenticated SOCKS proxy"
    if "portainer" in title and not p.get("tunnel"):
        return "medium", "Portainer over plain HTTP"
    if port in PORT_RULES:
        return PORT_RULES[port]
    return None


def assess(
    mac: str,
    ip: str | None,
    ports: list[dict[str, Any]],
    port_forwards: list[dict[str, Any]],
    dmz_ip: str | None,
    acknowledged: set[str],
    extra: list[tuple[str, str, str, int | None]] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Return (risk level, findings) for one host."""
    findings: list[dict[str, Any]] = []

    def add(key: str, level: str, label: str, port: int | None = None) -> None:
        findings.append(
            {
                "key": key,
                "port": port,
                "level": level,
                "label": label,
                "acknowledged": f"{mac}:{key}" in acknowledged,
            }
        )

    for p in ports:
        if hit := _port_finding(p):
            add(str(p["port"]), *hit, port=p["port"])

    for key, level, label, port in extra or []:
        add(key, level, label, port=port)

    if ip and dmz_ip and ip == dmz_ip:
        add("dmz", "high", "DMZ host: every inbound port is exposed to the internet")

    for rule in port_forwards:
        if ip and rule.get("enabled") and rule.get("local_address") == ip:
            ext = rule.get("external_start_port")
            end = rule.get("external_end_port")
            span = f"{ext}-{end}" if end and end != ext else f"{ext}"
            add(
                f"fwd{ext}",
                "medium",
                f"Port forward from internet: {rule.get('protocol') or 'tcp'} {span}",
                port=ext,
            )

    # A forwarded port that also hits a rule is worse than either alone.
    forwarded = {f["port"] for f in findings if f["key"].startswith("fwd")}
    for f in findings:
        if f["port"] in forwarded and not f["key"].startswith("fwd") and f["level"] != "high":
            f["level"] = LEVELS[rank(f["level"]) + 1]
            f["label"] += " (internet-exposed)"

    active = [f for f in findings if not f["acknowledged"]]
    level = max((f["level"] for f in active), key=rank, default="ok")
    findings.sort(key=lambda f: (-rank(f["level"]), f["port"] or 0))
    return level, findings
