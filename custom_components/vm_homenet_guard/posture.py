"""Per-device security posture checks.

Pure analysis of the scan/probe data already collected for a host — no network
calls, no authentication, no payloads. Each check returns findings as
(key, level, label, port) tuples that feed risk.assess() as `extra`, exactly
like probe.version_findings().

The checks are observational: they report how a device on your own network is
configured (cleartext logins, legacy TLS, reachable admin panels), not whether
it can be broken into. They never try credentials or send anything a normal
HTTP client wouldn't.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

# A served login form or HTTP auth challenge over plain HTTP means anything typed
# in travels unencrypted across the LAN. These are the strongest signals here.
PLAINTEXT_LOGIN = "medium"
LEGACY_TLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
CERT_SOON_DAYS = 21

# Titles/servers that indicate a management interface. Lower-cased substring match.
ADMIN_HINTS = (
    "router", "gateway", "admin", "configuration", "control panel", "management",
    "setup", "login", "dd-wrt", "openwrt", "pfsense", "unifi", "luci", "webui",
    "nas", "synology", "qnap", "printer", "ipcam", "webcam", "nvr", "dvr",
)


def _tls_port(p: dict[str, Any]) -> bool:
    cert = (p.get("probe") or {}).get("cert")
    return bool(cert) or p.get("tunnel") == "ssl"


def _days_until(iso: str) -> int | None:
    try:
        return (datetime.fromisoformat(iso) - datetime.now(UTC)).days
    except (ValueError, TypeError):
        return None


def posture_findings(p: dict[str, Any]) -> list[tuple[str, str, str, int | None]]:
    """Posture findings for one open port. Never raises."""
    out: list[tuple[str, str, str, int | None]] = []
    port = p["port"]
    http = (p.get("probe") or {}).get("http") or {}
    cert = (p.get("probe") or {}).get("cert") or {}
    on_tls = _tls_port(p)

    # Credentials entered or sent over plain HTTP.
    if http and not on_tls:
        if http.get("password_field"):
            out.append((f"{port}pw", PLAINTEXT_LOGIN, "Login form served over plain HTTP (password sent unencrypted)", port))
        elif http.get("auth"):
            scheme = http["auth"].capitalize()
            out.append((f"{port}auth", PLAINTEXT_LOGIN, f"HTTP {scheme} authentication over plain HTTP (credentials sent unencrypted)", port))

    # A reachable management UI — informational, so you know what is exposed on the LAN.
    hint = _admin_hint(http)
    if hint and not any(f[0] in (f"{port}pw", f"{port}auth") for f in out):
        where = "HTTPS" if on_tls else "HTTP"
        out.append((f"{port}admin", "low", f"Admin interface reachable over {where}: {hint}", port))

    # TLS weaknesses (expiry is handled in probe.version_findings; this adds the rest).
    if cert:
        if (ver := cert.get("tls_version")) in LEGACY_TLS:
            out.append((f"{port}tls", "low", f"Legacy TLS: {ver}", port))
        days = _days_until(cert.get("expires", ""))
        if days is not None and 0 <= days <= CERT_SOON_DAYS:
            out.append((f"{port}certsoon", "low", f"TLS certificate expires in {days} day(s)", port))

    return out


def _admin_hint(http: dict[str, Any]) -> str | None:
    text = f"{http.get('title') or ''} {http.get('server') or ''}".lower()
    for hint in ADMIN_HINTS:
        if hint in text:
            return (http.get("title") or http.get("server") or hint)[:60]
    return None
