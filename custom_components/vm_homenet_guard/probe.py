"""Lightweight service probes (stand-in for nmap -sV/NSE, which HA's nmap lacks). No HA imports."""

from __future__ import annotations

import asyncio
import contextlib
import re
import ssl
from datetime import UTC, datetime
from typing import Any

from cryptography import x509

TIMEOUT = 4
HTTP_PORTS = {80, 81, 443, 5000, 5001, 8000, 8008, 8080, 8081, 8123, 8443, 8888, 9000, 9080, 9443, 10000}
TLS_PORTS = {443, 1443, 5001, 8443, 9443}
BANNER_PORTS = {21, 22, 25, 110, 143}
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_PASSWORD_FIELD = re.compile(rb"""<input[^>]*type=['"]?password['"]?""", re.I)


def _ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _open(ip: str, port: int, tls: bool = False):
    return await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=_ctx() if tls else None), TIMEOUT)


async def _close(writer) -> None:
    writer.close()
    with contextlib.suppress(TimeoutError, OSError, ssl.SSLError):
        await asyncio.wait_for(writer.wait_closed(), 1)


async def banner(ip: str, port: int) -> str | None:
    reader, writer = await _open(ip, port)
    try:
        line = await asyncio.wait_for(reader.readline(), TIMEOUT)
        return line.decode(errors="replace").strip()[:120] or None
    finally:
        await _close(writer)


async def http(ip: str, port: int, tls: bool) -> dict[str, Any]:
    reader, writer = await _open(ip, port, tls)
    try:
        writer.write(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: network-inventory\r\n\r\n".encode())
        await writer.drain()
        data = b""
        while len(data) < 65536:
            chunk = await asyncio.wait_for(reader.read(8192), TIMEOUT)
            if not chunk:
                break
            data += chunk
    finally:
        await _close(writer)
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    out: dict[str, Any] = {}
    if lines and lines[0].startswith("HTTP/"):
        out["http_status"] = lines[0].split(" ", 2)[1] if " " in lines[0] else None
    for line in lines[1:]:
        if line.lower().startswith("server:"):
            out["server"] = line.split(":", 1)[1].strip()[:80]
        elif line.lower().startswith("location:"):
            out["redirect"] = line.split(":", 1)[1].strip()[:120]
        elif line.lower().startswith("www-authenticate:"):
            out["auth"] = line.split(":", 1)[1].strip().split(" ", 1)[0][:20]  # scheme only
    if m := _TITLE.search(body):
        out["title"] = re.sub(r"\s+", " ", m.group(1).decode(errors="replace")).strip()[:80]
    # A password field in the served HTML means credentials are entered here.
    if _PASSWORD_FIELD.search(body):
        out["password_field"] = True
    return out


async def cert(ip: str, port: int) -> dict[str, Any] | None:
    _, writer = await _open(ip, port, tls=True)
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        der = ssl_obj.getpeercert(binary_form=True)
        tls_version = ssl_obj.version()
    finally:
        await _close(writer)
    if not der:
        return None
    c = x509.load_der_x509_certificate(der)
    cn = lambda name: next((a.value for a in name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)), None)  # noqa: E731
    expires = c.not_valid_after_utc
    return {
        "subject": cn(c.subject),
        "issuer": cn(c.issuer),
        "self_signed": c.subject == c.issuer,
        "expires": expires.isoformat(),
        "expired": expires < datetime.now(UTC),
        "tls_version": tls_version,
    }


async def socks_noauth(ip: str, port: int) -> bool:
    """SOCKS5 greeting offering only 'no authentication'; a server that accepts it is open to anyone."""
    reader, writer = await _open(ip, port)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        return await asyncio.wait_for(reader.readexactly(2), TIMEOUT) == b"\x05\x00"
    finally:
        await _close(writer)


async def probe_port(ip: str, p: dict[str, Any]) -> dict[str, Any]:
    """Return extra facts for one open port. Never raises."""
    port, extra = p["port"], {}

    async def attempt(key: str, coro) -> None:
        try:
            if (res := await coro) is not None:
                extra[key] = res
        except (OSError, TimeoutError, ssl.SSLError, asyncio.IncompleteReadError, ValueError):
            pass

    tls = port in TLS_PORTS or p.get("tunnel") == "ssl" or (p.get("service") or "").startswith(("https", "ssl"))
    if port in BANNER_PORTS or (p.get("service") or "") in ("ssh", "ftp", "smtp"):
        await attempt("banner", banner(ip, port))
    if port == 1080 or (p.get("service") or "").startswith("socks"):
        await attempt("socks_noauth", socks_noauth(ip, port))
    if port in HTTP_PORTS or (p.get("service") or "").startswith("http"):
        await attempt("http", http(ip, port, tls))
        if not extra.get("http") and not tls:  # some "HTTP" ports only speak TLS
            await attempt("http", http(ip, port, True))
            tls = tls or "http" in extra
    if tls:
        await attempt("cert", cert(ip, port))
    return extra


async def probe_hosts(hosts: dict[str, dict[str, Any]], concurrency: int = 24) -> None:
    """Annotate every open port of every host in place with probe results."""
    sem = asyncio.Semaphore(concurrency)

    async def one(ip: str, p: dict[str, Any]) -> None:
        async with sem:
            facts = await probe_port(ip, p)
        if facts:
            p["probe"] = facts
            if facts.get("banner", "").startswith("SSH-") and not p.get("product"):
                p["product"] = facts["banner"].split("-", 2)[-1].replace("_", " ")
            if (t := (facts.get("http") or {}).get("title")) and not p["scripts"].get("http-title"):
                p["scripts"]["http-title"] = t
            if facts.get("socks_noauth"):
                p["scripts"]["socks-auth-info"] = "No authentication"

    await asyncio.gather(*(one(h["ip"], p) for h in hosts.values() for p in h.get("ports", [])))


# --- version checks: deliberately small, distro-aware, no guessing ---------------------

_OPENSSH = re.compile(r"OpenSSH[_ ](\d+)\.(\d+)(?:p\d+)?(?:\s+(\S+))?")


def version_findings(p: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(key, level, label) findings from banners. Distro builds are skipped: they backport fixes."""
    out: list[tuple[str, str, str]] = []
    ban = (p.get("probe") or {}).get("banner") or p.get("product") or ""
    if m := _OPENSSH.search(ban):
        major, minor, distro = int(m.group(1)), int(m.group(2)), m.group(3) or ""
        vulnerable = (8, 5) <= (major, minor) < (9, 8)
        if vulnerable and not re.search(r"debian|ubuntu|deb\d+|el\d+|fc\d+", distro, re.I):
            out.append((f"{p['port']}cve", "high", f"OpenSSH {major}.{minor}: regreSSHion (CVE-2024-6387), update OpenSSH"))
    if (c := (p.get("probe") or {}).get("cert")) and c.get("expired"):
        out.append((f"{p['port']}cert", "low", f"TLS certificate expired {c['expires'][:10]}"))
    return out
