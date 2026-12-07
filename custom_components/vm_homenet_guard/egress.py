"""On-demand egress view for one device, from AdGuard Home's query log.

Read-only: a single GET against AdGuard's query-log API, filtered to the
device's IP, aggregated into the domains it has been contacting. Nothing is
written to AdGuard and no traffic is intercepted — this only reads the DNS
lookups AdGuard already logged because the device uses it as its resolver.

Needs AdGuard reachable from Home Assistant with an admin login; configure the
URL and credentials in the integration's options.
"""

from __future__ import annotations

import base64
from typing import Any

import aiohttp

TIMEOUT = 15


def aggregate_lookups(data: list[dict[str, Any]], ip: str, top: int = 40) -> dict[str, Any]:
    """Collapse raw query-log rows for one client IP into per-domain counts. Pure."""
    domains: dict[str, dict[str, Any]] = {}
    total = blocked_total = 0
    for row in data:
        if row.get("client") != ip:
            continue
        question = row.get("question") or {}
        host = question.get("name") or question.get("host")  # AdGuard uses "name"; "host" on older builds
        if not host:
            continue
        total += 1
        is_blocked = str(row.get("reason", "")).startswith("Filtered")
        blocked_total += is_blocked
        d = domains.setdefault(host, {"host": host, "count": 0, "blocked": False, "last": None})
        d["count"] += 1
        d["blocked"] = d["blocked"] or is_blocked
        when = row.get("time")
        if when and (d["last"] is None or when > d["last"]):
            d["last"] = when
    ranked = sorted(domains.values(), key=lambda d: (-d["count"], d["host"]))
    return {
        "domains": ranked[:top],
        "total": total,
        "unique": len(domains),
        "blocked": blocked_total,
    }


async def fetch_querylog(
    session: aiohttp.ClientSession, base_url: str, username: str, password: str, ip: str, limit: int
) -> list[dict[str, Any]]:
    """Raw query-log rows AdGuard returns for a search term (the device IP)."""
    url = f"{base_url.rstrip('/')}/control/querylog"
    headers = {}
    if username:
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
    params = {"search": ip, "limit": str(limit)}
    async with session.get(url, params=params, headers=headers, timeout=aiohttp.ClientTimeout(total=TIMEOUT)) as resp:
        resp.raise_for_status()
        body = await resp.json()
    return body.get("data") or []


async def egress(
    session: aiohttp.ClientSession,
    base_url: str,
    username: str,
    password: str,
    ip: str,
    limit: int = 500,
    top: int = 40,
) -> dict[str, Any]:
    """Fetch and aggregate the domains one device has been looking up."""
    rows = await fetch_querylog(session, base_url, username, password, ip, limit)
    return aggregate_lookups(rows, ip, top)
