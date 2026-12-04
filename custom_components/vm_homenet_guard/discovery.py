"""Collect what devices announce about themselves via mDNS and SSDP, using HA's own listeners."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any
from urllib.parse import urlparse

from homeassistant.core import HomeAssistant

_LOGGER = logging.getLogger(__name__)

MDNS_TYPES = [
    "_googlecast._tcp.local.", "_airplay._tcp.local.", "_raop._tcp.local.", "_hap._tcp.local.",
    "_esphomelib._tcp.local.", "_device-info._tcp.local.", "_ipp._tcp.local.", "_printer._tcp.local.",
    "_sonos._tcp.local.", "_spotify-connect._tcp.local.", "_amzn-wplay._tcp.local.", "_companion-link._tcp.local.",
    "_workstation._tcp.local.", "_smb._tcp.local.", "_ssh._tcp.local.", "_http._tcp.local.",
    "_hue._tcp.local.", "_shelly._tcp.local.", "_wled._tcp.local.", "_matter._tcp.local.", "_home-assistant._tcp.local.",
]
HAP_CATEGORY = {
    "1": "other", "2": "hub", "5": "light", "7": "plug", "8": "plug", "10": "iot", "17": "camera",
    "18": "doorbell", "26": "speaker", "28": "network", "31": "tv", "32": "tv",
}
# TXT keys worth keeping, per service type.
TXT_KEYS = {
    "_googlecast": {"md": "model", "fn": "name"},
    "_airplay": {"model": "model"},
    "_raop": {"am": "model"},
    "_device-info": {"model": "model"},
    "_hap": {"md": "model", "ci": "hap_category"},
    "_esphomelib": {"friendly_name": "name", "project_name": "project", "version": "esphome", "board": "board"},
    "_wled": {"mac": "mac"},
    "_shelly": {"gen": "shelly_gen", "app": "model"},
    "_ipp": {"ty": "model", "product": "model"},
    "_printer": {"ty": "model"},
}


def _txt(props: dict) -> dict[str, str]:
    out = {}
    for k, v in (props or {}).items():
        key = k.decode(errors="replace") if isinstance(k, bytes) else str(k)
        out[key] = v.decode(errors="replace") if isinstance(v, bytes) else ("" if v is None else str(v))
    return out


async def mdns(hass: HomeAssistant, listen: float = 6.0) -> dict[str, dict[str, Any]]:
    """Browse common service types briefly; returns {ip: facts}."""
    from homeassistant.components import zeroconf
    from zeroconf import ServiceStateChange
    from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo

    aiozc = await zeroconf.async_get_async_instance(hass)
    found: set[tuple[str, str]] = set()

    def on_change(zeroconf, service_type, name, state_change) -> None:
        if state_change in (ServiceStateChange.Added, ServiceStateChange.Updated):
            found.add((service_type, name))

    browser = AsyncServiceBrowser(aiozc.zeroconf, MDNS_TYPES, handlers=[on_change])
    try:
        await asyncio.sleep(listen)
    finally:
        await browser.async_cancel()

    out: dict[str, dict[str, Any]] = {}

    async def resolve(stype: str, name: str) -> None:
        info = AsyncServiceInfo(stype, name)
        with contextlib.suppress(Exception):
            if not await info.async_request(aiozc.zeroconf, 3000):
                return
        short = stype.split(".")[0]
        props = _txt(info.properties)
        label = name.removesuffix("." + stype)
        for ip in info.parsed_addresses():
            if ":" in ip:
                continue
            facts = out.setdefault(ip, {"services": []})
            if short not in facts["services"]:
                facts["services"].append(short)
            facts.setdefault("mdns_name", label)
            if info.server:
                facts.setdefault("mdns_host", info.server.removesuffix(".").removesuffix(".local"))
            for txt_key, field in TXT_KEYS.get(short, {}).items():
                if props.get(txt_key):
                    facts.setdefault(field, props[txt_key])

    await asyncio.gather(*(resolve(t, n) for t, n in found))
    for facts in out.values():
        if cat := facts.pop("hap_category", None):
            facts["type_hint"] = HAP_CATEGORY.get(cat)
    return out


async def ssdp(hass: HomeAssistant) -> dict[str, dict[str, Any]]:
    """Read HA's SSDP cache; returns {ip: facts}."""
    from homeassistant.components import ssdp as ha_ssdp

    out: dict[str, dict[str, Any]] = {}
    try:
        infos = await ha_ssdp.async_get_discovery_info_by_st(hass, "upnp:rootdevice")
    except (KeyError, AttributeError):  # ssdp not loaded
        return out
    for info in infos:
        host = urlparse(info.ssdp_location or "").hostname
        if not host:
            continue
        u = info.upnp or {}
        facts = out.setdefault(host, {})
        for src, dst in (
            ("friendlyName", "name"), ("manufacturer", "manufacturer"), ("modelName", "model"),
            ("modelNumber", "model_number"), ("serialNumber", "serial"), ("deviceType", "upnp_type"),
        ):
            if u.get(src) and dst not in facts:
                facts[dst] = str(u[src])[:80]
        if info.ssdp_server:
            facts.setdefault("server", info.ssdp_server[:80])
    return out


async def collect(hass: HomeAssistant) -> dict[str, dict[str, Any]]:
    """{ip: merged facts}. mDNS wins for names/models; SSDP adds manufacturer, serial, model numbers."""
    results = await asyncio.gather(mdns(hass), ssdp(hass), return_exceptions=True)
    merged: dict[str, dict[str, Any]] = {}
    for source, res in zip(("mdns", "ssdp"), results, strict=True):
        if isinstance(res, BaseException):
            _LOGGER.debug("%s discovery failed: %s", source, res)
            continue
        for ip, facts in res.items():
            target = merged.setdefault(ip, {})
            for k, v in facts.items():
                target.setdefault(k, v)
            target.setdefault("sources", []).append(source)
    return merged


async def exposure(session, ip: str) -> dict[str, Any]:
    """Shodan InternetDB: what the internet has seen open on this public IP (no API key)."""
    async with session.get(f"https://internetdb.shodan.io/{ip}", timeout=15) as resp:
        if resp.status == 404:
            return {"ports": [], "vulns": [], "hostnames": [], "tags": [], "cpes": []}
        resp.raise_for_status()
        data = await resp.json()
    return {k: data.get(k, []) for k in ("ports", "vulns", "hostnames", "tags", "cpes")}
