"""Collect what devices announce about themselves via mDNS and SSDP, using HA's own listeners."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import struct
from hashlib import md5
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


# -- LAN announcements ----------------------------------------------------------------------

TUYA_PORTS = (6666, 6667)  # 3.1 plaintext, 3.3/3.4 AES-ECB with a published key
TUYA_UDP_KEY = md5(b"yGAdlopoPVldABfn").digest()
GOVEE_SCAN = json.dumps({"msg": {"cmd": "scan", "data": {"account_topic": "reserve"}}}).encode()
GOVEE_GROUP, GOVEE_SEND, GOVEE_RECV = "239.255.255.250", 4001, 4002


def tuya_decode(packet: bytes) -> dict[str, Any] | None:
    """Decode a Tuya UDP broadcast (0x55AA frame) to its JSON body, or None."""
    if len(packet) < 28 or packet[:4] != b"\x00\x00\x55\xaa":
        return None
    (length,) = struct.unpack(">I", packet[12:16])
    for trailer in (8, 36):  # CRC32 + suffix, or 3.4's HMAC + suffix
        body = packet[16 : 16 + length - trailer]
        if body[:4] == b"\x00\x00\x00\x00":
            body = body[4:]
        if body[:1] != b"{" and body and len(body) % 16 == 0:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            dec = Cipher(algorithms.AES(TUYA_UDP_KEY), modes.ECB()).decryptor()
            body = dec.update(body) + dec.finalize()
            body = body[: -body[-1]] if 0 < body[-1] <= 16 else body
        with contextlib.suppress(ValueError, UnicodeDecodeError):
            data = json.loads(body.decode())
            if isinstance(data, dict) and data.get("gwId"):
                return data
    return None


class _Collector(asyncio.DatagramProtocol):
    def __init__(self, handle) -> None:
        self.handle = handle

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        with contextlib.suppress(Exception):
            self.handle(data, addr[0])


def _udp_socket(port: int, group: str | None = None) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind(("", port))
    if group:
        mreq = struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton("0.0.0.0"))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    sock.setblocking(False)
    return sock


async def _listen(ports: list[tuple[int, str | None]], handle, seconds: float, on_open=None) -> None:
    loop = asyncio.get_running_loop()
    transports = []
    try:
        for port, group in ports:
            try:
                sock = _udp_socket(port, group)
            except OSError as err:
                _LOGGER.debug("UDP %s unavailable: %s", port, err)
                continue
            transport, _ = await loop.create_datagram_endpoint(lambda: _Collector(handle), sock=sock)
            transports.append(transport)
        if transports:
            if on_open:
                on_open()
            await asyncio.sleep(seconds)
    finally:
        for t in transports:
            t.close()


async def tuya(hass: HomeAssistant, listen: float = 12.0) -> dict[str, dict[str, Any]]:
    """Tuya devices broadcast their id every few seconds; returns {ip: facts}."""
    out: dict[str, dict[str, Any]] = {}

    def handle(data: bytes, src: str) -> None:
        if msg := tuya_decode(data):
            out[msg.get("ip") or src] = {
                "local_ids": [msg["gwId"]], "tuya_product": msg.get("productKey"),
                "tuya_version": msg.get("version"), "services": ["_tuya"],
            }

    await _listen([(p, None) for p in TUYA_PORTS], handle, listen)
    return out


async def govee(hass: HomeAssistant, listen: float = 3.0) -> dict[str, dict[str, Any]]:
    """Govee LAN API (when 'LAN Control' is on in the Govee app); returns {ip: facts}."""
    out: dict[str, dict[str, Any]] = {}

    def handle(data: bytes, src: str) -> None:
        info = (json.loads(data).get("msg") or {}).get("data") or {}
        if sku := info.get("sku"):
            out[info.get("ip") or src] = {
                "manufacturer": "Govee", "model": sku,
                "local_ids": [info["device"]] if info.get("device") else [],
                "type_hint": "light", "services": ["_govee"],
            }

    def send() -> None:
        with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.sendto(GOVEE_SCAN, (GOVEE_GROUP, GOVEE_SEND))

    await _listen([(GOVEE_RECV, None)], handle, listen, on_open=send)
    return out


async def collect(hass: HomeAssistant) -> dict[str, dict[str, Any]]:
    """{ip: merged facts}. mDNS wins for names/models; SSDP, Tuya and Govee add the rest."""
    sources = ("mdns", "ssdp", "tuya", "govee")
    results = await asyncio.gather(mdns(hass), ssdp(hass), tuya(hass), govee(hass), return_exceptions=True)
    merged: dict[str, dict[str, Any]] = {}
    for source, res in zip(sources, results, strict=True):
        if isinstance(res, BaseException):
            _LOGGER.debug("%s discovery failed: %s", source, res)
            continue
        for ip, facts in res.items():
            target = merged.setdefault(ip, {})
            for k, v in facts.items():
                if k in ("services", "local_ids") and k in target:
                    target[k] = target[k] + [x for x in v if x not in target[k]]
                else:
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
