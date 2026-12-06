"""On-demand deep identification of one host. Run from a button, never on a schedule. No HA imports.

What it asks, all at once:
  nmap       every TCP port, plus OS fingerprint (-O) when this nmap can
  mDNS       unicast reverse lookup and service list, asked of the device itself (UDP 5353)
  NetBIOS    node status: Windows/Samba machine name (UDP 137)
  SNMP       v1 'public' sysDescr/sysName: often the full OS or firmware string (UDP 161)
  SSDP       unicast M-SEARCH, then the UPnP description it points at (UDP 1900)
  HTTP       '/', plus WLED, Shelly, Tasmota, Hue, Cast, Sonos and Roku info endpoints on open ports
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import socket
import struct
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

from .probe import _close, _open, probe_hosts
from .scanner import nmap_path, parse_xml

UDP_TIMEOUT = 2.5
GENERIC_NAMES = {"espressif", "localhost", "wlan0", "esp32", "esp8266", "android", "linux", "openwrt", "router", "unknown"}
NMAP_TIMEOUT = 300

# -- UDP helpers ---------------------------------------------------------------------------


class _Once(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.replies: list[bytes] = []
        self.got = asyncio.Event()

    def datagram_received(self, data: bytes, addr) -> None:
        self.replies.append(data)
        self.got.set()


async def udp_ask(ip: str, port: int, payload: bytes, wait: float = UDP_TIMEOUT) -> list[bytes]:
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(_Once, remote_addr=(ip, port), family=socket.AF_INET)
    try:
        transport.sendto(payload)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proto.got.wait(), wait)
        await asyncio.sleep(0.3)  # let multi-packet answers land
        return proto.replies
    finally:
        transport.close()


# -- mDNS (unicast, to the device) ---------------------------------------------------------

def _dns_query(name: str, qtype: int) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"
    return struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + labels + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, pos: int, depth: int = 0) -> tuple[str, int]:
    parts, end = [], None
    while depth < 20:
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            end = end or pos + 2
            pos = ((n & 0x3F) << 8) | msg[pos + 1]
            depth += 1
            continue
        parts.append(msg[pos + 1 : pos + 1 + n].decode(errors="replace"))
        pos += 1 + n
    return ".".join(parts), end or pos


def dns_records(msg: bytes) -> list[tuple[str, int, Any]]:
    """(name, type, value) for answer/authority/additional records; PTR/SRV/A/TXT decoded."""
    _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    out = []
    for _ in range(an + ns + ar):
        name, pos = _read_name(msg, pos)
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        rd = msg[pos : pos + rdlen]
        if rtype == 12:
            value: Any = _read_name(msg, pos)[0]
        elif rtype == 33:
            value = _read_name(msg, pos + 6)[0]
        elif rtype == 1 and rdlen == 4:
            value = socket.inet_ntoa(rd)
        elif rtype == 16:
            value, i = [], 0
            while i < len(rd):
                value.append(rd[i + 1 : i + 1 + rd[i]].decode(errors="replace"))
                i += 1 + rd[i]
        else:
            value = None
        out.append((name, rtype, value))
        pos += rdlen
    return out


async def mdns(ip: str) -> dict[str, Any]:
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    out: dict[str, Any] = {}
    with contextlib.suppress(OSError):
        for msg in await udp_ask(ip, 5353, _dns_query(rev, 12)):
            for name, rtype, value in dns_records(msg):
                if rtype == 12 and name.lower() == rev and value:
                    out["mdns_host"] = value.removesuffix(".local")
    with contextlib.suppress(OSError):
        services = set()
        for msg in await udp_ask(ip, 5353, _dns_query("_services._dns-sd._udp.local", 12)):
            services |= {v.removesuffix(".local") for n, t, v in dns_records(msg) if t == 12 and v}
        if services:
            out["mdns_services"] = sorted(services)
    return out


# -- NetBIOS node status ---------------------------------------------------------------------

NBSTAT = b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00\x00\x21\x00\x01"


async def netbios(ip: str) -> dict[str, Any]:
    for msg in await udp_ask(ip, 137, NBSTAT):
        if len(msg) < 57:
            continue
        count, names = msg[56], []
        for i in range(count):
            raw = msg[57 + i * 18 : 57 + i * 18 + 18]
            if len(raw) == 18 and raw[15] in (0x00, 0x20) and not raw[16] & 0x80:  # unique workstation/server
                names.append(raw[:15].decode(errors="replace").strip())
        if names:
            return {"netbios_name": names[0]}
    return {}


# -- SNMP v1 'public' --------------------------------------------------------------------------

def _snmp_get(oids: list[bytes]) -> bytes:
    def tlv(tag: int, body: bytes) -> bytes:
        return bytes([tag, len(body)]) + body
    varbinds = b"".join(tlv(0x30, tlv(0x06, o) + b"\x05\x00") for o in oids)
    pdu = tlv(0xA0, tlv(0x02, b"\x01") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, varbinds))
    return tlv(0x30, tlv(0x02, b"\x00") + tlv(0x04, b"public") + pdu)


SYS_DESCR = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])
SYS_NAME = bytes([0x2B, 6, 1, 2, 1, 1, 5, 0])


def snmp_strings(msg: bytes) -> dict[bytes, str]:
    """OID -> OCTET STRING value from a GetResponse. Lengths up to 2 bytes."""
    out, i = {}, 0
    while (i := msg.find(b"\x06\x08\x2b\x06\x01\x02\x01\x01", i)) >= 0:
        oid = msg[i + 2 : i + 10]
        j = i + 10
        if j < len(msg) and msg[j] == 0x04:
            n, j = msg[j + 1], j + 2
            if n & 0x80:
                k = n & 0x7F
                n, j = int.from_bytes(msg[j : j + k], "big"), j + k
            out[oid] = msg[j : j + n].decode(errors="replace").strip()
        i += 1
    return out


async def snmp(ip: str) -> dict[str, Any]:
    for msg in await udp_ask(ip, 161, _snmp_get([SYS_DESCR, SYS_NAME])):
        vals = snmp_strings(msg)
        out = {k: v for k, v in (("snmp_descr", vals.get(SYS_DESCR)), ("snmp_name", vals.get(SYS_NAME))) if v}
        if out:
            return out
    return {}


# -- HTTP ----------------------------------------------------------------------------------

async def http_get(ip: str, port: int, path: str, tls: bool = False, limit: int = 65536) -> tuple[int, dict, bytes]:
    reader, writer = await _open(ip, port, tls)
    try:
        writer.write(f"GET {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nUser-Agent: vm-homenet-guard\r\n\r\n".encode())
        await writer.drain()
        data = b""
        while len(data) < limit:
            chunk = await asyncio.wait_for(reader.read(8192), 4)
            if not chunk:
                break
            data += chunk
    finally:
        await _close(writer)
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    status = int(lines[0].split(" ")[1]) if lines and lines[0].startswith("HTTP/") and " " in lines[0] else 0
    headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:]) if v}
    return status, headers, body


async def _json(ip: str, port: int, path: str) -> dict | None:
    status, _, body = await http_get(ip, port, path)
    if status == 200 and body.lstrip()[:1] in (b"{", b"["):
        data = json.loads(body)
        return data if isinstance(data, dict) else None
    return None


def _xml_fields(body: bytes, fields: dict[str, str]) -> dict[str, str]:
    """Pick tags (namespace-agnostic) out of an XML document."""
    out: dict[str, str] = {}
    with contextlib.suppress(ET.ParseError):
        for el in ET.fromstring(body).iter():
            tag = el.tag.rsplit("}", 1)[-1]
            if tag in fields and el.text and fields[tag] not in out:
                out[fields[tag]] = el.text.strip()[:80]
    return out


UPNP_FIELDS = {
    "friendlyName": "name", "manufacturer": "manufacturer", "modelName": "model",
    "modelNumber": "model_number", "softwareVersion": "firmware", "firmwareVersion": "firmware",
    "displayVersion": "firmware", "serialNum": "serial",
}


async def ssdp(ip: str) -> dict[str, Any]:
    msearch = (
        b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
        b"MX: 1\r\nST: ssdp:all\r\n\r\n"
    )
    out: dict[str, Any] = {}
    for msg in await udp_ask(ip, 1900, msearch):
        headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in msg.decode(errors="replace").split("\r\n")) if v}
        if headers.get("server"):
            out.setdefault("ssdp_server", headers["server"][:100])
        if (loc := headers.get("location")) and "upnp" not in out:
            u = urlparse(loc)
            if u.hostname == ip and u.port:
                with contextlib.suppress(OSError, TimeoutError, ValueError):
                    status, _, body = await http_get(ip, u.port, u.path or "/", u.scheme == "https")
                    if status == 200:
                        out["upnp"] = _xml_fields(body, UPNP_FIELDS)
    return out


async def device_apis(ip: str, ports: set[int]) -> dict[str, Any]:
    """Well-known info endpoints, only on ports that are open."""
    found: dict[str, Any] = {}

    async def try_(key: str, coro) -> None:
        with contextlib.suppress(OSError, TimeoutError, ValueError, asyncio.IncompleteReadError):
            if res := await coro:
                found[key] = res

    jobs = []
    if 80 in ports:
        jobs += [
            try_("wled", _json(ip, 80, "/json/info")),
            try_("shelly", _json(ip, 80, "/shelly")),
            try_("tasmota", _json(ip, 80, "/cm?cmnd=Status%202")),
            try_("hue", _json(ip, 80, "/api/config")),
        ]
    if 8008 in ports:
        jobs.append(try_("cast", _json(ip, 8008, "/setup/eureka_info?params=name,build_info,device_info")))
    if 1400 in ports:
        jobs.append(try_("sonos", _xml_api(ip, 1400, "/xml/device_description.xml", UPNP_FIELDS)))
    if 8060 in ports:
        jobs.append(try_("roku", _xml_api(ip, 8060, "/query/device-info", {
            "friendly-device-name": "name", "model-name": "model", "software-version": "firmware",
            "vendor-name": "manufacturer"})))
    await asyncio.gather(*jobs)
    return found


async def _xml_api(ip: str, port: int, path: str, fields: dict[str, str]) -> dict[str, str] | None:
    status, _, body = await http_get(ip, port, path)
    return _xml_fields(body, fields) if status == 200 else None


# -- nmap ------------------------------------------------------------------------------------

def parse_os(data: bytes) -> str | None:
    with contextlib.suppress(ET.ParseError):
        best = ET.fromstring(data).find("host/os/osmatch")
        if best is not None:
            return f"{best.get('name')} ({best.get('accuracy')}%)"
    return None


async def full_scan(ip: str, opts: dict[str, bool] | None) -> tuple[dict[str, Any], str | None]:
    """All TCP ports on one host, with OS detection when this nmap supports it."""
    binary = nmap_path()
    if not binary:
        return {}, None
    privileged = (opts or {}).get("privileged", True)
    base = ["-sS" if privileged else "-sT", "-T4", "-p-", "--max-retries", "1", "--host-timeout", f"{NMAP_TIMEOUT - 30}s"]
    for extra in ((["-O", "--osscan-guess"] if privileged else []), []):
        proc = await asyncio.create_subprocess_exec(
            binary, *base, *extra, "-oX", "-", ip, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), NMAP_TIMEOUT)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return {}, None
        if proc.returncode == 0 and out:
            hosts = parse_xml(out)
            return (next(iter(hosts.values())) if hosts else {}), parse_os(out)
    return {}, None


# -- conclusion ---------------------------------------------------------------------------

def conclude(r: dict[str, Any]) -> dict[str, Any]:
    """Turn raw answers into name/manufacturer/model/firmware/os/type_hint plus readable evidence."""
    out: dict[str, Any] = {}
    ev: list[str] = []

    def put(key: str, value: Any) -> None:
        if value and key not in out:
            out[key] = str(value)[:80]

    api = r.get("apis", {})
    if w := api.get("wled"):
        put("name", w.get("name"))
        put("manufacturer", "WLED")
        put("model", w.get("arch"))
        put("firmware", w.get("ver"))
        out.setdefault("type_hint", "light")
        ev.append(f"WLED {w.get('ver')} on {w.get('arch')}")
    if s := api.get("shelly"):
        put("manufacturer", "Shelly")
        put("model", s.get("model") or s.get("type"))
        put("name", s.get("name"))
        put("firmware", s.get("ver") or s.get("fw"))
        out.setdefault("type_hint", "plug")
        ev.append(f"Shelly {s.get('model') or s.get('type')}")
    if t := api.get("tasmota"):
        fw = (t.get("StatusFWR") or {}).get("Version")
        put("manufacturer", "Tasmota")
        put("firmware", fw)
        out.setdefault("type_hint", "plug")
        ev.append(f"Tasmota {fw}")
    if h := api.get("hue"):
        put("name", h.get("name"))
        put("manufacturer", "Philips Hue")
        put("model", h.get("modelid"))
        put("firmware", h.get("swversion"))
        out.setdefault("type_hint", "hub")
        ev.append(f"Hue bridge {h.get('modelid')}")
    if c := api.get("cast"):
        di = c.get("device_info") or {}
        put("name", c.get("name"))
        put("manufacturer", di.get("manufacturer"))
        put("model", di.get("model_name"))
        put("firmware", (c.get("build_info") or {}).get("cast_build_revision"))
        out.setdefault("type_hint", "tv" if re.search(r"tv|chromecast", str(di.get("model_name")), re.IGNORECASE) else "speaker")
        ev.append(f"Google Cast: {c.get('name')} ({di.get('model_name')})")
    for key, kind in (("sonos", "speaker"), ("roku", "tv")):
        if x := api.get(key):
            for f in ("name", "manufacturer", "model", "firmware"):
                put(f, x.get(f))
            out.setdefault("type_hint", kind)
            ev.append(f"{key.title()}: {x.get('model')} {x.get('firmware') or ''}".strip())
    if u := (r.get("ssdp") or {}).get("upnp"):
        for f in ("name", "manufacturer", "model", "firmware"):
            put(f, u.get(f))
        ev.append("UPnP: " + ", ".join(f"{k} {v}" for k, v in u.items()))
    if srv := (r.get("ssdp") or {}).get("ssdp_server"):
        ev.append(f"SSDP server: {srv}")
    sn = r.get("snmp", {})
    if sn.get("snmp_descr"):
        put("firmware", sn["snmp_descr"])
        ev.append(f"SNMP: {sn['snmp_descr']}")
        if re.search(r"printer|laserjet|officejet|brother|epson|canon", sn["snmp_descr"], re.IGNORECASE):
            out.setdefault("type_hint", "printer")
    put("name", sn.get("snmp_name"))
    m = r.get("mdns", {})
    if m.get("mdns_host"):
        put("name", m["mdns_host"])
        ev.append(f"mDNS name: {m['mdns_host']}.local")
    if m.get("mdns_services"):
        ev.append("mDNS services: " + ", ".join(m["mdns_services"]))
    if nb := r.get("netbios", {}).get("netbios_name"):
        put("name", nb)
        out.setdefault("type_hint", "computer")
        ev.append(f"NetBIOS name: {nb}")
    if os_ := r.get("os"):
        out["os"] = os_
        ev.append(f"OS fingerprint: {os_}")
        if re.search(r"\bios\b|iphone", os_, re.IGNORECASE):
            out.setdefault("type_hint", "phone")
        elif "windows" in os_.lower():
            out.setdefault("type_hint", "computer")
    for p in r.get("ports", []):
        pr = p.get("probe") or {}
        if t := (pr.get("http") or {}).get("title"):
            ev.append(f"Web page on {p['port']}: {t}")
        if srv := (pr.get("http") or {}).get("server"):
            ev.append(f"Web server on {p['port']}: {srv}")
        if b := pr.get("banner"):
            ev.append(f"Banner on {p['port']}: {b}")
        if c := pr.get("cert"):
            ev.append(f"TLS certificate on {p['port']}: {c.get('subject')} (issuer {c.get('issuer')})")
    if str(out.get("name", "")).lower() in GENERIC_NAMES:
        out.pop("name")
    out["evidence"] = list(dict.fromkeys(ev))
    out["ports"] = [f"{p['port']}/{p.get('service') or '?'}" for p in r.get("ports", [])]
    return out


async def identify(ip: str, opts: dict[str, bool] | None = None) -> dict[str, Any]:
    """Everything we can learn about one host. Takes up to ~5 minutes (the full port scan)."""
    async def safe(coro, default):
        try:
            return await coro
        except Exception:  # noqa: BLE001 - every source is optional
            return default

    (host, os_), md, nb, sn, ss = await asyncio.gather(
        safe(full_scan(ip, opts), ({}, None)), safe(mdns(ip), {}), safe(netbios(ip), {}),
        safe(snmp(ip), {}), safe(ssdp(ip), {}),
    )
    ports = host.get("ports", [])
    if ports:
        await safe(asyncio.wait_for(probe_hosts({"h": {"ip": ip, "ports": ports}}), 60), None)
    apis = await safe(device_apis(ip, {p["port"] for p in ports}), {})
    return conclude({"ports": ports, "os": os_, "mdns": md, "netbios": nb, "snmp": sn, "ssdp": ss, "apis": apis})
