import socket
import struct
from unittest.mock import AsyncMock, patch

from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.vm_homenet_guard import deep
from custom_components.vm_homenet_guard.const import DOMAIN


def _name(n: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


def test_dns_records_ptr_and_compression():
    q = _name("37.0.168.192.in-addr.arpa")
    msg = struct.pack(">HHHHHH", 0, 0x8400, 1, 1, 0, 0) + q + struct.pack(">HH", 12, 1)
    target = _name("study-plug.local")
    msg += b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 120, len(target)) + target
    assert deep.dns_records(msg) == [("37.0.168.192.in-addr.arpa", 12, "study-plug.local")]


def test_snmp_strings():
    descr = b"Linux nas 6.1.0-rpi7 armv7l"
    vb = b"\x30" + bytes([12 + len(descr)]) + b"\x06\x08" + deep.SYS_DESCR + b"\x04" + bytes([len(descr)]) + descr
    assert deep.snmp_strings(b"\x30\x40" + vb) == {deep.SYS_DESCR: descr.decode()}
    req = deep._snmp_get([deep.SYS_DESCR])
    assert req[:2] == b"\x30" + bytes([len(req) - 2]) and b"public" in req


def test_conclude_prefers_device_apis_and_drops_generic_names():
    r = deep.conclude({
        "ports": [{"port": 80, "service": "http", "probe": {"http": {"title": "Login", "server": "lwIP"}}}],
        "os": "Linux 4.15 - 5.19 (95%)",
        "mdns": {"mdns_host": "espressif", "mdns_services": ["_http._tcp"]},
        "netbios": {}, "snmp": {},
        "ssdp": {"upnp": {"name": "Living Room TV", "manufacturer": "Samsung", "model": "QE55", "firmware": "T-KTM2"}},
        "apis": {},
    })
    assert (r["name"], r["manufacturer"], r["model"], r["firmware"]) == ("Living Room TV", "Samsung", "QE55", "T-KTM2")
    assert r["os"] == "Linux 4.15 - 5.19 (95%)" and r["ports"] == ["80/http"]
    assert "Web page on 80: Login" in r["evidence"] and "mDNS name: espressif.local" in r["evidence"]
    r = deep.conclude({"ports": [], "mdns": {"mdns_host": "espressif"}, "apis": {"wled": {"name": "Matrix", "ver": "0.15.0", "arch": "esp32"}}})
    assert (r["name"], r["type_hint"], r["firmware"]) == ("Matrix", "light", "0.15.0")
    assert deep.conclude({"ports": [], "mdns": {"mdns_host": "espressif"}}).get("name") is None


async def test_udp_ask_roundtrip(socket_enabled):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.setblocking(False)
    import asyncio

    loop = asyncio.get_running_loop()

    async def echo():
        data, addr = await loop.sock_recvfrom(sock, 512)
        await loop.sock_sendto(sock, data[::-1], addr)

    task = asyncio.create_task(echo())
    assert await deep.udp_ask("127.0.0.1", sock.getsockname()[1], b"abc", wait=2) == [b"cba"]
    await task
    sock.close()


async def test_identify_service_stores_result(hass: HomeAssistant, client, scan) -> None:
    entry = MockConfigEntry(domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1")
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    result = {"name": "Kitchen Speaker", "manufacturer": "Google", "model": "Nest Mini", "type_hint": "speaker",
              "firmware": "1.56", "evidence": ["Google Cast: Kitchen Speaker (Nest Mini)"], "ports": ["8008/http"]}
    with patch("custom_components.vm_homenet_guard.deep.identify", AsyncMock(return_value=result)) as ident:
        await hass.services.async_call(DOMAIN, "identify", {"mac": "AA:BB:CC:00:00:01"}, blocking=True)
        await hass.async_block_till_done(wait_background_tasks=True)
    ident.assert_awaited_once()
    d = entry.runtime_data.data["devices"]["aa:bb:cc:00:00:01"]
    assert (d["model"], d["firmware"], d["identifying"]) == ("Nest Mini", "1.56", False)
    assert d["identify"]["evidence"] == result["evidence"]
    assert entry.runtime_data.state["log"][0]["kind"] == "identify"
