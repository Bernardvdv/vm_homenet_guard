import json
import struct
from types import SimpleNamespace
from zlib import crc32

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from homeassistant.helpers import device_registry as dr

from custom_components.vm_homenet_guard.devicetype import guess_type
from custom_components.vm_homenet_guard.discovery import TUYA_UDP_KEY, tuya_decode
from custom_components.vm_homenet_guard.identify import RegistryIndex

OWN = "own"


def dev(name, entry="e1", connections=(), identifiers=(), name_by_user=None):
    return SimpleNamespace(
        id=f"id-{name}", name=name, name_by_user=name_by_user, disabled_by=None,
        config_entries={entry}, connections=set(connections), identifiers=set(identifiers),
    )


def entry(eid, data=None, title="T", source="user"):
    return SimpleNamespace(entry_id=eid, data=data or {}, options={}, title=title, source=source, disabled_by=None)


def test_match_order_and_sources():
    devices = [
        dev("Lamp", connections={(dr.CONNECTION_NETWORK_MAC, "aa:bb:cc:00:00:01")}),
        dev("eMotion Pro (e04b41012219)", "mqtt", identifiers={("mqtt", "lnlinkha_e04b41012219")}, name_by_user="eMotion Music Room"),
        dev("Hub Mini", "sb", connections={(dr.CONNECTION_BLUETOOTH, "c1:9e:58:b0:64:41")}),
        dev("Study Heater", "tuya", identifiers={("tuya", "bf1234567890abcdef")}),
        dev("Legacy", "old", identifiers={("hue", "bridge", "00178812abcd")}),
        dev("Mine", OWN, connections={(dr.CONNECTION_NETWORK_MAC, "aa:bb:cc:00:00:02")}),
    ]
    entries = [
        entry("wled", {"host": "192.168.0.50"}, "WLED Matrix"),
        entry("a", {"host": "192.168.0.2"}), entry("b", {"ip_address": "192.168.0.2"}),
        entry(OWN, {"host": "192.168.0.1"}),
    ]
    idx = RegistryIndex(devices, entries, OWN)
    assert idx.match("AA:BB:CC:00:00:01").source == "mac"
    m = idx.match("e0:4b:41:01:22:19")
    assert (m.source, m.name) == ("identifier", "eMotion Music Room")
    assert idx.match("c1:9e:58:b0:64:3f").source == "bluetooth"
    assert idx.match("10:d5:61:32:8a:c9", local_ids=["BF1234567890ABCDEF"]).name == "Study Heater"
    m = idx.match("11:22:33:44:55:66", "192.168.0.50")
    assert (m.source, m.name, m.device) == ("ip", "WLED Matrix", None)
    assert idx.match("11:22:33:44:55:66", "192.168.0.2") is None  # claimed twice
    assert idx.match("00:17:88:12:ab:cd").name == "Legacy"  # 3-part identifier
    assert idx.match("aa:bb:cc:00:00:02") is None  # our own device
    assert idx.match("11:22:33:44:55:66", "192.168.0.1") is None  # our own entry


def test_identifier_needs_boundary_and_letters():
    devices = [
        dev("X", identifiers={("switchbot_cloud", "02-202611101238-42150082")}),
        dev("Y", identifiers={("x", "abe04b41012219")}),
    ]
    idx = RegistryIndex(devices, [], OWN)
    assert idx.match("20:26:11:10:12:38") is None
    assert idx.match("e0:4b:41:01:22:19") is None


def _tuya_frame(payload: dict, encrypt: bool) -> bytes:
    body = json.dumps(payload).encode()
    if encrypt:
        padder = padding.PKCS7(128).padder()
        enc = Cipher(algorithms.AES(TUYA_UDP_KEY), modes.ECB()).encryptor()
        body = enc.update(padder.update(body) + padder.finalize()) + enc.finalize()
    body = b"\x00\x00\x00\x00" + body
    head = b"\x00\x00\x55\xaa" + struct.pack(">III", 0, 0x13, len(body) + 8)
    return head + body + struct.pack(">I", crc32(head + body)) + b"\x00\x00\xaa\x55"


def test_tuya_decode():
    msg = {"ip": "192.168.0.44", "gwId": "bf1234567890abcdef", "productKey": "key", "version": "3.3"}
    assert tuya_decode(_tuya_frame(msg, True)) == msg
    assert tuya_decode(_tuya_frame(msg, False)) == msg
    assert tuya_decode(b"garbage" * 5) is None


def test_port_fingerprints():
    p = lambda *ports: [{"port": x} for x in ports]
    assert guess_type("Hui Zhou Gaoshengda Technology", None, None, p(5555, 8009)) == "tv"
    assert guess_type(None, None, None, p(8009)) == "speaker"
    assert guess_type(None, None, None, p(3128)) == "server"
    assert guess_type("Amazon Technologies", "37350A55", None, []) == "speaker"
    assert guess_type("Amazon Technologies", "Fire TV 192.168.0.60", None, []) == "tv"
