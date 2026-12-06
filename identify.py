"""Match network hosts to devices other Home Assistant integrations already know.

Built once per rebuild from the device and config entry registries. Matching, strongest first:
  mac        another integration registered this MAC as a connection
  identifier the MAC (separators removed) appears in a device's identifiers or name,
             e.g. MQTT devices such as "eMotion Pro (e04b41012219)"
  bluetooth  an ESP chip's Bluetooth MAC is its Wi-Fi MAC + 1 or + 2 (BLE integrations register that)
  local_id   a local device id announced on the LAN (Tuya gwId) is a device identifier
  ip         exactly one config entry is set up against this IP (host / ip_address in its settings)
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.helpers import device_registry as dr

MAC = dr.CONNECTION_NETWORK_MAC
BLUETOOTH = dr.CONNECTION_BLUETOOTH
IP_KEYS = ("host", "ip", "ip_address", "address", "device_ip", "local_ip", "hostname")


@dataclass(frozen=True)
class Match:
    device: dr.DeviceEntry | None
    name: str
    source: str


def _ipv4(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError:
        return None


def _name(dev: dr.DeviceEntry) -> str:
    return dev.name_by_user or dev.name or ""


class RegistryIndex:
    """Lookups over every device and config entry that isn't ours."""

    def __init__(self, devices: list[dr.DeviceEntry], entries: list[ConfigEntry], own_entry_id: str) -> None:
        self._conn: dict[tuple[str, str], dr.DeviceEntry] = {}
        self._ident: dict[str, dr.DeviceEntry] = {}
        self._hay: list[tuple[str, dr.DeviceEntry]] = []
        by_entry: dict[str, list[dr.DeviceEntry]] = {}
        for dev in devices:
            # A device another integration also owns is shared with ours via its MAC: keep it.
            if dev.config_entries <= {own_entry_id} or dev.disabled_by:
                continue
            # Some integrations register odd shapes (3-part identifiers, non-string values).
            for conn in dev.connections:
                if len(conn) >= 2 and isinstance(conn[1], str):
                    self._conn.setdefault((conn[0], conn[1].lower()), dev)
            idents = [str(part).lower() for ident in dev.identifiers for part in tuple(ident)[1:] if part]
            for t in idents:
                self._ident.setdefault(t, dev)
            self._hay.extend((t, dev) for t in (*idents, _name(dev).lower()) if t)
            for eid in dev.config_entries:
                by_entry.setdefault(eid, []).append(dev)

        claims: dict[str, set[str]] = {}
        titles: dict[str, Match] = {}
        for entry in entries:
            if entry.entry_id == own_entry_id or entry.disabled_by is not None or entry.source == "ignore":
                continue
            ips = {ip for src in (entry.data, entry.options) for k in IP_KEYS if (ip := _ipv4(src.get(k)))}
            devs = by_entry.get(entry.entry_id, [])
            for ip in ips:
                claims.setdefault(ip, set()).add(entry.entry_id)
                dev = devs[0] if len(devs) == 1 else None
                titles[ip] = Match(dev, _name(dev) if dev else entry.title, "ip")
        # An IP claimed by two integrations (often the HA host itself) says nothing about one device.
        self._ip = {ip: titles[ip] for ip, owners in claims.items() if len(owners) == 1}

    def match(self, mac: str, ip: str | None = None, local_ids: list[str] | None = None) -> Match | None:
        mac = mac.lower()
        if dev := self._conn.get((MAC, mac)):
            return Match(dev, _name(dev), "mac")
        octets = mac.split(":")
        # A run of digits inside an unrelated id could look like an all-digit MAC.
        if len(octets) == 6 and any(c.isalpha() for c in mac):
            pattern = re.compile(r"(?<![0-9a-f])" + r"[:\-]?".join(octets))
            for hay, dev in self._hay:
                if pattern.search(hay):
                    return Match(dev, _name(dev), "identifier")
        try:
            head, last = mac.rsplit(":", 1)
            base = int(last, 16)
        except ValueError:
            base = None
        if base is not None:
            for step in (1, 2):
                if base + step <= 0xFF and (dev := self._conn.get((BLUETOOTH, f"{head}:{base + step:02x}"))):
                    return Match(dev, _name(dev), "bluetooth")
        for lid in local_ids or []:
            if dev := self._ident.get(str(lid).lower()):
                return Match(dev, _name(dev), "local_id")
        if ip and (m := self._ip.get(ip)):
            return m
        return None


def build_index(hass, own_entry_id: str) -> RegistryIndex:
    return RegistryIndex(
        list(dr.async_get(hass).devices.values()),
        hass.config_entries.async_entries(),
        own_entry_id,
    )
