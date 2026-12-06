"""One router-sourced tracker per MAC."""

from __future__ import annotations

from typing import Any

from homeassistant.components.device_tracker import ScannerEntity, SourceType
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import CONNECTION_NETWORK_MAC, DeviceInfo
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import NetworkInventoryConfigEntry
from .const import DOMAIN
from .entity import HostEntity, setup_host_entities


async def async_setup_entry(
    hass: HomeAssistant, entry: NetworkInventoryConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    setup_host_entities(hass, entry.runtime_data, async_add_entities, lambda c, m: [NetTracker(c, m)])


class NetTracker(HostEntity, ScannerEntity):
    _attr_name = None  # use the device name
    _attr_source_type = SourceType.ROUTER

    def __init__(self, coordinator, mac: str) -> None:
        super().__init__(coordinator, mac, "tracker")

    @property
    def unique_id(self) -> str:
        return f"{self.mac}_tracker"  # ScannerEntity would default to the bare MAC

    @property
    def device_info(self) -> DeviceInfo:
        return DeviceInfo(connections={(CONNECTION_NETWORK_MAC, self.mac)}, identifiers={(DOMAIN, self.mac)})

    @property
    def entity_registry_enabled_default(self) -> bool:
        return True

    @property
    def available(self) -> bool:
        # Presence comes from the Hub; don't report stale home/away while it's unreachable.
        return super().available and bool(self.data.get("hub_available"))

    @property
    def is_connected(self) -> bool:
        return bool((self.device or {}).get("connected"))

    @property
    def ip_address(self) -> str | None:
        return (self.device or {}).get("ip")

    @property
    def mac_address(self) -> str:
        return self.mac

    @property
    def hostname(self) -> str | None:
        return (self.device or {}).get("hostname")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        d = self.device or {}
        keys = ("vendor", "type", "trusted", "interface", "band", "ssid", "rssi", "risk", "first_seen", "last_seen", "identified_by")
        return {k: d.get(k) for k in keys}
