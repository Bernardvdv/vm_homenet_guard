"""Hub-level binary sensors."""

from __future__ import annotations

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import NetworkInventoryConfigEntry
from .entity import HubEntity


async def async_setup_entry(
    hass: HomeAssistant, entry: NetworkInventoryConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    c = entry.runtime_data
    async_add_entities([HubOnline(c), Upnp(c), Dmz(c), ScanRunning(c), UntrustedOnline(c)])


class HubOnline(HubEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, c) -> None:
        super().__init__(c, "hub_reachable")

    @property
    def available(self) -> bool:
        return True

    @property
    def is_on(self) -> bool:
        return bool(self.data.get("hub_available"))


class Upnp(HubEntity, BinarySensorEntity):
    """On = UPnP enabled: any LAN device can open inbound ports on the Hub."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, c) -> None:
        super().__init__(c, "upnp")

    @property
    def is_on(self) -> bool | None:
        return self.hub.get("upnp")


class Dmz(HubEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, c) -> None:
        super().__init__(c, "dmz")

    @property
    def is_on(self) -> bool | None:
        return self.hub.get("dmz_enabled")

    @property
    def extra_state_attributes(self) -> dict:
        return {"host": self.hub.get("dmz_ip")}


class ScanRunning(HubEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.RUNNING
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, c) -> None:
        super().__init__(c, "scan_running")

    @property
    def available(self) -> bool:
        return True

    @property
    def is_on(self) -> bool:
        return bool(self.data.get("scan_running"))


class UntrustedOnline(HubEntity, BinarySensorEntity):
    """On while any device you haven't marked as trusted is connected."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, c) -> None:
        super().__init__(c, "untrusted_online")

    @property
    def is_on(self) -> bool:
        return any(d["connected"] and not d["trusted"] for d in self.data.get("devices", {}).values())
