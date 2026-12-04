"""Base entities."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, SIGNAL_NEW_DEVICES
from .coordinator import InventoryCoordinator


class InventoryEntity(CoordinatorEntity[InventoryCoordinator]):
    _attr_has_entity_name = True

    @property
    def data(self) -> dict[str, Any]:
        return self.coordinator.data or {}


class HubEntity(InventoryEntity):
    def __init__(self, coordinator: InventoryCoordinator, key: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.entry_id}_{key}"
        self._attr_translation_key = key
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, coordinator.entry.entry_id)})

    @property
    def hub(self) -> dict[str, Any]:
        return self.data.get("hub") or {}


class HostEntity(InventoryEntity):
    def __init__(self, coordinator: InventoryCoordinator, mac: str, key: str) -> None:
        super().__init__(coordinator)
        self.mac = mac
        self._attr_unique_id = f"{mac}_{key}"

    @property
    def device(self) -> dict[str, Any] | None:
        return self.data.get("devices", {}).get(self.mac)

    @property
    def available(self) -> bool:
        return super().available and self.device is not None


def host_device_info(mac: str) -> DeviceInfo:
    return DeviceInfo(identifiers={(DOMAIN, mac)})


def setup_host_entities(
    hass: HomeAssistant,
    coordinator: InventoryCoordinator,
    async_add_entities: AddConfigEntryEntitiesCallback,
    factory: Callable[[InventoryCoordinator, str], list[Entity]],
) -> None:
    """Add entities for every known MAC now, and for new MACs as they appear."""
    added: set[str] = set()

    @callback
    def add_new() -> None:
        macs = set((coordinator.data or {}).get("devices", {})) - added
        if macs:
            added.update(macs)
            async_add_entities([e for mac in sorted(macs) for e in factory(coordinator, mac)])

    add_new()
    coordinator.entry.async_on_unload(
        async_dispatcher_connect(hass, SIGNAL_NEW_DEVICES.format(coordinator.entry.entry_id), add_new)
    )
