"""UPnP switch on the Hub."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import NetworkInventoryConfigEntry
from .entity import HubEntity


async def async_setup_entry(
    hass: HomeAssistant, entry: NetworkInventoryConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    async_add_entities([UpnpSwitch(entry.runtime_data)])


class UpnpSwitch(HubEntity, SwitchEntity):
    """UPnP lets any LAN device open inbound ports; off is the safer default."""

    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, c) -> None:
        super().__init__(c, "upnp_switch")

    @property
    def available(self) -> bool:
        return bool(self.data.get("hub_available")) and self.hub.get("upnp") is not None

    @property
    def is_on(self) -> bool | None:
        return self.hub.get("upnp")

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.coordinator.hub.async_set_upnp(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.coordinator.hub.async_set_upnp(False)
