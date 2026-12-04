"""Scan-now button."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import NetworkInventoryConfigEntry
from .entity import HubEntity


async def async_setup_entry(
    hass: HomeAssistant, entry: NetworkInventoryConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    async_add_entities([ScanNow(entry.runtime_data), TrustAll(entry.runtime_data)])


class ScanNow(HubEntity, ButtonEntity):
    def __init__(self, c) -> None:
        super().__init__(c, "scan_now")

    @property
    def available(self) -> bool:
        return not self.data.get("scan_running")

    async def async_press(self) -> None:
        # Runs for several minutes; don't block the service call.
        self.coordinator.start_scan()


class TrustAll(HubEntity, ButtonEntity):
    """Baseline: mark every device online right now as trusted."""

    def __init__(self, c) -> None:
        super().__init__(c, "trust_all")

    async def async_press(self) -> None:
        self.coordinator.trust_all()
