"""Diagnostics."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.const import CONF_PASSWORD
from homeassistant.core import HomeAssistant

from . import NetworkInventoryConfigEntry
from .const import CONF_ADGUARD_PASSWORD, CONF_ADGUARD_USERNAME

REDACT = {CONF_PASSWORD, CONF_ADGUARD_PASSWORD, CONF_ADGUARD_USERNAME}


async def async_get_config_entry_diagnostics(hass: HomeAssistant, entry: NetworkInventoryConfigEntry) -> dict[str, Any]:
    inv = entry.runtime_data
    return {
        "entry": async_redact_data(dict(entry.data), REDACT),
        "options": async_redact_data(dict(entry.options), REDACT),
        "subnet": inv.subnet(),
        "oui_entries": len(inv.oui),
        "hub": (inv.data or {}).get("hub"),
        "hub_host_fields": (inv.data or {}).get("host_fields"),
        "hub_events": (inv.hub.data or {}).get("events", [])[:15],
        "meta": inv.state.get("meta"),
        "discovery": inv.state.get("discovery"),
        "exposure": inv.state.get("exposure"),
        "scan": {k: v for k, v in (inv.data or {}).items() if k.startswith("scan")},
        "devices": (inv.data or {}).get("devices"),
        "acknowledged": sorted(inv.acknowledged),
    }
