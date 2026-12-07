"""VM HomeNet Guard: Virgin Media Hub host table + nmap, merged per MAC."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.components.frontend import add_extra_js_url
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
    callback,
)
from homeassistant.exceptions import ServiceValidationError
from homeassistant.helpers import (
    config_validation as cv,
)
from homeassistant.helpers import (
    device_registry as dr,
)
from homeassistant.helpers import (
    entity_registry as er,
)
from homeassistant.helpers.event import async_track_time_change
from homeassistant.helpers.typing import ConfigType
from homeassistant.util import dt as dt_util

from .const import (
    CARD_URL,
    CONF_DIGEST,
    CONF_DIGEST_TIME,
    DEFAULT_DIGEST,
    DEFAULT_DIGEST_TIME,
    DOMAIN,
    VERSION,
)
from .coordinator import HubCoordinator, InventoryCoordinator
from .devicetype import TYPES

PLATFORMS = [Platform.BINARY_SENSOR, Platform.BUTTON, Platform.DEVICE_TRACKER, Platform.SENSOR, Platform.SWITCH]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

type NetworkInventoryConfigEntry = ConfigEntry[InventoryCoordinator]

ACK_SCHEMA = vol.Schema({vol.Required("mac"): cv.string, vol.Optional("finding"): cv.string})
SET_DEVICE_SCHEMA = vol.Schema(
    {
        vol.Required("mac"): cv.string,
        vol.Optional("name"): vol.Any(None, cv.string),
        vol.Optional("type"): vol.Any(None, "", vol.In(list(TYPES))),
        vol.Optional("trusted"): cv.boolean,
        vol.Optional("watch"): cv.boolean,
        vol.Optional("watch_minutes"): vol.All(vol.Coerce(int), vol.Range(min=5, max=1440)),
    }
)


def _norm(mac: str) -> str:
    return mac.lower().replace("-", ":")


def _find(hass: HomeAssistant, mac: str) -> InventoryCoordinator:
    for entry in hass.config_entries.async_loaded_entries(DOMAIN):
        if mac in (entry.runtime_data.data or {}).get("devices", {}):
            return entry.runtime_data
    raise ServiceValidationError(f"Unknown MAC {mac}")


def _entries(hass: HomeAssistant) -> list[InventoryCoordinator]:
    return [e.runtime_data for e in hass.config_entries.async_loaded_entries(DOMAIN)]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    await hass.http.async_register_static_paths(
        [StaticPathConfig(CARD_URL, str(Path(__file__).parent / "www" / "homenet-guard-card.js"), True)]
    )
    if "frontend" in hass.config.components:
        add_extra_js_url(hass, f"{CARD_URL}?v={VERSION}")
    websocket_api.async_register_command(hass, ws_devices)

    def _ack(add: bool):
        async def handler(call: ServiceCall) -> None:
            mac = _norm(call.data["mac"])
            inv = _find(hass, mac)
            dev = inv.data["devices"][mac]
            keys = {call.data["finding"]} if "finding" in call.data else {f["key"] for f in dev["findings"]}
            inv.set_ack({f"{mac}:{k}" for k in keys}, add)
        return handler

    async def set_device(call: ServiceCall) -> None:
        mac = _norm(call.data["mac"])
        _find(hass, mac).set_meta(mac, **{k: v for k, v in call.data.items() if k != "mac"})

    async def trust_all(call: ServiceCall) -> ServiceResponse:
        return {"trusted": sum(inv.trust_all() for inv in _entries(hass))}

    async def identify(call: ServiceCall) -> None:
        mac = _norm(call.data["mac"])
        _find(hass, mac).start_identify(mac)

    async def egress(call: ServiceCall) -> None:
        mac = _norm(call.data["mac"])
        _find(hass, mac).start_egress(mac)

    async def scan(call: ServiceCall) -> None:
        for inv in _entries(hass):
            inv.start_scan()

    async def send_digest(call: ServiceCall) -> None:
        for inv in _entries(hass):
            await inv.async_send_digest(call.data.get("period", "day"))

    async def set_upnp(call: ServiceCall) -> None:
        for inv in _entries(hass):
            await inv.hub.async_set_upnp(call.data["enable"])

    hass.services.async_register(DOMAIN, "acknowledge", _ack(True), ACK_SCHEMA)
    hass.services.async_register(DOMAIN, "unacknowledge", _ack(False), ACK_SCHEMA)
    hass.services.async_register(DOMAIN, "set_device", set_device, SET_DEVICE_SCHEMA)
    hass.services.async_register(DOMAIN, "trust_all", trust_all, supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "scan", scan)
    hass.services.async_register(DOMAIN, "identify", identify, vol.Schema({vol.Required("mac"): cv.string}))
    hass.services.async_register(DOMAIN, "egress", egress, vol.Schema({vol.Required("mac"): cv.string}))
    hass.services.async_register(
        DOMAIN, "send_digest", send_digest, vol.Schema({vol.Optional("period", default="day"): vol.In(["day", "week"])})
    )
    hass.services.async_register(DOMAIN, "set_upnp", set_upnp, vol.Schema({vol.Required("enable"): cv.boolean}))
    return True


async def async_setup_entry(hass: HomeAssistant, entry: NetworkInventoryConfigEntry) -> bool:
    # Nothing here waits on the Hub (its host table can take a minute): entities come up from
    # the last saved snapshot and the first poll runs in the background.
    hub = HubCoordinator(hass, entry)
    inv = InventoryCoordinator(hass, entry, hub)
    entry.runtime_data = inv
    await inv.async_load()
    info = (inv.state.get("hub") or {}).get("hub") or {}
    inv.hub_device_id = dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.entry_id)},
        name=f"Virgin Media Hub ({info.get('model') or 'gateway'})",
        manufacturer="Sagemcom",
        model=info.get("model"),
        sw_version=info.get("firmware"),
        hw_version=info.get("hardware"),
        configuration_url=f"https://{entry.data['host']}",
    ).id
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_create_background_task(hass, hub.async_refresh(), f"{DOMAIN} first hub poll")
    if inv.scan_due() and inv.subnet():
        inv._scan_kicked = True
        inv.start_scan()
    _schedule_digest(hass, entry, inv)
    inv.start_enrichment()
    entry.async_on_unload(entry.add_update_listener(_reload))
    return True


def _schedule_digest(hass: HomeAssistant, entry: ConfigEntry, inv: InventoryCoordinator) -> None:
    mode = entry.options.get(CONF_DIGEST, DEFAULT_DIGEST)
    if mode == "off":
        return
    try:
        hour, minute = (int(x) for x in str(entry.options.get(CONF_DIGEST_TIME, DEFAULT_DIGEST_TIME)).split(":")[:2])
    except ValueError:
        hour, minute = 8, 0

    async def fire(now) -> None:
        if mode == "weekly" and dt_util.as_local(now).weekday() != 0:
            return
        await inv.async_send_digest("week" if mode == "weekly" else "day")

    entry.async_on_unload(async_track_time_change(hass, fire, hour=hour, minute=minute, second=0))


async def _reload(hass: HomeAssistant, entry: ConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: NetworkInventoryConfigEntry) -> bool:
    ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if ok:
        await entry.runtime_data.store.async_save(entry.runtime_data.state)
    return ok


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: NetworkInventoryConfigEntry, device: dr.DeviceEntry
) -> bool:
    """Allow deleting departed devices; they come back if seen again."""
    if (DOMAIN, entry.entry_id) in device.identifiers:
        return False
    state = entry.runtime_data.state
    for mac in (c[1] for c in device.connections if c[0] == dr.CONNECTION_NETWORK_MAC):
        state.get("known", {}).pop(mac, None)
        state.get("meta", {}).pop(mac, None)
    return True


@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/devices", vol.Optional("entry_id"): str})
@callback
def ws_devices(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    entries = [
        e for e in hass.config_entries.async_loaded_entries(DOMAIN)
        if "entry_id" not in msg or e.entry_id == msg["entry_id"]
    ]
    if not entries:
        connection.send_error(msg["id"], "not_found", "No VM HomeNet Guard entry loaded")
        return
    entry = entries[0]
    data = entry.runtime_data.data or {}
    ent_reg = er.async_get(hass)
    hub_entities = {
        e.unique_id.removeprefix(f"{entry.entry_id}_"): e.entity_id
        for e in er.async_entries_for_config_entry(ent_reg, entry.entry_id)
        if e.unique_id.startswith(f"{entry.entry_id}_")
    }
    devices = [
        {
            **d,
            "tracker_entity": ent_reg.async_get_entity_id("device_tracker", DOMAIN, f"{d['mac']}_tracker"),
            "risk_entity": ent_reg.async_get_entity_id("sensor", DOMAIN, f"{d['mac']}_risk"),
        }
        for d in data.get("devices", {}).values()
    ]
    connection.send_result(
        msg["id"],
        {
            "entry_id": entries[0].entry_id,
            "hub": data.get("hub", {}),
            "hub_available": data.get("hub_available"),
            "scan_time": data.get("scan_time"),
            "scan_running": data.get("scan_running"),
            "scan_error": data.get("scan_error"),
            "scan_opts": data.get("scan_opts"),
            "types": TYPES,
            "score": data.get("score"),
            "grade": data.get("grade"),
            "issues": data.get("issues", []),
            "log": data.get("log", []),
            "events": data.get("events", []),
            "hub_entities": hub_entities,
            "exposure": data.get("exposure"),
            "devices": devices,
        },
    )
