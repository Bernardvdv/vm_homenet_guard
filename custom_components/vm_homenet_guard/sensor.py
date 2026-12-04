"""Per-host risk/signal sensors and Hub-level summary sensors."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import SIGNAL_STRENGTH_DECIBELS_MILLIWATT, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.util import dt as dt_util

from . import NetworkInventoryConfigEntry
from .const import RISK_LEVELS
from .entity import HostEntity, HubEntity, host_device_info, setup_host_entities


def _devices(data: dict) -> list[dict]:
    return list(data.get("devices", {}).values())


def _count(pred: Callable[[dict], bool]) -> Callable[[dict], int]:
    return lambda data: sum(1 for d in _devices(data) if pred(d))


def _names(pred: Callable[[dict], bool]) -> Callable[[dict], dict]:
    return lambda data: {"devices": sorted(f"{d['name']} ({d['ip']})" for d in _devices(data) if pred(d))}


@dataclass(frozen=True, kw_only=True)
class HubSensorDescription(SensorEntityDescription):
    value_fn: Callable[[dict[str, Any]], Any]
    attrs_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None


def _hub(key: str) -> Callable[[dict], Any]:
    return lambda data: (data.get("hub") or {}).get(key)


HUB_SENSORS: tuple[HubSensorDescription, ...] = (
    HubSensorDescription(
        key="security_score", native_unit_of_measurement="%", state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data.get("score"),
        attrs_fn=lambda data: {
            "grade": data.get("grade"),
            "top_issues": [i["title"] for i in data.get("issues", []) if i["level"] != "low"][:10],
        },
    ),
    HubSensorDescription(
        key="connected_devices", state_class=SensorStateClass.MEASUREMENT,
        value_fn=_count(lambda d: d["connected"]),
    ),
    HubSensorDescription(
        key="known_devices", state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: len(data.get("devices", {})),
    ),
    HubSensorDescription(
        key="unidentified_devices", state_class=SensorStateClass.MEASUREMENT,
        value_fn=_count(lambda d: d["connected"] and not d["ha_device_id"]),
        attrs_fn=_names(lambda d: d["connected"] and not d["ha_device_id"]),
    ),
    HubSensorDescription(
        key="untrusted_devices", state_class=SensorStateClass.MEASUREMENT,
        value_fn=_count(lambda d: d["connected"] and not d["trusted"]),
        attrs_fn=_names(lambda d: d["connected"] and not d["trusted"]),
    ),
    HubSensorDescription(
        key="watched_offline", state_class=SensorStateClass.MEASUREMENT,
        value_fn=_count(lambda d: d["watch"] and not d["connected"]),
        attrs_fn=_names(lambda d: d["watch"] and not d["connected"]),
    ),
    HubSensorDescription(
        key="weak_wifi_devices", state_class=SensorStateClass.MEASUREMENT,
        value_fn=_count(lambda d: d["weak_signal"]),
        attrs_fn=lambda data: {
            "devices": sorted(
                f"{d['name']} ({d['rssi']} dBm, {d['band']})" for d in _devices(data) if d["weak_signal"]
            )
        },
    ),
    HubSensorDescription(
        key="high_risk_devices", state_class=SensorStateClass.MEASUREMENT,
        value_fn=_count(lambda d: d["risk"] == "high"),
        attrs_fn=_names(lambda d: d["risk"] == "high"),
    ),
    HubSensorDescription(
        key="medium_risk_devices", state_class=SensorStateClass.MEASUREMENT,
        value_fn=_count(lambda d: d["risk"] == "medium"),
        attrs_fn=_names(lambda d: d["risk"] == "medium"),
    ),
    HubSensorDescription(
        key="last_scan", device_class=SensorDeviceClass.TIMESTAMP,
        value_fn=lambda data: dt_util.parse_datetime(data["scan_time"]) if data.get("scan_time") else None,
        attrs_fn=lambda data: {"duration_s": data.get("scan_duration"), "error": data.get("scan_error")},
    ),
    HubSensorDescription(
        key="port_forwards", entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda data: len(_hub("port_forwards")(data) or []),
        attrs_fn=lambda data: {"rules": _hub("port_forwards")(data) or []},
    ),
    HubSensorDescription(key="firmware", entity_category=EntityCategory.DIAGNOSTIC, value_fn=_hub("firmware")),
    HubSensorDescription(key="wan_ip", entity_category=EntityCategory.DIAGNOSTIC, value_fn=_hub("wan_ip")),
    HubSensorDescription(
        key="downstream_snr_min", native_unit_of_measurement="dB", state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC, value_fn=_hub("downstream_snr_min"),
    ),
    HubSensorDescription(
        key="downstream_power_min", native_unit_of_measurement="dBmV", state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC, value_fn=_hub("downstream_power_min"),
    ),
    HubSensorDescription(
        key="downstream_power_max", native_unit_of_measurement="dBmV", state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC, value_fn=_hub("downstream_power_max"),
    ),
    HubSensorDescription(
        key="uncorrected_errors", state_class=SensorStateClass.TOTAL_INCREASING,
        entity_category=EntityCategory.DIAGNOSTIC, value_fn=_hub("uncorrected_errors"),
    ),
    HubSensorDescription(
        key="t3_timeouts", state_class=SensorStateClass.TOTAL_INCREASING,
        entity_category=EntityCategory.DIAGNOSTIC, value_fn=_hub("t3_timeouts"),
    ),
)


async def async_setup_entry(
    hass: HomeAssistant, entry: NetworkInventoryConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    coordinator = entry.runtime_data
    async_add_entities(HubSensor(coordinator, d) for d in HUB_SENSORS)
    setup_host_entities(
        hass, coordinator, async_add_entities, lambda c, m: [RiskSensor(c, m), RssiSensor(c, m)]
    )


class HubSensor(HubEntity, SensorEntity):
    entity_description: HubSensorDescription

    def __init__(self, coordinator, description: HubSensorDescription) -> None:
        super().__init__(coordinator, description.key)
        self.entity_description = description

    @property
    def native_value(self) -> Any:
        return self.entity_description.value_fn(self.data)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        fn = self.entity_description.attrs_fn
        return fn(self.data) if fn else None


class RiskSensor(HostEntity, SensorEntity):
    _attr_translation_key = "risk"
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = RISK_LEVELS

    def __init__(self, coordinator, mac: str) -> None:
        super().__init__(coordinator, mac, "risk")
        self._attr_device_info = host_device_info(mac)

    @property
    def native_value(self) -> str | None:
        return (self.device or {}).get("risk")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        d = self.device or {}
        return {
            "findings": [
                f"{f['level']}: {f['label']}" + (" (acknowledged)" if f["acknowledged"] else "")
                for f in d.get("findings", [])
            ],
            "open_ports": [
                f"{p['port']}/{p['service'] or '?'}" + (f" {p['product']}" if p.get("product") else "")
                for p in d.get("ports", [])
            ],
            "scanned": d.get("scanned"),
            "type": d.get("type"),
            "trusted": d.get("trusted"),
            "ip": d.get("ip"),
            "vendor": d.get("vendor"),
            "mac": self.mac,
        }


class RssiSensor(HostEntity, SensorEntity):
    _attr_translation_key = "rssi"
    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH
    _attr_native_unit_of_measurement = SIGNAL_STRENGTH_DECIBELS_MILLIWATT
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator, mac: str) -> None:
        super().__init__(coordinator, mac, "rssi")
        self._attr_device_info = host_device_info(mac)

    @property
    def native_value(self) -> int | None:
        d = self.device or {}
        return d.get("rssi") if d.get("connected") else None
