"""Device type guessing from vendor, names and open ports. Pure functions."""

from __future__ import annotations

import re
from typing import Any

TYPES = {
    "camera": "mdi:cctv",
    "doorbell": "mdi:doorbell-video",
    "plug": "mdi:power-socket-uk",
    "light": "mdi:lightbulb",
    "speaker": "mdi:speaker",
    "tv": "mdi:television",
    "console": "mdi:controller",
    "computer": "mdi:laptop",
    "phone": "mdi:cellphone",
    "tablet": "mdi:tablet",
    "watch": "mdi:watch",
    "server": "mdi:server",
    "network": "mdi:router-wireless",
    "hub": "mdi:hub",
    "iot": "mdi:chip",
    "appliance": "mdi:washing-machine",
    "printer": "mdi:printer-3d",
    "vacuum": "mdi:robot-vacuum",
    "energy": "mdi:solar-power",
    "other": "mdi:help-network",
}

# (type, regex over "vendor | name | hostname"), first match wins.
_RULES: list[tuple[str, str]] = [
    ("doorbell", r"doorbell"),
    ("camera", r"reolink|hikvision|dahua|\bcam(era)?\b|backyard|garage cam|drive\b|phaten"),
    ("vacuum", r"roborock|roomba|vacuum"),
    ("printer", r"ender|bambu|prusa|printer|octo"),
    ("phone", r"iphone|android|galaxy|pixel"),
    ("tablet", r"ipad|tablet|kindle"),
    ("watch", r"watch"),
    ("console", r"xbox|playstation|ps5|nintendo"),
    ("tv", r"fire.?tv|tv\b|roku|chromecast|bravia|firetvstick|\btv "),
    ("speaker", r"sonos|nest.?mini|home.?mini|echo|homepod|voice|amazon|spotifyconnect"),
    ("plug", r"kp10\d|hs1\d\d|plug|socket|meross_smart_plug"),
    ("light", r"bulb|wled|light|lamp|govee|intellirocks|lifx|hue"),
    ("appliance", r"dryer|washer|dishwasher|fridge|oven|heater|diffuser|haier"),
    ("energy", r"beilian|givenergy|solar|inverter|myenergi|zappi"),
    ("hub", r"hive|switchbot.?hub|nspanel|ns panel|homeassistant|home assistant|zigbee|bridge"),
    ("network", r"sagemcom|f266|router|access point|mesh|tp-link deco"),
    ("server", r"proxmox|raspberry|jellyfin|docker|nas\b|openmediavault|synology|dell|pidocker"),
    ("computer", r"macbook|imac|laptop|desktop|-pc\b|mbp|thinkpad|winstars|liteon|apple"),
    ("iot", r"espressif|tuya|lumi|esp_|shelly|sonoff|wlan0"),
]


def guess_type(vendor: str | None, name: str | None, hostname: str | None, ports: list[dict[str, Any]]) -> str:
    hay = " | ".join(filter(None, (vendor, name, hostname))).lower()
    for kind, pattern in _RULES:
        if re.search(pattern, hay):
            return kind
    return guess_from_ports({p["port"] for p in ports})


# (type, ports that must all be open), first match wins.
_PORT_RULES: list[tuple[str, set[int]]] = [
    ("camera", {554}),            # RTSP
    ("tv", {5555, 8009}),         # ADB + Cast: Android/Google TV
    ("tv", {6466}),               # Android TV remote
    ("tv", {8001}),               # Samsung TV API
    ("speaker", {1400}),          # Sonos
    ("speaker", {8009}),          # Cast audio
    ("speaker", {8008}),
    ("printer", {9100}),
    ("printer", {631}),
    ("phone", {62078}),           # iOS lockdown
    ("iot", {6668}),              # Tuya local
    ("server", {3128}),           # HTTP proxy
    ("server", {22}),
]


def guess_from_ports(port_set: set[int]) -> str:
    for kind, needed in _PORT_RULES:
        if needed <= port_set:
            return kind
    return "other"
