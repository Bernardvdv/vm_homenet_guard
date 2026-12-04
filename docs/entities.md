# Entities

Entity IDs below use `<hub>` for the Hub device's slug (e.g. `virgin_media_hub_f3896lg`) and `<device>` for a network device's name slug. Your actual IDs depend on names and areas.

## Hub device

### Sensors

| Entity | State | Attributes |
|---|---|---|
| `sensor.<hub>_security_score` | 0–100 (%) | `grade`, `top_issues` |
| `sensor.<hub>_connected_devices` | devices online | |
| `sensor.<hub>_known_devices` | devices ever seen | |
| `sensor.<hub>_untrusted_devices_online` | online and not trusted | `devices` (names and IPs) |
| `sensor.<hub>_unidentified_devices` | online and not matched to any Home Assistant device | `devices` |
| `sensor.<hub>_watched_devices_offline` | watched devices currently offline | `devices` |
| `sensor.<hub>_weak_wi_fi_devices` | Wi-Fi devices below −75 dBm | `devices` (name, dBm, band) |
| `sensor.<hub>_high_risk_devices` | devices at high risk | `devices` |
| `sensor.<hub>_medium_risk_devices` | devices at medium risk | `devices` |
| `sensor.<hub>_last_port_scan` | timestamp | `duration_s`, `error` |
| `sensor.<hub>_port_forwarding_rules` | rule count (diagnostic) | `rules` |
| `sensor.<hub>_firmware` | Hub firmware (diagnostic) | |
| `sensor.<hub>_public_ip` | WAN IPv4 (diagnostic) | |
| `sensor.<hub>_downstream_snr_min` | dB (diagnostic) | |
| `sensor.<hub>_downstream_power_min` / `_max` | dBmV (diagnostic) | |
| `sensor.<hub>_uncorrected_errors` | total (diagnostic) | |
| `sensor.<hub>_t3_timeouts` | total (diagnostic) | |

DOCSIS headline figures use SC-QAM channels only; OFDM channels report power on a different scale.

### Binary sensors

| Entity | On means |
|---|---|
| `binary_sensor.<hub>_hub_reachable` | The last Hub poll succeeded (connectivity, diagnostic). |
| `binary_sensor.<hub>_upnp_enabled` | UPnP is on — any device can open inbound ports (problem). |
| `binary_sensor.<hub>_dmz_enabled` | DMZ is on (problem). Attribute `host`. |
| `binary_sensor.<hub>_untrusted_device_online` | At least one untrusted device is connected (problem). |
| `binary_sensor.<hub>_port_scan_running` | A port scan is in progress (diagnostic). |

### Switch

| Entity | |
|---|---|
| `switch.<hub>_upnp` | Turns UPnP on the Hub on or off (config). |

### Buttons

| Entity | |
|---|---|
| `button.<hub>_scan_network_now` | Starts a port scan (unavailable while one runs). |
| `button.<hub>_trust_all_online_devices` | Marks every online device as trusted. |

## Per network device

Each MAC address gets its own device under VM HomeNet Guard (named from the best source available), linked via the Hub.

| Entity | State | Attributes |
|---|---|---|
| `device_tracker.<device>` | `home` / `not_home` (router-sourced, enabled for every device) | `ip`, `mac`, `host_name`, `vendor`, `type`, `trusted`, `interface`, `band`, `ssid`, `rssi`, `risk`, `first_seen`, `last_seen` |
| `sensor.<device>_network_risk` | `ok` / `low` / `medium` / `high` | `findings`, `open_ports`, `scanned`, `type`, `trusted`, `ip`, `vendor`, `mac` |
| `sensor.<device>_wi_fi_signal` | dBm — **disabled by default** | |

Trackers become *unavailable* while the Hub can't be reached, rather than reporting stale presence.

Departed devices can be deleted from the device page (*⋮ → Delete*); they come back if they reappear.
