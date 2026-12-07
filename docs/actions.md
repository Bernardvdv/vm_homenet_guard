# Actions

All actions live under the `vm_homenet_guard` domain and can be used in scripts, automations and *Developer tools → Actions*.

## `scan`

Start a port scan now (runs in the background, 5–15 minutes). No fields.

```yaml
action: vm_homenet_guard.scan
```

## `set_device`

Name, type, trust or watch a device. Only the fields you pass change; pass an empty value to clear a name or type.

| Field | Required | Description |
|---|---|---|
| `mac` | ✅ | MAC address (any case, `:` or `-`). |
| `name` | | Display name. |
| `type` | | One of `camera, doorbell, plug, light, speaker, tv, console, computer, phone, tablet, watch, server, network, hub, iot, appliance, printer, vacuum, energy, other`. |
| `trusted` | | `true` / `false`. |
| `watch` | | `true` / `false`. |
| `watch_minutes` | | 5–1440, minutes offline before alerting. |

```yaml
action: vm_homenet_guard.set_device
data:
  mac: "aa:bb:cc:11:22:33"
  name: Kitchen display
  type: speaker
  trusted: true
  watch: true
  watch_minutes: 15
```

## `trust_all`

Mark every device online now as trusted. Returns `{"trusted": <count>}` when called with a response variable.

```yaml
action: vm_homenet_guard.trust_all
response_variable: result
```

## `acknowledge` / `unacknowledge`

Accept (or un-accept) a finding so it stops counting towards risk and score.

| Field | Required | Description |
|---|---|---|
| `mac` | ✅ | Device MAC. |
| `finding` | | Finding key; blank = all current findings for the device. Keys: the port number (`"5432"`), `fwd<port>` for a port forward, `dmz`, `fw` for a firmware update, `<port>cert` for an expired certificate, `<port>cve` for a version vulnerability. |

```yaml
action: vm_homenet_guard.acknowledge
data:
  mac: "aa:bb:cc:44:55:66"
  finding: "3128"
```

## `identify`

Run a one-off deep identification of a single device: every TCP port, an OS fingerprint (when the Hub's nmap supports it), and direct queries over mDNS, NetBIOS, SNMP and SSDP/UPnP, plus WLED/Shelly/Tasmota/Hue/Cast/Sonos/Roku info pages. Takes up to 5 minutes. Results (name, maker, model, firmware, OS, type and the evidence) appear in the device's panel. Read-only — it never logs in or sends payloads.

```yaml
action: vm_homenet_guard.identify
data:
  mac: "aa:bb:cc:44:55:66"
```

## `egress`

List the domains one device has recently looked up, read from AdGuard Home's query log (read-only). Requires AdGuard configured in the options (see below). Results appear in the device's panel in the card.

```yaml
action: vm_homenet_guard.egress
data:
  mac: "aa:bb:cc:44:55:66"
```

## `send_digest`

Send the network report now (to the configured notify service, or as a Home Assistant notification).

| Field | Description |
|---|---|
| `period` | `day` (default) or `week` — only changes the title. |

## `set_upnp`

Turn UPnP on the Hub on or off (same as the switch).

```yaml
action: vm_homenet_guard.set_upnp
data:
  enable: false
```
