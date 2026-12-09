# Events and automations

## Events

Every event's data includes `mac`, `name`, `ip`, `vendor`, `type`, `trusted`, `risk` and `findings` (unaccepted finding labels), plus the extra fields listed.

| Event | Fired when | Extra data |
|---|---|---|
| `vm_homenet_guard_new_device` | A MAC is seen for the first time (not during the first inventory). | |
| `vm_homenet_guard_new_port` | A scan finds a port open that wasn't before. | `new_ports` |
| `vm_homenet_guard_risk_increased` | A device's risk level goes up. | `previous` |
| `vm_homenet_guard_device_offline` | A **watched** device has been offline longer than its watch time. | `offline_since` |
| `vm_homenet_guard_device_online` | That device comes back. | |
| `vm_homenet_guard_hub_config_changed` | Port forwards, UPnP or DMZ change on the Hub. | `changed`, `before`, `after` (no device fields) |
| `vm_homenet_guard_hub_login_failed` | The Hub's event log shows a failed admin login. | `time`, `priority`, `message` (no device fields) |
| `vm_homenet_guard_new_egress` | A device looks up a domain it never has before (egress watch on). | `new_domains` |

The first time the integration runs (until the first port scan finishes), everything found is treated as the starting inventory, so you don't get a burst of "new device" events.

Built-in notifications (option *Notify on new devices and new high risks*) cover most of these. Use events when you want something different — e.g. actionable phone notifications.

## Examples

### Actionable "new device" notification with Trust / Ignore

```yaml
alias: New device on the network
triggers:
  - trigger: event
    event_type: vm_homenet_guard_new_device
actions:
  - action: notify.mobile_app_pixel_8
    data:
      title: "New device: {{ trigger.event.data.name }}"
      message: "{{ trigger.event.data.ip }} · {{ trigger.event.data.vendor or 'unknown vendor' }}"
      data:
        actions:
          - action: "TRUST_{{ trigger.event.data.mac }}"
            title: Trust
          - action: IGNORE
            title: Ignore
mode: queued
---
alias: Trust device from notification
triggers:
  - trigger: event
    event_type: mobile_app_notification_action
conditions:
  - condition: template
    value_template: "{{ trigger.event.data.action.startswith('TRUST_') }}"
actions:
  - action: vm_homenet_guard.set_device
    data:
      mac: "{{ trigger.event.data.action[6:] }}"
      trusted: true
mode: queued
```

### Flash a light when a high-risk device appears

```yaml
alias: High-risk device warning
triggers:
  - trigger: event
    event_type: vm_homenet_guard_risk_increased
conditions:
  - condition: template
    value_template: "{{ trigger.event.data.risk == 'high' }}"
actions:
  - action: light.turn_on
    target:
      entity_id: light.hallway
    data:
      flash: long
      color_name: red
```

### Camera offline → notify

Tick **Watch** on the camera (or `set_device … watch: true`), then:

```yaml
alias: Camera offline
triggers:
  - trigger: event
    event_type: vm_homenet_guard_device_offline
conditions:
  - condition: template
    value_template: "{{ trigger.event.data.type == 'camera' }}"
actions:
  - action: notify.mobile_app_pixel_8
    data:
      title: "{{ trigger.event.data.name }} is offline"
      message: "Since {{ as_timestamp(trigger.event.data.offline_since) | timestamp_custom('%H:%M') }}"
```

### Weekly scan at night, then report

```yaml
alias: Sunday night network check
triggers:
  - trigger: time
    at: "02:30:00"
conditions:
  - condition: time
    weekday: sun
actions:
  - action: vm_homenet_guard.scan
  - delay: "00:20:00"
  - action: vm_homenet_guard.send_digest
    data:
      period: week
```

### Turn UPnP off whenever something switches it back on

```yaml
alias: Keep UPnP off
triggers:
  - trigger: state
    entity_id: switch.virgin_media_hub_f3896lg_upnp
    to: "on"
actions:
  - action: switch.turn_off
    target:
      entity_id: switch.virgin_media_hub_f3896lg_upnp
```

### Untrusted device online while away

```yaml
alias: Untrusted device while away
triggers:
  - trigger: state
    entity_id: binary_sensor.virgin_media_hub_f3896lg_untrusted_device_online
    to: "on"
conditions:
  - condition: state
    entity_id: zone.home
    state: "0"
actions:
  - action: notify.mobile_app_pixel_8
    data:
      message: >
        Untrusted device on the network while nobody's home:
        {{ state_attr('sensor.virgin_media_hub_f3896lg_untrusted_devices_online', 'devices') | join(', ') }}
```

## Blueprints

Ready-made automation blueprints ship in [`blueprints/automation/vm_homenet_guard/`](../blueprints/automation/vm_homenet_guard): **New device alert** and **New egress domain alert**. Copy them into `config/blueprints/automation/vm_homenet_guard/` (or import by URL), then create an automation from each and pick your notify service.
