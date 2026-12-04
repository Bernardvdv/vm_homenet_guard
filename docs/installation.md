# Installation

## Requirements

| | |
|---|---|
| Home Assistant | **2026.10 or newer** (uses the one-config-entry-per-device registry model). Home Assistant OS, Supervised or Container. |
| Hub | A Virgin Media Hub on Liberty Global "LG-RDK" firmware, in **router mode** (not modem mode). |
| nmap | Optional but recommended. Home Assistant OS and Container images ship it. Without it you still get the Hub device list, presence, discovery and line health, but no ports or port-based risks. |
| Network | Home Assistant must be on the same LAN as the Hub (default `192.168.0.0/24`). |

### Supported Hubs

The Hub is reached through [`liberty-global-gateway`](https://github.com/AboveColin/liberty-global-gateway), which supports the whole Liberty Global family:

| Model | Sold as | Status |
|---|---|---|
| Sagemcom **F3896LG** | Virgin Media **Hub 5** | ✅ Tested on real hardware |
| Sagemcom F3897LG | Hub 5 variant | Expected to work |
| Sagemcom F5685LGB / F5685LGE | Hub 5x | Expected to work |
| Compal CH7465LG | Hub 3 / Connect Box | Expected to work |

The same firmware runs on Ziggo SmartWifi and UPC Connect Box gateways, so those should work too. If a model lacks an endpoint, that sensor simply stays unavailable. Please [open an issue](https://github.com/Bernardvdv/vm_homenet_guard/issues) with your diagnostics if something doesn't work on your model.

## Install with HACS (Marketplace)

1. *Settings → Marketplace* (HACS on 2026.10 and older).
2. *⋮ → Custom repositories*, add `https://github.com/Bernardvdv/vm_homenet_guard` with category **Integration**.
3. Find **VM HomeNet Guard**, *Download*.
4. Restart Home Assistant.

## Manual install

1. Download the latest release zip (or clone the repo).
2. Copy the whole `custom_components/vm_homenet_guard` folder to `/config/custom_components/vm_homenet_guard` — e.g. with the *Terminal & SSH* app:
   ```bash
   scp -r custom_components/vm_homenet_guard root@homeassistant.local:/config/custom_components/
   ```
3. Restart Home Assistant (a restart, not a reload — actions are registered at start-up).

> **Upload the whole folder.** Mixing files from different versions breaks things in confusing ways (e.g. `Action vm_homenet_guard.scan not found`). Delete the old folder first, then copy the new one.

## Add the integration

1. Close the Hub's web page in every browser — the Hub allows **one login at a time**.
2. *Settings → Devices & services → Add integration → VM HomeNet Guard*.
3. Enter the Hub address (normally `192.168.0.1`) and the Hub admin password (printed on the Hub label unless you changed it).

Setup returns immediately; the first Hub poll and the first port scan run in the background. See [Configuration](configuration.md) for options.

## Add the dashboard card

The card is registered automatically — no resource to add. On any dashboard: *Edit → Add card → VM HomeNet Guard*, or YAML:

```yaml
type: custom:homenet-guard-card
```

A full-width **panel** view works best — see [Create a network dashboard (step by step)](card.md#create-a-network-dashboard-step-by-step).

## Upgrading

- **HACS:** update, restart.
- **Manual:** delete `custom_components/vm_homenet_guard`, copy the new folder, restart.

Settings and history (trusted devices, names, watch list, accepted risks, activity log, scans) live in Home Assistant's storage, not in the integration folder, so upgrading never loses them.

## Uninstall

1. *Settings → Devices & services → VM HomeNet Guard → ⋮ → Delete*.
2. Remove the repository from HACS, or delete `custom_components/vm_homenet_guard`.
3. Restart. Optionally delete `/config/.storage/vm_homenet_guard.*`.
