# Migrating from Network Inventory

Early builds of this integration were called **Network Inventory** (`network_inventory`, card `network-map-card`). VM HomeNet Guard 1.0 is the same code under a new name. Because Home Assistant treats a new integration ID as a different integration, you need to swap them over once. Your settings and history come across automatically.

## Steps

1. **Install VM HomeNet Guard** (copy `custom_components/vm_homenet_guard`). Don't restart yet.
2. *Settings → Devices & services → Network Inventory → ⋮ → Delete.*
3. Delete `/config/custom_components/network_inventory`.
4. **Restart** Home Assistant.
5. *Add integration → VM HomeNet Guard*, enter the Hub address and password (close the Hub web page first).
6. On first start the integration finds `/config/.storage/network_inventory.*` and **imports** it: trusted devices, names, types, watch list, accepted risks, activity log, scan results, discovery data and baselines. You'll see `Imported settings and history from network_inventory.…` in the log. The old file is left in place; delete it once you're happy.
7. Update dashboards: change `type: custom:network-map-card` to `type: custom:homenet-guard-card`, and update any entity IDs in automations, scripts and cards.

## What changes

| | Network Inventory | VM HomeNet Guard |
|---|---|---|
| Integration ID | `network_inventory` | `vm_homenet_guard` |
| Card | `custom:network-map-card` | `custom:homenet-guard-card` |
| Actions | `network_inventory.*` | `vm_homenet_guard.*` |
| Events | `network_inventory_*` | `vm_homenet_guard_*` |
| Storage | `.storage/network_inventory.<id>` | `.storage/vm_homenet_guard.<id>` |

Entity IDs are regenerated from device names, so most stay similar, but check anything that references them.
