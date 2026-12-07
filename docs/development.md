# Development

## Layout

```
custom_components/vm_homenet_guard/
├── __init__.py        setup, actions, websocket API (vm_homenet_guard/devices), card registration, report schedule
├── coordinator.py     HubCoordinator (Hub API), ScanCoordinator (nmap + probes), InventoryCoordinator (merge, history, alerts)
├── scanner.py         nmap runner with capability fallback, XML parser, MAC vendor lookup        (no HA imports)
├── probe.py           service probes: HTTP title/server/auth, TLS cert + version, banners, SOCKS (no HA imports)
├── posture.py         per-device posture checks (cleartext logins, legacy TLS, admin UIs)          (no HA imports)
├── discovery.py       mDNS + SSDP + Tuya/Govee LAN discovery; Shodan InternetDB lookup
├── identify.py        matches hosts to existing Home Assistant devices (MAC, identifiers, IP)      (no HA imports)
├── deep.py            on-demand deep identify: full port scan, OS fingerprint, mDNS/NetBIOS/SNMP/UPnP, device APIs
├── egress.py          reads a device's DNS lookups from AdGuard Home's query log                   (no HA imports)
├── risk.py            per-device findings and risk level                                          (no HA imports)
├── score.py           security score, fix list and remediation text                               (no HA imports)
├── devicetype.py      device type guessing and icons                                              (no HA imports)
├── config_flow.py     setup, re-auth and options flows
├── entity.py          base entities and dynamic per-device entity creation
├── sensor.py · binary_sensor.py · switch.py · button.py · device_tracker.py
├── diagnostics.py · services.yaml · strings.json · translations/
└── www/homenet-guard-card.js   the dashboard card (vanilla JS, no dependencies, ASCII only)
```

Pure modules have no Home Assistant imports so they can be tested and reused directly.

## Tests

```bash
python -m venv .venv && . .venv/bin/activate      # Python 3.14
pip install -r requirements_test.txt
pytest
```

- `tests/test_scanner_risk.py` — nmap parsing and risk rules against a real (anonymised) scan, nmap fallback.
- `tests/test_probe.py` — probes against local SSH/HTTP/SOCKS/TLS test servers (including an expired certificate).
- `tests/test_integration.py` — full integration in a Home Assistant test instance: config flow, merging, entities, websocket API, trust/watch/offline alerts, Hub alerts, score, UPnP switch, report, areas, enrichment, start-up without waiting for the Hub, legacy import.

Network enrichment (mDNS, SSDP, Shodan, probes) is stubbed in integration tests; it has its own tests.

## Demo and screenshots

`docs/demo/index.html` renders the real card against anonymised data (`demo-data.js`) with a fake `hass` — open it in a browser to work on the card without Home Assistant. URL parameters: `view=overview|map|list|internet`, `group=link|type|area`, `dark=1`, `wallboard=1`, `h=<height>`.

Regenerate the screenshots in `docs/images`:

```bash
pip install playwright && playwright install chromium
python docs/demo/screenshots.py            # or: python docs/demo/screenshots.py /path/to/chrome
```

## Conventions

- `ruff check --select E,F,W,B,UP,SIM --ignore E501,E731`.
- Keep the card ASCII-only (escape other characters as `\uXXXX`).
- Never block the event loop: all network I/O is async with timeouts; long work runs in background tasks.
- Hub calls must log out in `finally` — never hold the Hub's only session.

## Releasing

1. Bump `version` in `manifest.json` and `VERSION` in `const.py` (the card URL's cache-buster).
2. Update `CHANGELOG.md`.
3. Tag `vX.Y.Z` and publish a GitHub release; HACS picks it up.

## Contributing

Issues and pull requests welcome. Please include diagnostics for bugs, and tests for new behaviour. Hub models other than the F3896LG are the most useful thing to test.
