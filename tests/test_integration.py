from datetime import timedelta

from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util
from liberty_global_gateway import GatewayAuthError, GatewaySessionBusyError
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_capture_events,
    async_fire_time_changed,
)

from custom_components.vm_homenet_guard.const import DOMAIN, EVENT_NEW_DEVICE

from .conftest import HOSTS, host


def eid(hass, domain, uid):
    return er.async_get(hass).async_get_entity_id(domain, DOMAIN, uid)


def state(hass, domain, uid):
    return hass.states.get(eid(hass, domain, uid))


SOCKS = "ac:41:6a:4a:2a:18"


def hub(hass, domain, key):
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    return state(hass, domain, f"{entry.entry_id}_{key}")


async def _setup(hass: HomeAssistant) -> MockConfigEntry:
    entry = MockConfigEntry(domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1")
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def test_config_flow(hass: HomeAssistant, client) -> None:
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    client.login.side_effect = GatewayAuthError("bad")
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {"host": "192.168.0.1", "password": "bad"})
    assert r["errors"] == {"base": "invalid_auth"}
    client.login.side_effect = GatewaySessionBusyError("busy")
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {"host": "192.168.0.1", "password": "x"})
    assert r["errors"] == {"base": "session_busy"}
    client.login.side_effect = None
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {"host": "192.168.0.1", "password": "x"})
    assert r["type"] is FlowResultType.CREATE_ENTRY and r["title"] == "Network (F3896LG)"


async def test_setup_scan_entities_ws(hass: HomeAssistant, client, scan, hass_ws_client) -> None:
    await _setup(hass)
    await hass.async_block_till_done(wait_background_tasks=True)
    scan.assert_awaited_once()
    assert scan.await_args.args[0] == "192.168.0.0/24"
    client.logout.assert_awaited()

    # Hub hosts + scanned hosts merged per MAC; trackers enabled for unknown devices too.
    assert hub(hass, "sensor", "known_devices").state == "57"
    assert hub(hass, "sensor", "high_risk_devices").state == "4"
    assert state(hass, "device_tracker", f"{SOCKS}_tracker").state == "home"
    risk = state(hass, "sensor", f"{SOCKS}_risk")
    assert risk.state == "high" and "high: Unauthenticated SOCKS proxy" in risk.attributes["findings"]
    # The Mac has no MAC in nmap's own output: matched by IP, and its forwarded Postgres escalates.
    mbp = state(hass, "sensor", "aa:bb:cc:00:00:01_risk")
    assert mbp.state == "high" and any("internet-exposed" in f for f in mbp.attributes["findings"])
    assert hub(hass, "binary_sensor", "upnp").state == "on"
    assert state(hass, "sensor", f"{SOCKS}_rssi") is None  # disabled by default

    ws = await hass_ws_client(hass)
    await ws.send_json({"id": 1, "type": f"{DOMAIN}/devices"})
    res = (await ws.receive_json())["result"]
    d = next(x for x in res["devices"] if x["mac"] == SOCKS)
    assert d["tracker_entity"] == eid(hass, "device_tracker", f"{SOCKS}_tracker") and d["band"] == "5g"
    assert d["vendor"] == "Amazon Technologies" and d["name"] == "Amazon Technologies 2a18"


async def test_existing_device_not_renamed(hass: HomeAssistant, client, scan) -> None:
    other = MockConfigEntry(domain="androidtv")
    other.add_to_hass(hass)
    dev = dr.async_get(hass).async_get_or_create(
        config_entry_id=other.entry_id,
        connections={(dr.CONNECTION_NETWORK_MAC, "ec:2b:eb:09:f1:cd")},
        name="Living room Fire TV",
    )
    await _setup(hass)
    assert dr.async_get(hass).async_get(dev.id).name == "Living room Fire TV"
    tracker = state(hass, "device_tracker", "ec:2b:eb:09:f1:cd_tracker")
    assert tracker.name == "Living room Fire TV" and tracker.state == "home"
    inv = hass.config_entries.async_entries(DOMAIN)[0].runtime_data
    assert inv.data["devices"]["ec:2b:eb:09:f1:cd"]["ha_device_id"] == dev.id


async def test_identified_by_mqtt_identifier_and_ip(hass: HomeAssistant, client, scan) -> None:
    mqtt = MockConfigEntry(domain="mqtt")
    mqtt.add_to_hass(hass)
    dr.async_get(hass).async_get_or_create(
        config_entry_id=mqtt.entry_id, identifiers={("mqtt", "lnlinkha_ac416a4a2a18")}, name="eMotion Pro",
    )
    MockConfigEntry(domain="wled", title="WLED Matrix", data={"host": "192.168.0.48"}).add_to_hass(hass)
    await _setup(hass)
    devices = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.data["devices"]
    assert (devices[SOCKS]["name"], devices[SOCKS]["identified_by"]) == ("eMotion Pro", "identifier")
    office = devices["aa:bb:cc:00:00:01"]
    assert (office["ha_device_name"], office["identified_by"], office["name"]) == ("WLED Matrix", "ip", "office-mbp")


async def test_new_device_event_and_ack(hass: HomeAssistant, client, scan) -> None:
    entry = await _setup(hass)
    await hass.async_block_till_done(wait_background_tasks=True)
    events = async_capture_events(hass, EVENT_NEW_DEVICE)
    client.get_hosts.return_value = [*HOSTS, host("de:ad:be:ef:00:01", "192.168.0.99", "mystery")]
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=6))
    await hass.async_block_till_done()
    assert len(events) == 1 and events[0].data["name"] == "mystery"
    assert state(hass, "device_tracker", "de:ad:be:ef:00:01_tracker").state == "home"
    assert "mystery (192.168.0.99)" in hub(hass, "sensor", "unidentified_devices").attributes["devices"]

    await hass.services.async_call(DOMAIN, "acknowledge", {"mac": SOCKS.upper()}, blocking=True)
    assert state(hass, "sensor", f"{SOCKS}_risk").state == "ok"
    await hass.services.async_call(DOMAIN, "unacknowledge", {"mac": SOCKS}, blocking=True)
    assert state(hass, "sensor", f"{SOCKS}_risk").state == "high"

    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_session_busy_replays(hass: HomeAssistant, client, scan) -> None:
    await _setup(hass)
    client.login.side_effect = GatewaySessionBusyError("busy")
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=6))
    await hass.async_block_till_done()
    assert state(hass, "device_tracker", f"{SOCKS}_tracker").state == "home"
    for i in (2, 3):  # third busy poll in a row: stop replaying
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=6 * i))
        await hass.async_block_till_done()
    assert state(hass, "device_tracker", f"{SOCKS}_tracker").state == "unavailable"
    assert hub(hass, "binary_sensor", "hub_reachable").state == "off"


async def test_restart_does_not_realert(hass: HomeAssistant, client, scan) -> None:
    entry = await _setup(hass)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert await hass.config_entries.async_unload(entry.entry_id)
    events = async_capture_events(hass, EVENT_NEW_DEVICE)
    scan.reset_mock()
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert events == []
    scan.assert_not_awaited()  # stored scan is fresh; no rescan on restart
    assert state(hass, "sensor", f"{SOCKS}_risk").state == "high"


async def test_trust_rename_type_and_watch(hass: HomeAssistant, client, scan, freezer) -> None:
    from types import SimpleNamespace

    from custom_components.vm_homenet_guard.const import (
        EVENT_DEVICE_OFFLINE,
        EVENT_DEVICE_ONLINE,
        EVENT_HUB_CONFIG_CHANGED,
        EVENT_HUB_LOGIN_FAILED,
    )

    await _setup(hass)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hub(hass, "sensor", "untrusted_devices").state == "57"
    assert hub(hass, "binary_sensor", "untrusted_online").state == "on"

    await hass.services.async_call(DOMAIN, "trust_all", {}, blocking=True)
    assert hub(hass, "sensor", "untrusted_devices").state == "0"
    assert hub(hass, "binary_sensor", "untrusted_online").state == "off"

    await hass.services.async_call(
        DOMAIN, "set_device",
        {"mac": SOCKS, "name": "Mystery box", "type": "tv", "trusted": False, "watch": True, "watch_minutes": 5},
        blocking=True,
    )
    tracker = state(hass, "device_tracker", f"{SOCKS}_tracker")
    assert tracker.name == "Mystery box" and tracker.attributes["type"] == "tv"
    assert hub(hass, "sensor", "untrusted_devices").attributes["devices"] == ["Mystery box (192.168.0.40)"]

    offline = async_capture_events(hass, EVENT_DEVICE_OFFLINE)
    online = async_capture_events(hass, EVENT_DEVICE_ONLINE)
    cfg = async_capture_events(hass, EVENT_HUB_CONFIG_CHANGED)
    login = async_capture_events(hass, EVENT_HUB_LOGIN_FAILED)
    gone = [h for h in HOSTS if h.mac_address.lower() != SOCKS] + [host(SOCKS, "192.168.0.40", connected=False)]
    client.get_hosts.return_value = gone
    client.get_upnp.return_value = False
    client.get_event_log.return_value = [
        SimpleNamespace(time="2099-01-01T00:00:00Z", priority="notice", message="GUI Login Status - Login Fail from LAN interface")
    ]
    for _ in range(3):
        freezer.tick(timedelta(minutes=6))
        async_fire_time_changed(hass)
        await hass.async_block_till_done()
    assert len(offline) == 1 and offline[0].data["name"] == "Mystery box"
    assert hub(hass, "sensor", "watched_offline").state == "1"
    assert len(cfg) == 1 and cfg[0].data["changed"] == ["upnp"]
    assert len(login) == 1

    client.get_hosts.return_value = list(HOSTS)
    freezer.tick(timedelta(minutes=6))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert len(online) == 1 and len(login) == 1  # same log entry isn't re-alerted


async def test_setup_does_not_wait_for_hub(hass: HomeAssistant, client, scan) -> None:
    import asyncio

    gate = asyncio.Event()

    async def slow_hosts(**kw):
        await gate.wait()
        return list(HOSTS)

    client.get_hosts.side_effect = slow_hosts
    entry = MockConfigEntry(domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1")
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)  # returns while the Hub is still answering
    assert entry.state is config_entries.ConfigEntryState.LOADED
    gate.set()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert state(hass, "device_tracker", f"{SOCKS}_tracker").state == "home"
    scan.assert_awaited_once()  # first install: scan starts once the Hub reports the subnet


async def test_score_upnp_switch_digest_area(hass: HomeAssistant, client, scan, hass_ws_client) -> None:
    from homeassistant.helpers import area_registry as ar

    await _setup(hass)
    await hass.async_block_till_done(wait_background_tasks=True)
    score = hub(hass, "sensor", "security_score")
    assert 0 <= int(score.state) < 60 and score.attributes["grade"] in "CDF"
    assert hub(hass, "sensor", "wan_ip").state == "203.0.113.10"

    ws = await hass_ws_client(hass)
    await ws.send_json({"id": 1, "type": f"{DOMAIN}/devices"})
    res = (await ws.receive_json())["result"]
    first = res["issues"][0]
    assert first["level"] == "high" and first["fix"] and first["action"] == "ack"
    assert any(i["action"] == "upnp_off" for i in res["issues"])
    assert res["hub_entities"]["security_score"].startswith("sensor.")
    assert res["log"] == []  # baseline run logs nothing

    # UPnP switch talks to the Hub, inside its own login.
    client.get_upnp.return_value = False
    await hass.services.async_call("switch", "turn_off", {"entity_id": hub(hass, "switch", "upnp_switch").entity_id}, blocking=True)
    client.set_upnp.assert_awaited_with(False)
    await hass.async_block_till_done()
    assert hub(hass, "switch", "upnp_switch").state == "off"

    # Trusting everything lifts the score.
    before = int(hub(hass, "sensor", "security_score").state)
    await hass.services.async_call(DOMAIN, "trust_all", {}, blocking=True)
    assert int(hub(hass, "sensor", "security_score").state) > before

    # Area comes from HA's device registry.
    area = ar.async_get(hass).async_create("Lounge")
    inv = hass.config_entries.async_entries(DOMAIN)[0].runtime_data
    dev = dr.async_get(hass).async_get_device_by_identifier((DOMAIN, SOCKS), inv.entry.entry_id)
    dr.async_get(hass).async_update_device(dev.id, area_id=area.id)
    inv.rebuild()
    assert inv.data["devices"][SOCKS]["area"] == "Lounge"

    await hass.services.async_call(DOMAIN, "send_digest", {}, blocking=True)
    assert inv.state["digest_last"] is not None


async def test_enrichment_discovery_updates_exposure(hass: HomeAssistant, client, scan) -> None:
    from unittest.mock import AsyncMock, patch

    other = MockConfigEntry(domain="sonos")
    other.add_to_hass(hass)
    ha_dev = dr.async_get(hass).async_get_or_create(
        config_entry_id=other.entry_id, connections={(dr.CONNECTION_NETWORK_MAC, "ec:2b:eb:09:f1:cd")},
        name="Living room Fire TV", model="AFTMM", sw_version="7.6.9", manufacturer="Amazon",
    )
    ent = er.async_get(hass).async_get_or_create("update", "androidtv", "fw1", device_id=ha_dev.id, config_entry=other)
    hass.states.async_set(ent.entity_id, "on", {"installed_version": "7.6.9", "latest_version": "7.7.0"})

    disc = {"192.168.0.40": {"name": "Kitchen display", "model": "Echo Show 8", "type_hint": "speaker", "services": ["_amzn-wplay"], "sources": ["mdns"]}}
    exposed = {"ports": [9308], "vulns": [], "hostnames": [], "tags": [], "cpes": []}
    with (
        patch("custom_components.vm_homenet_guard.discovery.collect", AsyncMock(return_value=disc)),
        patch("custom_components.vm_homenet_guard.discovery.exposure", AsyncMock(return_value=exposed)),
    ):
        await _setup(hass)
        await hass.async_block_till_done(wait_background_tasks=True)
        inv = hass.config_entries.async_entries(DOMAIN)[0].runtime_data
        await inv.async_discover()
        await inv.async_check_exposure()

    socks = inv.data["devices"][SOCKS]
    assert socks["name"] == "Kitchen display" and socks["model"] == "Echo Show 8" and socks["type"] == "speaker"
    tv = inv.data["devices"]["ec:2b:eb:09:f1:cd"]
    assert tv["model"] == "AFTMM" and tv["firmware"] == "7.6.9" and tv["update"]["available"]
    assert any(f["key"] == "fw" for f in tv["findings"])
    assert any(i["id"] == "hub:exposure" and "9308" in i["title"] for i in inv.data["issues"])
    assert inv.state["discovery"][SOCKS]["model"] == "Echo Show 8"  # stored by MAC


async def test_imports_legacy_network_inventory_storage(hass: HomeAssistant, client, scan, hass_storage) -> None:
    hass_storage["network_inventory.OLDENTRY"] = {
        "version": 1, "minor_version": 1, "key": "network_inventory.OLDENTRY",
        "data": {"known": {SOCKS: {"first_seen": "2026-12-03T13:46:15+00:00"}}, "meta": {SOCKS: {"name": "Mystery box", "trusted": True}},
                 "baseline_done": True, "scan": None},
    }
    from pathlib import Path

    folder = Path(hass.config.path(".storage"))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "network_inventory.OLDENTRY").write_text("{}")  # found on disk; content comes from hass_storage
    await _setup(hass)
    inv = hass.config_entries.async_entries(DOMAIN)[0].runtime_data
    assert inv.state["meta"][SOCKS]["name"] == "Mystery box"
    assert inv.data["devices"][SOCKS]["trusted"] is True
