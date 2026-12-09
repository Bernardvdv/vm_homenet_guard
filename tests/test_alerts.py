from unittest.mock import AsyncMock, patch

from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.service_info.ssdp import SsdpServiceInfo
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_capture_events,
)

from custom_components.vm_homenet_guard.const import (
    CONF_ADGUARD_URL,
    CONF_EGRESS_WATCH,
    DOMAIN,
    EVENT_NEW_EGRESS,
)

SOCKS = "ac:41:6a:4a:2a:18"


def _eg(hosts_blocked):
    return {"domains": [{"host": h, "count": 1, "blocked": b, "last": "t"} for h, b in hosts_blocked],
            "total": len(hosts_blocked), "unique": len(hosts_blocked), "blocked": sum(b for _, b in hosts_blocked)}


async def _setup_watch(hass):
    entry = MockConfigEntry(
        domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1",
        options={CONF_ADGUARD_URL: "http://192.168.0.124:8080", CONF_EGRESS_WATCH: True},
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    return entry


async def test_egress_watch_baselines_then_alerts(hass: HomeAssistant, client, scan) -> None:
    entry = await _setup_watch(hass)
    inv = entry.runtime_data
    events = async_capture_events(hass, EVENT_NEW_EGRESS)

    with patch("custom_components.vm_homenet_guard.egress.egress",
               AsyncMock(return_value=_eg([("tuyaeu.com", False), ("ads.example", True)]))):
        await inv.async_egress_watch()
        await hass.async_block_till_done()
    assert events == []  # first sweep only establishes the baseline
    assert any("blocked domain" in f["label"] for f in inv.data["devices"][SOCKS]["findings"])

    with patch("custom_components.vm_homenet_guard.egress.egress",
               AsyncMock(return_value=_eg([("tuyaeu.com", False), ("newthing.example", False)]))):
        await inv.async_egress_watch()
        await hass.async_block_till_done()
    assert events, "a brand-new domain should fire an event"
    assert "newthing.example" in events[-1].data["new_domains"]


async def test_egress_watch_off_without_option(hass: HomeAssistant, client, scan) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1",
        options={CONF_ADGUARD_URL: "http://192.168.0.124:8080"},  # watch not enabled
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    with patch("custom_components.vm_homenet_guard.egress.egress", AsyncMock()) as eg:
        await entry.runtime_data.async_egress_watch()
    eg.assert_not_awaited()


async def test_cleartext_finding_raises_repair_issue(hass: HomeAssistant, client, scan) -> None:
    entry = MockConfigEntry(domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1")
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    inv = entry.runtime_data
    reg = ir.async_get(hass)

    dev = {"mac": "11:22:33:44:55:66", "name": "Cam", "ip": "192.168.0.9",
           "findings": [{"key": "80pw", "label": "Login form served over plain HTTP (password sent unencrypted)",
                         "level": "medium", "acknowledged": False}]}
    inv._sync_issues({dev["mac"]: dev})
    assert reg.async_get_issue(DOMAIN, "cleartext_11:22:33:44:55:66")

    dev["findings"][0]["acknowledged"] = True
    inv._sync_issues({dev["mac"]: dev})
    assert reg.async_get_issue(DOMAIN, "cleartext_11:22:33:44:55:66") is None


async def test_ssdp_discovery_prefills_host(hass: HomeAssistant, client) -> None:
    info = SsdpServiceInfo(
        ssdp_usn="uuid:abc", ssdp_st="urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        ssdp_location="http://192.168.0.1:5000/rootDesc.xml", upnp={},
    )
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_SSDP}, data=info)
    assert r["type"].value == "form" and r["step_id"] == "user"
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {"host": "192.168.0.1", "password": "x"})
    assert r["type"].value == "create_entry"
    assert r["result"].unique_id == "192.168.0.1"
