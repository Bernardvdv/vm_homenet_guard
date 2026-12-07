from unittest.mock import AsyncMock, patch

from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.vm_homenet_guard.const import (
    CONF_ADGUARD_PASSWORD,
    CONF_ADGUARD_URL,
    CONF_ADGUARD_USERNAME,
    DOMAIN,
)
from custom_components.vm_homenet_guard.egress import aggregate_lookups

# AdGuard labels the domain field "name"; older builds used "host" — both must work.
ROWS = [
    {"client": "192.168.0.60", "question": {"name": "tuyaeu.com"}, "time": "2026-12-07T09:00:00Z", "reason": "NotFilteredNotFound"},
    {"client": "192.168.0.60", "question": {"name": "tuyaeu.com"}, "time": "2026-12-07T09:05:00Z", "reason": "NotFilteredNotFound"},
    {"client": "192.168.0.60", "question": {"host": "ads.example"}, "time": "2026-12-07T09:06:00Z", "reason": "FilteredBlackList"},
    {"client": "192.168.0.99", "question": {"name": "other.com"}, "time": "2026-12-07T09:07:00Z", "reason": "NotFilteredNotFound"},
    {"client": "192.168.0.60", "question": {}, "time": "2026-12-07T09:08:00Z"},  # no domain, ignored
]


def test_aggregate_filters_by_ip_and_ranks():
    out = aggregate_lookups(ROWS, "192.168.0.60")
    assert out["total"] == 3 and out["unique"] == 2 and out["blocked"] == 1
    assert out["domains"][0] == {"host": "tuyaeu.com", "count": 2, "blocked": False, "last": "2026-12-07T09:05:00Z"}
    ads = next(d for d in out["domains"] if d["host"] == "ads.example")
    assert ads["blocked"] is True


def test_aggregate_top_limit_and_empty():
    rows = [{"client": "1.1.1.1", "question": {"host": f"h{i}.com"}, "reason": "x"} for i in range(50)]
    assert len(aggregate_lookups(rows, "1.1.1.1", top=10)["domains"]) == 10
    assert aggregate_lookups([], "1.1.1.1") == {"domains": [], "total": 0, "unique": 0, "blocked": 0}


async def test_egress_service_stores_domains(hass: HomeAssistant, client, scan) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1",
        options={CONF_ADGUARD_URL: "http://192.168.0.124:8080", CONF_ADGUARD_USERNAME: "admin", CONF_ADGUARD_PASSWORD: "pw"},
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    result = {"domains": [{"host": "tuyaeu.com", "count": 7, "blocked": False, "last": "t"}], "total": 7, "unique": 1, "blocked": 0}
    with patch("custom_components.vm_homenet_guard.egress.egress", AsyncMock(return_value=result)) as eg:
        await hass.services.async_call(DOMAIN, "egress", {"mac": "AA:BB:CC:00:00:01"}, blocking=True)
        await hass.async_block_till_done(wait_background_tasks=True)
    eg.assert_awaited_once()
    d = entry.runtime_data.data["devices"]["aa:bb:cc:00:00:01"]
    assert d["adguard"] is True and d["egressing"] is False
    assert d["egress"]["domains"][0]["host"] == "tuyaeu.com"
    assert entry.runtime_data.state["log"][0]["kind"] == "egress"


async def test_egress_noop_without_adguard(hass: HomeAssistant, client, scan) -> None:
    entry = MockConfigEntry(domain=DOMAIN, data={"host": "192.168.0.1", "password": "x"}, unique_id="192.168.0.1")
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    with patch("custom_components.vm_homenet_guard.egress.egress", AsyncMock()) as eg:
        await hass.services.async_call(DOMAIN, "egress", {"mac": "AA:BB:CC:00:00:01"}, blocking=True)
        await hass.async_block_till_done(wait_background_tasks=True)
    eg.assert_not_awaited()
    assert entry.runtime_data.data["devices"]["aa:bb:cc:00:00:01"]["adguard"] is False


async def test_fetch_querylog_live(socket_enabled):
    import asyncio
    import base64
    import json as _json

    import aiohttp

    seen = {}

    async def handler(reader, writer):
        req = await reader.read(2048)
        text = req.decode()
        seen["auth"] = next((l.split(": ", 1)[1].strip() for l in text.split("\r\n") if l.lower().startswith("authorization:")), None)
        seen["path"] = text.split(" ", 2)[1]
        body = _json.dumps({"data": ROWS}).encode()
        writer.write(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body)
        await writer.drain()
        writer.close()

    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    async with aiohttp.ClientSession() as session:
        from custom_components.vm_homenet_guard.egress import egress
        out = await egress(session, f"http://127.0.0.1:{port}/", "admin", "pw", "192.168.0.60")
    srv.close()
    assert out["total"] == 3 and out["domains"][0]["host"] == "tuyaeu.com"
    assert seen["path"].startswith("/control/querylog?") and "search=192.168.0.60" in seen["path"]
    assert base64.b64decode(seen["auth"].split(" ", 1)[1]).decode() == "admin:pw"
