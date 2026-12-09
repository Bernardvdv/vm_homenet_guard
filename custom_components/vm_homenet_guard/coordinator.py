"""Coordinators: Hub poller, nmap scanner, and the merged inventory."""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from pathlib import Path
from typing import Any

from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST, CONF_PASSWORD
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers import (
    area_registry as ar,
)
from homeassistant.helpers import (
    device_registry as dr,
)
from homeassistant.helpers import (
    entity_registry as er,
)
from homeassistant.helpers import (
    issue_registry as ir,
)
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_call_later, async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util
from liberty_global_gateway import (
    GatewayAuthError,
    GatewayError,
    GatewayLockoutError,
    GatewaySessionBusyError,
    LibertyGatewayClient,
)

from .const import (
    CONF_ADGUARD_PASSWORD,
    CONF_ADGUARD_URL,
    CONF_ADGUARD_USERNAME,
    CONF_EGRESS_WATCH,
    CONF_INTERNET_CHECK,
    CONF_NOTIFY,
    CONF_NOTIFY_SERVICE,
    CONF_SCAN_INTERVAL_HOURS,
    CONF_SUBNET,
    CONF_TOP_PORTS,
    DEFAULT_EGRESS_WATCH,
    DEFAULT_NOTIFY,
    DEFAULT_SCAN_INTERVAL_HOURS,
    DEFAULT_TOP_PORTS,
    DOMAIN,
    EVENT_DEVICE_OFFLINE,
    EVENT_DEVICE_ONLINE,
    EVENT_HUB_CONFIG_CHANGED,
    EVENT_HUB_LOGIN_FAILED,
    EVENT_NEW_DEVICE,
    EVENT_NEW_EGRESS,
    EVENT_NEW_PORT,
    EVENT_RISK_INCREASED,
    HUB_INTERVAL,
    LEGACY_DOMAIN,
    MAX_STALE_HUB_CYCLES,
    SCAN_TIMEOUT,
    SIGNAL_NEW_DEVICES,
    STORAGE_VERSION,
)
from .devicetype import guess_type
from .identify import build_index
from .posture import posture_findings
from .probe import probe_hosts, version_findings
from .risk import assess, is_randomized_mac, rank
from .scanner import ScanError, load_oui, oui_vendor, run_scan
from .score import compute as compute_score

_LOGGER = logging.getLogger(__name__)
MAC = dr.CONNECTION_NETWORK_MAC


def _opt(entry: ConfigEntry, key: str, default: Any) -> Any:
    return entry.options.get(key, entry.data.get(key, default))


class HubCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Polls the Virgin Media Hub, holding its single login slot only per poll."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=f"{DOMAIN} hub", update_interval=HUB_INTERVAL)
        self.client = LibertyGatewayClient(
            entry.data[CONF_HOST],
            entry.data[CONF_PASSWORD],
            session=async_get_clientsession(hass, verify_ssl=False),
        )
        self._lock = asyncio.Lock()
        self._stale = 0
        self.host_fields: list[str] = []

    async def _safe(self, coro: Any, default: Any = None) -> Any:
        try:
            return await coro
        except (GatewayAuthError, GatewaySessionBusyError):
            raise
        except GatewayError as err:
            _LOGGER.debug("Optional hub read failed: %s", err)
            return default

    async def _async_update_data(self) -> dict[str, Any]:
        prev = self.data or {}
        async with self._lock:
            try:
                await self.client.login()
                try:
                    hosts, hosts_ok = await self._read_hosts(prev)
                    info = await self._safe(self.client.get_system_info())
                    lan = await self._safe(self.client.get_lan_info())
                    fwds = await self._safe(self.client.get_port_forwarding(), [])
                    upnp = await self._safe(self.client.get_upnp())
                    dmz = await self._safe(self.client.get_dmz())
                    ds = await self._safe(self.client.get_downstream_channels(), [])
                    us = await self._safe(self.client.get_upstream_channels(), [])
                    events = await self._safe(self.client.get_event_log(), [])
                    prov = await self._safe(self.client.get_provisioning())
                finally:
                    await self.client.logout()
            except GatewayLockoutError as err:
                raise UpdateFailed(f"Hub login locked out: {err}") from err
            except GatewayAuthError as err:
                raise ConfigEntryAuthFailed(str(err)) from err
            except GatewaySessionBusyError as err:
                # Someone has the Hub web UI open. Replay briefly, then go unavailable.
                self._stale += 1
                if prev and self._stale <= MAX_STALE_HUB_CYCLES:
                    return prev
                raise UpdateFailed("Hub session busy (web UI open?)") from err
            except GatewayError as err:
                raise UpdateFailed(f"Hub unreachable: {err}") from err
        self._stale = 0
        return {
            "hosts": hosts,
            "hosts_available": hosts_ok,
            "host_fields": self.host_fields,
            "events": [{"time": e.time, "priority": e.priority, "message": e.message} for e in events[:50]],
            "hub": {
                "model": getattr(info, "model_name", None),
                "firmware": getattr(info, "software_version", None),
                "hardware": getattr(info, "hardware_version", None),
                "lan_ip": getattr(lan, "lan_ip", None),
                "subnet": _cidr(lan),
                "upnp": upnp,
                "wan_ip": getattr(prov, "ipv4_address", None),
                "wan_gateway": getattr(prov, "ipv4_gateway", None),
                "dns": getattr(prov, "ipv4_dns", None),
                "dmz_enabled": getattr(dmz, "enabled", None),
                "dmz_ip": getattr(dmz, "internal_ip", None) if getattr(dmz, "enabled", None) else None,
                "port_forwards": [
                    {
                        "enabled": r.enabled,
                        "protocol": r.protocol,
                        "external_start_port": r.external_start_port,
                        "external_end_port": r.external_end_port,
                        "local_address": r.local_address,
                    }
                    for r in fwds
                ],
                **_signal(ds, us),
            },
        }

    async def async_set_upnp(self, enable: bool) -> None:
        async with self._lock:
            try:
                await self.client.login()
                try:
                    await self.client.set_upnp(enable)
                finally:
                    await self.client.logout()
            except GatewaySessionBusyError as err:
                raise HomeAssistantError("The Hub web page is open; close it and try again") from err
            except GatewayError as err:
                raise HomeAssistantError(f"Hub refused the change: {err}") from err
        await self.async_request_refresh()

    async def _read_hosts(self, prev: dict[str, Any]) -> tuple[dict[str, dict], bool]:
        try:
            raw = await self.client.get_hosts(connected_only=False)
        except (GatewayAuthError, GatewaySessionBusyError):
            raise
        except GatewayError as err:
            # /network/hosts is slow on busy LANs; keep the last good table.
            _LOGGER.warning("Reading the Hub host table failed, keeping previous: %s", err)
            return prev.get("hosts", {}), bool(prev.get("hosts_available"))
        hosts: dict[str, dict] = {}
        # Record every field the Hub reports per host (diagnostics: looking for traffic counters).
        self.host_fields = sorted({k for h in raw for k in ((h.raw or {}).get("config") or {})})
        for h in raw:
            if not h.mac_address:
                continue
            mac = h.mac_address.lower()
            hostname = _clean(h.hostname)
            hosts[mac] = {
                "mac": mac,
                "name": _clean(h.device_name) or hostname,
                "hostname": hostname,
                "ip": h.ip_address,
                "interface": _clean(h.interface),
                "band": h.band,
                "ssid": h.ssid,
                "rssi": h.rssi,
                "speed": h.speed,
                "ethernet_port": h.ethernet_port,
                "hub_type": _clean(h.device_type),
                "connected": bool(h.connected),
            }
        return hosts, True


def _fallback_label(vendor: str | None, randomized: bool, disc: dict[str, Any]) -> str:
    """Last-resort name. 'Private' as an IEEE vendor means the maker paid to hide its name."""
    if randomized:
        return "Private MAC"
    if disc.get("manufacturer") and disc.get("model"):
        return f"{disc['manufacturer']} {disc['model']}"
    if not vendor:
        return "Unknown"
    return "Unlisted maker" if vendor.lower() == "private" else vendor


def _clean(value: str | None) -> str | None:
    """The Hub reports missing names as the literal string 'unknown'."""
    return None if not value or value.strip().lower() in ("unknown", "none", "*") else value


def _cidr(lan: Any) -> str | None:
    subnet, mask = getattr(lan, "lan_subnet", None), getattr(lan, "lan_subnet_mask", None)
    if not subnet or not mask:
        return None
    try:
        bits = sum(bin(int(o)).count("1") for o in mask.split("."))
    except ValueError:
        return None
    return f"{subnet}/{bits}"


def _signal(ds: list, us: list) -> dict[str, Any]:
    # OFDM/OFDMA channels report power on another scale; headline figures use SC-QAM only.
    qam = [c for c in ds if (c.channel_type or "").lower() == "sc_qam" or (not c.channel_type and c.snr is not None)]
    snr = [c.snr for c in qam if c.snr is not None]
    pwr = [c.power for c in qam if c.power is not None]
    return {
        "downstream_snr_min": min(snr) if snr else None,
        "downstream_power_min": min(pwr) if pwr else None,
        "downstream_power_max": max(pwr) if pwr else None,
        "uncorrected_errors": sum(c.uncorrected_errors or 0 for c in ds) if ds else None,
        "t3_timeouts": sum(c.t3_timeout or 0 for c in us) if us else None,
    }


class ScanCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Runs nmap on a long interval. A scan takes minutes, so it never blocks setup."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, subnet_getter) -> None:
        hours = _opt(entry, CONF_SCAN_INTERVAL_HOURS, DEFAULT_SCAN_INTERVAL_HOURS)
        super().__init__(hass, _LOGGER, config_entry=entry, name=f"{DOMAIN} scan", update_interval=timedelta(hours=hours))
        self._subnet_getter = subnet_getter
        self._lock = asyncio.Lock()
        self.running = False
        self.opts: dict[str, bool] | None = None

    async def _async_update_data(self) -> dict[str, Any]:
        if self._lock.locked():
            return self.data or {}
        subnet = self._subnet_getter()
        if not subnet:
            raise UpdateFailed("No subnet to scan yet")
        top = _opt(self.config_entry, CONF_TOP_PORTS, DEFAULT_TOP_PORTS)
        async with self._lock:
            self.running = True
            self.async_update_listeners()
            started = dt_util.utcnow()
            try:
                hosts, self.opts = await run_scan(subnet, top, SCAN_TIMEOUT, self.opts)
                try:
                    await asyncio.wait_for(probe_hosts(hosts), 300)
                except TimeoutError:
                    _LOGGER.warning("Service probes timed out; keeping partial results")
            except ScanError as err:
                if "not found" in str(err):
                    ir.async_create_issue(
                        self.hass, DOMAIN, "nmap_missing", is_fixable=False,
                        severity=ir.IssueSeverity.ERROR, translation_key="nmap_missing",
                    )
                raise UpdateFailed(str(err)) from err
            finally:
                self.running = False
        ir.async_delete_issue(self.hass, DOMAIN, "nmap_missing")
        took = (dt_util.utcnow() - started).total_seconds()
        _LOGGER.info("Scanned %s: %d hosts up in %.0fs", subnet, len(hosts), took)
        return {
            "time": dt_util.utcnow().isoformat(), "subnet": subnet, "duration": round(took),
            "opts": self.opts, "hosts": hosts,
        }




WEAK_RSSI = -75
DEEP_KEYS = ("name", "manufacturer", "model", "firmware", "os", "type_hint")
DEFAULT_WATCH_MINUTES = 10


class InventoryCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Merges Hub + scan data with per-device settings; persists history; raises alerts."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, hub: HubCoordinator) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=f"{DOMAIN} inventory")
        self.entry = entry
        self.hub = hub
        self.scan = ScanCoordinator(hass, entry, self.subnet)
        self.store: Store[dict[str, Any]] = Store(hass, STORAGE_VERSION, f"{DOMAIN}.{entry.entry_id}")
        self.state: dict[str, Any] = {
            "known": {}, "scan": None, "ack": [], "meta": {}, "hub": None,
            "nmap_opts": None, "last_event_time": None, "hub_config": None,
            "log": [], "digest_last": None, "baseline_done": False,
            "discovery": {}, "exposure": None, "deep": {}, "egress": {},
        }
        self.oui: dict[str, str] = {}
        self.hub_device_id: str | None = None
        self._hub_seen: Any = None
        self._scan_kicked = False
        self.identifying: set[str] = set()
        self.egressing: set[str] = set()
        self._issues: set[str] = set()

    # -- lifecycle ---------------------------------------------------------------------

    def subnet(self) -> str | None:
        return _opt(self.entry, CONF_SUBNET, None) or (self._hub_data().get("hub") or {}).get("subnet")

    def _hub_data(self) -> dict[str, Any]:
        return self.hub.data or self.state.get("hub") or {}

    async def async_load(self) -> None:
        stored = await self.store.async_load()
        if stored is None:
            stored = await self._import_legacy()
        self.state.update(stored or {})
        # Installs from before this flag existed already have a full history.
        self.state.setdefault("baseline_done", bool(self.state.get("known") and self.state.get("scan")))
        self.oui = await self.hass.async_add_executor_job(load_oui)
        self.scan.opts = self.state.get("nmap_opts")
        if self.state.get("scan"):
            self.scan.async_set_updated_data(self.state["scan"])
        self.entry.async_on_unload(self.hub.async_add_listener(self._on_hub))
        self.entry.async_on_unload(self.scan.async_add_listener(self._on_scan))
        self.rebuild()

    async def _import_legacy(self) -> dict[str, Any] | None:
        """One-off: carry trust, names, watch list, history and scans over from 'network_inventory'."""
        def find() -> list[str]:
            folder = Path(self.hass.config.path(".storage"))
            return sorted((p.name for p in folder.glob(f"{LEGACY_DOMAIN}.*")), reverse=True) if folder.is_dir() else []

        for key in await self.hass.async_add_executor_job(find):
            data = await Store(self.hass, STORAGE_VERSION, key).async_load()
            if data:
                _LOGGER.info("Imported settings and history from %s", key)
                await self.store.async_save(data)
                return data
        return None

    def scan_due(self) -> bool:
        last = (self.state.get("scan") or {}).get("time")
        if not last or not (ts := dt_util.parse_datetime(last)):
            return True
        return dt_util.utcnow() - ts >= self.scan.update_interval

    def start_scan(self) -> None:
        if not self.scan.running:
            self.entry.async_create_background_task(self.hass, self.scan.async_refresh(), f"{DOMAIN} scan")

    async def async_discover(self, now: Any = None) -> None:
        """mDNS + SSDP: what devices say about themselves. Stored per MAC so it survives IP changes."""
        from .discovery import collect

        try:
            by_ip = await collect(self.hass)
        except Exception as err:  # noqa: BLE001 - enrichment is best-effort
            _LOGGER.debug("Discovery failed: %s", err)
            return
        ip_to_mac = {d["ip"]: mac for mac, d in ((self.data or {}).get("devices") or {}).items() if d.get("ip")}
        stored = self.state.setdefault("discovery", {})
        stamp = dt_util.utcnow().isoformat()
        for ip, facts in by_ip.items():
            if mac := ip_to_mac.get(ip):
                stored[mac] = {**facts, "seen": stamp}
        self._save()
        self.rebuild()

    def start_identify(self, mac: str) -> None:
        """Deep-identify one device in the background (button in the card)."""
        if mac in self.identifying:
            return
        self.identifying.add(mac)
        self.rebuild()
        self.entry.async_create_background_task(self.hass, self._identify(mac), f"{DOMAIN} identify {mac}")

    async def _identify(self, mac: str) -> None:
        from .deep import identify

        try:
            ip = ((self.data or {}).get("devices", {}).get(mac) or {}).get("ip")
            if not ip:
                return
            result = await identify(ip, self.scan.opts)
            self.state.setdefault("deep", {})[mac] = {**result, "ip": ip, "time": dt_util.utcnow().isoformat()}
            found = ", ".join(f"{k} {result[k]}" for k in ("name", "manufacturer", "model", "os") if result.get(k))
            self.log("identify", f"Identified {ip}: {found or 'nothing new'}", mac)
            self._save()
        except Exception:
            _LOGGER.exception("Identifying %s failed", mac)
        finally:
            self.identifying.discard(mac)
            self.rebuild()

    @property
    def adguard_configured(self) -> bool:
        return bool(_opt(self.entry, CONF_ADGUARD_URL, None))

    def start_egress(self, mac: str) -> None:
        """Pull one device's recent DNS lookups from AdGuard (button in the card)."""
        if mac in self.egressing or not self.adguard_configured:
            return
        self.egressing.add(mac)
        self.rebuild()
        self.entry.async_create_background_task(self.hass, self._egress(mac), f"{DOMAIN} egress {mac}")

    async def _egress(self, mac: str) -> None:
        from .egress import egress

        try:
            ip = ((self.data or {}).get("devices", {}).get(mac) or {}).get("ip")
            if not ip:
                return
            result = await egress(
                async_get_clientsession(self.hass),
                _opt(self.entry, CONF_ADGUARD_URL, ""),
                _opt(self.entry, CONF_ADGUARD_USERNAME, ""),
                _opt(self.entry, CONF_ADGUARD_PASSWORD, ""),
                ip,
            )
            self.state.setdefault("egress", {})[mac] = {**result, "ip": ip, "time": dt_util.utcnow().isoformat()}
            self.log("egress", f"Egress for {ip}: {result['unique']} domains, {result['blocked']} blocked", mac)
            self._save()
        except Exception as err:  # noqa: BLE001 - surface the reason, never crash
            _LOGGER.warning("Egress lookup for %s failed: %s", mac, err)
            self.state.setdefault("egress", {})[mac] = {"error": str(err)[:200], "time": dt_util.utcnow().isoformat()}
        finally:
            self.egressing.discard(mac)
            self.rebuild()

    async def async_egress_watch(self, now: Any = None) -> None:
        """Baseline each device's DNS lookups from AdGuard and alert on brand-new domains."""
        if not self.adguard_configured or not _opt(self.entry, CONF_EGRESS_WATCH, DEFAULT_EGRESS_WATCH):
            return
        from .egress import egress

        devices = (self.data or {}).get("devices", {})
        targets = [(mac, d) for mac, d in devices.items() if d.get("connected") and d.get("ip")][:80]
        if not targets:
            return
        session = async_get_clientsession(self.hass)
        url = _opt(self.entry, CONF_ADGUARD_URL, "")
        user = _opt(self.entry, CONF_ADGUARD_USERNAME, "")
        pw = _opt(self.entry, CONF_ADGUARD_PASSWORD, "")
        notify = _opt(self.entry, CONF_NOTIFY, DEFAULT_NOTIFY)
        seen_all = self.state.setdefault("egress_seen", {})
        stamp = dt_util.utcnow().isoformat()
        changed = False
        for mac, d in targets:
            try:
                res = await egress(session, url, user, pw, d["ip"], limit=500, top=2000)
            except Exception as err:  # noqa: BLE001 - one device failing must not stop the sweep
                _LOGGER.debug("Egress watch for %s failed: %s", mac, err)
                continue
            domains = sorted({x["host"] for x in res["domains"]})
            blocked = sorted({x["host"] for x in res["domains"] if x["blocked"]})
            rec = seen_all.get(mac)
            if rec is None:  # first sighting establishes the baseline silently
                seen_all[mac] = {"domains": domains[-1000:], "blocked": blocked, "ts": stamp}
                changed = True
                continue
            base = set(rec.get("domains", []))
            new = [x for x in domains if x not in base]
            if blocked != rec.get("blocked"):
                rec["blocked"] = blocked
                changed = True
            rec["ts"] = stamp
            if new:
                rec["domains"] = sorted(base.union(domains))[-1000:]
                changed = True
                self.log("new_egress", f"{d['name']}: new domain(s) {', '.join(new[:5])}", mac)
                self.hass.bus.async_fire(
                    EVENT_NEW_EGRESS,
                    {"mac": mac, "name": d["name"], "ip": d["ip"], "new_domains": new[:50]},
                )
                if notify:
                    self._notify(f"egress_{mac}", "Device contacting a new domain", d, "New: " + ", ".join(new[:5]))
        if changed:
            self._save()
            self.rebuild()

    async def async_check_exposure(self, now: Any = None) -> None:
        """What the internet sees on the public IP (Shodan InternetDB, refreshed every few days by Shodan)."""
        from .discovery import exposure

        ip = (self._hub_data().get("hub") or {}).get("wan_ip")
        if not ip or not _opt(self.entry, CONF_INTERNET_CHECK, True):
            return
        try:
            result = await exposure(async_get_clientsession(self.hass), ip)
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("Exposure lookup failed: %s", err)
            return
        prev = self.state.get("exposure") or {}
        self.state["exposure"] = {**result, "ip": ip, "time": dt_util.utcnow().isoformat()}
        new_ports = sorted(set(result["ports"]) - set(prev.get("ports", []))) if prev.get("ip") == ip else []
        if new_ports:
            self.log("exposure", f"Newly visible from the internet: ports {', '.join(map(str, new_ports))}")
        self._save()
        self.rebuild()

    def start_enrichment(self) -> None:
        self.entry.async_create_background_task(self.hass, self.async_discover(), f"{DOMAIN} discovery")
        self.entry.async_create_background_task(self.hass, self.async_check_exposure(), f"{DOMAIN} exposure")
        self.entry.async_on_unload(async_track_time_interval(self.hass, self.async_discover, timedelta(hours=1)))
        self.entry.async_on_unload(async_track_time_interval(self.hass, self.async_check_exposure, timedelta(hours=12)))
        self.entry.async_on_unload(async_track_time_interval(self.hass, self.async_egress_watch, timedelta(hours=1)))
        self.entry.async_on_unload(async_call_later(self.hass, 180, self.async_egress_watch))

    @callback
    def _on_hub(self) -> None:
        fresh = self.hub.last_update_success and self.hub.data is not None and self.hub.data is not self._hub_seen
        if fresh:
            self._hub_seen = self.hub.data
            self._hub_alerts(self.hub.data)
            self._update_hub_device(self.hub.data.get("hub") or {})
            prev = self.state.get("hub") or {}
            if _presence(prev) != _presence(self.hub.data) or prev.get("hub") != self.hub.data.get("hub"):
                self.state["hub"] = self.hub.data
                self._save()
            # First install: no subnet existed until the Hub answered.
            if self.scan.data is None and not self._scan_kicked:
                self._scan_kicked = True
                self.start_scan()
        self.rebuild()

    @callback
    def _on_scan(self) -> None:
        if self.scan.last_update_success and self.scan.data and self.scan.data is not self.state.get("scan"):
            self.state["scan"] = self.scan.data
            self.state["nmap_opts"] = self.scan.data.get("opts")
            self._save()
        self.rebuild()

    def _save(self) -> None:
        self.store.async_delay_save(lambda: self.state, 5)

    # -- user actions ------------------------------------------------------------------

    @property
    def acknowledged(self) -> set[str]:
        return set(self.state.get("ack", []))

    def set_ack(self, keys: set[str], add: bool) -> None:
        ack = self.acknowledged
        self.state["ack"] = sorted(ack | keys if add else ack - keys)
        self._save()
        self.rebuild()

    def set_meta(self, mac: str, **changes: Any) -> None:
        meta = self.state.setdefault("meta", {}).setdefault(mac, {})
        for key, value in changes.items():
            if value in (None, ""):
                meta.pop(key, None)
            else:
                meta[key] = value
        if mac in self.state.get("known", {}) and changes.get("watch") is False:
            self.state["known"][mac].pop("offline_alerted", None)
        self._save()
        self.rebuild()

    def trust_all(self, connected_only: bool = True) -> int:
        n = 0
        for mac, d in (self.data or {}).get("devices", {}).items():
            if (d["connected"] or not connected_only) and not d["trusted"]:
                self.state.setdefault("meta", {}).setdefault(mac, {})["trusted"] = True
                n += 1
        self._save()
        self.rebuild()
        return n

    # -- merge -------------------------------------------------------------------------

    @callback
    def rebuild(self) -> None:
        hub_data = self._hub_data()
        hub = hub_data.get("hub") or {}
        hub_ok = self.hub.last_update_success and self.hub.data is not None
        hub_hosts = hub_data.get("hosts", {}) if hub_data.get("hosts_available") else {}
        scan = self.scan.data or self.state.get("scan") or {}
        raw_scan = scan.get("hosts") or {}
        scan_hosts = {k: v for k, v in raw_scan.items() if not k.startswith("ip:")}
        # Hosts nmap saw without a MAC (e.g. the scanning machine) are matched to Hub hosts by IP.
        for mac, h in hub_hosts.items():
            if mac not in scan_hosts and h.get("ip") and (s := raw_scan.get(f"ip:{h['ip']}")):
                scan_hosts[mac] = s
        dev_reg = dr.async_get(self.hass)
        area_reg = ar.async_get(self.hass)
        try:
            index = build_index(self.hass, self.entry.entry_id)
        except Exception:  # identification must never stop the inventory
            _LOGGER.exception("Matching against Home Assistant devices failed; continuing without it")
            index = None
        ack = self.acknowledged
        metas = self.state.get("meta", {})
        disc_all = self.state.get("discovery", {})
        deep_all = self.state.get("deep", {})
        egress_all = self.state.get("egress", {})
        updates: dict[str, list[str]] = {}
        for ent in er.async_get(self.hass).entities.values():
            if ent.domain == "update" and ent.device_id and not ent.disabled_by:
                updates.setdefault(ent.device_id, []).append(ent.entity_id)
        devices: dict[str, dict[str, Any]] = {}

        for mac in set(hub_hosts) | set(scan_hosts):
            h, s, meta = hub_hosts.get(mac, {}), scan_hosts.get(mac, {}), metas.get(mac, {})
            ip = h.get("ip") or s.get("ip")
            deep = deep_all.get(mac, {})
            # A deep identify answers better than hourly discovery for the fields it found.
            disc = {**disc_all.get(mac, {}), **{k: deep[k] for k in DEEP_KEYS if deep.get(k)}}
            match = index.match(mac, ip, disc.get("local_ids")) if index else None
            ha_dev = match.device if match else None
            own = dev_reg.async_get_device_by_identifier((DOMAIN, mac), self.entry.entry_id)
            ha_name = match.name if match else None
            # DHCP can hand an IP to another device: an IP match only names otherwise nameless hosts.
            strong = bool(match and match.source != "ip")
            vendor = s.get("vendor") or oui_vendor(self.oui, mac)
            ports = s.get("ports", [])
            upd = self._update_info(updates.get(ha_dev.id, []) if ha_dev else [])
            extra = [(k, lvl, label, p["port"]) for p in ports for k, lvl, label in version_findings(p)]
            extra += [f for p in ports for f in posture_findings(p)]
            watched = (self.state.get("egress_seen") or {}).get(mac)
            if watched and watched.get("blocked"):
                blk = watched["blocked"]
                extra.append(("egress_blocked", "low",
                              f"Contacted {len(blk)} blocked domain(s): {', '.join(blk[:3])}", None))
            if upd and upd["available"]:
                extra.append(("fw", "low", f"Firmware update available: {upd['installed']} -> {upd['latest']}", None))
            risk, findings = assess(mac, ip, ports, hub.get("port_forwards", []), hub.get("dmz_ip"), ack, extra)
            randomized = is_randomized_mac(mac)
            fallback = f"{_fallback_label(vendor, randomized, disc)} {mac[-5:].replace(':', '')}"
            name = (
                meta.get("name") or (own and own.name_by_user) or (strong and ha_name) or disc.get("name")
                or h.get("name") or s.get("hostname") or disc.get("mdns_name") or ha_name or fallback
            )
            model = (ha_dev and ha_dev.model) or disc.get("model") or disc.get("model_number")
            connected = h["connected"] if h else bool(s)
            guessed = disc.get("type_hint") or guess_type(
                vendor, f"{name} {model or ''} {h.get('hub_type') or ''} {' '.join(disc.get('services', []))}",
                h.get("hostname") or s.get("hostname"), ports,
            )
            area_id = (own and own.area_id) or (ha_dev and ha_dev.area_id)
            area = area_reg.async_get_area(area_id) if area_id else None
            devices[mac] = {
                "mac": mac,
                "name": name,
                "ip": ip,
                "vendor": vendor,
                "hostname": h.get("hostname") or s.get("hostname"),
                "connected": connected,
                "interface": h.get("interface"),
                "band": h.get("band"),
                "ssid": h.get("ssid"),
                "rssi": h.get("rssi"),
                "speed": h.get("speed"),
                "weak_signal": bool(connected and h.get("band") and h.get("rssi") is not None and h["rssi"] < WEAK_RSSI),
                "ports": ports,
                "scanned": bool(s),
                "risk": risk,
                "findings": findings,
                "randomized_mac": randomized,
                "type": meta.get("type") or guessed,
                "type_guessed": not meta.get("type"),
                "area": area.name if area else None,
                "model": model,
                "manufacturer": (ha_dev and ha_dev.manufacturer) or disc.get("manufacturer"),
                "firmware": (ha_dev and ha_dev.sw_version) or disc.get("esphome") or disc.get("firmware"),
                "os": disc.get("os"),
                "identify": {k: deep.get(k) for k in ("time", "evidence", "ports", "os", "firmware")} if deep else None,
                "identifying": mac in self.identifying,
                "egress": egress_all.get(mac),
                "egressing": mac in self.egressing,
                "adguard": self.adguard_configured,
                "update": upd,
                "services": disc.get("services", []),
                "discovered": {k: v for k, v in disc.items() if k not in ("services", "seen")} or None,
                "trusted": bool(meta.get("trusted")),
                "watch": bool(meta.get("watch")),
                "watch_minutes": meta.get("watch_minutes", DEFAULT_WATCH_MINUTES),
                "ha_device_id": ha_dev.id if ha_dev else None,
                "ha_device_name": ha_name,
                "identified_by": match.source if match else None,
                "device_id": own.id if own else None,
            }

        self._track(devices, hub_ok)
        self._sync_issues(devices)
        new_macs = [mac for mac, d in devices.items() if self._ensure_device(d)]
        score, grade, issues = compute_score(list(devices.values()), hub, self.state.get("exposure"))
        self.async_set_updated_data(
            {
                "devices": devices,
                "score": score,
                "grade": grade,
                "issues": issues,
                "log": self.state.get("log", [])[:100],
                "events": hub_data.get("events", []),
                "exposure": self.state.get("exposure"),
                "hub": hub,
                "hub_available": hub_ok,
                "host_fields": hub_data.get("host_fields"),
                "scan_time": scan.get("time"),
                "scan_duration": scan.get("duration"),
                "scan_opts": scan.get("opts"),
                "scan_running": self.scan.running,
                "scan_error": None if self.scan.last_update_success else str(self.scan.last_exception or ""),
            }
        )
        if new_macs:
            async_dispatcher_send(self.hass, SIGNAL_NEW_DEVICES.format(self.entry.entry_id))

    def _sync_issues(self, devices: dict[str, dict[str, Any]]) -> None:
        """Surface cleartext-login posture findings as Home Assistant Repairs issues."""
        wanted: dict[str, dict[str, Any]] = {}
        for mac, d in devices.items():
            if any("plain HTTP" in f["label"] and not f["acknowledged"] for f in d["findings"]):
                wanted[f"cleartext_{mac}"] = {"name": d["name"], "ip": d["ip"] or "no IP"}
        for issue_id in self._issues - set(wanted):
            ir.async_delete_issue(self.hass, DOMAIN, issue_id)
        for issue_id, ph in wanted.items():
            ir.async_create_issue(
                self.hass, DOMAIN, issue_id,
                is_fixable=False, severity=ir.IssueSeverity.WARNING,
                translation_key="cleartext_login", translation_placeholders=ph,
            )
        self._issues = set(wanted)

    # -- history and alerts ------------------------------------------------------------

    def _track(self, devices: dict[str, dict[str, Any]], hub_ok: bool) -> None:
        known: dict[str, dict] = self.state.setdefault("known", {})
        # Until the Hub list and one scan attempt are in, everything seen is the starting inventory.
        baseline = not self.state.get("baseline_done")
        notify = _opt(self.entry, CONF_NOTIFY, DEFAULT_NOTIFY)
        now_dt = dt_util.utcnow()
        now = now_dt.isoformat()
        changed = False

        for mac, d in devices.items():
            ports = sorted(p["port"] for p in d["ports"])
            k = known.get(mac)
            if k is None:
                k = known[mac] = {"first_seen": now, "last_seen": None, "ports": ports, "scanned": d["scanned"], "risk": d["risk"]}
                changed = True
                if not baseline:
                    self._fire(EVENT_NEW_DEVICE, d)
                    if notify:
                        self._notify(f"new_{mac}", "New device on your network", d, "Not trusted yet: review it on the Network map.")
            else:
                if d["scanned"]:
                    new = sorted(set(ports) - set(k.get("ports", [])))
                    if new and k.get("scanned") and not baseline:
                        self._fire(EVENT_NEW_PORT, d, new_ports=new)
                        if notify and d["trusted"]:
                            self._notify(f"port_{mac}", "New open port on a trusted device", d, f"Newly open: {', '.join(map(str, new))}")
                    if ports != k.get("ports") or not k.get("scanned"):
                        k["ports"], k["scanned"] = ports, True
                        changed = True
                if rank(d["risk"]) > rank(k.get("risk", "ok")) and not baseline:
                    self._fire(EVENT_RISK_INCREASED, d, previous=k.get("risk"))
                    if notify and d["risk"] == "high":
                        self._notify(f"risk_{mac}", "High-risk device on your network", d)
                if d["risk"] != k.get("risk"):
                    k["risk"] = d["risk"]
                    changed = True

            # Presence and the watch list (only trust Hub presence while it's answering).
            if d["connected"]:
                if not k.get("last_seen") or now[:15] != k["last_seen"][:15]:
                    k["last_seen"] = now  # ~10 min resolution keeps saves cheap
                    changed = True
                if k.pop("offline_since", None):
                    changed = True
                    if k.pop("offline_alerted", None):
                        self._fire(EVENT_DEVICE_ONLINE, d)
                        persistent_notification.async_dismiss(self.hass, f"{DOMAIN}_offline_{mac}")
            elif hub_ok:
                if not k.get("offline_since"):
                    k["offline_since"] = now
                    changed = True
                since = dt_util.parse_datetime(k["offline_since"])
                if d["watch"] and not k.get("offline_alerted") and since and now_dt - since >= timedelta(minutes=d["watch_minutes"]):
                    k["offline_alerted"] = True
                    changed = True
                    self._fire(EVENT_DEVICE_OFFLINE, d, offline_since=k["offline_since"])
                    if notify:
                        self._notify(f"offline_{mac}", "Watched device offline", d, f"Off the network since {_local(k['offline_since'])}.")
            d["first_seen"], d["last_seen"] = k["first_seen"], k.get("last_seen")
            d["offline_since"] = k.get("offline_since")
            d["offline_alert"] = bool(k.get("offline_alerted"))
        if baseline and hub_ok and (self.scan.data is not None or self.scan.last_exception is not None):
            self.state["baseline_done"] = True
            changed = True
        if changed:
            self._save()

    def _hub_alerts(self, data: dict[str, Any]) -> None:
        """Hub config changes (port forwards, UPnP, DMZ) and failed admin logins."""
        notify = _opt(self.entry, CONF_NOTIFY, DEFAULT_NOTIFY)
        hub = data.get("hub") or {}
        config = {
            "port_forwards": sorted(
                (f"{r['protocol']} {r['external_start_port']}-{r['external_end_port']} -> {r['local_address']}"
                 f"{'' if r['enabled'] else ' (off)'}") for r in hub.get("port_forwards", [])
            ),
            "upnp": hub.get("upnp"),
            "dmz": hub.get("dmz_ip") if hub.get("dmz_enabled") else None,
        }
        prev = self.state.get("hub_config")
        if prev is not None and prev != config:
            changes = [k for k in config if config[k] != prev.get(k)]
            self.hass.bus.async_fire(EVENT_HUB_CONFIG_CHANGED, {"changed": changes, "before": prev, "after": config})
            self.log("hub_config_changed", "Hub settings changed: " + ", ".join(changes))
            if notify:
                lines = [f"- **{k}**: {prev.get(k)} → {config[k]}" for k in changes]
                persistent_notification.async_create(
                    self.hass, "\n".join(lines), "Virgin Media Hub settings changed", f"{DOMAIN}_hubcfg"
                )
        if prev != config:
            self.state["hub_config"] = config
            self._save()

        last = self.state.get("last_event_time")
        events = [e for e in data.get("events", []) if e.get("time")]
        newest = max((e["time"] for e in events), default=last or "")  # "" = baseline taken, log empty
        if last is not None:
            for e in events:
                msg = (e.get("message") or "").lower()
                if e["time"] > last and "login" in msg and ("fail" in msg or "invalid" in msg):
                    self.hass.bus.async_fire(EVENT_HUB_LOGIN_FAILED, e)
                    self.log("hub_login_failed", f"Failed Hub login: {e['message']}")
                    if notify:
                        persistent_notification.async_create(
                            self.hass, f"{_local(e['time'])}: {e['message']}", "Failed Hub admin login", f"{DOMAIN}_login_{e['time']}"
                        )
        if newest != last:
            self.state["last_event_time"] = newest
            self._save()

    async def async_send_digest(self, period: str = "day") -> None:
        data = self.data or {}
        since = self.state.get("digest_last")
        entries = [e for e in self.state.get("log", []) if not since or e["time"] > since]
        counts: dict[str, int] = {}
        for e in entries:
            counts[e["kind"]] = counts.get(e["kind"], 0) + 1
        top = [i for i in data.get("issues", []) if i["level"] in ("high", "medium")][:5]
        online = sum(1 for d in data.get("devices", {}).values() if d["connected"])
        lines = [f"Score {data.get('score', '?')}/100 ({data.get('grade', '?')}), {online} devices online."]
        labels = {
            "new_device": "new devices", "device_offline": "watched devices went offline", "new_port": "new open ports",
            "risk_increased": "risk increases", "hub_config_changed": "Hub setting changes", "hub_login_failed": "failed Hub logins",
        }
        if counts:
            lines.append("Since last report: " + ", ".join(f"{n} {labels.get(k, k)}" for k, n in counts.items() if k in labels))
        else:
            lines.append("Nothing new since the last report.")
        lines += [f"- {e['text']}" for e in entries if e["kind"] in ("new_device", "hub_login_failed", "hub_config_changed")][:8]
        if top:
            lines.append("To fix:")
            lines += [f"- {i['title']}" for i in top]
        title = f"Network {'weekly' if period == 'week' else 'daily'} report"
        message = "\n".join(lines)
        service = (_opt(self.entry, CONF_NOTIFY_SERVICE, "") or "").removeprefix("notify.")
        if service and self.hass.services.has_service("notify", service):
            await self.hass.services.async_call("notify", service, {"title": title, "message": message})
        else:
            persistent_notification.async_create(self.hass, message, title, f"{DOMAIN}_digest")
        self.state["digest_last"] = dt_util.utcnow().isoformat()
        self._save()

    def _update_info(self, entity_ids: list[str]) -> dict[str, Any] | None:
        """The matched HA device's update entities: is any firmware update pending?"""
        best = None
        for eid in entity_ids:
            st = self.hass.states.get(eid)
            if st is None or st.state not in ("on", "off"):
                continue
            info = {
                "entity": eid, "available": st.state == "on", "title": st.attributes.get("title"),
                "installed": st.attributes.get("installed_version"), "latest": st.attributes.get("latest_version"),
            }
            if best is None or (info["available"] and not best["available"]):
                best = info
        return best

    def _update_hub_device(self, info: dict[str, Any]) -> None:
        dev_reg = dr.async_get(self.hass)
        if not self.hub_device_id or not (dev := dev_reg.async_get(self.hub_device_id)):
            return
        name = f"Virgin Media Hub ({info.get('model') or 'gateway'})"
        if (dev.name, dev.sw_version) != (name, info.get("firmware")):
            dev_reg.async_update_device(
                dev.id, name=name, model=info.get("model"), sw_version=info.get("firmware"),
                hw_version=info.get("hardware"),
            )

    def _ensure_device(self, d: dict[str, Any]) -> bool:
        """Create/refresh our device for this MAC. Returns True if it was just created."""
        dev_reg = dr.async_get(self.hass)
        own = dev_reg.async_get_device_by_identifier((DOMAIN, d["mac"]), self.entry.entry_id)
        model = d["type"].title() if not d["type_guessed"] else None
        if own is None:
            own = dev_reg.async_get_or_create(
                config_entry_id=self.entry.entry_id,
                connections={(MAC, d["mac"])},
                identifiers={(DOMAIN, d["mac"])},
                name=d["name"],
                manufacturer=d["vendor"],
                model=model,
                via_device_id=self.hub_device_id,
            )
            d["device_id"] = own.id
            return True
        if not own.name_by_user and (own.name, own.manufacturer, own.model) != (d["name"], d["vendor"], model):
            dev_reg.async_update_device(own.id, name=d["name"], manufacturer=d["vendor"], model=model)
        return False

    def log(self, kind: str, text: str, mac: str | None = None) -> None:
        entry = {"time": dt_util.utcnow().isoformat(), "kind": kind, "text": text, "mac": mac}
        self.state["log"] = [entry, *self.state.get("log", [])][:300]
        self._save()

    def _fire(self, event: str, d: dict[str, Any], **extra: Any) -> None:
        kind = event.removeprefix(f"{DOMAIN}_")
        text = {
            "new_device": f"New device: {d['name']} ({d['ip']}, {d['vendor'] or 'unknown vendor'})",
            "new_port": f"{d['name']}: new open port(s) {', '.join(map(str, extra.get('new_ports', [])))}",
            "risk_increased": f"{d['name']}: risk {extra.get('previous')} -> {d['risk']}",
            "device_offline": f"{d['name']} went offline",
            "device_online": f"{d['name']} is back online",
        }.get(kind, f"{kind}: {d['name']}")
        self.log(kind, text, d["mac"])
        self.hass.bus.async_fire(
            event,
            {
                "mac": d["mac"], "name": d["name"], "ip": d["ip"], "vendor": d["vendor"], "type": d["type"],
                "trusted": d["trusted"], "risk": d["risk"],
                "findings": [f["label"] for f in d["findings"] if not f["acknowledged"]],
                **extra,
            },
        )

    def _notify(self, nid: str, title: str, d: dict[str, Any], extra: str | None = None) -> None:
        lines = [f"**{d['name']}** — {d['ip'] or 'no IP'} — {d['vendor'] or 'unknown vendor'} — `{d['mac']}`"]
        lines += [f"- {f['level'].upper()}: {f['label']}" for f in d["findings"] if not f["acknowledged"]]
        if extra:
            lines.append(extra)
        persistent_notification.async_create(self.hass, "\n".join(lines), title, f"{DOMAIN}_{nid}")


def _presence(data: dict[str, Any]) -> dict[str, tuple]:
    return {m: (h.get("connected"), h.get("ip"), h.get("name")) for m, h in (data.get("hosts") or {}).items()}


def _local(iso: str) -> str:
    ts = dt_util.parse_datetime(iso)
    return dt_util.as_local(ts).strftime("%a %H:%M") if ts else iso
