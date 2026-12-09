"""Config, reauth and options flows."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_HOST, CONF_PASSWORD
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.service_info.ssdp import SsdpServiceInfo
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
    CONF_DIGEST,
    CONF_DIGEST_TIME,
    CONF_EGRESS_WATCH,
    CONF_INTERNET_CHECK,
    CONF_NOTIFY,
    CONF_NOTIFY_SERVICE,
    CONF_SCAN_INTERVAL_HOURS,
    CONF_SUBNET,
    CONF_TOP_PORTS,
    DEFAULT_DIGEST,
    DEFAULT_DIGEST_TIME,
    DEFAULT_EGRESS_WATCH,
    DEFAULT_HOST,
    DEFAULT_NOTIFY,
    DEFAULT_SCAN_INTERVAL_HOURS,
    DEFAULT_TOP_PORTS,
    DOMAIN,
)


async def _validate(hass: HomeAssistant, host: str, password: str) -> tuple[str | None, str | None]:
    """Return (error key, model)."""
    client = LibertyGatewayClient(host, password, session=async_get_clientsession(hass, verify_ssl=False))
    try:
        await client.login()
        try:
            info = await client.get_system_info()
        finally:
            await client.logout()
    except GatewayLockoutError:
        return "locked_out", None
    except GatewayAuthError:
        return "invalid_auth", None
    except GatewaySessionBusyError:
        return "session_busy", None
    except GatewayError:
        return "cannot_connect", None
    return None, info.model_name


class NetworkInventoryConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1
    _discovered_host: str | None = None

    async def async_step_ssdp(self, discovery_info: SsdpServiceInfo) -> ConfigFlowResult:
        """The Virgin Media / Sagemcom gateway advertises itself over UPnP."""
        host = urlparse(discovery_info.ssdp_location or "").hostname
        if not host:
            return self.async_abort(reason="cannot_connect")
        await self.async_set_unique_id(host)
        self._abort_if_unique_id_configured(updates={CONF_HOST: host})
        self._discovered_host = host
        self.context["title_placeholders"] = {"name": f"Virgin Media Hub ({host})"}
        return await self.async_step_user()

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input:
            await self.async_set_unique_id(user_input[CONF_HOST])
            self._abort_if_unique_id_configured()
            err, model = await _validate(self.hass, user_input[CONF_HOST], user_input[CONF_PASSWORD])
            if err:
                errors["base"] = err
            else:
                return self.async_create_entry(title=f"Network ({model or user_input[CONF_HOST]})", data=user_input)
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema(
                    {
                        vol.Required(CONF_HOST): str,
                        vol.Required(CONF_PASSWORD): selector.TextSelector(
                            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
                        ),
                    }
                ),
                user_input or {CONF_HOST: self._discovered_host or DEFAULT_HOST},
            ),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        entry = self._get_reauth_entry()
        if user_input:
            err, _ = await _validate(self.hass, entry.data[CONF_HOST], user_input[CONF_PASSWORD])
            if not err:
                return self.async_update_reload_and_abort(entry, data_updates=user_input)
            errors["base"] = err
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_PASSWORD): selector.TextSelector(
                        selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
                    )
                }
            ),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return NetworkInventoryOptionsFlow()


class NetworkInventoryOptionsFlow(OptionsFlow):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            for key in (CONF_SUBNET, CONF_NOTIFY_SERVICE, CONF_ADGUARD_URL, CONF_ADGUARD_USERNAME, CONF_ADGUARD_PASSWORD):
                if not user_input.get(key):
                    user_input.pop(key, None)
            return self.async_create_entry(data=user_input)
        opts = self.config_entry.options
        notify_services = sorted(f"notify.{s}" for s in self.hass.services.async_services_for_domain("notify"))
        schema = vol.Schema(
            {
                vol.Optional(CONF_SUBNET): str,
                vol.Required(CONF_SCAN_INTERVAL_HOURS, default=DEFAULT_SCAN_INTERVAL_HOURS): selector.NumberSelector(
                    selector.NumberSelectorConfig(min=1, max=48, step=1, mode=selector.NumberSelectorMode.BOX)
                ),
                vol.Required(CONF_TOP_PORTS, default=str(DEFAULT_TOP_PORTS)): selector.SelectSelector(
                    selector.SelectSelectorConfig(options=["100", "200", "1000"])
                ),
                vol.Required(CONF_NOTIFY, default=DEFAULT_NOTIFY): bool,
                vol.Optional(CONF_NOTIFY_SERVICE): selector.SelectSelector(
                    selector.SelectSelectorConfig(options=notify_services, custom_value=True)
                ),
                vol.Required(CONF_DIGEST, default=DEFAULT_DIGEST): selector.SelectSelector(
                    selector.SelectSelectorConfig(options=["off", "daily", "weekly"], translation_key=CONF_DIGEST)
                ),
                vol.Required(CONF_DIGEST_TIME, default=DEFAULT_DIGEST_TIME): selector.TimeSelector(),
                vol.Required(CONF_INTERNET_CHECK, default=True): bool,
                vol.Optional(CONF_ADGUARD_URL): str,
                vol.Optional(CONF_ADGUARD_USERNAME): str,
                vol.Optional(CONF_ADGUARD_PASSWORD): selector.TextSelector(
                    selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
                ),
                vol.Required(CONF_EGRESS_WATCH, default=DEFAULT_EGRESS_WATCH): bool,
            }
        )
        return self.async_show_form(
            step_id="init",
            data_schema=self.add_suggested_values_to_schema(
                schema, {**opts, CONF_TOP_PORTS: str(opts.get(CONF_TOP_PORTS, DEFAULT_TOP_PORTS))}
            ),
        )
