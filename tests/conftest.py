from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.vm_homenet_guard.scanner import parse_xml

pytest_plugins = "pytest_homeassistant_custom_component"

SCAN_XML = (Path(__file__).parent / "fixtures" / "scan.xml").read_bytes()


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield


def host(mac, ip, name=None, connected=True, band="5g", rssi=-55):
    return SimpleNamespace(
        mac_address=mac.upper(), hostname=name, device_name=None, interface="wifi", connected=connected,
        ip_address=ip, speed=None, band=band, ssid="HomeWiFi", rssi=rssi, ethernet_port=None, device_type=None, raw={"config": {"hostname": name}},
    )


HOSTS = [
    host("ac:41:6a:4a:2a:18", "192.168.0.40", "unknown"),
    host("ec:2b:eb:09:f1:cd", "192.168.0.60", "lounge-tv"),
    host("aa:bb:cc:00:00:01", "192.168.0.48", "office-mbp", band=None),
]


def make_client(hosts):
    c = AsyncMock()
    c.get_hosts.return_value = hosts
    c.get_system_info.return_value = SimpleNamespace(model_name="F3896LG", software_version="LG-RDK_13.7.3", hardware_version="1.1")
    c.get_lan_info.return_value = SimpleNamespace(lan_ip="192.168.0.1", lan_subnet="192.168.0.0", lan_subnet_mask="255.255.255.0")
    c.get_port_forwarding.return_value = [
        SimpleNamespace(enabled=True, protocol="tcp", external_start_port=5432, external_end_port=5432, local_address="192.168.0.48")
    ]
    c.get_upnp.return_value = True
    c.get_dmz.return_value = SimpleNamespace(enabled=False, internal_ip=None)
    c.get_downstream_channels.return_value = [
        SimpleNamespace(channel_type="sc_qam", snr=40.0, power=0.2, corrected_errors=1, uncorrected_errors=7)
    ]
    c.get_upstream_channels.return_value = [SimpleNamespace(t3_timeout=11)]
    c.get_event_log.return_value = []
    c.get_provisioning.return_value = SimpleNamespace(ipv4_address="203.0.113.10", ipv4_gateway="203.0.113.1", ipv4_dns=["194.168.4.100"])
    return c


@pytest.fixture(autouse=True)
def no_network_enrichment():
    """Discovery, exposure and probes touch the real network; tests cover them separately."""
    with (
        patch("custom_components.vm_homenet_guard.discovery.collect", AsyncMock(return_value={})),
        patch("custom_components.vm_homenet_guard.discovery.exposure", AsyncMock(return_value={"ports": [], "vulns": [], "hostnames": [], "tags": [], "cpes": []})),
        patch("custom_components.vm_homenet_guard.coordinator.probe_hosts", AsyncMock()),
    ):
        yield


@pytest.fixture
def client():
    c = make_client(list(HOSTS))
    with (
        patch("custom_components.vm_homenet_guard.coordinator.LibertyGatewayClient", return_value=c),
        patch("custom_components.vm_homenet_guard.config_flow.LibertyGatewayClient", return_value=c),
    ):
        yield c


@pytest.fixture
def scan():
    with patch(
        "custom_components.vm_homenet_guard.coordinator.run_scan",
        AsyncMock(return_value=(parse_xml(SCAN_XML), {"privileged": True, "scripts": False, "version": False, "top": True})),
    ) as m:
        yield m
