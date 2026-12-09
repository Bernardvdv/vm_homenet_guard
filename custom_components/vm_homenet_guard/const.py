"""Constants for VM HomeNet Guard."""

from datetime import timedelta

DOMAIN = "vm_homenet_guard"
LEGACY_DOMAIN = "network_inventory"  # previous name; its stored settings are imported once
VERSION = "1.0.0"

CONF_SUBNET = "subnet"
CONF_SCAN_INTERVAL_HOURS = "scan_interval_hours"
CONF_TOP_PORTS = "top_ports"
CONF_NOTIFY = "notify"
CONF_NOTIFY_SERVICE = "notify_service"
CONF_DIGEST = "digest"
CONF_INTERNET_CHECK = "internet_check"
CONF_DIGEST_TIME = "digest_time"
CONF_ADGUARD_URL = "adguard_url"
CONF_ADGUARD_USERNAME = "adguard_username"
CONF_ADGUARD_PASSWORD = "adguard_password"
CONF_EGRESS_WATCH = "egress_watch"
DEFAULT_EGRESS_WATCH = False

DEFAULT_HOST = "192.168.0.1"
DEFAULT_SCAN_INTERVAL_HOURS = 6
DEFAULT_TOP_PORTS = 200
DEFAULT_NOTIFY = True
DEFAULT_DIGEST = "daily"
DEFAULT_DIGEST_TIME = "08:00"

HUB_INTERVAL = timedelta(minutes=5)
SCAN_TIMEOUT = 45 * 60
MAX_STALE_HUB_CYCLES = 2

STORAGE_VERSION = 1

EVENT_NEW_DEVICE = f"{DOMAIN}_new_device"
EVENT_NEW_PORT = f"{DOMAIN}_new_port"
EVENT_RISK_INCREASED = f"{DOMAIN}_risk_increased"
EVENT_DEVICE_OFFLINE = f"{DOMAIN}_device_offline"
EVENT_DEVICE_ONLINE = f"{DOMAIN}_device_online"
EVENT_HUB_CONFIG_CHANGED = f"{DOMAIN}_hub_config_changed"
EVENT_HUB_LOGIN_FAILED = f"{DOMAIN}_hub_login_failed"
EVENT_NEW_EGRESS = f"{DOMAIN}_new_egress"

SIGNAL_NEW_DEVICES = f"{DOMAIN}_new_devices_{{}}"

CARD_URL = f"/{DOMAIN}/homenet-guard-card.js"

RISK_LEVELS = ["ok", "low", "medium", "high"]
