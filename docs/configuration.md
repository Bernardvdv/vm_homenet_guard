# Configuration

## Setup fields

| Field | Description |
|---|---|
| **Hub address** | IP or hostname of the Hub, normally `192.168.0.1`. |
| **Hub admin password** | The password you use on the Hub's web page. |

Errors you may see while setting up:

| Error | Meaning / fix |
|---|---|
| *Wrong password* | Check the password on the Hub label or the one you set. |
| *Someone is logged in to the Hub* | Close the Hub web page everywhere (or wait ~15 minutes for the session to expire). |
| *The Hub has locked logins* | Too many wrong passwords. Wait a few minutes; the integration won't retry while locked. |
| *Can't reach the Hub* | Wrong address, or Home Assistant isn't on the Hub's LAN. |

If the password changes later, Home Assistant raises a **re-authentication** prompt; enter the new password there.

## Options

*Settings → Devices & services → VM HomeNet Guard → Configure*

| Option | Default | Description |
|---|---|---|
| **Subnet to scan** | from the Hub | CIDR to port-scan, e.g. `192.168.0.0/24`. Leave blank to use the Hub's LAN settings. |
| **Port scan every (hours)** | `6` | 1–48. A scan of ~60 devices takes 5–15 minutes. |
| **Ports per host** | `200` | nmap's top 100 / 200 / 1000 ports. More ports = slower scans, more findings. |
| **Notify on new devices and new high risks** | on | Persistent notifications (or your phone, below) for new devices, new high risks, watched devices offline, Hub setting changes, failed Hub logins, new open ports on trusted devices. |
| **Send notifications and reports to** | blank | A `notify.*` service such as `notify.mobile_app_pixel_8`. Blank = Home Assistant notifications. Used for the report. |
| **Network report** | `daily` | `off`, `daily` or `weekly` (Mondays). |
| **Report time** | `08:00` | Local time the report is sent. |
| **Check what the internet can see** | on | Sends your public IP to Shodan InternetDB every 12 hours to see which ports the internet can reach. Turn off if you'd rather nothing leaves your network. |
| **AdGuard Home URL** | blank | e.g. `http://192.168.0.124:8080`. When set, each device panel gets a **Show egress** button that lists the domains the device has looked up, from AdGuard's query log. Blank = no egress button. |
| **AdGuard username / password** | blank | AdGuard admin login, used for the query-log API. |
| **Watch egress** | off | When on (and AdGuard set), checks each connected device's lookups hourly and fires `vm_homenet_guard_new_egress` the first time a device contacts a new domain; domains AdGuard blocked are flagged as a low finding. The first check per device just records a baseline. |

### Egress (DNS lookups)

With AdGuard Home as your network's DNS resolver, **Show egress** on a device reads back the domains that device has recently contacted — useful for spotting a device phoning home somewhere unexpected. It only reads AdGuard's existing log for that device's IP; nothing is sent to the device and no traffic is intercepted. Devices only appear if they actually use AdGuard for DNS (set at the Hub's DHCP, or manually on the device).

Changing options reloads the integration.

## Per-device settings

Set from the card's device panel, or with the [`set_device`](actions.md#set_device) action:

| Setting | Description |
|---|---|
| **Name** | Display name. Blank = automatic (HA device name → mDNS/UPnP name → Hub name → hostname → vendor + MAC suffix). |
| **Type** | camera, doorbell, plug, light, speaker, tv, console, computer, phone, tablet, watch, server, network, hub, iot, appliance, printer, vacuum, energy, other. Blank = guessed. |
| **Trusted** | You know this device. Untrusted online devices lower the score and are highlighted. |
| **Watch** | Notify when the device has been offline for *N* minutes (5–1440, default 10). |

You can also **assign a room**: open the device under *Settings → Devices & services → VM HomeNet Guard → devices* and set its area. If the device is already in Home Assistant through another integration, its area is used automatically. Rooms power the map's **By room** layout.

## Accepting risks

A finding you're happy with (e.g. a database you deliberately expose on your LAN) can be **accepted** from the fix list or device panel, or with [`acknowledge`](actions.md#acknowledge). Accepted findings stay visible (struck through) but stop counting towards the device's risk and the score.
