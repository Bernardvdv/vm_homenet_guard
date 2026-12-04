from custom_components.vm_homenet_guard.risk import assess, is_randomized_mac
from custom_components.vm_homenet_guard.scanner import build_args, parse_xml

from .conftest import SCAN_XML


def _risk(hosts, mac, fwds=(), ack=frozenset()):
    h = hosts[mac]
    return assess(mac, h["ip"], h["ports"], list(fwds), None, set(ack))


def test_parse_real_scan():
    hosts = parse_xml(SCAN_XML)
    assert len(hosts) == 58
    h = hosts["ac:41:6a:4a:2a:18"]
    assert h["ip"] == "192.168.0.40" and h["vendor"] == "Amazon Technologies"
    assert [p["port"] for p in h["ports"]] == [1080, 8888]
    assert "No authentication" in h["ports"][0]["scripts"]["socks-auth-info"]


def test_risk_levels_from_real_scan():
    hosts = parse_xml(SCAN_XML)
    level, f = _risk(hosts, "ac:41:6a:4a:2a:18")
    assert level == "high" and f[0]["label"] == "Unauthenticated SOCKS proxy"
    assert _risk(hosts, "ec:2b:eb:09:f1:cd")[0] == "high"  # Fire TV ADB
    pi = next(m for m, h in hosts.items() if h["ip"] == "192.168.0.16")
    level, f = _risk(hosts, pi)
    assert level == "medium" and any(x["label"] == "Portainer over plain HTTP" for x in f)
    wled = next(m for m, h in hosts.items() if h["ip"] == "192.168.0.83")
    assert _risk(hosts, wled)[0] == "ok"


def test_port_forward_escalates_and_ack():
    ports = [{"port": 5432, "service": "postgresql", "scripts": {}}]
    fwd = [{"enabled": True, "local_address": "10.0.0.5", "external_start_port": 5432, "external_end_port": 5432, "protocol": "tcp"}]
    level, f = assess("aa:bb", "10.0.0.5", ports, fwd, None, set())
    assert level == "high" and "internet-exposed" in f[0]["label"]
    level, _ = assess("aa:bb", "10.0.0.5", ports, fwd, None, {"aa:bb:5432", "aa:bb:fwd5432"})
    assert level == "ok"


def test_dmz_and_randomized():
    assert assess("m", "1.2.3.4", [], [], "1.2.3.4", set())[0] == "high"
    assert is_randomized_mac("02:60:ff:ef:82:2c") and not is_randomized_mac("ac:41:6a:4a:2a:18")


def test_args_fallback():
    assert build_args("10.0.0.0/24", 200, True)[0] == "-sS"
    assert build_args("10.0.0.0/24", 200, False)[0] == "-sT"


async def test_run_scan_degrades_without_nse(monkeypatch):
    from custom_components.vm_homenet_guard import scanner

    calls = []

    class Proc:
        def __init__(self, args):
            self.args, self.returncode = args, 0

        async def communicate(self):
            if "--script" in self.args:
                self.returncode = 1
                return b"", b"NSE: failed to initialize the script engine:\ncould not locate nse_main.lua"
            return SCAN_XML, b""

    async def fake_exec(binary, *args, **kw):
        calls.append(args)
        return Proc(args)

    monkeypatch.setattr(scanner, "nmap_path", lambda: "/usr/bin/nmap")
    monkeypatch.setattr(scanner.asyncio, "create_subprocess_exec", fake_exec)
    hosts, opts = await scanner.run_scan("192.168.0.0/24", 200, 60)
    assert len(hosts) == 58 and len(calls) == 2
    assert "--script" in calls[0] and "--script" not in calls[1] and "-sV" not in calls[1] and "-sS" in calls[1]
    assert opts == {"privileged": True, "scripts": False, "version": False, "top": True}
    calls.clear()
    await scanner.run_scan("192.168.0.0/24", 200, 60, opts)  # remembered: no failed first attempt
    assert len(calls) == 1
