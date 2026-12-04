"""nmap runner and parsers. No Home Assistant imports."""

from __future__ import annotations

import asyncio
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SCRIPTS = "socks-auth-info,http-title"
OUI_PATHS = ("/usr/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes")


class ScanError(Exception):
    """nmap failed or is unavailable."""


def nmap_path() -> str | None:
    return shutil.which("nmap")


# Used when nmap's port-frequency table (nmap-services) isn't installed.
FALLBACK_PORTS = (
    "21,22,23,25,53,80,81,88,110,111,135,139,143,443,445,554,631,1080,1433,1883,1900,2049,2375,2376,3000,3128,"
    "3306,3389,5000,5001,5432,5555,5900,6379,6668,7547,8000,8008,8009,8080,8081,8123,8291,8443,8883,8888,9000,"
    "9090,9100,9200,9443,9999,10000,11211,27017,32400,49152"
)


def build_args(
    subnet: str, top_ports: int, privileged: bool, scripts: bool = True, version: bool = True, top: bool = True
) -> list[str]:
    args = ["-sS" if privileged else "-sT"]
    if version:
        args += ["-sV", "--version-light"]
    args += ["-T4", *(["--top-ports", str(top_ports)] if top else ["-p", FALLBACK_PORTS])]
    args += ["--host-timeout", "180s", "--max-retries", "2"]
    if scripts:
        args += ["--script", SCRIPTS]
    return [*args, "-oX", "-", subnet]


DEFAULT_OPTS = {"privileged": True, "scripts": True, "version": True, "top": True}


async def run_scan(
    subnet: str, top_ports: int, timeout: float, opts: dict[str, bool] | None = None
) -> tuple[dict[str, dict[str, Any]], dict[str, bool]]:
    """Run nmap, dropping features this install lacks. Returns (hosts, options that worked).

    HA's container ships nmap without the NSE engine; -sV needs NSE too, so both go together.
    """
    binary = nmap_path()
    if not binary:
        raise ScanError("nmap binary not found")
    opts = {**DEFAULT_OPTS, **(opts or {})}
    for _ in range(5):
        proc = await asyncio.create_subprocess_exec(
            binary, *build_args(subnet, top_ports, **opts),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout)
        except TimeoutError as exc:
            proc.kill()
            await proc.wait()
            raise ScanError(f"nmap timed out after {timeout:.0f}s") from exc
        stderr = err.decode(errors="replace")
        if proc.returncode == 0 and out:
            return parse_xml(out), opts
        low = stderr.lower()
        if (opts["scripts"] or opts["version"]) and ("nse_main" in low or "script engine" in low):
            opts["scripts"] = opts["version"] = False
        elif opts["version"] and "nmap-service-probes" in low:
            opts["version"] = False
        elif opts["top"] and "nmap-services" in low:
            opts["top"] = False
        elif opts["privileged"] and any(k in low for k in ("root", "permission", "not permitted")):
            opts["privileged"] = False
        else:
            raise ScanError(f"nmap exited {proc.returncode}: {stderr.strip()[:300]}")
    raise ScanError("nmap failed")


def parse_xml(data: bytes | str) -> dict[str, dict[str, Any]]:
    """nmap -oX output -> {mac: host}. Hosts without a MAC (this machine) use 'ip:<addr>'."""
    root = ET.fromstring(data)
    hosts: dict[str, dict[str, Any]] = {}
    for h in root.findall("host"):
        if (st := h.find("status")) is not None and st.get("state") != "up":
            continue
        ip = mac = vendor = None
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr", "").lower(), a.get("vendor")
        if not ip:
            continue
        ports = []
        for p in h.findall("ports/port"):
            if (state := p.find("state")) is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            s = svc.attrib if svc is not None else {}
            ports.append(
                {
                    "port": int(p.get("portid")),
                    "proto": p.get("protocol"),
                    "service": s.get("name"),
                    "product": " ".join(filter(None, (s.get("product"), s.get("version")))) or None,
                    "tunnel": s.get("tunnel"),
                    "scripts": {x.get("id"): (x.get("output") or "").strip()[:200] for x in p.findall("script")},
                }
            )
        names = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        hosts[mac or f"ip:{ip}"] = {
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": names[0] if names else None,
            "ports": sorted(ports, key=lambda x: x["port"]),
        }
    return hosts


def load_oui() -> dict[str, str]:
    """nmap's MAC-prefix database as {'AABBCC': 'Vendor'}; empty if not installed."""
    for path in OUI_PATHS:
        p = Path(path)
        if p.is_file():
            table: dict[str, str] = {}
            for line in p.read_text(errors="replace").splitlines():
                if line and not line.startswith("#") and " " in line:
                    prefix, name = line.split(" ", 1)
                    if len(prefix) == 6:
                        table[prefix.upper()] = name.strip()
            return table
    return {}


def oui_vendor(table: dict[str, str], mac: str | None) -> str | None:
    if not mac:
        return None
    return table.get(mac.replace(":", "").replace("-", "")[:6].upper())
