import asyncio
import datetime as dt
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from custom_components.vm_homenet_guard import probe


async def _server(handler, ctx=None):
    srv = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=ctx)
    return srv, srv.sockets[0].getsockname()[1]


def _expired_ctx(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "reo-link")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - dt.timedelta(days=400)).not_valid_after(now - dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    return ctx


async def test_probes_against_local_servers(tmp_path, socket_enabled):
    async def ssh(r, w):
        w.write(b"SSH-2.0-OpenSSH_9.6\r\n")
        await w.drain()
        w.close()

    async def web(r, w):
        try:
            await r.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):  # cert-only probe connects and leaves
            w.close()
            return
        w.write(b"HTTP/1.0 200 OK\r\nServer: lighttpd/1.4.67\r\n\r\n<html><title> Portainer </title></html>")
        await w.drain()
        w.close()

    async def socks(r, w):
        if await r.readexactly(3) == b"\x05\x01\x00":
            w.write(b"\x05\x00")
            await w.drain()
        w.close()

    servers = [await _server(ssh), await _server(web), await _server(socks), await _server(web, _expired_ctx(tmp_path))]
    (_, p_ssh), (_, p_web), (_, p_socks), (_, p_tls) = servers
    hosts = {"m": {"ip": "127.0.0.1", "ports": [
        {"port": p_ssh, "service": "ssh", "scripts": {}},
        {"port": p_web, "service": "http", "scripts": {}},
        {"port": p_socks, "service": "socks5", "scripts": {}},
        {"port": p_tls, "service": "https", "tunnel": "ssl", "scripts": {}},
    ]}}
    await probe.probe_hosts(hosts)
    ssh_p, web_p, socks_p, tls_p = hosts["m"]["ports"]
    assert ssh_p["product"] == "OpenSSH 9.6"
    assert web_p["scripts"]["http-title"] == "Portainer" and web_p["probe"]["http"]["server"] == "lighttpd/1.4.67"
    assert socks_p["scripts"]["socks-auth-info"] == "No authentication"
    assert tls_p["probe"]["cert"]["expired"] and tls_p["probe"]["cert"]["subject"] == "reo-link"
    assert tls_p["probe"]["cert"]["tls_version"].startswith("TLS")
    assert [f[1] for f in probe.version_findings(ssh_p)] == ["high"]
    assert [f[1] for f in probe.version_findings(tls_p)] == ["low"]
    for srv, _ in servers:
        srv.close()


def test_distro_openssh_not_flagged():
    p = {"port": 22, "probe": {"banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u4"}}
    assert probe.version_findings(p) == []
    p = {"port": 22, "probe": {"banner": "SSH-2.0-OpenSSH_10.0p2"}}
    assert probe.version_findings(p) == []


async def test_unreachable_port_never_raises(socket_enabled):
    assert await probe.probe_port("127.0.0.1", {"port": 1, "service": "http", "scripts": {}}) == {}


async def test_http_captures_auth_and_password_field(socket_enabled):
    async def login(r, w):
        await r.readuntil(b"\r\n\r\n")
        w.write(b"HTTP/1.0 200 OK\r\nServer: Boa/0.94\r\nWWW-Authenticate: Basic realm=cam\r\n\r\n"
                b'<form><input name=user><input type="password" name=pw></form>')
        await w.drain()
        w.close()

    srv, port = await _server(login)
    facts = await probe.probe_port("127.0.0.1", {"port": port, "service": "http", "scripts": {}})
    assert facts["http"]["auth"] == "Basic" and facts["http"]["password_field"] is True
    srv.close()
