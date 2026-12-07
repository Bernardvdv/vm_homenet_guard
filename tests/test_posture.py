from datetime import UTC, datetime, timedelta

from custom_components.vm_homenet_guard.posture import posture_findings


def _port(port, *, http=None, cert=None, tunnel=None):
    probe = {}
    if http is not None:
        probe["http"] = http
    if cert is not None:
        probe["cert"] = cert
    p = {"port": port, "probe": probe}
    if tunnel:
        p["tunnel"] = tunnel
    return p


def _keys(findings):
    return {f[0]: (f[1], f[3]) for f in findings}


def test_password_field_over_http_is_flagged():
    out = _keys(posture_findings(_port(80, http={"password_field": True, "title": "Router Login"})))
    assert out["80pw"] == ("medium", 80)
    # The admin-UI finding is suppressed when a stronger plaintext-login finding exists.
    assert "80admin" not in out


def test_password_field_over_https_is_not_plaintext():
    out = _keys(posture_findings(_port(443, http={"password_field": True, "title": "NAS"}, cert={"tls_version": "TLSv1.3", "expires": ""})))
    assert "443pw" not in out
    assert out["443admin"][0] == "low"  # reachable admin UI, but encrypted


def test_http_basic_auth_over_http():
    out = _keys(posture_findings(_port(8080, http={"auth": "Basic"})))
    assert out["8080auth"] == ("medium", 8080)


def test_admin_hint_informational():
    out = _keys(posture_findings(_port(80, http={"title": "pfSense - Dashboard"})))
    assert out["80admin"][0] == "low"
    assert posture_findings(_port(80, http={"title": "Hello world"})) == []


def test_legacy_tls_and_expiry_soon():
    soon = (datetime.now(UTC) + timedelta(days=5)).isoformat()
    out = _keys(posture_findings(_port(443, cert={"tls_version": "TLSv1", "expires": soon})))
    assert out["443tls"] == ("low", 443)
    assert out["443certsoon"] == ("low", 443)


def test_modern_tls_and_distant_expiry_clean():
    far = (datetime.now(UTC) + timedelta(days=200)).isoformat()
    assert posture_findings(_port(443, cert={"tls_version": "TLSv1.3", "expires": far})) == []


def test_never_raises_on_sparse_data():
    assert posture_findings({"port": 80}) == []
    assert posture_findings({"port": 443, "probe": {"cert": {"expires": "not-a-date"}}}) == []
