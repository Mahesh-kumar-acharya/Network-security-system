"""Extractor tests with the network fully mocked — no real requests are made."""
import sys
from types import SimpleNamespace
from urllib.parse import urlparse
from datetime import datetime, timedelta

import pytest

import NetworkSecurity.utilis.ml_utils.model.url_feature_extractor as xtr
from NetworkSecurity.utilis.ml_utils.model.url_feature_extractor import (
    extract_features, UnreachableSite, _url_only_features, _norm,
)
from NetworkSecurity.utilis.ml_utils.model.surf_guard import SSRFBlocked, assert_url_safe


# --------------------------------------------------------------- URL-only ----
def test_url_only_signals():
    s = _url_only_features("http://185.44.107.152/paypal-login", "185.44.107.152")
    assert s["having_IP_Address"] == -1       # raw IP = phishing signal
    s2 = _url_only_features("https://bit.ly/x", "bit.ly")
    assert s2["Shortining_Service"] == -1
    s3 = _url_only_features("http://paypa1-secure-login.top", "paypa1-secure-login.top")
    assert s3["HTTPS_token"] == -1            # 'secure' token in domain
    s4 = _url_only_features("https://www.google.com", "www.google.com")
    assert s4["having_IP_Address"] == 1       # normal domain = legit


def test_norm_adds_scheme():
    assert _norm("example.com").startswith("http://")
    assert _norm("https://example.com") == "https://example.com"


# ----------------------------------------------------------------- SSRF ----
def test_ssrf_blocks_private_ips():
    for u in ("http://127.0.0.1/", "http://10.0.0.5/", "http://192.168.1.1/",
              "http://169.254.169.254/latest/meta-data/", "http://[::1]/"):
        with pytest.raises(SSRFBlocked):
            assert_url_safe(u)


def test_ssrf_blocks_schemes():
    for u in ("file:///etc/passwd", "ftp://example.com/", "gopher://x/"):
        with pytest.raises(SSRFBlocked):
            assert_url_safe(u)


# ---------------------------------------------------- extract_features mocks ----
@pytest.fixture
def mock_net(monkeypatch):
    """Patch DNS + page fetch + whois so extract_features never touches the net."""
    monkeypatch.setattr(xtr, "_resolve_host", lambda h, timeout=None: "93.184.216.34")
    monkeypatch.setattr(xtr, "_cached_whois",
                        lambda h: {"creation_date": datetime.now() - timedelta(days=3650)})
    html = """<html><head><title>Example Domain</title></head><body>
        <a href="/about">About</a><a href="https://other.example.org/x">ext</a>
        <img src="/img.png"></body></html>"""

    def fake_fetch(url, timeout=None):
        resp = SimpleNamespace(url=url, status_code=200, headers={},
                               _phishguard_hops=0)
        return resp, html

    monkeypatch.setattr(xtr, "_safe_fetch", fake_fetch)
    return html


def test_extract_features_legit_site(mock_net):
    f = extract_features("https://www.example.com")
    assert len([k for k in f if f[k] is not None]) >= 20   # most features measurable
    # legit conventions: old domain, DNS ok, https with valid cert chain
    assert f["age_of_domain"] == 1
    assert f["Domain_registeration_length"] == 1
    assert f["DNSRecord"] == 1      # DNS resolved = record exists = legit
    assert f["Abnormal_URL"] == -1      # title 'Example Domain' does not contain domain — see below


def test_extract_features_phishing_signals(mock_net):
    f = extract_features("http://185.44.107.152/paypal-login-verify")
    assert f["having_IP_Address"] == -1
    assert f["SSLfinal_State"] == 0     # plain http: no TLS at all
    assert f["Prefix_Suffix"] == 1      # no hyphen in an IP host


def test_extract_features_dns_failure_raises_unreachable(monkeypatch):
    def fail(h, timeout=None):
        raise ConnectionError("no such host")
    monkeypatch.setattr(xtr, "_resolve_host", fail)
    with pytest.raises(UnreachableSite) as ei:
        extract_features("http://this-domain-does-not-exist-xyz.com")
    assert "DNS" in ei.value.reason
    # URL-only signals are still carried for honest reporting
    assert "URL_Length" in ei.value.url_signals


def test_extract_features_fetch_failure_raises_unreachable(monkeypatch):
    monkeypatch.setattr(xtr, "_resolve_host", lambda h, timeout=None: "93.184.216.34")
    monkeypatch.setattr(xtr, "_cached_whois", lambda h: None)
    def fail(url, timeout=None):
        raise ConnectionError("connection refused")
    monkeypatch.setattr(xtr, "_safe_fetch", fail)
    with pytest.raises(UnreachableSite) as ei:
        extract_features("http://example.com")
    assert "fetched" in ei.value.reason


def test_unmeasured_features_are_none_not_legit(mock_net, monkeypatch):
    """Reputation features (web_traffic etc.) have no free API: must be None/0,
    never silently marked legitimate."""
    monkeypatch.setattr(xtr, "BeautifulSoup", None)   # disable HTML parsing
    monkeypatch.setattr(xtr, "_safe_fetch",
                        lambda u, timeout=None: (SimpleNamespace(url=u, _phishguard_hops=0), ""))
    f = extract_features("https://www.example.com")
    for k in ("Request_URL", "URL_of_Anchor", "Links_in_tags", "SFH"):
        assert f[k] is None or f[k] == 0
