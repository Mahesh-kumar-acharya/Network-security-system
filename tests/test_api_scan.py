"""API tests for /api/scan with the network mocked (no live site, no model needed
for the UNREACHABLE path; the modelled path runs when a trained model exists)."""
import pytest

import app as app_module
from NetworkSecurity.utilis.ml_utils.model.url_feature_extractor import UnreachableSite


@pytest.fixture
def patched_extractors(monkeypatch):
    """Patch both extractor functions on the app module's imported symbols."""
    from NetworkSecurity.utilis.ml_utils.model.url_feature_extractor import FEATURE_NAMES
    feats = {n: 1 for n in FEATURE_NAMES}   # all-legit measurement vector
    def ok(url):
        return dict(feats)
    def ok_info(url):
        return {"domain": "www.example.com", "page_title": "Example", "status_code": 200}
    monkeypatch.setattr(app_module, "extract_features", ok)
    monkeypatch.setattr(app_module, "get_site_info", ok_info)
    return ok


def test_scan_success(client, patched_extractors, monkeypatch):
    class FakeModel:
        def predict_proba(self, X):
            return [0.05]          # p_phishing low => SAFE
    monkeypatch.setattr(app_module, "get_models", lambda: FakeModel())
    r = client.get("/api/scan", params={"url": "https://www.example.com"})
    assert r.status_code == 200
    d = r.json()
    assert d["verdict"] in ("SAFE", "SUSPICIOUS", "PHISHING")
    assert "p_phishing" in d


def test_scan_three_verdict_bands(client, patched_extractors, monkeypatch):
    # pin thresholds so band boundaries are deterministic in the test
    monkeypatch.setattr(app_module, "get_thresholds",
                        lambda: {"phishing_threshold": 0.7, "safe_threshold": 0.3})
    cases = [(0.05, "SAFE"), (0.50, "SUSPICIOUS"), (0.95, "PHISHING")]
    for p, expected in cases:
        class FakeModel:
            def predict_proba(self, X):
                return [p]
        monkeypatch.setattr(app_module, "get_models", lambda: FakeModel())
        r = client.get("/api/scan", params={"url": "https://www.example.com"})
        assert r.json()["verdict"] == expected


def test_scan_unreachable_never_green(client, monkeypatch):
    def fail(url):
        raise UnreachableSite("dead.example.com", "DNS lookup failed", {"URL_Length": -1})
    monkeypatch.setattr(app_module, "extract_features", fail)
    r = client.get("/api/scan", params={"url": "http://dead.example.com"})
    assert r.status_code == 200
    d = r.json()
    assert d["verdict"] == "UNREACHABLE"
    assert d["p_phishing"] is None
    assert d["risky_url_signals"] == {"URL_Length": -1}


def test_scan_ssrf_blocked(client, monkeypatch):
    def blocked(url):
        from NetworkSecurity.utilis.ml_utils.model.surf_guard import SSRFBlocked
        raise SSRFBlocked("IP 127.0.0.1 is a private/loopback/link-local address")
    monkeypatch.setattr(app_module, "extract_features", blocked)
    r = client.get("/api/scan", params={"url": "http://127.0.0.1/"})
    assert r.status_code == 400


def test_rate_limit(client, patched_extractors, monkeypatch):
    class FakeModel:
        def predict_proba(self, X):
            return [0.05]
    monkeypatch.setattr(app_module, "get_models", lambda: FakeModel())
    monkeypatch.setattr(app_module, "RATE_LIMIT_REQUESTS", 2)
    monkeypatch.setattr(app_module, "RATE_LIMIT_WINDOW", 60)
    app_module._rate.clear()
    url = "/api/scan"
    r1 = client.get(url, params={"url": "https://a.com"})
    r2 = client.get(url, params={"url": "https://b.com"})
    r3 = client.get(url, params={"url": "https://c.com"})
    # first two pass, the third from the same client is limited
    assert r1.status_code == 200 and r2.status_code == 200
    assert r3.status_code == 429


def test_train_requires_admin_key(client):
    r = client.get("/train")
    assert r.status_code in (401, 403)    # never succeeds without the key


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert "status" in r.json()
