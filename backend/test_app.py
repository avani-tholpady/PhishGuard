import os
import sys
import pytest

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import app as phish_app


@pytest.fixture
def client():
    phish_app.app.config["TESTING"] = True
    with phish_app.app.test_client() as c:
        yield c


def test_model_loaded():
    assert phish_app.model is not None, "ML model failed to load"


@pytest.mark.parametrize("url", [
    "google.com",
    "https://www.google.com",
    "https://mail.google.com",
    "google.co.in",
    "https://www.google.co.in",
    "amazon.in",
    "https://www.amazon.in",
])
def test_official_domains_legitimate(client, url):
    res = client.post("/predict", json={"url": url})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Legitimate"


def test_unofficial_tld_not_trusted_as_google(client):
    res = client.post("/predict", json={"url": "google.xyz"})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Phishing"
    assert data.get("safe_url") == "https://www.google.com"


@pytest.mark.parametrize("url", [
    "paypal.evil.com",
    "http://paypal.evil.com/login",
    "http://google.com.evil.com/verify",
    "http://amazon-security.evil.net",
])
def test_brand_in_subdomain_phishing(client, url):
    res = client.post("/predict", json={"url": url})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Phishing"
    assert data["reasons"]


@pytest.mark.parametrize("url", [
    "https://www.irs.gov/account",
    "https://my-college.edu/login",
    "https://www.nasa.gov/security",
    "https://www.ox.ac.uk/login",
    "https://www.iitb.ac.in/account",
])
def test_restricted_gov_edu_domains_legitimate(client, url):
    res = client.post("/predict", json={"url": url})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Legitimate"


@pytest.mark.parametrize("url", [
    "paypa1.com",
    "g00gle.com",
    "bit.ly/abc",
    "http://192.168.0.1/login",
    "http://google.com@evil.com/x",
    "http://google.xyz/verify",
])
def test_known_phishing_urls(client, url):
    res = client.post("/predict", json={"url": url})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Phishing"
    assert data["reasons"]


@pytest.mark.parametrize("url", [
    "example.com",
    "flipkart.com",
])
def test_known_legitimate_urls(client, url):
    res = client.post("/predict", json={"url": url})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Legitimate"


@pytest.mark.parametrize("payload", [
    ["https://example.com"],
    "https://example.com",
    123,
    True,
    None,
])
def test_predict_non_object_json_returns_400(client, payload):
    res = client.post("/predict", json=payload)
    assert res.status_code == 400
    data = res.get_json()
    assert "error" in data


def test_predict_invalid_json_returns_400(client):
    res = client.post("/predict", data="not valid json", content_type="application/json")
    assert res.status_code == 400
    assert "error" in res.get_json()


@pytest.mark.parametrize("payload", [
    {},
    {"url": ""},
    {"url": "   "},
    {"url": 123},
    {"url": ["https://example.com"]},
])
def test_predict_missing_or_invalid_url_returns_400(client, payload):
    res = client.post("/predict", json=payload)
    assert res.status_code == 400
    assert "error" in res.get_json()


@pytest.mark.parametrize("url", [
    "https://github.io",
    "https://paypal.me/abc",
    "https://login.microsoftonline.com",
])
def test_additional_official_domains_legitimate(client, url):
    res = client.post("/predict", json={"url": url})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Legitimate"


def test_github_io_subdomain_impersonation_still_phishing(client):
    res = client.post("/predict", json={"url": "http://paypal.github.io/login"})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Phishing"
    assert data["reasons"]


@pytest.mark.parametrize("url", [
    "http://paypal.com.",
    "https://www.google.com.",
])
def test_trailing_dot_official_domain_legitimate(client, url):
    res = client.post("/predict", json={"url": url})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Legitimate"


def test_trailing_dot_phishing_still_caught(client):
    res = client.post("/predict", json={"url": "http://google.xyz."})
    assert res.status_code == 200
    data = res.get_json()
    assert data["result"] == "Phishing"


def test_login_route_removed(client):
    res = client.post("/login", json={"email": "admin@gmail.com", "password": "1234"})
    assert res.status_code in (404, 405)


def test_map_data_strips_path_query_and_username(client):
    phish_app.scan_history.clear()
    phish_app.scan_history.append({
        "url": "https://alice:secret123@Example.COM:8443/private/reset?token=abc123&next=/home#frag",
        "result": "Legitimate",
        "lat": 37.75,
        "lon": -97.82,
        "country": "United States",
        "city": "",
        "timestamp": "2026-12-29T10:00:00",
    })
    try:
        res = client.get("/map-data")
        assert res.status_code == 200
        scans = res.get_json()["scans"]
        assert len(scans) == 1
        assert scans[0]["url"] == "example.com"
        for leaked in ("alice", "secret123", "8443", "private", "reset", "token", "abc123", "frag"):
            assert leaked not in scans[0]["url"]
    finally:
        phish_app.scan_history.clear()


def test_geolocate_async_stores_hostname_only(monkeypatch):
    phish_app.scan_history.clear()

    class DummyResp:
        def json(self):
            return {"lat": 12.97, "lon": 77.59, "country": "India", "city": "Bengaluru"}

    monkeypatch.setattr(phish_app.socket, "gethostbyname", lambda host: "93.184.216.34")
    monkeypatch.setattr(phish_app.http, "get", lambda *args, **kwargs: DummyResp())

    try:
        phish_app.geolocate_async(
            "https://bob:pw99@sub.example.com:8080/dashboard?session=xyz987#top",
            "Legitimate",
        )
        assert len(phish_app.scan_history) == 1
        entry = phish_app.scan_history[0]
        assert entry["url"] == "sub.example.com"
        for leaked in ("bob", "pw99", "8080", "dashboard", "session", "xyz987", "top"):
            assert leaked not in entry["url"]
    finally:
        phish_app.scan_history.clear()


def test_map_data_does_not_expose_full_url_on_lookup_failure(monkeypatch):
    phish_app.scan_history.clear()

    def fail_dns(host):
        raise OSError("dns fail")

    monkeypatch.setattr(phish_app.socket, "gethostbyname", fail_dns)

    try:
        phish_app.geolocate_async("https://user:pass@secret.example.org/token?k=v", "Phishing")
        assert len(phish_app.scan_history) == 1
        assert phish_app.scan_history[0]["url"] == "secret.example.org"
    finally:
        phish_app.scan_history.clear()

