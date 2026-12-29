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

