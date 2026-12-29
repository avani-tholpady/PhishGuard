from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import pickle, os, re, socket, csv, datetime, threading
from urllib.parse import urlparse
from difflib import SequenceMatcher
from feature_extraction import extract_features, SHORTENERS, FEATURE_COLS, SUSPICIOUS_KEYWORDS, SECOND_LEVEL_TLDS, get_registered_domain
import requests as http
from collections import deque

BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend"))
MODEL_PATH   = os.path.join(BASE_DIR, "model", "phishing_model.pkl")
FEEDBACK_CSV = os.path.join(BASE_DIR, "feedback_log.csv")

app = Flask(__name__, static_folder=FRONTEND_DIR, template_folder=FRONTEND_DIR)
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
CORS(app)

# ── Brand registry ────────────────────────────────────────────────────────────
BRAND_URLS = {
    'google':'https://www.google.com','youtube':'https://www.youtube.com',
    'facebook':'https://www.facebook.com','instagram':'https://www.instagram.com',
    'twitter':'https://www.twitter.com','amazon':'https://www.amazon.com',
    'apple':'https://www.apple.com','microsoft':'https://www.microsoft.com',
    'netflix':'https://www.netflix.com','paypal':'https://www.paypal.com',
    'ebay':'https://www.ebay.com','linkedin':'https://www.linkedin.com',
    'whatsapp':'https://www.whatsapp.com','gmail':'https://mail.google.com',
    'yahoo':'https://www.yahoo.com','outlook':'https://outlook.live.com',
    'dropbox':'https://www.dropbox.com','github':'https://www.github.com',
    'reddit':'https://www.reddit.com','wikipedia':'https://www.wikipedia.org',
    'adobe':'https://www.adobe.com','spotify':'https://www.spotify.com',
    'zoom':'https://zoom.us','tiktok':'https://www.tiktok.com',
    'snapchat':'https://www.snapchat.com','pinterest':'https://www.pinterest.com',
    'shopify':'https://www.shopify.com','wordpress':'https://www.wordpress.com',
    'bankofamerica':'https://www.bankofamerica.com',
    'wellsfargo':'https://www.wellsfargo.com','chase':'https://www.chase.com',
    'citibank':'https://www.citibank.com','hsbc':'https://www.hsbc.com',
    'sbi':'https://www.onlinesbi.sbi','onlinesbi':'https://www.onlinesbi.sbi',
    'icicibank':'https://www.icicibank.com',
    'hdfcbank':'https://www.hdfcbank.com','axisbank':'https://www.axisbank.com',
}
KNOWN_BRANDS = list(BRAND_URLS.keys())

# Exact official domains per brand (subdomains of these are also trusted)
OFFICIAL_DOMAINS = {
    'google':        {'google.com', 'google.co.in', 'google.co.uk', 'google.in', 'google.ca',
                      'google.com.au', 'google.de', 'google.fr', 'google.co.jp', 'google.com.br',
                      'gmail.com', 'google.org'},
    'youtube':       {'youtube.com'},
    'facebook':      {'facebook.com', 'fb.com'},
    'instagram':     {'instagram.com'},
    'twitter':       {'twitter.com', 'x.com'},
    'amazon':        {'amazon.com', 'amazon.in', 'amazon.co.in', 'amazon.co.uk',
                      'amazon.de', 'amazon.fr', 'amazon.co.jp', 'amazon.ca', 'amazon.com.au'},
    'apple':         {'apple.com', 'icloud.com'},
    'microsoft':     {'microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com', 'office.com', 'azure.com'},
    'netflix':       {'netflix.com'},
    'paypal':        {'paypal.com', 'paypal.me'},
    'ebay':          {'ebay.com', 'ebay.in', 'ebay.co.uk'},
    'linkedin':      {'linkedin.com'},
    'whatsapp':      {'whatsapp.com'},
    'gmail':         {'mail.google.com', 'gmail.com'},
    'yahoo':         {'yahoo.com', 'yahoo.co.in', 'yahoo.co.uk'},
    'outlook':       {'outlook.live.com', 'outlook.com'},
    'dropbox':       {'dropbox.com'},
    'github':        {'github.com'},
    'reddit':        {'reddit.com'},
    'wikipedia':     {'wikipedia.org'},
    'adobe':         {'adobe.com'},
    'spotify':       {'spotify.com'},
    'zoom':          {'zoom.us'},
    'tiktok':        {'tiktok.com'},
    'snapchat':      {'snapchat.com'},
    'pinterest':     {'pinterest.com'},
    'shopify':       {'shopify.com'},
    'wordpress':     {'wordpress.com'},
    'bankofamerica': {'bankofamerica.com'},
    'wellsfargo':    {'wellsfargo.com'},
    'chase':         {'chase.com'},
    'citibank':      {'citibank.com'},
    'hsbc':          {'hsbc.com'},
    'sbi':           {'onlinesbi.sbi', 'sbi.co.in'},
    'onlinesbi':     {'onlinesbi.sbi', 'sbi.co.in'},
    'icicibank':     {'icicibank.com'},
    'hdfcbank':      {'hdfcbank.com'},
    'axisbank':      {'axisbank.com'},
}

# Multi-tenant domains where ONLY the exact apex domain is trusted (subdomains are NOT trusted)
EXACT_OFFICIAL_DOMAINS = {
    'github.io': 'github',
}

TRUSTED_TLDS = {'gov', 'edu', 'mil'}
TRUSTED_SLD_PREFIXES = ('gov.', 'edu.', 'ac.', 'mil.')

LEET_TRANS = str.maketrans({'0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't'})

# In-memory scan history for threat map (last 100 scans with geo)
scan_history = deque(maxlen=100)

# ── Load model ────────────────────────────────────────────────────────────────
try:
    with open(MODEL_PATH, "rb") as f:
        model = pickle.load(f)
    print("Model loaded successfully")
except Exception as e:
    print(f"Error loading model: {e}")
    model = None

# ── Helpers ───────────────────────────────────────────────────────────────────
def is_shortener(domain: str) -> bool:
    return any(domain == s or domain.endswith("." + s) for s in SHORTENERS)

def get_official_brand(domain: str):
    """Returns brand name if domain is an official domain (exact or allowed subdomain)."""
    if domain in EXACT_OFFICIAL_DOMAINS:
        return EXACT_OFFICIAL_DOMAINS[domain]
    for brand, domains in OFFICIAL_DOMAINS.items():
        if any(domain == d or domain.endswith("." + d) for d in domains):
            return brand
    return None

def is_trusted_tld(domain: str) -> bool:
    """Returns True for restricted government, educational, or military TLDs."""
    parts = [p for p in domain.lower().split('.') if p]
    if len(parts) < 2:
        return False
    if parts[-1] in TRUSTED_TLDS:
        return True
    if len(parts) >= 3:
        sld = f"{parts[-2]}.{parts[-1]}"
        if sld in SECOND_LEVEL_TLDS and sld.startswith(TRUSTED_SLD_PREFIXES):
            return True
    return False

def get_subdomain_labels(domain: str) -> list:
    parts = [p for p in domain.lower().split('.') if p]
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in SECOND_LEVEL_TLDS:
        return parts[:-3]
    if len(parts) >= 2:
        return parts[:-2]
    return []

def brand_in_subdomain_check(domain: str):
    """Detects known brands placed in subdomains of unofficial domains (e.g. paypal.evil.com)."""
    if get_official_brand(domain) is not None:
        return None
    for label in get_subdomain_labels(domain):
        tokens = [t for t in re.split(r'[-_]', label) if t]
        for token in tokens:
            if token in KNOWN_BRANDS:
                return token
    return None

def unofficial_brand_domain_check(domain: str):
    """Detects known brand names registered on unofficial TLDs (e.g. google.xyz)."""
    if get_official_brand(domain) is not None:
        return None
    reg = get_registered_domain(domain)
    if reg in KNOWN_BRANDS:
        return reg
    return None

def is_typosquatting(domain: str):
    """Returns (bool, matched_brand_or_None)."""
    reg = get_registered_domain(domain)
    norm_reg = reg.translate(LEET_TRANS)
    for brand in KNOWN_BRANDS:
        if reg == brand:
            return False, None
        if norm_reg == brand:
            return True, brand
        if SequenceMatcher(None, reg, brand).ratio() >= 0.85:
            return True, brand
        if norm_reg != reg and SequenceMatcher(None, norm_reg, brand).ratio() >= 0.85:
            return True, brand
    return False, None

def get_detection_reasons(features_df, url: str, domain: str) -> list:
    reasons = []
    row = features_df.iloc[0]
    if row.get('having_IPhaving_IP_Address ', -1) == 1:
        reasons.append("IP address used as domain")
    if row.get('URLURL_Length ', -1) == 1:
        reasons.append("URL is unusually long (>75 chars)")
    elif row.get('URLURL_Length ', -1) == 0:
        reasons.append("URL is moderately long (54-75 chars)")
    if row.get('Shortining_Service ', -1) == 1:
        reasons.append("URL shortener hides real destination")
    if row.get('having_At_Symbol ', -1) == 1:
        reasons.append("@ symbol tricks the browser")
    if row.get('double_slash_redirecting ', -1) == 1:
        reasons.append("Double-slash redirect in path")
    if row.get('Prefix_Suffix ', -1) == 1:
        reasons.append("Dash (-) in domain name")
    if row.get('having_Sub_Domain ', -1) == 1:
        reasons.append("Multiple subdomains detected")
    elif row.get('having_Sub_Domain ', -1) == 0:
        reasons.append("Extra subdomain level detected")
    if row.get('HTTPS_token ', -1) == 1:
        reasons.append("'https' word faked in domain name")
    if row.get('port ', -1) == 1:
        reasons.append("Non-standard port in URL")
    if row.get('suspicious_keywords', -1) == 1:
        reasons.append("Suspicious keywords: login/verify/secure/account")
    if row.get('long_subdomain', -1) == 1:
        reasons.append("Unusually long subdomain")
    if row.get('excessive_dots', -1) == 1:
        reasons.append("Too many dots — deep subdomain nesting")
    is_typo, brand = is_typosquatting(domain)
    if is_typo:
        reasons.append(f"Typosquatting: looks like '{brand}' official site")
    return reasons

def brand_impersonation_check(url: str, domain: str):
    """Instant brand impersonation check — inspects PATH only, not the domain or query.
    This avoids false positives on search results (e.g., google.com/search?q=paypal)."""
    parsed = urlparse(url)
    # Only look in path, NOT in the query string or domain
    path_lower = (parsed.path or '').lower()
    reg = get_registered_domain(domain)
    
    for brand in KNOWN_BRANDS:
        if reg == brand:
            return None  # domain IS that brand → legitimate
        
        # Brand must appear as a distinct part of the path
        # Example: /paypal/login is suspicious, but /search?q=paypal is not
        if brand in path_lower:
            # Check if it's a standalone word or surrounded by separators
            pattern = rf'[/_-]{brand}[/._-]|/{brand}$'
            if re.search(pattern, path_lower) and reg != brand:
                return brand
    return None

def extract_public_hostname(url: str) -> str:
    """Return only the normalized hostname (no scheme, username, port, path, query, or fragment)."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    if not raw.lower().startswith(("http://", "https://")):
        raw = "http://" + raw
    try:
        parsed = urlparse(raw)
        netloc = (parsed.netloc or "").lower()
        return (parsed.hostname or netloc.split("@")[-1].split(":")[0]).lower().rstrip(".")
    except ValueError:
        return ""

def geolocate_async(url: str, result: str):
    """Geolocate in background thread — does not slow down response."""
    domain = extract_public_hostname(url)
    try:
        if not domain:
            return
        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', domain):
            ip = domain
        else:
            ip = socket.gethostbyname(domain)
        r = http.get(
            f"http://ip-api.com/json/{ip}?fields=country,countryCode,lat,lon,city",
            timeout=4
        )
        data = r.json()
        if data.get('lat'):
            scan_history.append({
                'url': domain,
                'result': result,
                'lat': data['lat'],
                'lon': data['lon'],
                'country': data.get('country', ''),
                'city': data.get('city', ''),
                'timestamp': datetime.datetime.now().isoformat(),
            })
    except Exception:
        # Still record without geo (hostname only, never full URL)
        scan_history.append({
            'url': domain, 'result': result,
            'lat': None, 'lon': None,
            'timestamp': datetime.datetime.now().isoformat(),
        })

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, 'main.html')

@app.route('/<path:path>')
def static_files(path):
    return send_from_directory(FRONTEND_DIR, path)

@app.route("/predict", methods=["POST"])
def predict():
    if model is None:
        return jsonify({"error": "Model not loaded"}), 500

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body: expected an object"}), 400
    raw_url = data.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return jsonify({"error": "No URL provided"}), 400
    url = raw_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        netloc = (parsed.netloc or '').lower()
        has_at_in_netloc = '@' in netloc
        domain = (parsed.hostname or netloc.split('@')[-1].split(':')[0]).lower().rstrip('.')
        if not domain:
            return jsonify({"error": "Please enter a valid URL"}), 400

        # ── Whitelist check (exact official domains and their subdomains only) ──
        if not has_at_in_netloc and get_official_brand(domain) is not None:
            threading.Thread(target=geolocate_async, args=(url, "Legitimate"), daemon=True).start()
            return jsonify({
                "result": "Legitimate", 
                "confidence": 99, 
                "reasons": [], 
                "safe_url": None,
                "message": "Verified official brand domain"
            })

        # ── Hard rules ──
        is_ip  = bool(re.match(r'^(\d{1,3}\.){3}\d{1,3}$', domain))
        is_short = is_shortener(domain)
        is_typo, typo_brand = is_typosquatting(domain)
        unofficial_brand = unofficial_brand_domain_check(domain)
        sub_brand = brand_in_subdomain_check(domain)
        imp_brand = brand_impersonation_check(url, domain)

        hard_phishing = (
            is_ip or is_short or is_typo or has_at_in_netloc
            or (unofficial_brand is not None)
            or (sub_brand is not None)
            or (imp_brand is not None)
        )

        if hard_phishing:
            brand = typo_brand or unofficial_brand or sub_brand or imp_brand
            safe_url = BRAND_URLS.get(brand) if brand else None
            reasons = []
            if is_ip:    reasons.append("IP address used as domain")
            if is_short: reasons.append("URL shortener hides real destination")
            if has_at_in_netloc: reasons.append("@ symbol tricks the browser")
            if is_typo:  reasons.append(f"Typosquatting: looks like '{typo_brand}' official site")
            if unofficial_brand and not is_typo:
                reasons.append(f"Unofficial domain impersonating '{unofficial_brand}'")
            if sub_brand and not is_typo:
                reasons.append(f"Brand '{sub_brand}' impersonated in subdomain")
            if imp_brand and not is_typo and not sub_brand and not unofficial_brand:
                reasons.append(f"Brand '{imp_brand}' impersonated in URL path")
            threading.Thread(target=geolocate_async, args=(url, "Phishing"), daemon=True).start()
            return jsonify({"result": "Phishing", "confidence": 97, "reasons": reasons, "safe_url": safe_url})

        # ── Restricted government/educational/military TLDs (after hard rules) ──
        if is_trusted_tld(domain):
            threading.Thread(target=geolocate_async, args=(url, "Legitimate"), daemon=True).start()
            return jsonify({
                "result": "Legitimate",
                "confidence": 95,
                "reasons": [],
                "safe_url": None,
                "message": "Verified restricted government/educational domain"
            })

        # ── ML model ──
        features_df = extract_features(url)
        prediction  = model.predict(features_df)[0]
        proba       = model.predict_proba(features_df)[0]
        confidence  = int(round(max(proba) * 100))
        result      = "Phishing" if prediction == 1 else "Legitimate"

        reasons  = get_detection_reasons(features_df, url, domain) if result == "Phishing" else []
        safe_url = None
        if result == "Phishing":
            is_t, brand = is_typosquatting(domain)
            if is_t: safe_url = BRAND_URLS.get(brand)
            imp = brand_impersonation_check(url, domain)
            if imp and not safe_url: safe_url = BRAND_URLS.get(imp)

        threading.Thread(target=geolocate_async, args=(url, result), daemon=True).start()
        return jsonify({"result": result, "confidence": confidence, "reasons": reasons, "safe_url": safe_url})

    except ValueError:
        return jsonify({"error": "Please enter a valid URL"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/feedback", methods=["POST"])
def feedback():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "fail"}), 400
    file_exists = os.path.exists(FEEDBACK_CSV)
    with open(FEEDBACK_CSV, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["timestamp", "url", "result", "correct"])
        writer.writerow([
            datetime.datetime.now().isoformat(),
            data.get("url", ""), data.get("result", ""), data.get("correct")
        ])
    return jsonify({"status": "success"})


@app.route("/map-data", methods=["GET"])
def map_data():
    geo_scans = [
        {**s, 'url': extract_public_hostname(s.get('url', ''))}
        for s in scan_history
        if s.get('lat')
    ]
    return jsonify({"scans": geo_scans})


if __name__ == "__main__":
    # Get port from environment variable (for Railway/Render) or fallback to 5000
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)