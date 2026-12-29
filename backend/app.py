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

def geolocate_async(url: str, result: str):
    """Geolocate in background thread — does not slow down response."""
    try:
        parsed = urlparse(url)
        domain = (parsed.netloc or '').lower().split(':')[0]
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
                'url': url,
                'result': result,
                'lat': data['lat'],
                'lon': data['lon'],
                'country': data.get('country', ''),
                'city': data.get('city', ''),
                'timestamp': datetime.datetime.now().isoformat(),
            })
    except Exception:
        # Still record without geo
        scan_history.append({
            'url': url, 'result': result,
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

    data = request.get_json(silent=True) or {}
    url  = str(data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        netloc = (parsed.netloc or '').lower()
        has_at_in_netloc = '@' in netloc
        domain = (parsed.hostname or netloc.split('@')[-1].split(':')[0]).lower()
        if not domain:
            return jsonify({"error": "Please enter a valid URL"}), 400

        # ── Whitelist check (Top brands are never phishing) ──
        reg = get_registered_domain(domain)
        if not has_at_in_netloc and reg in KNOWN_BRANDS:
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
        imp_brand = brand_impersonation_check(url, domain)

        hard_phishing = is_ip or is_short or is_typo or has_at_in_netloc or (imp_brand is not None)

        if hard_phishing:
            brand = typo_brand or imp_brand
            safe_url = BRAND_URLS.get(brand) if brand else None
            reasons = []
            if is_ip:    reasons.append("IP address used as domain")
            if is_short: reasons.append("URL shortener hides real destination")
            if has_at_in_netloc: reasons.append("@ symbol tricks the browser")
            if is_typo:  reasons.append(f"Typosquatting: looks like '{typo_brand}' official site")
            if imp_brand and not is_typo:
                reasons.append(f"Brand '{imp_brand}' impersonated in URL path")
            threading.Thread(target=geolocate_async, args=(url, "Phishing"), daemon=True).start()
            return jsonify({"result": "Phishing", "confidence": 97, "reasons": reasons, "safe_url": safe_url})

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
    geo_scans = [s for s in scan_history if s.get('lat')]
    return jsonify({"scans": list(geo_scans)})


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "fail", "message": "Invalid JSON"}), 400
    email    = data.get("email")
    password = data.get("password")
    if email == "admin@gmail.com" and password == "1234":
        return jsonify({"status": "success"})
    return jsonify({"status": "fail", "message": "Invalid email or password"})


if __name__ == "__main__":
    # Get port from environment variable (for Railway/Render) or fallback to 5000
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)