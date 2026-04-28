"""
fetch_data.py
Downloads fresh phishing URLs from OpenPhish + PhishTank,
and legitimate URLs from the Tranco top-sites list.
Extracts features using extract_features() and saves raw_urls_dataset.csv.

Run once before training:  python fetch_data.py
"""

import requests
import pandas as pd
import sys
import os
from io import StringIO

# Add backend dir to path so we can import feature_extraction
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from feature_extraction import extract_features, FEATURE_COLS

PHISHING_URLS   = []
LEGITIMATE_URLS = []

# ─── 1. OpenPhish (free, no key, ~1800 active phishing URLs) ───────────────
print("Fetching OpenPhish feed...")
try:
    r = requests.get("https://openphish.com/feed.txt", timeout=20)
    r.raise_for_status()
    lines = [l.strip() for l in r.text.splitlines() if l.strip().startswith("http")]
    PHISHING_URLS.extend(lines)
    print(f"  OpenPhish: {len(lines)} URLs")
except Exception as e:
    print(f"  OpenPhish failed: {e}")

# ─── 2. PhishTank (free CSV, ~25,000-40,000 verified phishing URLs) ─────────
print("Fetching PhishTank feed (may take ~30s)...")
try:
    r = requests.get(
        "http://data.phishtank.com/data/online-valid.csv",
        timeout=60,
        headers={"User-Agent": "PhishGuard-Research/1.0"}
    )
    r.raise_for_status()
    df_pt = pd.read_csv(StringIO(r.text))
    urls = df_pt["url"].dropna().tolist() if "url" in df_pt.columns else []
    PHISHING_URLS.extend(urls)
    print(f"  PhishTank: {len(urls)} URLs")
except Exception as e:
    print(f"  PhishTank failed (may need API key): {e}")

# ─── 3. Majestic Million top sites (legitimate URLs) ───────────────────────
print("Fetching Majestic Million top-sites list...")
try:
    r = requests.get(
        "https://downloads.majestic.com/majestic_million.csv",
        timeout=60,
        headers={"User-Agent": "PhishGuard-Research/1.0"}
    )
    r.raise_for_status()
    domains = []
    for line in r.text.splitlines()[1:60001]:   # skip header, limit 60K
        parts = line.split(",")
        if len(parts) >= 3:
            domain = parts[2].strip()            # column index 2 = Domain
            if domain:
                domains.append("https://" + domain)
    LEGITIMATE_URLS.extend(domains)
    print(f"  Majestic Million: {len(domains)} URLs")
except Exception as e:
    print(f"  Majestic Million failed: {e}")
    # Fallback: Cisco Umbrella top 1M
    try:
        import zipfile, io
        print("  Trying Cisco Umbrella fallback...")
        r = requests.get(
            "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
            timeout=60
        )
        z = zipfile.ZipFile(io.BytesIO(r.content))
        csv_data = z.read(z.namelist()[0]).decode("utf-8")
        domains = []
        for line in csv_data.splitlines()[:60000]:
            parts = line.split(",")
            if len(parts) >= 2:
                domains.append("https://" + parts[1].strip())
        LEGITIMATE_URLS.extend(domains)
        print(f"  Umbrella fallback: {len(domains)} URLs")
    except Exception as e2:
        print(f"  Both legitimate URL sources failed: {e2}")

# ─── 4. Extract features ────────────────────────────────────────────────────
print(f"\nExtracting features from {len(PHISHING_URLS)} phishing + {len(LEGITIMATE_URLS)} legitimate URLs...")

rows = []
errors = 0

def process_urls(url_list, label):
    global errors
    for i, url in enumerate(url_list):
        if not url.startswith("http"):
            url = "http://" + url
        try:
            feat = extract_features(url)
            row = feat.iloc[0].to_dict()
            row["label"] = label
            rows.append(row)
        except Exception:
            errors += 1
        if (i + 1) % 1000 == 0:
            print(f"  Processed {i+1}/{len(url_list)}...")

process_urls(PHISHING_URLS,   label=1)
process_urls(LEGITIMATE_URLS, label=0)

print(f"\nDone. {len(rows)} samples extracted ({errors} errors skipped).")

if len(rows) == 0:
    print("ERROR: No data fetched. Check your internet connection.")
    sys.exit(1)

df = pd.DataFrame(rows)
out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "raw_urls_dataset.csv")
df.to_csv(out_path, index=False)
print(f"Saved to {out_path}")
print(f"Class distribution:\n{df['label'].value_counts().to_dict()}")
