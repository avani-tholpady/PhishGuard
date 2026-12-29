<div align="center">

# 🛡️ PhishGuard

**AI-Powered Phishing Detection & URL Threat Scanner**

*Is that link safe or deadly? Know before you click.*

[![Live Demo](https://img.shields.io/badge/Live%20Demo-%F0%9F%9A%80%20Visit%20PhishGuard-brightgreen?style=for-the-badge)](https://phishguard-ie36.onrender.com)

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=flat-square&logo=scikit-learn&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
![Render](https://img.shields.io/badge/Deployed%20on-Render-46E3B7?style=flat-square&logo=render&logoColor=white)

</div>

---

## 📖 What is PhishGuard?

PhishGuard is a real-time URL threat detection web app combining rule-based security checks with an **ensemble machine learning model** (`RandomForestClassifier` + `GradientBoostingClassifier` + `ExtraTreesClassifier`) trained on 12 URL-based features.

Paste a URL or upload a QR code image to check whether it appears legitimate or shows phishing indicators. When brand impersonation or typosquatting is detected, PhishGuard also suggests the official website URL.

---

## 🌐 Live Demo

**[https://phishguard-ie36.onrender.com](https://phishguard-ie36.onrender.com)**

> 💤 Hosted on Render's free tier — the first request may take ~30–60 seconds if the service went idle.

---

## ✨ Features

- **Ensemble ML Detection** — Soft-voting ensemble loaded from `backend/model/phishing_model.pkl` using 12 URL features extracted in `backend/feature_extraction.py`.
- **Rule-Based Checks & Allowlists** — Verifies exact official domains (and allowed subdomains, excluding user-content subdomains such as `*.github.io`), trusts restricted `.gov` / `.edu` / `.mil` / `.gov.*` / `.edu.*` / `.ac.*` domains when no hard rule triggers, and flags IP hostnames, URL shorteners, `@` in the host, typosquatting (with digit lookalike normalization), unofficial brand TLDs, brand names in subdomains, and brand impersonation in paths.
- **QR Code Scanner** — Client-side QR decoding via `jsQR`; decoded URLs are scanned automatically.
- **Safe URL Suggestion** — Returns `safe_url` when a known brand is impersonated or typosquatted.
- **PDF Report Export** — Client-side scan report export via `jsPDF`.
- **Live Threat Map** — Interactive Leaflet world map (`frontend/map.html`) displaying geolocated scan hostnames (never paths, queries, or credentials) from `/map-data` (resolved via `ip-api.com` in a background thread).
- **User Feedback Logging** — Thumbs up/down ratings posted to `/feedback` are appended to `backend/feedback_log.csv`.

---

## 📊 Verified Model Metrics

Evaluated `backend/model/phishing_model.pkl` **alone** on the stratified 20% hold-out split from `backend/train_model.py` (`backend/phishing_dataset.csv`: 11,055 rows + `backend/raw_urls_dataset.csv`: 118,329 rows = **129,384 total**; **103,507 train** / **25,877 test**):

| Metric | Value |
|---|---|
| **Accuracy** | `82.72%` |
| **Precision (Phishing)** | `81.83%` |
| **Recall (Phishing)** | `83.98%` |
| **False Positives** | `2,405 / 12,980` (`18.53%` of legitimate rows) |
| **Confusion Matrix** | `TN=10,575`, `FP=2,405`, `FN=2,066`, `TP=10,831` |

> **Note:** Both CSVs store pre-extracted numerical features only (not raw URL strings), so there is **no held-out raw labelled URL dataset** in the repository to measure the **full app (rules + model)**. No full-app accuracy figure is claimed here. In addition, discrete 12-feature rows can duplicate across the train/test split (training accuracy on the same split is `82.76%`).

---

## 🛠️ Tech Stack

### Backend
| Library | Role |
|---|---|
| **Flask** | Web framework, API endpoints & static file serving |
| **Flask-CORS** | Cross-origin resource sharing |
| **scikit-learn (`1.8.0`)** | Ensemble ML model (`VotingClassifier`) |
| **pandas** & **numpy** | Feature DataFrame & numerical processing |
| **requests** | Background IP geolocation lookup (`ip-api.com`) |
| **gunicorn** | Production WSGI server |

### Frontend
- **HTML / CSS / JavaScript** (`main.html`, `main.css`, `main.js`, `map.html`)
- **jsQR** (QR decoding), **jsPDF** (PDF export), **Leaflet** (threat map)

---

## 📁 Project Structure

```text
PhishGuard/
├── .github/workflows/
│   └── tests.yml               # Runs pytest on every push and pull request
├── backend/
│   ├── app.py                  # Flask server, API routes & detection logic
│   ├── feature_extraction.py   # 12-feature extractor & domain helpers
│   ├── requirements.txt        # Python dependencies (scikit-learn==1.8.0)
│   ├── test_app.py             # Pytest test suite
│   ├── train_model.py          # Model training script
│   ├── fetch_data.py           # Dataset download & feature extraction script
│   └── model/
│       └── phishing_model.pkl  # Active 12-feature ensemble model
├── frontend/
│   ├── main.html               # URL & QR code scanner page
│   ├── main.css                # Scanner styles
│   ├── main.js                 # Scanner, QR, feedback & PDF logic
│   └── map.html                # Live threat map page
├── render.yaml                 # Render deployment configuration
└── README.md
```

---

## 🚀 Run Locally

```bash
git clone https://github.com/avani-tholpady/PhishGuard.git
cd PhishGuard
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r backend/requirements.txt
python backend/app.py
```

Open `http://localhost:5000` in your browser.

### Run Tests

```bash
pip install pytest
pytest backend/test_app.py -v
```

---

## 🔌 API Reference

### `POST /predict`

Analyze a URL for phishing indicators.

**Request:**
```json
{
  "url": "https://example.com"
}
```

**Response (`200 OK`):**
```json
{
  "result": "Legitimate",
  "confidence": 85,
  "reasons": [],
  "safe_url": null
}
```

When a URL matches an official brand domain or a restricted `.gov`/`.edu`/`.mil` domain, an additional `"message"` field is included. When phishing is detected, `"reasons"` lists the triggered indicators and `"safe_url"` contains the official site URL if a brand match was found (otherwise `null`).

**Error Responses:**
- `400 Bad Request` — `{"error": "..."}` when the JSON body is not an object, is invalid JSON, or `url` is missing/empty/malformed.
- `500 Internal Server Error` — `{"error": "Model not loaded"}` if the model file failed to load, or an unexpected server error.

### `POST /feedback`

Record whether a scan result was accurate (appends to `backend/feedback_log.csv`).

**Request:**
```json
{
  "url": "https://example.com",
  "result": "Legitimate",
  "correct": true
}
```

**Response (`200 OK`):** `{"status": "success"}` (or `400 {"status": "fail"}` on invalid JSON).

### `GET /map-data`

Return recent geolocated scans kept in memory (up to 100 entries). For privacy, `url` contains **only the hostname** — never scheme, username/password, port, path, query string, or fragment.

**Response (`200 OK`):**
```json
{
  "scans": [
    {
      "url": "example.com",
      "result": "Legitimate",
      "lat": 37.751,
      "lon": -97.822,
      "country": "United States",
      "city": "",
      "timestamp": "2026-12-29T10:00:00.000000"
    }
  ]
}
```

### Static Routes
- `GET /` — serves `frontend/main.html`
- `GET /<path:path>` — serves static files from `frontend/`

---

## ☁️ Deploy on Render

Uses `render.yaml`:
| Setting | Value |
|---|---|
| Root Directory | `backend` |
| Runtime | Python |
| Build Command | `pip install -r requirements.txt` |
| Start Command | `gunicorn app:app` |

> Note: `scan_history` (for `/map-data`) is stored in memory and resets on restart/sleep, and `backend/feedback_log.csv` is written to ephemeral local disk on Render's free tier.

---

## 🤝 Contributing

1. Fork the repo
2. Create your branch: `git checkout -b feature/your-feature`
3. Commit your changes: `git commit -m "Describe your change"`
4. Push: `git push origin feature/your-feature`
5. Open a Pull Request
