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

PhishGuard is a real-time URL threat detection tool that uses an **ensemble machine learning model** trained on 129,000+ URLs to identify phishing attempts instantly — before they can steal your data.

Just paste a URL (or upload a QR code), hit scan, and within a second you'll know whether the link is safe or malicious. If it's a phishing site, PhishGuard even tells you the legitimate version of that website to visit instead.

---

## 🌐 Live Demo

**[https://phishguard-ie36.onrender.com](https://phishguard-ie36.onrender.com)**

> 💤 Hosted on Render's free tier — first load may take ~30 seconds if the server went idle.

---

## ✨ Features

### 🤖 Ensemble ML Detection
Three machine learning models vote together on every URL, making the verdict more robust and accurate than any single model alone. Trained on 129K+ real-world phishing and legitimate URLs.

### 📷 QR Code Scanner
Don't just paste URLs — upload or drag-and-drop a QR code image. PhishGuard extracts the hidden URL and scans it automatically.

### 🔗 Safe URL Suggestion
When a phishing URL is detected, PhishGuard identifies the brand being impersonated and shows you the real, legitimate website to visit instead.

### 📄 PDF Report Export
Download a professional scan report in PDF format — useful for documenting evidence, security audits, or sharing findings with your team.

### 🗺️ Live Threat Map
An interactive world map that visualizes where scanned URLs are hosted, showing the geographic distribution of phishing attacks in real time.

### 👍 User Feedback Loop
Agree or disagree with a scan result? Your ratings feed back into the system to continuously improve future model versions.

### 🔐 User Accounts
Sign up and log in to save your scan history and personalize your PhishGuard experience.

---

## 📊 Model Performance

| Metric | Value |
|---|---|
| 🗂️ Training Dataset | 129,000+ URLs |
| 🎯 Model Accuracy | 83% |
| 🔍 Detection Features | 12 |
| ⚡ Scan Speed | < 1 second |

---

## 🛠️ Tech Stack

### Backend
| Library | Role |
|---|---|
| **Flask** | Web framework & API server |
| **Flask-CORS** | Handles cross-origin requests |
| **scikit-learn** | Ensemble ML model |
| **pandas** | Data processing |
| **numpy** | Numerical computations |
| **requests** | External HTTP calls |
| **gunicorn** | Production WSGI server |
| **jsonschema** | Request validation |

### Frontend
| Technology | Role |
|---|---|
| **HTML** | Page structure |
| **CSS** | Styling & animations |
| **JavaScript** | Interactivity & API calls |

---

## 📁 Project Structure

```
PhishGuard/
├── backend/
│   ├── app.py              # Flask app — API routes & detection logic
│   └── requirements.txt    # Python dependencies
│
├── frontend/
│   ├── index.html          # Landing page
│   ├── main.html           # URL & QR code scanner
│   ├── map.html            # Live threat map
│   ├── login.html          # Login & signup
│   └── assets/             # CSS, JS, images
│
├── model/
│   └── *.pkl               # Trained ML model files
│
├── render.yaml             # Render deployment config
└── README.md
```

---

## 🚀 Run Locally

### 1. Clone the repo
```bash
git clone https://github.com/avani-tholpady/PhishGuard.git
cd PhishGuard
```

### 2. Install dependencies
```bash
cd backend
pip install -r requirements.txt
```

### 3. Start the server
```bash
python app.py
```

### 4. Open in browser
```
http://localhost:5000
```

---

## ☁️ Deploy Your Own Instance

PhishGuard is deployed on **[Render](https://render.com)** (free tier). To deploy your own:

1. Fork this repository
2. Go to [render.com](https://render.com) and sign up
3. Click **New +** → **Web Service** → connect your forked repo
4. Configure the service:

   | Setting | Value |
   |---|---|
   | Root Directory | `backend` |
   | Runtime | Python 3 |
   | Build Command | `pip install -r requirements.txt` |
   | Start Command | `gunicorn app:app` |

5. Click **Create Web Service** — your app goes live in ~3 minutes ✅

---

## 🔌 API Reference

### `POST /scan`

Scan a URL for phishing threats.

**Request:**
```json
{
  "url": "https://example.com"
}
```

**Response:**
```json
{
  "url": "https://example.com",
  "is_phishing": false,
  "confidence": 0.97,
  "safe_alternative": null
}
```

---

## 🤝 Contributing

Contributions, ideas, and bug reports are welcome!

1. Fork the repo
2. Create your branch: `git checkout -b feature/amazing-feature`
3. Commit your changes: `git commit -m "add amazing feature"`
4. Push: `git push origin feature/amazing-feature`
5. Open a Pull Request

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

⭐ **If PhishGuard helped you, give it a star!** ⭐

*Helping make the internet a safer place, one URL at a time.*

</div>
