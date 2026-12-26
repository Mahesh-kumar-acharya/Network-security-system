# 🛡️ PhishGuard — Network Security System

An end-to-end **MLOps project** that detects **phishing websites** using machine learning.
Paste any URL into the web UI → PhishGuard fetches the live site, extracts **30 security
features** (SSL, domain age, URL structure, page content, DNS, WHOIS …), runs them through a
trained model, and returns a verdict — **✅ SAFE** or **⚠️ PHISHING** — along with a full
report of everything it found about the website.

---

## ✨ Features

|                                |                                                                                                                                            |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| 🔍 **URL Scanner UI**          | Dark cybersecurity-themed web app — paste a URL, get an instant verdict                                                                    |
| 📋 **Website Details Report**  | Page title, IP address, web server, HTTP status, SSL issuer & expiry, registrar, domain creation date, domain age, country, redirect chain |
| 🧠 **ML-Powered Detection**    | Trained classifier over the 30 features of the UCI _Phishing Websites_ dataset                                                             |
| 🚩 **Explainable Flags**       | Every danger signal is shown with a plain-English explanation                                                                              |
| 🌐 **Live Feature Extraction** | Features are computed in real time from the actual website — not just the URL string                                                       |
| 📤 **CSV Batch Prediction**    | Upload a CSV of feature rows to `/predict` and get predictions for all of them                                                             |
| 🗄️ **MongoDB Data Ingestion**  | Training data is pulled from MongoDB, validated and versioned                                                                              |
| 🧪 **Data Drift Detection**    | Train-time validation generates a drift report (`report.yaml`)                                                                             |
| 📈 **MLflow Tracking**         | Experiments and metrics are logged to MLflow                                                                                               |

---

## 🧭 Project Structure

```
Network security system/
├── app.py                     # FastAPI app: /ui, /api/scan, /predict, /train
├── main.py                    # Runs the full training pipeline end to end
├── static/
│   └── index.html             # PhishGuard web UI (single page, no build step)
├── templates/
│   └── table.html             # Rendered table for CSV batch predictions
├── final_model/
│   ├── model.pkl              # Trained classifier
│   └── preprocessor.pkl       # KNN-imputer preprocessing pipeline
├── NetworkSecurity/           # Main source package
│   ├── components/            # data_ingestion · data_validation ·
│   │                          # data_transformation · model_trainer
│   ├── pipeline/              # Training pipeline orchestration
│   ├── entity/                # Config/dataclass entities
│   ├── constant/              # Pipeline constants (paths, names, thresholds)
│   ├── utilis/
│   │   ├── main_utilis/       # load_object / save_object helpers
│   │   └── ml_utils/model/
│   │       ├── estimator.py               # NetworkModel (preprocessor + model)
│   │       └── url_feature_extractor.py   # Live URL → 30 features + site info
│   ├── exception/             # Custom exception handling
│   └── logging/               # Timestamped log files
├── data_schema/schema.yaml    # Expected dataset columns & types
├── Artifcats/                 # Pipeline artifacts (ingested, validated,
│                              # transformed, trained model, drift reports)
├── prediction_output/         # Output CSVs for batch predictions
├── notebooks/                 # EDA & experimentation notebooks
└── logs/                      # Timestamped run logs
```

---

## 🧬 The 30 Detection Features

Values follow the UCI dataset convention: **`-1` = legitimate · `0` = suspicious · `1` = phishing**.

| Feature                       | What it checks                                                         |
| ----------------------------- | ---------------------------------------------------------------------- |
| `having_IP_Address`           | Raw IP address used instead of a domain name                           |
| `URL_Length`                  | Suspiciously long URL (≥ 54 / ≥ 75 chars)                              |
| `Shortining_Service`          | bit.ly, tinyurl, t.co and 20+ other shorteners                         |
| `having_At_Symbol`            | `@` embedded in the URL                                                |
| `double_slash_redirecting`    | `//` redirect hidden in the path                                       |
| `Prefix_Suffix`               | Hyphen (`-`) in the domain (e.g. `secure-paypal-login`)                |
| `having_Sub_Domain`           | Number of sub-domain dots                                              |
| `SSLfinal_State`              | HTTPS + valid trusted certificate with SANs                            |
| `Domain_registeration_length` | Domain registered for < 1 year                                         |
| `Favicon`                     | Favicon loaded from an external site                                   |
| `port`                        | Non-standard port in use                                               |
| `HTTPS_token`                 | Fake `https` token inside the domain name                              |
| `Request_URL`                 | % of page objects (img/script/iframe…) loaded from other domains       |
| `URL_of_Anchor`               | % of `<a>` anchors that are external / `javascript:` / `#` / `mailto:` |
| `Links_in_tags`               | `<link>`/`<script>` tags pointing off-site                             |
| `SFH`                         | Form handler blank, external, or `javascript:`                         |
| `Submitting_to_email`         | Form submits data to an email address                                  |
| `Abnormal_URL`                | Domain not found in the page title / missing WHOIS on plain HTTP       |
| `Redirect`                    | Multiple redirects before the final page                               |
| `on_mouseover`                | Status-bar/location change on mouseover                                |
| `RightClick`                  | Right-click disabled via JS                                            |
| `popUpWidnow`                 | `window.open` pop-up usage                                             |
| `Iframe`                      | Hidden / 2px-decoy `<iframe>` on the page                              |
| `age_of_domain`               | Domain younger than ~6 months                                          |
| `DNSRecord`                   | No DNS record for the host                                             |
| `web_traffic`                 | Traffic rank heuristic                                                 |
| `Page_Rank`                   | Page-rank heuristic                                                    |
| `Google_Index`                | Indexed by Google                                                      |
| `Links_pointing_to_page`      | Inbound link count heuristic                                           |
| `statistical_report`          | Domain resembles known spam/report patterns                            |

Feature extraction uses **DNS resolution, a real SSL handshake, WHOIS lookups and live HTML
analysis** (BeautifulSoup) — and degrades gracefully (flags and continues) when a site is
unreachable or WHOIS data is missing.

---

## 🎯 Verdict model

The model outputs a probability of phishing (`p_phishing`, model class 0 — the
dataset's `-1` Result mapped to 0 during training). Thresholds are calibrated on
the held-out test split by `scripts/calibrate_thresholds.py` and stored in
`final_model/thresholds.json`:

| p_phishing | Verdict |
|---|---|
| ≥ `phishing_threshold` | ⚠️ PHISHING |
| ≤ `safe_threshold` | ✅ SAFE |
| in between | ❓ SUSPICIOUS (amber) |
| site unreachable / signals unmeasurable | 🔌 UNREACHABLE (grey — never green) |

Alongside the model verdict, a deterministic **0-100 heuristic risk score** with a
plain-English reason per signal is computed from the measured features.

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10+
- A MongoDB Atlas account (free tier works) — for training data ingestion
- Internet access — the scanner fetches the live site, DNS, WHOIS and SSL data

### Installation

```bash
git clone https://github.com/Mahesh-kumar-acharya/Network-security-system
cd "Network security system"

# create & activate a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux/Mac

pip install -r requirements.txt
```

### Configuration

Create a `.env` file in the project root:

```env
MONGODB_URL_KEY=<your-mongodb-connection-string>
```

> ⚠️ Never commit real credentials. `.env` is git-ignored — keep it that way.

### Run the Web App

```bash
venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000/ui**

| Page              | Description                                                             |
| ----------------- | ----------------------------------------------------------------------- |
| `/ui`             | The PhishGuard scanner UI                                               |
| `/api/scan?url=…` | JSON scan endpoint (verdict + risk flags + full site details)           |
| `/predict`        | CSV batch prediction (upload feature rows, get a rendered table)        |
| `/train`          | Runs the full training pipeline (ingest → validate → transform → train) |
| `/docs`           | Interactive OpenAPI/Swagger docs                                        |

### Train the Model

```bash
python main.py
```

or hit the `/train` endpoint. The pipeline runs:

1. **Data Ingestion** — reads the dataset from MongoDB, splits train/test
2. **Data Validation** — schema + column checks, generates a **data-drift report**
3. **Data Transformation** — KNN imputer preprocessing
4. **Model Training** — trains & evaluates (expected score ≥ 0.6, overfit/underfit gap ≤ 0.05), tracked in **MLflow**

Trained artifacts are saved to `final_model/model.pkl` and `final_model/preprocessor.pkl`.

---

## 🖥️ Example Scan

**Request**

```
GET /api/scan?url=https://www.google.com
```

**Response**

```json
{
  "url": "https://www.google.com",
  "prediction": 0,
  "verdict": "SAFE",
  "risk_flags": {},
  "info": {
    "domain": "www.google.com",
    "ip_address": "142.251.153.119",
    "server": "gws",
    "page_title": "Google",
    "ssl_issuer": "CN=WR2,O=Google Trust Services,C=US",
    "ssl_valid_until": "2027-02-22",
    "domain_registrar": "MarkMonitor Inc.",
    "domain_created": "1997-09-15",
    "domain_age_days": 10693,
    "country": "US"
  },
  "features": { "having_IP_Address": -1, "SSLfinal_State": -1, "...": "..." }
}
```

---

## 📸 Screenshot

The result view after scanning a URL — verdict banner, stats, website details,
detection details and the full 30-feature grid:

![PhishGuard result view](prediction_output/ui_result.png)

---

## 🛠️ Tech Stack

| Layer              | Tools                                                |
| ------------------ | ---------------------------------------------------- |
| ML                 | scikit-learn, pandas, numpy, dill                    |
| Feature extraction | requests, BeautifulSoup4, python-whois, ssl, socket  |
| Backend            | FastAPI, Uvicorn                                     |
| Frontend           | Single-page HTML/CSS/JS (no build step)              |
| Data               | MongoDB (pymongo), YAML schema validation            |
| MLOps              | MLflow, DagsHub, artifacts versioning, drift reports |
| CI/CD              | GitHub Actions workflow placeholder                  |

---

## 📊 Dataset

Based on the [UCI Phishing Websites dataset](https://archive.ics.uci.edu/dataset/379/phishing+websites+dataset)
— 30 categorical features (-1/0/1) describing URL structure, domain properties, page content
and network characteristics, with a `Result` target column.

## 🐳 Deployment

### Vercel frontend + Render backend

The UI is a static page, while the FastAPI service loads the model and performs
live URL scans. Deploy the frontend to Vercel and the backend to Render; the
backend does **not** need to be deployed to Vercel.

#### 1. Deploy the backend to Render

Create a Render **Web Service** connected to this repository with:

| Setting | Value |
|---|---|
| Runtime | Docker |
| Root Directory | `.` |
| Dockerfile Path | `./Dockerfile` |
| Health Check Path | `/health` |

Render assigns the service a port through the `PORT` environment variable. In
the Render service's **Docker Command** field, override the default command with:

```sh
sh -c 'uvicorn app:app --host 0.0.0.0 --port "${PORT:-8000}" --workers 1'
```

Set these environment variables in Render:

| Variable | Value |
|---|---|
| `PHISHGUARD_ALLOWED_ORIGINS` | Your Vercel origin, e.g. `https://your-project.vercel.app` |
| `PHISHGUARD_LOG_FORMAT` | `json` (optional) |
| `MONGODB_URL_KEY` | MongoDB connection string (optional; needed for training, not scanning) |

The deployed Render service URL is
`https://network-security-system-q2ao.onrender.com`.

#### 2. Deploy the frontend to Vercel

Import the same repository into Vercel. Set the Vercel project's **Root
Directory** to `static` so Vercel only sees the frontend files and does not try
to detect `app.py` as a FastAPI backend. Use:

| Setting | Value |
|---|---|
| Framework Preset | Other |
| Root Directory | `static` |
| Build Command | Leave blank |
| Install Command | Leave blank |
| Output Directory | Leave blank or `.` |

The UI calls `/api/scan` and `/api/batch-scan` on its own origin.
`static/vercel.json` proxies those requests to the Render service:

```json
{
  "rewrites": [
    {
      "source": "/api/:path*",
      "destination": "https://network-security-system-q2ao.onrender.com/api/:path*"
    }
  ]
}
```

Deploy Vercel with the rewrite in place. Keep MongoDB credentials and any
`PHISHGUARD_ADMIN_KEY` on Render only; never put backend secrets in frontend
code or Vercel static assets.

### Docker

```bash
docker build -t phishguard .
docker run -p 8000:8000 \
  -e PHISHGUARD_ADMIN_KEY=change-me \
  -e PHISHGUARD_ALLOWED_ORIGINS=https://your-ui-host \
  phishguard
```

The image runs as a non-root user, emits JSON logs on stdout, and exposes
`/health` for orchestrator health checks. Train the model locally first
(`python main.py`) so `final_model/` is included in the build.

### Configuration (all via environment / `.env`)

| Variable | Purpose | Default |
|---|---|---|
| `MONGODB_URL_KEY` / `MONGO_URI` | Training-data source | unset (scan-only mode) |
| `PHISHGUARD_ADMIN_KEY` | Unlocks `GET /train` (X-Admin-Key header). **Leave unset to disable training entirely.** | unset |
| `PHISHGUARD_ALLOWED_ORIGINS` | CORS allow-list | localhost:8000 only |
| `PHISHGUARD_RATE_LIMIT` / `PHISHGUARD_RATE_WINDOW` | Per-IP scan rate limit | 30 / 60 s |
| `PHISHGUARD_LOG_FORMAT` | `json` for structured logs | `text` |

### CI

GitHub Actions (`.github/workflows/ci.yml`) installs the pinned dependencies
and runs the pytest suite on every push and PR.

---

## ⚠️ Honest limitations

- **The 30 features come from heuristics, not from the exact dataset definitions.**
  The UCI dataset's features were computed with WHOIS/web-traffic lookups that are
  partly unavailable today. Our extractor approximates them; where it cannot measure
  a feature (no WHOIS data, page fetch blocked, no free reputation API), the feature
  is reported as **UNAVAILABLE (0)** and explicitly listed — it is never silently
  treated as legitimate.
- **`web_traffic`, `Page_Rank` and `Google_Index` are always "unavailable"** unless
  you wire up an external API (e.g. Tranco, Google Custom Search). They contribute
  nothing but noise to the model at runtime.
- **Training-serving skew.** The model was trained on the UCI dataset's feature
  definitions; live-extracted features only approximate them. Treat probabilities
  as an indicator, not ground truth.
- **The dataset is from ~2017.** Phishing techniques have evolved; expect degraded
  accuracy on modern kits. Re-train with fresh labelled data when available.
- **SSRF protection is defence-in-depth, not complete.** The scanner blocks private,
  loopback, link-local and metadata addresses, and re-checks every redirect hop — but
  it still fetches attacker-influenced URLs. Run it in an isolated network/egress policy
  if you expose it publicly.
- **The rate limiter is per-process in-memory.** With multiple workers, limits apply
  per worker; use a shared store (e.g. Redis) for strict global limits.
- **WHOIS results are cached 24 h, page fetches 5 min** (per process). A very freshly
  registered phishing domain may therefore appear with stale WHOIS for up to a day.

---

## 👤 Author

**Mahesh Kumar Acharya** — [epicc668@gmail.com](mailto:epicc668@gmail.com)

## 📄 License

See [LICENSE](LICENSE).
