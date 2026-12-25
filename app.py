import sys
import os

import certifi
ca = certifi.where()

from dotenv import load_dotenv
load_dotenv()
mongo_db_url = os.getenv("MONGODB_URL_KEY")

import pymongo
from NetworkSecurity.exception.exception import NetworkSecurityException
from NetworkSecurity.logging.logger import logging

# Imported for the /train route (kept out of module scope to avoid loading
# Mongo/pipeline machinery on every boot)
from NetworkSecurity.pipeline.training_pipeline import TrainingPipeline

from fastapi.middleware.cors import CORSMiddleware
from fastapi import FastAPI, File, UploadFile, Request, HTTPException, Header
from fastapi.responses import JSONResponse
from uvicorn import run as app_run
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
from starlette.responses import RedirectResponse
import pandas as pd

from NetworkSecurity.utilis.main_utilis.utilis import load_object

from NetworkSecurity.utilis.ml_utils.model.estimator import NetworkModel
from NetworkSecurity.utilis.ml_utils.model.url_feature_extractor import (
    extract_features, get_site_info, MODEL_FEATURE_NAMES, UnreachableSite,
)
from NetworkSecurity.utilis.ml_utils.model.surf_guard import SSRFBlocked

# ---------------------------------------------------------------- settings ----
ADMIN_KEY = os.getenv("PHISHGUARD_ADMIN_KEY")
ALLOWED_ORIGINS = [o.strip() for o in os.getenv(
    "PHISHGUARD_ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"
).split(",") if o.strip()]
RATE_LIMIT_REQUESTS = int(os.getenv("PHISHGUARD_RATE_LIMIT", "30"))       # per window
RATE_LIMIT_WINDOW = int(os.getenv("PHISHGUARD_RATE_WINDOW", "60"))        # seconds

client = None
if mongo_db_url:
    client = pymongo.MongoClient(mongo_db_url, tlsCAFile=ca, serverSelectionTimeoutMS=5000)

from NetworkSecurity.constant.training_pipeline import DATA_INGESTION_COLLECTION_NAME
from NetworkSecurity.constant.training_pipeline import DATA_INGESTION_DATABASE_NAME

app = FastAPI(title="PhishGuard", description="Phishing URL detection service")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

from fastapi.templating import Jinja2Templates
templates = Jinja2Templates(directory="./templates")
app.mount("/static", StaticFiles(directory="./static"), name="static")

# ------------------------------------------------- model loaded once at boot ----
_models = {}

def get_models() -> NetworkModel:
    """Load preprocessor + model once; reused for every request."""
    if "model" not in _models:
        _models["model"] = NetworkModel(
            preprocessor=load_object("final_model/preprocessor.pkl"),
            model=load_object("final_model/model.pkl"),
        )
    return _models["model"]

def get_thresholds() -> dict:
    if "thresholds" not in _models:
        path = "final_model/thresholds.json"
        if os.path.exists(path):
            import json as _json
            with open(path) as fh:
                _models["thresholds"] = _json.load(fh)
        else:
            logging.warning("thresholds.json not found — using uncalibrated defaults 0.5/0.2")
            _models["thresholds"] = {"phishing_threshold": 0.5, "safe_threshold": 0.2,
                                     "note": "uncalibrated defaults — run scripts/calibrate_thresholds.py"}
    return _models["thresholds"]


# ------------------------------------------------------------- rate limiting ----
import time as _time
_rate: dict = {}

def rate_limit(request: Request):
    key = request.client.host if request.client else "unknown"
    now = _time.time()
    bucket = _rate.setdefault(key, [])
    bucket[:] = [t for t in bucket if now - t < RATE_LIMIT_WINDOW]
    if len(bucket) >= RATE_LIMIT_REQUESTS:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again shortly.")
    bucket.append(now)


def safe_error(e: Exception, status: int = 500):
    """Log the real error, return a message that leaks no internals."""
    logging.error(f"{e.__class__.__name__}: {e}")
    if isinstance(e, HTTPException):
        raise e
    if isinstance(e, SSRFBlocked):
        raise HTTPException(status_code=400, detail=str(e))
    raise HTTPException(status_code=status, detail="Internal error while processing the request")


# ------------------------------------------------------------------- routes ----
@app.get("/", tags=["authentication"])
async def index():
    return RedirectResponse(url="/ui")


@app.get("/health", tags=["operations"])
async def health():
    try:
        get_models()
        model_ok = True
    except Exception as e:
        logging.error(f"health check: model unavailable: {e}")
        model_ok = False
    return {
        "status": "ok" if model_ok else "degraded",
        "model_loaded": model_ok,
        "thresholds_loaded": "thresholds" in _models,
        "mongo_configured": client is not None,
    }


@app.get("/train", tags=["operations"])
async def train_route(x_admin_key: str = Header(default="")):
    """Retrains the model. Protected — requires the X-Admin-Key header matching
    PHISHGUARD_ADMIN_KEY. Do not expose this on a public deployment."""
    if not ADMIN_KEY:
        raise HTTPException(status_code=403, detail="Training endpoint disabled: PHISHGUARD_ADMIN_KEY is not configured")
    if x_admin_key != ADMIN_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Key header")
    try:
        train_pipeline = TrainingPipeline()
        train_pipeline.run_pipeline()
        return Response("Training is successful")
    except Exception as e:
        safe_error(e)


@app.post("/predict", tags=["model"])
async def predict_route(request: Request, file: UploadFile = File(...)):
    try:
        df = pd.read_csv(file.file)
        network_model = get_models()
        y_pred = network_model.predict(df)
        df['predicted_column'] = y_pred
        os.makedirs('prediction_output', exist_ok=True)
        df.to_csv('prediction_output/output.csv')
        table_html = df.to_html(classes='table table-striped')
        return templates.TemplateResponse(request, "table.html", {"request": request, "table": table_html})
    except HTTPException:
        raise
    except Exception as e:
        safe_error(e)


@app.get("/ui", tags=["frontend"])
async def ui():
    return FileResponse("static/index.html")


# Plain-English explanation for each feature when it fires as a phishing
# signal (-1) or as suspicious/unknown (0). Used by /api/scan responses.
SIGNAL_TEXT = {
    "having_IP_Address": ("Hosts the page on a raw IP address instead of a domain name",
                          "IP-hosted pages are common in phishing kits"),
    "URL_Length": ("The URL is unusually long", "Long URLs can hide the real destination"),
    "Shortining_Service": ("Uses a link shortener", "Shorteners hide the true destination"),
    "having_At_Symbol": ("Contains an @ symbol", "Text before @ is ignored by browsers — often a trick"),
    "double_slash_redirecting": ("Contains a '// redirect' deep in the URL", "Can silently redirect the browser"),
    "Prefix_Suffix": ("Domain contains a hyphen", "Hyphens mimic brand names (secure-paypal.com)"),
    "having_Sub_Domain": ("Many sub-domains", "Deep sub-domains fake brand trust (paypal.com.evil.top)"),
    "SSLfinal_State": ("No trusted HTTPS certificate", "Credentials sent over this site are not protected"),
    "Domain_registeration_length": ("Domain registered for under a year", "Phishing domains are usually short-lived"),
    "Favicon": ("Favicon loaded from another site", "Often copied from the brand being impersonated"),
    "port": ("Uses a non-standard port", "Unusual ports can bypass normal web filtering"),
    "HTTPS_token": ("Domain name contains security words", "'secure'/'verify' inside the domain mimics trust"),
    "Request_URL": ("Most page objects load from other domains", "Phishing pages borrow assets from the brand they copy"),
    "URL_of_Anchor": ("Many links point to unrelated or fake pages", "Anchors often lead to credential-harvesting forms"),
    "Links_in_tags": ("Link/meta tags point off-site", "Off-site resources can exfiltrate typed data"),
    "SFH": ("Form submits to an external or blank handler", "Typed credentials may go to the attacker"),
    "Submitting_to_email": ("Form posts to an email address", "A classic credential-harvesting pattern"),
    "Abnormal_URL": ("Domain does not appear in the page title", "Legit sites usually reference their own domain"),
    "Redirect": ("Multiple redirects before the page", "Redirect chains hide the true destination"),
    "on_mouseover": ("Page tampers with the status bar on hover", "Used to disguise link destinations"),
    "RightClick": ("Right-click is disabled", "Prevents users inspecting the page"),
    "popUpWidnow": ("Page opens pop-up windows", "Pop-ups can host fake login prompts"),
    "Iframe": ("Contains a hidden iframe", "Hidden frames can load fake login forms"),
    "age_of_domain": ("Domain is very young", "New domains are a strong phishing indicator"),
    "DNSRecord": ("No DNS record found", "The host may not genuinely exist"),
    "web_traffic": ("Traffic rank unavailable", "Requires an external traffic API (not configured)"),
    "Page_Rank": ("Page rank unavailable", "Requires an external ranking API (not configured)"),
    "Google_Index": ("Index status unavailable", "Requires an external search API (not configured)"),
    "Links_pointing_to_page": ("Very few links on the page", "Sparse pages are common in phishing kits"),
    "statistical_report": ("Domain resembles known spam patterns", "Name pattern matches reported spam domains"),
}

# Weights: how strongly each signal contributes to the 0-100 risk score.
# Weights are ordinal heuristics (strong/moderate/weak), not model coefficients.
SIGNAL_WEIGHTS = {
    "SSLfinal_State": 3, "Domain_registeration_length": 3, "age_of_domain": 3,
    "having_IP_Address": 3, "HTTPS_token": 3, "SFH": 3, "Submitting_to_email": 3,
    "URL_of_Anchor": 3, "Request_URL": 2, "Links_in_tags": 2, "Iframe": 3,
    "Redirect": 2, "Shortining_Service": 2, "having_At_Symbol": 2,
    "double_slash_redirecting": 2, "Prefix_Suffix": 2, "having_Sub_Domain": 2,
    "URL_Length": 1, "Favicon": 1, "port": 1, "on_mouseover": 2, "RightClick": 1,
    "popUpWidnow": 1, "DNSRecord": 3, "Links_pointing_to_page": 1,
    "statistical_report": 2, "web_traffic": 1, "Page_Rank": 1, "Google_Index": 1,
}


def risk_assessment(features: dict) -> dict:
    """Deterministic 0-100 risk score plus one plain-English reason per signal.

    Independent of the ML model: it summarises the measured signals so the user
    can see WHY a verdict looks the way it does.
    """
    score, reasons = 0, []
    for name, value in features.items():
        if value is None or value == 1:
            continue
        text = SIGNAL_TEXT.get(name)
        if not text:
            continue
        if value == -1:
            score += 4 * SIGNAL_WEIGHTS.get(name, 1)
            reasons.append({"feature": name, "severity": "high",
                            "text": text[0], "detail": text[1]})
        else:  # 0 = suspicious / unknown
            score += SIGNAL_WEIGHTS.get(name, 1)
            reasons.append({"feature": name, "severity": "low",
                            "text": text[0] + " (could not be fully verified)",
                            "detail": text[1]})
    return {"risk_score": min(score, 100), "reasons": reasons}


def _verdict_from_proba(p_phish: float) -> tuple:
    """Map phishing probability to (verdict, prediction_code) using calibrated thresholds."""
    t = get_thresholds()
    if p_phish >= t["phishing_threshold"]:
        return "PHISHING", 0
    if p_phish <= t["safe_threshold"]:
        return "SAFE", 1
    return "SUSPICIOUS", -1


def _scan_response(url: str, features: dict, info: dict, p_phish: float):
    t = get_thresholds()
    verdict, pred_code = _verdict_from_proba(p_phish)
    assessment = risk_assessment(features)
    risky = {k: v for k, v in features.items() if v == -1}
    suspicious = {k: v for k, v in features.items() if v == 0}
    unmeasured = [k for k, v in features.items() if v is None]
    return {
        "url": url,
        "prediction": pred_code,           # 0=phishing, 1=legit, -1=suspicious band
        "verdict": verdict,                # PHISHING | SAFE | SUSPICIOUS
        "p_phishing": round(float(p_phish), 4),
        "risk_score": assessment["risk_score"],
        "reasons": assessment["reasons"],
        "thresholds": {"phishing": t["phishing_threshold"], "safe": t["safe_threshold"]},
        "risk_flags": risky,
        "suspicious_flags": suspicious,
        "unmeasured_features": unmeasured,
        "features": features,
        "info": info,
        "scanned_at": _time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


@app.get("/api/scan", tags=["frontend"])
async def scan_url(url: str, request: Request):
    rate_limit(request)
    try:
        features = extract_features(url)
        info = get_site_info(url)
        df = pd.DataFrame([features])
        df = df.rename(columns={"statistical_report": "Statistical_report"})
        df = df[MODEL_FEATURE_NAMES]
        # any still-unmeasured feature would poison the model — refuse honestly
        if df.isna().any(axis=None):
            unmeasured = [c for c, has in zip(df.columns, df.isna().any()) if has]
            return JSONResponse(status_code=200, content={
                "url": url, "verdict": "UNREACHABLE",
                "reason": "Some signals could not be measured; refusing to guess.",
                "unmeasured_features": unmeasured,
            })
        p_phish = float(get_models().predict_proba(df)[0])
        return _scan_response(url, features, info, p_phish)
    except UnreachableSite as e:
        # DNS failed or the site could not be fetched: report honestly, never green
        return {
            "url": url,
            "verdict": "UNREACHABLE",
            "reason": e.reason,
            "host": e.host,
            "url_signals": e.url_signals,   # URL-only features we could compute
            "risky_url_signals": {k: v for k, v in e.url_signals.items() if v == -1},
            "p_phishing": None,
            "features": None,
            "info": None,
        }
    except SSRFBlocked as e:
        raise HTTPException(status_code=400, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        safe_error(e)


@app.get("/api/batch-scan", tags=["frontend"])
async def batch_scan(request: Request, urls: str, timeout_seconds: float = 90.0):
    """Scan a newline-separated list of URLs. Returns one result per URL.
    Per-URL failures are reported, they never abort the batch."""
    rate_limit(request)
    import asyncio
    items = [u.strip() for u in urls.splitlines() if u.strip()][:25]
    if not items:
        raise HTTPException(status_code=400, detail="No URLs provided")
    loop = asyncio.get_event_loop()
    deadline = _time.time() + min(timeout_seconds, 240)

    async def scan_one(u: str):
        remaining = deadline - _time.time()
        if remaining <= 0:
            return {"url": u, "verdict": "UNREACHABLE", "reason": "batch time budget exhausted"}
        try:
            features = await loop.run_in_executor(None, extract_features, u)
            info = await loop.run_in_executor(None, get_site_info, u)
            df = pd.DataFrame([features])
            df = df.rename(columns={"statistical_report": "Statistical_report"})
            df = df[MODEL_FEATURE_NAMES]
            if df.isna().any(axis=None):
                return {"url": u, "verdict": "UNREACHABLE",
                        "reason": "some signals could not be measured"}
            p = float(get_models().predict_proba(df)[0])
            return _scan_response(u, features, info, p)
        except UnreachableSite as e:
            return {"url": u, "verdict": "UNREACHABLE", "reason": e.reason,
                    "risky_url_signals": {k: v for k, v in (e.url_signals or {}).items() if v == -1}}
        except SSRFBlocked as e:
            return {"url": u, "verdict": "BLOCKED", "reason": str(e)}
        except Exception:
            return {"url": u, "verdict": "UNREACHABLE", "reason": "scan error"}

    results = await asyncio.gather(*[scan_one(u) for u in items])
    return {"results": list(results), "count": len(results)}


if __name__ == "__main__":
    app_run(app, host="0.0.0.0", port=8000)
