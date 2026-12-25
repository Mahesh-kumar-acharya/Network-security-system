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
    # features: -1 = phishing signal, 0 = suspicious/unknown, 1 = legit
    risky = {k: v for k, v in features.items() if v == -1}
    suspicious = {k: v for k, v in features.items() if v == 0}
    unmeasured = [k for k, v in features.items() if v is None]
    return {
        "url": url,
        "prediction": pred_code,           # 0=phishing, 1=legit, -1=suspicious band
        "verdict": verdict,                # PHISHING | SAFE | SUSPICIOUS
        "p_phishing": round(float(p_phish), 4),
        "thresholds": {"phishing": t["phishing_threshold"], "safe": t["safe_threshold"]},
        "risk_flags": risky,
        "suspicious_flags": suspicious,
        "unmeasured_features": unmeasured,
        "features": features,
        "info": info,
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


if __name__ == "__main__":
    app_run(app, host="0.0.0.0", port=8000)
