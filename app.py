import sys
import os

import certifi
ca = certifi.where()

from dotenv import load_dotenv
load_dotenv()
mongo_db_url = os.getenv("MONGODB_URL_KEY")
print(mongo_db_url)
import pymongo
from NetworkSecurity.exception.exception import NetworkSecurityException
from NetworkSecurity.logging.logger import logging
from NetworkSecurity.pipeline.training_pipeline import TrainingPipeline

from fastapi.middleware.cors import CORSMiddleware
from fastapi import FastAPI, File, UploadFile,Request
from uvicorn import run as app_run
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import json
from starlette.responses import RedirectResponse
import pandas as pd

from NetworkSecurity.utilis.main_utilis.utilis import load_object

from NetworkSecurity.utilis.ml_utils.model.estimator import NetworkModel
from NetworkSecurity.utilis.ml_utils.model.url_feature_extractor import extract_features, get_site_info, FEATURE_NAMES

# training data used 'Statistical_report' (capital S) — map for the model
FEATURE_NAMES_CONFIG = ["Statistical_report" if n == "statistical_report" else n for n in FEATURE_NAMES]
import pandas as _pd


client = pymongo.MongoClient(mongo_db_url, tlsCAFile=ca)

from NetworkSecurity.constant.training_pipeline import DATA_INGESTION_COLLECTION_NAME
from NetworkSecurity.constant.training_pipeline import DATA_INGESTION_DATABASE_NAME

database = client[DATA_INGESTION_DATABASE_NAME]
collection = database[DATA_INGESTION_COLLECTION_NAME]

app = FastAPI()
origins = ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from fastapi.templating import Jinja2Templates
templates = Jinja2Templates(directory="./templates")
app.mount("/static", StaticFiles(directory="./static"), name="static")

@app.get("/", tags=["authentication"])
async def index():
    return RedirectResponse(url="/docs")

@app.get("/train")
async def train_route():
    try:
        train_pipeline=TrainingPipeline()
        train_pipeline.run_pipeline()
        return Response("Training is successful")
    except Exception as e:
        raise NetworkSecurityException(e,sys)
    
@app.post("/predict")
async def predict_route(request: Request,file: UploadFile = File(...)):
    try:
        df=pd.read_csv(file.file)
        #print(df)
        preprocesor=load_object("final_model/preprocessor.pkl")
        final_model=load_object("final_model/model.pkl")
        network_model = NetworkModel(preprocessor=preprocesor,model=final_model)
        print(df.iloc[0])
        y_pred = network_model.predict(df)
        print(y_pred)
        df['predicted_column'] = y_pred
        print(df['predicted_column'])
        #df['predicted_column'].replace(-1, 0)
        #return df.to_json()
        df.to_csv('prediction_output/output.csv')
        table_html = df.to_html(classes='table table-striped')
        #print(table_html)
        return templates.TemplateResponse(request, "table.html", {"request": request, "table": table_html})
        
    except Exception as e:
            raise NetworkSecurityException(e,sys)

    
@app.get("/ui", tags=["frontend"])
async def ui():
    return FileResponse("static/index.html")


@app.get("/api/scan", tags=["frontend"])
async def scan_url(url: str):
    """Take a website URL, extract the 30 phishing features, run the trained
    model and return a JSON verdict (0 = safe, 1 = phishing)."""
    try:
        features = extract_features(url)
        info = get_site_info(url)
        df = _pd.DataFrame([features])
        # training data used 'Statistical_report' (capital S) — match it
        df = df.rename(columns={"statistical_report": "Statistical_report"})
        df = df[FEATURE_NAMES_CONFIG]
        preprocessor = load_object("final_model/preprocessor.pkl")
        final_model = load_object("final_model/model.pkl")
        network_model = NetworkModel(preprocessor=preprocessor, model=final_model)
        pred = int(network_model.predict(df)[0])
        verdict = "PHISHING" if pred == 1 else "SAFE"
        risk_flags = {k: v for k, v in features.items() if v == 1}
        return {
            "url": url,
            "prediction": pred,
            "verdict": verdict,
            "risk_flags": risk_flags,
            "features": features,
            "info": info,
        }
    except Exception as e:
        raise NetworkSecurityException(e, sys)

    
if __name__=="__main__":
    app_run(app,host="0.0.0.0",port=8000)
