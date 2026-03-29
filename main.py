from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List
import json
import os
import sys

sys.path.append(os.path.join(os.path.dirname(__file__), "../ml"))
from anomaly_detection import run_analysis, load_from_live_feed

app = FastAPI(title="CloudGuard API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=False,
)

DATA_FILE = os.path.join(os.path.dirname(__file__), "../ml/data.json")

def load_data():
    if not os.path.exists(DATA_FILE):
        run_analysis()
    with open(DATA_FILE) as f:
        return json.load(f)

class AWSRecord(BaseModel):
    timestamp:   float
    usage:       float
    cpu:         float
    cost:        float
    invocations: int

class LiveFeedRequest(BaseModel):
    records: List[AWSRecord]

@app.get("/")
def root():
    return {
        "status": "CloudGuard API running ✅",
        "routes": ["/all", "/summary", "/metrics", "/anomalies", "/suggestions", "/forecast", "/refresh", "/ingest", "/anomaly-results"]
    }

@app.get("/all")
def get_all():
    return load_data()

@app.get("/summary")
def get_summary():
    return load_data()["summary"]

@app.get("/metrics")
def get_metrics():
    return load_data()["metrics"]

@app.get("/anomalies")
def get_anomalies():
    return load_data()["anomalies"]

@app.get("/suggestions")
def get_suggestions():
    return load_data()["suggestions"]

@app.get("/forecast")
def get_forecast():
    return load_data()["forecast"]

# ── New endpoint — formatted anomaly results for her frontend ──
@app.get("/anomaly-results")
def get_anomaly_results():
    """
    Returns anomaly results in a clean format
    her frontend can consume directly.
    """
    try:
        data      = load_data()
        anomalies = data["anomalies"]
        summary   = data["summary"]

        return {
            "status":          "success",
            "anomaly_count":   summary["anomaly_count"],
            "total_cost":      summary["total_cost"],
            "potential_saving": summary["potential_saving"],
            "anomalies": [
                {
                    "date":        a["date"],
                    "cost":        a["cost"],
                    "cpu":         a["cpu"],
                    "severity":    a["severity"],
                    "score":       a["score"],
                    "explanation": a["explanation"]
                }
                for a in anomalies
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/refresh")
def refresh():
    try:
        result = run_analysis()
        return {
            "status":        "refreshed ✅",
            "anomaly_count": result["summary"]["anomaly_count"],
            "total_cost":    result["summary"]["total_cost"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/ingest")
def ingest_live_feed(body: LiveFeedRequest):
    try:
        raw = [r.dict() for r in body.records]
        if len(raw) < 5:
            raise HTTPException(
                status_code=400,
                detail="Need at least 5 records to run analysis."
            )
        result = run_analysis(raw_records=raw)
        return {
            "status":           "ingested ✅",
            "records_used":     len(raw),
            "anomaly_count":    result["summary"]["anomaly_count"],
            "total_cost":       result["summary"]["total_cost"],
            "potential_saving": result["summary"]["potential_saving"]
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
