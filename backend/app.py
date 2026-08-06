from __future__ import annotations

import logging

from flask import Flask, jsonify, request
from flask_cors import CORS

from config import (
    HOST,
    PORT,
    FLASK_DEBUG,
)

from email_analyzer import analyze_email

from services.prediction_service import predict_url
from services.whois_service import check_whois
from services.virustotal_service import check_virustotal
from services.risk_service import calculate_risk

from feature_modules.url_features import (
    normalize_url,
    get_domain,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("phishguard")

app = Flask(__name__)

CORS(app)


def success(data):
    return jsonify(
        {
            "success": True,
            "data": data,
        }
    )


def error(message, status=400):
    return (
        jsonify(
            {
                "success": False,
                "message": message,
            }
        ),
        status,
    )


@app.get("/")
def home():

    return success(
        {
            "application": "PhishGuard AI",
            "version": "2.0",
            "status": "Running",
        }
    )


@app.get("/health")
def health():

    return success(
        {
            "backend": "Healthy",
            "ml_model": "Loaded",
        }
    )


@app.post("/predict")
def predict():

    data = request.get_json(silent=True)

    if not data:
        return error("No JSON body provided.")

    url = data.get("url")

    if not url:
        return error("URL is required.")

    url = normalize_url(url)

    if url is None:
        return error("Invalid URL.")

    logger.info("Scanning URL: %s", url)

    prediction = predict_url(url)

    if prediction.get("status") != "SUCCESS":
     return error(
        prediction.get(
            "message",
            "Prediction failed."
        ),
        500,
    )

    domain = get_domain(url)

    whois_result = check_whois(domain)

    vt_result = check_virustotal(url)

    risk = calculate_risk(
        prediction,
        whois_result,
        vt_result,
    )

    # Final Verdict
    if vt_result.get("malicious", 0) >= 5:
        final_prediction = "Phishing"

    elif risk.get("risk_score", 0) >= 70:
        final_prediction = "Phishing"

    elif risk.get("risk_score", 0) >= 40:
        final_prediction = "Suspicious"

    else:
        final_prediction = prediction["prediction"]

    return success(
        {
            "url": url,
            "prediction": prediction,
            "final_prediction": final_prediction,
            "whois": whois_result,
            "virustotal": vt_result,
            "risk": risk,
        }
    )
  
@app.post("/analyze-email")
def analyze_email_route():

    data = request.get_json(silent=True)

    if not data:
        return error("No JSON body provided.")

    email_text = data.get("email")

    if not email_text:
        return error("Email content is required.")

    result = analyze_email(
        email_text
    )

    return success(result)


if __name__ == "__main__":

    logger.info(
        "Starting PhishGuard AI Backend..."
    )

    app.run(
        host=HOST,
        port=PORT,
        debug=FLASK_DEBUG,
    )


