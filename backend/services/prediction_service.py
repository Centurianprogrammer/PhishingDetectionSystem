from __future__ import annotations

import logging

import joblib
import pandas as pd

from config import MODEL_PATH
from feature_extractor import extract_features

logger = logging.getLogger("phishguard.prediction")


class PredictionService:

    def __init__(self):
        self.model = None
        self.feature_order = []
        self.load_model()

    def load_model(self):
        try:
            logger.info("Loading ML model...")

            self.model = joblib.load(MODEL_PATH)

            if not hasattr(self.model, "predict"):
                raise RuntimeError("Invalid ML model loaded.")

            self.feature_order = list(
                self.model.feature_names_in_
            )

            logger.info("Model loaded successfully.")

        except Exception as e:
            logger.exception("Unable to load ML model")
            raise RuntimeError(
                f"Model loading failed: {e}"
            )

    def build_dataframe(
        self,
        features: dict,
    ) -> pd.DataFrame:

        missing = [
            feature
            for feature in self.feature_order
            if feature not in features
        ]

        if missing:
            raise ValueError(
                f"Missing features: {missing}"
            )

        dataframe = pd.DataFrame([features])

        dataframe = dataframe[
            self.feature_order
        ]

        return dataframe

    def generate_reasons(
        self,
        features: dict,
    ):

        reasons = []

        if features.get("has_ip"):
            reasons.append(
                "URL contains an IP address."
            )

        if features.get("has_at_symbol"):
            reasons.append(
                "@ symbol detected."
            )

        if features.get("suspicious_keywords"):
            reasons.append(
                "Suspicious phishing keywords detected."
            )

        if features.get("suspicious_tld"):
            reasons.append(
                "High-risk top level domain."
            )

        if features.get("has_login_form"):
            reasons.append(
                "Login form detected."
            )

        if features.get("js_redirect_detected"):
            reasons.append(
                "JavaScript redirect detected."
            )

        if (
            features.get(
                "url_entropy",
                0,
            )
            > 4
        ):
            reasons.append(
                "High URL entropy."
            )

        age = features.get(
            "domain_age_days"
        )

        if (
            isinstance(age, int)
            and age > 0
            and age < 30
        ):
            reasons.append(
                "Recently registered domain."
            )

        return reasons

    def predict(
        self,
        url: str,
    ):

        logger.info(
            "Scanning %s",
            url,
        )

        try:
            features = extract_features(
                url
            )

        except Exception as e:

            logger.exception(
                "Feature extraction failed"
            )

            return {
                "status": "FAILED",
                "message": str(e),
            }

        dataframe = self.build_dataframe(
            features
        )

        prediction = (
            self.model.predict(
                dataframe
            )[0]
        )

        probabilities = (
            self.model.predict_proba(
                dataframe
            )[0]
        )

        phishing_probability = float(
            probabilities[1]
        )

        confidence = float(
            round(
                max(probabilities) * 100,
                2,
            )
        )

        if phishing_probability >= 0.80:
            risk = "High"

        elif phishing_probability >= 0.50:
            risk = "Medium"

        else:
            risk = "Low"

        return {

            "status": "SUCCESS",

            "prediction":
            (
                "Phishing"
                if prediction == 1
                else "Legitimate"
            ),

            "prediction_value":
            int(prediction),

            "confidence":
            confidence,

            "phishing_probability":
            round(
                phishing_probability,
                4,
            ),

            "risk_level":
            risk,

            "features":
            features,

            "reasons":
            self.generate_reasons(
                features
            ),
        }


prediction_service = PredictionService()


def predict_url(
    url: str,
):

    return prediction_service.predict(
        url
    )