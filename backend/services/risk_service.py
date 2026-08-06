from __future__ import annotations


def calculate_risk(prediction, whois_data, vt_data):
    """
    Combines ML prediction, WHOIS and VirusTotal
    into a single risk score.
    """

    score = 0
    reasons = []

    # -------------------------
    # Machine Learning
    # -------------------------

    phishing_probability = prediction.get(
        "phishing_probability",
        0,
    )

    if phishing_probability >= 0.90:
        score += 40
        reasons.append(
            "AI model is highly confident."
        )

    elif phishing_probability >= 0.70:
        score += 30
        reasons.append(
            "AI model indicates phishing."
        )

    elif phishing_probability >= 0.50:
        score += 20
        reasons.append(
            "AI model detected suspicious behaviour."
        )

    # -------------------------
    # Domain Age
    # -------------------------

    age = whois_data.get(
        "domain_age"
    )

    if isinstance(age, int):

        if age < 30:
            score += 25
            reasons.append(
                "Domain is less than 30 days old."
            )

        elif age < 180:
            score += 15
            reasons.append(
                "Recently registered domain."
            )

    else:
        score += 5
        reasons.append(
            "WHOIS information unavailable."
        )

    # -------------------------
    # VirusTotal
    # -------------------------

    malicious = vt_data.get(
        "malicious",
        0,
    )

    suspicious = vt_data.get(
        "suspicious",
        0,
    )

    if malicious > 0:

        score += 40

        reasons.append(
            f"VirusTotal detected {malicious} malicious engines."
        )

    if suspicious > 0:

        score += 15

        reasons.append(
            f"VirusTotal detected {suspicious} suspicious engines."
        )

    # -------------------------
    # Feature Reasons
    # -------------------------

    reasons.extend(
        prediction.get(
            "reasons",
            []
        )
    )

    score = min(score, 100)

    if score >= 80:
        risk = "High"

    elif score >= 50:
        risk = "Medium"

    else:
        risk = "Low"

    return {

        "risk_score": score,

        "risk_level": risk,

        "reasons": reasons,
    }