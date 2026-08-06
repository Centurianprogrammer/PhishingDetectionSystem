import requests
import re


def extract_javascript_features(url):
    features = {
        "uses_eval": 0,
        "uses_document_write": 0,
        "uses_window_location": 0,
        "uses_settimeout": 0,
        "popup_detected": 0,
        "js_redirect_detected": 0,
    }

    try:
        response = requests.get(
            url,
            timeout=5,
            headers={"User-Agent": "Mozilla/5.0"},
        )

        html = response.text.lower()

        features["uses_eval"] = int("eval(" in html)
        features["uses_document_write"] = int("document.write" in html)
        features["uses_window_location"] = int("window.location" in html)
        features["uses_settimeout"] = int("settimeout(" in html)
        features["popup_detected"] = int("alert(" in html)

        redirect_patterns = [
            r"window\.location",
            r"location\.href",
            r"location\.replace",
            r"location\.assign",
        ]

        features["js_redirect_detected"] = int(
            any(re.search(pattern, html) for pattern in redirect_patterns)
        )

    except Exception:
        pass

    return features