import whois
from urllib.parse import urlparse
from datetime import datetime


def extract_whois_features(url):
    features = {
        "domain_age_days": 0,
        "domain_expiry_days": 0,
        "whois_available": 0,
    }

    try:
        domain = urlparse(url).netloc.split(":")[0]

        w = whois.whois(domain)

        features["whois_available"] = 1

        creation = w.creation_date
        expiration = w.expiration_date

        if isinstance(creation, list):
            creation = creation[0]

        if isinstance(expiration, list):
            expiration = expiration[0]

        today = datetime.now()

        if creation:
            features["domain_age_days"] = (today - creation).days

        if expiration:
            features["domain_expiry_days"] = (expiration - today).days

    except Exception:
        pass

    return features