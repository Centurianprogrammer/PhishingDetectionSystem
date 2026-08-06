import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime


def extract_ssl_features(url):
    features = {
        "ssl_present": 0,
        "ssl_valid_days": 0,
        "ssl_self_signed": 0,
    }

    try:
        hostname = urlparse(url).hostname

        if hostname is None:
            return features

        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:

                cert = ssock.getpeercert()

                features["ssl_present"] = 1

                expiry = datetime.strptime(
                    cert["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                )

                features["ssl_valid_days"] = (
                    expiry - datetime.utcnow()
                ).days

                issuer = cert.get("issuer", [])
                subject = cert.get("subject", [])

                features["ssl_self_signed"] = int(
                    issuer == subject
                )

    except Exception:
        pass

    return features