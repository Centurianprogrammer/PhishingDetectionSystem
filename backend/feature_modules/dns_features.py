import dns.resolver
import socket
import time
from urllib.parse import urlparse


def extract_dns_features(url):
    features = {
        "dns_resolves": 0,
        "has_mx_record": 0,
        "has_ns_record": 0,
        "ip_count": 0,
        "dns_lookup_time": 0,
    }

    try:
        domain = urlparse(url).hostname

        if not domain:
            return features

        start = time.time()

        answers = socket.getaddrinfo(domain, None)

        end = time.time()

        features["dns_resolves"] = 1
        features["ip_count"] = len(set(a[4][0] for a in answers))
        features["dns_lookup_time"] = round(end - start, 4)

        try:
            dns.resolver.resolve(domain, "MX")
            features["has_mx_record"] = 1
        except Exception:
            pass

        try:
            dns.resolver.resolve(domain, "NS")
            features["has_ns_record"] = 1
        except Exception:
            pass

    except Exception:
        pass

    return features