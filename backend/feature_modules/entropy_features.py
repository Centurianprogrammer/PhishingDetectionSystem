from urllib.parse import urlparse
from collections import Counter
import math


def calculate_entropy(text):
    if not text:
        return 0

    counts = Counter(text)
    length = len(text)

    entropy = 0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def extract_entropy_features(url):
    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""

    return {
        "url_entropy": calculate_entropy(url),
        "hostname_entropy": calculate_entropy(hostname),
        "path_entropy": calculate_entropy(path),
    }