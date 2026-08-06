from urllib.parse import urlparse
import re
import ipaddress


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "bank",
    "update",
    "confirm",
    "paypal",
    "signin",
]


SUSPICIOUS_TLDS = [
    "xyz",
    "top",
    "club",
    "click",
    "work",
    "gq",
    "ml",
    "cf",
]


def normalize_url(url):

    if not isinstance(url, str):
        return None

    url = url.strip()

    if not url:
        return None

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        return None

    if not parsed.netloc:
        return None

    return url


def get_domain(url):

    url = normalize_url(url)

    if url is None:
        return None

    parsed = urlparse(url)

    domain = parsed.hostname

    if not domain:
        return None

    return domain.lower()


def has_ip(domain):

    try:
        ipaddress.ip_address(domain)
        return 1

    except ValueError:
        return 0


def extract_url_features(url):

    url = normalize_url(url)

    if url is None:
        raise ValueError("Invalid URL")

    parsed = urlparse(url)

    domain = get_domain(url)

    features = {

        "url_length": len(url),

        "domain_length": len(domain),

        "path_length": len(parsed.path),

        "query_length": len(parsed.query),

        "fragment_length": len(parsed.fragment),

        "dot_count": url.count("."),

        "digit_count": sum(
            c.isdigit()
            for c in url
        ),

        "digit_ratio":
        (
            sum(
                c.isdigit()
                for c in url
            ) / len(url)
        ) if len(url) else 0,

        "special_char_count":
        len(
            re.findall(
                r"[@?&=%._-]",
                url,
            )
        ),

        "parameter_count":
        parsed.query.count("&")
        + (
            1
            if parsed.query
            else 0
        ),

        "has_ip":
        has_ip(domain),

        "has_at_symbol":
        int(
            "@" in url
        ),

        "double_slash":
        int(
            "//" in url[8:]
        ),

        "https":
        int(
            parsed.scheme == "https"
        ),

        "https_token":
        int(
            "https"
            in domain
        ),

        "punycode":
        int(
            "xn--"
            in domain
        ),

        "suspicious_keywords":
        int(
            any(
                word in url.lower()
                for word in SUSPICIOUS_KEYWORDS
            )
        ),

        "suspicious_tld":
        int(
            any(
                domain.endswith("." + tld)
                for tld
                in SUSPICIOUS_TLDS
            )
        ),
    }

    return features