from feature_modules.url_features import extract_url_features
from feature_modules.domain_features import extract_domain_features
from feature_modules.ssl_features import extract_ssl_features
from feature_modules.threat_features import extract_whois_features
from feature_modules.html_features import extract_html_features
from feature_modules.javascript_features import extract_javascript_features
from feature_modules.dns_features import extract_dns_features
from feature_modules.entropy_features import extract_entropy_features


def extract_features(url):
    features = {}

    features.update(extract_url_features(url))
    features.update(extract_domain_features(url))
    features.update(extract_ssl_features(url))
    features.update(extract_whois_features(url))
    features.update(extract_html_features(url))
    features.update(extract_javascript_features(url))
    features.update(extract_dns_features(url))
    features.update(extract_entropy_features(url))

    return features