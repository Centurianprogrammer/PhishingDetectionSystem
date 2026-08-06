import tldextract


def extract_domain_features(url):
    extracted = tldextract.extract(url)

    subdomain = extracted.subdomain
    domain = extracted.domain
    suffix = extracted.suffix

    return {
        "subdomain_length": len(subdomain),
        "domain_name_length": len(domain),
        "tld_length": len(suffix),
        "subdomain_count": 0 if subdomain == "" else len(subdomain.split(".")),
    }