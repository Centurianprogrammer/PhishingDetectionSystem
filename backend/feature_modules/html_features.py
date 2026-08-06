import requests
from bs4 import BeautifulSoup


def extract_html_features(url):
    features = {
        "has_login_form": 0,
        "iframe_count": 0,
        "external_script_count": 0,
        "form_count": 0,
        "anchor_count": 0,
        "external_link_count": 0,
    }

    try:
        response = requests.get(
            url,
            timeout=5,
            headers={"User-Agent": "Mozilla/5.0"},
        )

        soup = BeautifulSoup(response.text, "html.parser")

        # Forms
        forms = soup.find_all("form")
        features["form_count"] = len(forms)

        # Login forms
        for form in forms:
            if form.find("input", {"type": "password"}):
                features["has_login_form"] = 1
                break

        # iFrames
        features["iframe_count"] = len(soup.find_all("iframe"))

        # Scripts
        scripts = soup.find_all("script", src=True)
        features["external_script_count"] = len(scripts)

        # Links
        anchors = soup.find_all("a")
        features["anchor_count"] = len(anchors)

        external = 0
        for a in anchors:
            href = a.get("href")

            if href and href.startswith("http"):
                external += 1

        features["external_link_count"] = external

    except Exception:
        pass

    return features