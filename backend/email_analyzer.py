from __future__ import annotations
from difflib import SequenceMatcher

import logging
import re

from datetime import (
    datetime,
    timezone,
)

from typing import Any


import whois
logger = logging.getLogger(__name__)

KNOWN_BRAND_DOMAINS = {
    "yahoo.com": "Yahoo",
    "gmail.com": "Google",
    "google.com": "Google",
    "outlook.com": "Microsoft",
    "hotmail.com": "Microsoft",
    "live.com": "Microsoft",
    "microsoft.com": "Microsoft",
    "paypal.com": "PayPal",
    "amazon.com": "Amazon",
    "apple.com": "Apple",
    "icloud.com": "Apple",
    "linkedin.com": "LinkedIn",
    "netflix.com": "Netflix",
}

SUSPICIOUS_EMAIL_WORDS = {
    "support",
    "security",
    "verify",
    "verification",
    "update",
    "bank",
    "banking",
    "paypal",
    "otp",
    "wallet",
    "alert",
    "reset",
    "login",
    "signin",
    "account",
    "password",
    "invoice",
    "billing",
    "payment",
    "amazon",
    "google",
    "microsoft",
    "office",
    "office365",
    "icloud",
    "apple",
    "confirm",
    "unlock",
    "recover",
    "recovery",
}


EMAIL_PATTERN = re.compile(
    (
        r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        r"(?:\."
        r"[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        r")+$"
    )
)


def first_datetime(
    value: Any,
) -> datetime | None:

    if isinstance(
        value,
        (list, tuple),
    ):
        return next(
            (
                item
                for item in value
                if isinstance(
                    item,
                    datetime,
                )
            ),
            None,
        )

    if isinstance(
        value,
        datetime,
    ):
        return value

    return None


def calculate_domain_age(
    creation_date: Any,
) -> int | None:

    creation_date = first_datetime(
        creation_date
    )

    if creation_date is None:
        return None

    if creation_date.tzinfo is not None:
        now = datetime.now(
            timezone.utc
        )

        creation_date = (
            creation_date.astimezone(
                timezone.utc
            )
        )

    else:
        now = datetime.now()

    age_days = (
        now - creation_date
    ).days

    if age_days >= 0:
        return age_days

    return None


def analyze_domain_whois(
    domain: str,
) -> dict[str, Any]:

    result = {
        "status": "UNKNOWN",
        "domain_age": None,
        "registrar": None,
        "country": None,
    }

    try:
        domain_info = whois.whois(
            domain
        )

        creation_date = getattr(
            domain_info,
            "creation_date",
            None,
        )

        registrar = getattr(
            domain_info,
            "registrar",
            None,
        )

        country = getattr(
            domain_info,
            "country",
            None,
        )

        if isinstance(
            registrar,
            (list, tuple),
        ):
            registrar = next(
                (
                    item
                    for item in registrar
                    if item
                ),
                None,
            )

        if isinstance(
            country,
            (list, tuple),
        ):
            country = next(
                (
                    item
                    for item in country
                    if item
                ),
                None,
            )

        result.update(
            {
                "status": "SUCCESS",
                "domain_age": (
                    calculate_domain_age(
                        creation_date
                    )
                ),
                "registrar": (
                    str(registrar)
                    if registrar
                    else None
                ),
                "country": (
                    str(country)
                    if country
                    else None
                ),
            }
        )

    except Exception as error:
        logger.warning(
            "Email WHOIS failed for %s: %s",
            domain,
            error,
    )

    result["status"] = "FAILED"
    return result


def invalid_result(
    email: str | None,
    reason: str,
) -> dict[str, Any]:

    return {
        "success": False,
        "classification": "INVALID",
        "status": "INVALID",
        "risk_score": 100,
        "email": email,
        "domain": None,
        "domain_age": None,
        "reasons": [
            reason,
        ],
        "whois": {
            "status": "NOT_CHECKED",
            "domain_age": None,
            "registrar": None,
            "country": None,
        },
    }


def analyze_email(
    email: Any,
) -> dict[str, Any]:

    if not isinstance(
        email,
        str,
    ):
        return invalid_result(
            None,
            "Email address is required",
        )

    email = (
        email
        .strip()
        .lower()
    )

    if not email:
        return invalid_result(
            None,
            "Email address is required",
        )

    if (
        EMAIL_PATTERN.fullmatch(
            email
        )
        is None
    ):
        return invalid_result(
            email,
            "Email format is invalid",
        )

    local_part, domain = (
        email.rsplit(
            "@",
            1,
        )
    )

    risk_score = 0
    reasons = []

    # -------------------------
    # Look-alike / brand impersonation check
    # -------------------------

    for trusted_domain, brand_name in KNOWN_BRAND_DOMAINS.items():

        if domain == trusted_domain:
            continue

        similarity = SequenceMatcher(
            None,
            domain,
            trusted_domain
        ).ratio()

        if similarity >= 0.88:

            risk_score += 50

            reasons.append(
                f"Possible {brand_name} impersonation: "
                f"domain closely resembles {trusted_domain}"
            )

            break

    # -------------------------
    # Trusted brand keyword check
    # -------------------------

    TRUSTED_BRANDS = {
        "paypal": "paypal.com",
        "google": "google.com",
        "microsoft": "microsoft.com",
        "amazon": "amazon.com",
        "apple": "apple.com",
        "office365": "office.com",
    }

    for brand, legit_domain in TRUSTED_BRANDS.items():

        if brand in domain and domain != legit_domain:

            risk_score += 40

            reasons.append(
                f"Domain resembles the trusted brand "
                f"'{brand}' but is not the official domain."
            )

            break

    # -------------------------
    # Suspicious email username keywords
    # -------------------------

    local_tokens = set(
        filter(
            None,
            re.split(
                r"[^a-z]+",
                local_part,
            ),
        )
    )

    matched_keywords = sorted(
        SUSPICIOUS_EMAIL_WORDS.intersection(
            local_tokens
        )
    )

    if matched_keywords:

        risk_score += min(
            len(matched_keywords) * 15,
            45,
        )

        reasons.append(
            "Suspicious impersonation-related keyword(s) "
            "detected in the email username: "
            + ", ".join(matched_keywords)
        )

    # -------------------------
    # Domain indicators
    # -------------------------

    if "-" in domain:

        risk_score += 15

        reasons.append(
            "Hyphen detected in the email domain"
        )

    if any(
        character.isdigit()
        for character in domain
    ):

        risk_score += 20

        reasons.append(
            "Numeric characters detected in the email domain"
        )

    if len(local_part) > 25:

        risk_score += 10

        reasons.append(
            "Unusually long email username detected"
        )

    # -------------------------
    # WHOIS domain analysis
    # -------------------------

    whois_result = analyze_domain_whois(
        domain
    )

    domain_age = whois_result.get(
        "domain_age"
    )

    if isinstance(
        domain_age,
        int,
    ):

        if domain_age < 30:

            risk_score += 30

            reasons.append(
                "Email domain is less than 30 days old"
            )

        elif domain_age < 90:

            risk_score += 20

            reasons.append(
                "Email domain was registered recently"
            )

        elif domain_age < 180:

            risk_score += 10

            reasons.append(
                "Email domain is relatively new"
            )

    elif whois_result["status"] == "SUCCESS":

        risk_score += 10

        reasons.append(
            "Domain registration age could not be verified"
        )

    else:

        risk_score += 20

        reasons.append(
            "WHOIS information was unavailable; "
            "domain authenticity could not be verified"
        )
    # -------------------------
    # Final risk calculation
    # -------------------------

    risk_score = min(
        risk_score,
        100
    )

    if risk_score >= 60:

        classification = "PHISHING"

    elif risk_score >= 20:

        classification = "SUSPICIOUS"

    else:

        classification = "SAFE"

    if not reasons:

        reasons.append(
            "No major suspicious email indicators detected"
        )

    return {
        "success": True,
        "classification": classification,
        "status": classification,
        "risk_score": risk_score,
        "email": email,
        "domain": domain,
        "domain_age": domain_age,
        "reasons": reasons,
        "whois": whois_result,
    }


