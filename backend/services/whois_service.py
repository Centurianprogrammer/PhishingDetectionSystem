from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import whois

logger = logging.getLogger("phishguard.whois")


def _first_value(value: Any):
    if isinstance(value, (list, tuple)):
        for item in value:
            if item:
                return item
        return None
    return value


def _calculate_domain_age(creation_date):

    if creation_date is None:
        return None

    if creation_date.tzinfo:
        now = datetime.now(timezone.utc)
        creation_date = creation_date.astimezone(timezone.utc)
    else:
        now = datetime.now()

    age = (now - creation_date).days

    if age < 0:
        return None

    return age


def check_whois(domain: str):

    result = {

        "status": "FAILED",

        "domain": domain,

        "registrar": None,

        "country": None,

        "creation_date": None,

        "expiration_date": None,

        "domain_age": None,
    }

    if not domain:
        result["status"] = "INVALID_DOMAIN"
        return result

    try:

        logger.info(
            "Checking WHOIS for %s",
            domain,
        )

        info = whois.whois(domain)

        creation = _first_value(
            getattr(
                info,
                "creation_date",
                None,
            )
        )

        expiry = _first_value(
            getattr(
                info,
                "expiration_date",
                None,
            )
        )

        registrar = _first_value(
            getattr(
                info,
                "registrar",
                None,
            )
        )

        country = _first_value(
            getattr(
                info,
                "country",
                None,
            )
        )

        result.update(
            {
                "status": "SUCCESS",

                "registrar":
                str(registrar)
                if registrar
                else None,

                "country":
                str(country)
                if country
                else None,

                "creation_date":
                creation.strftime("%d-%m-%Y")
                if creation
                else None,

                "expiration_date":
                expiry.strftime("%d-%m-%Y")
                if expiry
                else None,

                "domain_age":
                _calculate_domain_age(
                    creation
                ),
            }
        )

        return result

    except Exception as e:

        logger.warning(
            "WHOIS failed: %s",
            e,
        )

        return result