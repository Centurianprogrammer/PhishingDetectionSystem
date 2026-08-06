from __future__ import annotations

import base64
import logging
import time

import requests

from config import VIRUSTOTAL_API_KEY

logger = logging.getLogger("phishguard.virustotal")

VT_SUBMIT_URL = "https://www.virustotal.com/api/v3/urls"
VT_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/{analysis_id}"
VT_URL_LOOKUP = "https://www.virustotal.com/api/v3/urls/{url_id}"


def _empty_result(status: str):

    return {
        "status": status,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "timeout": 0,
    }


def _url_id(url: str):

    return (
        base64.urlsafe_b64encode(
            url.encode()
        )
        .decode()
        .strip("=")
    )


def _extract_stats(payload):

    attributes = (
        payload.get("data", {})
        .get("attributes", {})
    )

    stats = (
        attributes.get("last_analysis_stats")
        or attributes.get("stats")
    )

    if not isinstance(stats, dict):
        return None

    return {
        "status": "SUCCESS",
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "timeout": int(stats.get("timeout", 0)),
    }


def check_virustotal(url: str):

    if not VIRUSTOTAL_API_KEY:

        logger.warning(
            "VirusTotal API Key missing."
        )

        return _empty_result(
            "API_KEY_MISSING"
        )

    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY
    }

    try:

        url_id = _url_id(url)

        lookup = requests.get(
            VT_URL_LOOKUP.format(
                url_id=url_id
            ),
            headers=headers,
            timeout=15,
        )

        if lookup.status_code == 200:

            stats = _extract_stats(
                lookup.json()
            )

            if stats:
                return stats

        submit = requests.post(
            VT_SUBMIT_URL,
            headers=headers,
            data={
                "url": url,
            },
            timeout=15,
        )

        if submit.status_code not in (
            200,
            201,
        ):

            return _empty_result(
                "SUBMISSION_FAILED"
            )

        analysis_id = (
            submit.json()
            .get("data", {})
            .get("id")
        )

        if not analysis_id:

            return _empty_result(
                "INVALID_RESPONSE"
            )

        for _ in range(15):

            response = requests.get(
                VT_ANALYSIS_URL.format(
                    analysis_id=analysis_id
                ),
                headers=headers,
                timeout=15,
            )

            if response.status_code != 200:

                break

            payload = response.json()

            status = (
                payload.get("data", {})
                .get("attributes", {})
                .get("status")
            )

            if status == "completed":

                stats = _extract_stats(
                    payload
                )

                if stats:
                    return stats

            time.sleep(1)

        return _empty_result(
            "TIMEOUT"
        )

    except requests.RequestException as e:

        logger.warning(e)

        return _empty_result(
            "NETWORK_ERROR"
        )

    except Exception as e:

        logger.exception(e)

        return _empty_result(
            "FAILED"
        )