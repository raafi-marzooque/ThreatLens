import base64
from urllib.parse import quote
import requests

VIRUSTOTAL_BASE_URL = "https://www.virustotal.com/api/v3"


def _build_vt_result(status, verdict, summary, details=None, metrics=None):
    """Build a normalized VirusTotal response dictionary."""
    return {
        "provider": "VirusTotal",
        "provider_id": "virustotal",
        "supported": True,
        "status": status,
        "verdict": verdict,
        "summary": summary,
        "metrics": metrics or {},
        "details": details or [],
    }


def _encode_url_id(url):
    """Encode a URL into the unpadded URL-safe base64 ID required by VirusTotal v3."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _build_endpoint(ioc_value, ioc_category):
    """Map an IOC category and value to the corresponding VirusTotal v3 read-only endpoint."""
    safe_value = quote(str(ioc_value), safe="")
    if ioc_category == "ip":
        return f"{VIRUSTOTAL_BASE_URL}/ip_addresses/{safe_value}"
    if ioc_category == "domain":
        return f"{VIRUSTOTAL_BASE_URL}/domains/{safe_value}"
    if ioc_category == "url":
        return f"{VIRUSTOTAL_BASE_URL}/urls/{_encode_url_id(ioc_value)}"
    if ioc_category == "hash":
        return f"{VIRUSTOTAL_BASE_URL}/files/{safe_value}"
    return None


def _classify_stats(stats):
    """Determine normalized verdict from VirusTotal last_analysis_stats."""
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total = malicious + suspicious + harmless + undetected

    if malicious > 0:
        return "malicious", total
    if suspicious > 0:
        return "suspicious", total
    if total > 0:
        return "harmless", total
    return "unknown", 0


def query_virustotal(ioc_value, ioc_category, api_key, timeout=10):
    """
    Query VirusTotal v3 for IPv4, domain, URL, or file hash intelligence.

    Uses read-only lookup endpoints only (does not submit or visit URLs).
    """
    if not api_key:
        return _build_vt_result(
            "missing_key",
            "unknown",
            "VirusTotal API key is not configured in the environment.",
        )

    endpoint = _build_endpoint(ioc_value, ioc_category)
    if not endpoint:
        return _build_vt_result(
            "unsupported",
            "unknown",
            f"VirusTotal lookup is not supported for category '{ioc_category}'.",
        )

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
    }

    try:
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.Timeout:
        return _build_vt_result(
            "error",
            "unknown",
            "VirusTotal request timed out. Unable to retrieve threat intelligence.",
        )
    except requests.RequestException:
        return _build_vt_result(
            "error",
            "unknown",
            "Network error while contacting VirusTotal API.",
        )

    if response.status_code == 404:
        return _build_vt_result(
            "not_found",
            "unknown",
            "Indicator was not found in the VirusTotal database.",
        )
    if response.status_code == 429:
        return _build_vt_result(
            "rate_limited",
            "unknown",
            "VirusTotal API rate limit reached. Try again later.",
        )
    if response.status_code in (401, 403):
        return _build_vt_result(
            "error",
            "unknown",
            "VirusTotal authentication failed. Check API key permissions.",
        )
    if response.status_code >= 400:
        return _build_vt_result(
            "error",
            "unknown",
            f"VirusTotal returned an unexpected error (HTTP {response.status_code}).",
        )

    try:
        payload = response.json()
        attributes = payload.get("data", {}).get("attributes", {})
        if not isinstance(attributes, dict):
            raise ValueError("Invalid attributes object")
        stats = attributes.get("last_analysis_stats", {})
        if not isinstance(stats, dict):
            raise ValueError("Invalid stats object")
        verdict, total_engines = _classify_stats(stats)
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
    except (ValueError, TypeError, AttributeError):
        return _build_vt_result(
            "error",
            "unknown",
            "VirusTotal returned a malformed JSON response.",
        )

    if verdict == "unknown":
        summary = "No engine analysis statistics were available from VirusTotal."
    elif verdict == "malicious":
        summary = f"Flagged malicious by {malicious} of {total_engines} security engines."
    elif verdict == "suspicious":
        summary = f"Flagged suspicious by {suspicious} of {total_engines} security engines."
    else:
        summary = f"No malicious or suspicious detections across {total_engines} security engines."

    details = [
        {"label": "Malicious Detections", "value": str(malicious)},
        {"label": "Suspicious Detections", "value": str(suspicious)},
        {"label": "Harmless / Undetected", "value": f"{harmless} / {undetected}"},
    ]

    if "reputation" in attributes and attributes["reputation"] is not None:
        details.append({"label": "Community Score", "value": str(attributes["reputation"])})
    if attributes.get("country"):
        details.append({"label": "Country", "value": str(attributes["country"])})
    if attributes.get("as_owner"):
        details.append({"label": "AS Owner", "value": str(attributes["as_owner"])})
    if attributes.get("meaningful_name"):
        details.append({"label": "File Name", "value": str(attributes["meaningful_name"])})

    metrics = {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total_engines": total_engines,
    }

    return _build_vt_result("ok", verdict, summary, details=details, metrics=metrics)
