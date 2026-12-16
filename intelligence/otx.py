from urllib.parse import quote
import requests

OTX_BASE_URL = "https://otx.alienvault.com/api/v1"


def _build_otx_result(status, verdict, summary, supported=True, details=None, metrics=None):
    """Build a normalized AlienVault OTX response dictionary."""
    return {
        "provider": "AlienVault OTX",
        "provider_id": "otx",
        "supported": supported,
        "status": status,
        "verdict": verdict,
        "summary": summary,
        "metrics": metrics or {},
        "details": details or [],
    }


def _build_endpoint(ioc_value, ioc_category):
    """Map an IOC category and value to the corresponding OTX general indicator endpoint."""
    safe_value = quote(str(ioc_value), safe="")
    if ioc_category == "ip":
        return f"{OTX_BASE_URL}/indicators/IPv4/{safe_value}/general"
    if ioc_category == "domain":
        return f"{OTX_BASE_URL}/indicators/domain/{safe_value}/general"
    if ioc_category == "url":
        return f"{OTX_BASE_URL}/indicators/url/{safe_value}/general"
    if ioc_category == "hash":
        return f"{OTX_BASE_URL}/indicators/file/{safe_value}/general"
    return None


def _is_whitelisted(validation_entries):
    """Check whether OTX validation metadata marks this indicator as known-good/whitelisted."""
    if not isinstance(validation_entries, list):
        return False
    for entry in validation_entries:
        if not isinstance(entry, dict):
            continue
        source = str(entry.get("source", "")).lower()
        name = str(entry.get("name", "")).lower()
        message = str(entry.get("message", "")).lower()
        if "whitelist" in source or "whitelist" in name or "whitelisted" in message:
            return True
    return False


def _classify_otx(pulse_count, whitelisted):
    """Determine normalized verdict from OTX pulse count and whitelist validation."""
    if whitelisted:
        return "harmless"
    if pulse_count >= 5:
        return "malicious"
    if pulse_count >= 1:
        return "suspicious"
    return "harmless"


def query_otx(ioc_value, ioc_category, api_key, timeout=10):
    """Query AlienVault OTX v1 for pulse and validation intelligence."""
    if not api_key:
        return _build_otx_result(
            "missing_key",
            "unknown",
            "AlienVault OTX API key is not configured in the environment.",
        )

    endpoint = _build_endpoint(ioc_value, ioc_category)
    if not endpoint:
        return _build_otx_result(
            "unsupported",
            "unknown",
            f"AlienVault OTX lookup is not supported for category '{ioc_category}'.",
            supported=False,
        )

    headers = {
        "X-OTX-API-KEY": api_key,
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
        return _build_otx_result(
            "error",
            "unknown",
            "AlienVault OTX request timed out. Unable to retrieve pulse data.",
        )
    except requests.RequestException:
        return _build_otx_result(
            "error",
            "unknown",
            "Network error while contacting AlienVault OTX API.",
        )

    if response.status_code == 404:
        return _build_otx_result(
            "not_found",
            "unknown",
            "Indicator was not found in AlienVault OTX.",
        )
    if response.status_code == 429:
        return _build_otx_result(
            "rate_limited",
            "unknown",
            "AlienVault OTX API rate limit reached. Try again later.",
        )
    if response.status_code in (401, 403):
        return _build_otx_result(
            "error",
            "unknown",
            "AlienVault OTX authentication failed. Check API key configuration.",
        )
    if response.status_code >= 400:
        return _build_otx_result(
            "error",
            "unknown",
            f"AlienVault OTX returned an unexpected error (HTTP {response.status_code}).",
        )

    try:
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Invalid OTX JSON payload")
        pulse_info = payload.get("pulse_info") or {}
        if not isinstance(pulse_info, dict):
            raise ValueError("Invalid pulse_info object")
        pulse_count = int(pulse_info.get("count", 0) or 0)
        validation_entries = payload.get("validation") or []
    except (ValueError, TypeError, AttributeError):
        return _build_otx_result(
            "error",
            "unknown",
            "AlienVault OTX returned a malformed JSON response.",
        )

    whitelisted = _is_whitelisted(validation_entries)

    verdict = _classify_otx(pulse_count, whitelisted)

    if verdict == "malicious":
        summary = f"Referenced in {pulse_count} threat intelligence pulses on AlienVault OTX."
    elif verdict == "suspicious":
        summary = f"Referenced in {pulse_count} OTX threat intelligence pulse(s)."
    elif whitelisted and pulse_count > 0:
        summary = f"Whitelisted by AlienVault OTX (referenced in {pulse_count} community pulse(s))."
    else:
        summary = "No active threat pulses found in AlienVault OTX."

    details = [
        {"label": "Threat Pulses", "value": str(pulse_count)},
        {"label": "OTX Whitelist", "value": "Yes" if whitelisted else "No"},
    ]

    if payload.get("country_name"):
        details.append({"label": "Country", "value": str(payload["country_name"])})
    if payload.get("asn"):
        details.append({"label": "ASN", "value": str(payload["asn"])})

    pulses = pulse_info.get("pulses") or []
    pulse_names = [str(p.get("name")) for p in pulses[:3] if isinstance(p, dict) and p.get("name")]
    if pulse_names:
        details.append({"label": "Sample Pulses", "value": ", ".join(pulse_names)})

    metrics = {
        "pulse_count": pulse_count,
        "whitelisted": whitelisted,
    }

    return _build_otx_result("ok", verdict, summary, details=details, metrics=metrics)
