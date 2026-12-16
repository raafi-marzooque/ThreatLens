import requests

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


def _build_abuse_result(status, verdict, summary, supported=True, details=None, metrics=None):
    """Build a normalized AbuseIPDB response dictionary."""
    return {
        "provider": "AbuseIPDB",
        "provider_id": "abuseipdb",
        "supported": supported,
        "status": status,
        "verdict": verdict,
        "summary": summary,
        "metrics": metrics or {},
        "details": details or [],
    }


def _classify_abuse_score(score, total_reports, is_whitelisted):
    """Determine normalized verdict from AbuseIPDB confidence score and report history."""
    if score is None:
        return "unknown"
    if score >= 50:
        return "malicious"
    if score >= 10 or (total_reports > 0 and not is_whitelisted):
        return "suspicious"
    return "harmless"


def query_abuseipdb(ioc_value, ioc_category, api_key, timeout=10):
    """Query AbuseIPDB v2 for IPv4 reputation and abuse report metrics."""
    if ioc_category != "ip":
        return _build_abuse_result(
            "unsupported",
            "unknown",
            "AbuseIPDB supports IPv4 address reputation lookups only.",
            supported=False,
        )

    if not api_key:
        return _build_abuse_result(
            "missing_key",
            "unknown",
            "AbuseIPDB API key is not configured in the environment.",
        )

    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ioc_value,
        "maxAgeInDays": 90,
    }

    try:
        response = requests.get(
            ABUSEIPDB_CHECK_URL,
            headers=headers,
            params=params,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.Timeout:
        return _build_abuse_result(
            "error",
            "unknown",
            "AbuseIPDB request timed out. Unable to retrieve IP reputation.",
        )
    except requests.RequestException:
        return _build_abuse_result(
            "error",
            "unknown",
            "Network error while contacting AbuseIPDB API.",
        )

    if response.status_code == 429:
        return _build_abuse_result(
            "rate_limited",
            "unknown",
            "AbuseIPDB API rate limit reached. Try again later.",
        )
    if response.status_code in (401, 403):
        return _build_abuse_result(
            "error",
            "unknown",
            "AbuseIPDB authentication failed. Check API key configuration.",
        )
    if response.status_code == 422:
        return _build_abuse_result(
            "error",
            "unknown",
            "AbuseIPDB rejected the submitted IP address.",
        )
    if response.status_code >= 400:
        return _build_abuse_result(
            "error",
            "unknown",
            f"AbuseIPDB returned an unexpected error (HTTP {response.status_code}).",
        )

    try:
        payload = response.json()
        data = payload.get("data", {})
        if not isinstance(data, dict) or not data:
            raise ValueError("Missing data object")
        raw_score = data.get("abuseConfidenceScore")
        score = int(raw_score) if raw_score is not None else None
        total_reports = int(data.get("totalReports", 0) or 0)
        distinct_users = int(data.get("numDistinctUsers", 0) or 0)
        is_whitelisted = bool(data.get("isWhitelisted")) if data.get("isWhitelisted") is not None else False
    except (ValueError, TypeError, AttributeError):
        return _build_abuse_result(
            "error",
            "unknown",
            "AbuseIPDB returned a malformed JSON response.",
        )

    verdict = _classify_abuse_score(score, total_reports, is_whitelisted)

    if verdict == "unknown":
        summary = "AbuseIPDB did not return an abuse confidence score."
    elif verdict == "malicious":
        summary = f"High abuse confidence score ({score}%) with {total_reports} reports in the last 90 days."
    elif verdict == "suspicious":
        summary = f"Moderate or reported activity ({score}% confidence, {total_reports} reports in 90 days)."
    else:
        summary = f"Abuse confidence score is {score}% with {total_reports} reports in the last 90 days."

    details = [
        {"label": "Abuse Confidence", "value": f"{score}%" if score is not None else "Unknown"},
        {"label": "Total Reports (90d)", "value": str(total_reports)},
        {"label": "Distinct Reporters", "value": str(distinct_users)},
    ]

    if data.get("countryCode"):
        details.append({"label": "Country", "value": str(data["countryCode"])})
    if data.get("isp"):
        details.append({"label": "ISP", "value": str(data["isp"])})
    if data.get("usageType"):
        details.append({"label": "Usage Type", "value": str(data["usageType"])})
    if data.get("isWhitelisted") is not None:
        details.append({"label": "Whitelisted", "value": "Yes" if is_whitelisted else "No"})

    metrics = {
        "abuse_confidence_score": score,
        "total_reports": total_reports,
        "distinct_reporters": distinct_users,
        "is_whitelisted": is_whitelisted,
    }

    return _build_abuse_result("ok", verdict, summary, details=details, metrics=metrics)
