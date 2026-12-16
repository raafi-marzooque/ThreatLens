"""Evidence-based threat risk scoring engine for ThreatLens."""

import math


def _to_non_negative_int(value):
    """Safely convert a metric to a non-negative integer, or return None if invalid."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _to_bounded_float(value, low=0.0, high=100.0):
    """Safely convert a metric to a float clamped within [low, high], or return None."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(parsed) or math.isinf(parsed):
        return None
    return max(low, min(high, parsed))


def _score_virustotal(provider):
    """
    Normalize VirusTotal metrics into a 0-100 risk score.

    Returns (score_or_none, verdict_or_none, factor_text, has_strong_metrics).
    """
    metrics = provider.get("metrics")
    if not isinstance(metrics, dict):
        return None, None, "VirusTotal: Missing or malformed metrics (excluded from scoring).", False

    total = _to_non_negative_int(metrics.get("total_engines"))
    malicious = _to_non_negative_int(metrics.get("malicious"))
    suspicious = _to_non_negative_int(metrics.get("suspicious"))

    if total is None or total <= 0 or malicious is None or suspicious is None:
        return None, None, "VirusTotal: Insufficient engine statistics (excluded from scoring).", False

    mal_ratio = min(1.0, malicious / total)
    susp_ratio = min(1.0, suspicious / total)

    if malicious > 0:
        score = min(100.0, 25.0 + (mal_ratio * 150.0) + (susp_ratio * 40.0))
        verdict = "malicious"
    elif suspicious > 0:
        score = min(65.0, 15.0 + (susp_ratio * 120.0))
        verdict = "suspicious"
    else:
        score = 0.0
        verdict = "harmless"

    factor = (
        f"VirusTotal: {malicious} malicious and {suspicious} suspicious out of "
        f"{total} engines (normalized risk: {round(score)}/100)."
    )
    return score, verdict, factor, total >= 10


def _score_abuseipdb(provider):
    """
    Normalize AbuseIPDB metrics into a 0-100 risk score without double-counting reports.

    Returns (score_or_none, verdict_or_none, factor_text, has_strong_metrics).
    """
    metrics = provider.get("metrics")
    if not isinstance(metrics, dict):
        return None, None, "AbuseIPDB: Missing or malformed metrics (excluded from scoring).", False

    confidence_score = _to_bounded_float(metrics.get("abuse_confidence_score"))
    if confidence_score is None:
        return None, None, "AbuseIPDB: Missing abuse confidence score (excluded from scoring).", False

    total_reports = _to_non_negative_int(metrics.get("total_reports"))
    if total_reports is None:
        total_reports = 0
    is_whitelisted = bool(metrics.get("is_whitelisted"))

    if confidence_score >= 50.0:
        score = confidence_score
        verdict = "malicious"
    elif confidence_score >= 10.0:
        score = confidence_score
        verdict = "suspicious"
    elif confidence_score == 0.0 and total_reports > 0 and not is_whitelisted:
        # Small bounded signal only when confidence is 0% yet non-whitelisted reports exist
        score = min(20.0, 5.0 + (total_reports * 1.5))
        verdict = "suspicious"
    else:
        score = confidence_score
        verdict = "harmless"

    whitelist_note = ", whitelisted" if is_whitelisted else ""
    factor = (
        f"AbuseIPDB: {round(confidence_score)}% abuse confidence across "
        f"{total_reports} report(s){whitelist_note} (normalized risk: {round(score)}/100)."
    )
    return score, verdict, factor, True


def _score_otx(provider):
    """
    Normalize AlienVault OTX pulse evidence into a 0-100 risk score using logarithmic scaling.

    Returns (score_or_none, verdict_or_none, factor_text, has_strong_metrics).
    """
    metrics = provider.get("metrics")
    if not isinstance(metrics, dict):
        return None, None, "AlienVault OTX: Missing or malformed metrics (excluded from scoring).", False

    pulse_count = _to_non_negative_int(metrics.get("pulse_count"))
    if pulse_count is None:
        return None, None, "AlienVault OTX: Missing pulse count (excluded from scoring).", False

    whitelisted = bool(metrics.get("whitelisted"))

    if whitelisted or pulse_count == 0:
        score = 0.0
        verdict = "harmless"
    else:
        score = min(100.0, 10.0 + (22.0 * math.log2(pulse_count)))
        verdict = "malicious" if pulse_count >= 5 else "suspicious"

    if whitelisted and pulse_count > 0:
        factor = (
            f"AlienVault OTX: Whitelisted indicator despite {pulse_count} pulse mention(s) "
            f"(normalized risk: 0/100)."
        )
    else:
        factor = (
            f"AlienVault OTX: {pulse_count} threat intelligence pulse(s) "
            f"(normalized risk: {round(score)}/100)."
        )
    return score, verdict, factor, True


_PROVIDER_SCORERS = {
    "virustotal": _score_virustotal,
    "abuseipdb": _score_abuseipdb,
    "otx": _score_otx,
}


def classify_severity(risk_score, has_usable_evidence=True):
    """Map a 0-100 risk score to a severity label, returning Unknown if evidence is insufficient."""
    if not has_usable_evidence:
        return "Unknown"
    if risk_score >= 80:
        return "Critical"
    if risk_score >= 60:
        return "High"
    if risk_score >= 30:
        return "Medium"
    if risk_score >= 1:
        return "Low"
    return "Informational"


def _evaluate_agreement_and_confidence(usable_entries, supported_count):
    """
    Determine provider agreement and confidence separately from risk score.

    Returns (provider_agreement, confidence, disagreement_note_or_none).
    """
    usable_count = len(usable_entries)
    if usable_count == 0:
        return "Insufficient Data", "None", None

    if usable_count == 1:
        only = usable_entries[0]
        return (
            f"Single Provider Only ({only['provider']})",
            "Low",
            None,
        )

    malicious_names = [e["provider"] for e in usable_entries if e["verdict"] == "malicious"]
    suspicious_names = [e["provider"] for e in usable_entries if e["verdict"] == "suspicious"]
    harmless_names = [e["provider"] for e in usable_entries if e["verdict"] == "harmless"]

    threat_names = malicious_names + suspicious_names
    all_strong = all(e["strong_metrics"] for e in usable_entries)

    if len(harmless_names) == usable_count:
        agreement = "Unanimous Agreement (Harmless)"
        disagreement_note = None
    elif len(malicious_names) == usable_count:
        agreement = "Unanimous Agreement (Malicious)"
        disagreement_note = None
    elif len(suspicious_names) == usable_count:
        agreement = "Unanimous Agreement (Suspicious)"
        disagreement_note = None
    elif len(threat_names) == usable_count:
        agreement = "General Agreement (Threat Indicated)"
        disagreement_note = None
    else:
        agreement = "Disagreement (Conflicting Verdicts)"
        disagreement_note = (
            f"Provider Disagreement: {', '.join(threat_names)} indicated threat activity "
            f"while {', '.join(harmless_names)} reported harmless."
        )

    # Confidence reflects provider coverage, metric quality, and consistency
    if disagreement_note is not None:
        confidence = "Medium" if usable_count >= 3 else "Low"
    elif usable_count >= supported_count and usable_count >= 2 and all_strong:
        confidence = "High"
    elif usable_count >= 2:
        confidence = "Medium"
    else:
        confidence = "Low"

    return agreement, confidence, disagreement_note


def calculate_risk_score(enrichment_results):
    """
    Compute an evidence-based threat risk assessment from normalized provider outputs.

    Args:
        enrichment_results: Dict containing a 'providers' list (from enrich_ioc) or a list
                            of normalized provider result dictionaries.

    Returns:
        Dictionary with risk_score (0-100), severity, confidence, overall_verdict,
        contributing_factors, provider_agreement, and explanation.
    """
    if isinstance(enrichment_results, dict):
        providers = enrichment_results.get("providers")
    elif isinstance(enrichment_results, list):
        providers = enrichment_results
    else:
        providers = None

    if not isinstance(providers, list) or not providers:
        return {
            "risk_score": 0,
            "severity": "Unknown",
            "confidence": "None",
            "overall_verdict": "unknown",
            "contributing_factors": ["No provider results were available for risk scoring."],
            "provider_agreement": "Insufficient Data",
            "explanation": (
                "Insufficient evidence to score this indicator because no provider responses were available."
            ),
        }

    usable_entries = []
    contributing_factors = []
    supported_count = 0
    unavailable_names = []

    for provider in providers:
        if not isinstance(provider, dict):
            continue

        pid = str(provider.get("provider_id", "")).lower()
        name = str(provider.get("provider") or pid.upper() or "Unknown Provider")
        supported = provider.get("supported", True)
        status = str(provider.get("status", "error")).lower()

        if not supported or status == "unsupported":
            contributing_factors.append(
                f"{name}: Not supported for this IOC type (excluded from scoring; not counted as clean)."
            )
            continue

        supported_count += 1

        if status != "ok":
            unavailable_names.append(name)
            contributing_factors.append(
                f"{name}: Status '{status}' (excluded from scoring; not treated as clean)."
            )
            continue

        scorer = _PROVIDER_SCORERS.get(pid)
        if not scorer:
            contributing_factors.append(
                f"{name}: No scoring model registered (excluded from scoring)."
            )
            continue

        score, verdict, factor, strong_metrics = scorer(provider)
        contributing_factors.append(factor)

        if score is not None and verdict is not None:
            usable_entries.append({
                "provider_id": pid,
                "provider": name,
                "score": score,
                "verdict": verdict,
                "strong_metrics": strong_metrics,
            })
        else:
            unavailable_names.append(name)

    if not usable_entries:
        return {
            "risk_score": 0,
            "severity": "Unknown",
            "confidence": "None",
            "overall_verdict": "unknown",
            "contributing_factors": contributing_factors,
            "provider_agreement": "Insufficient Data",
            "explanation": (
                "Risk assessment is Unknown because no supported threat intelligence providers "
                "returned usable evidence."
            ),
        }

    scores = [entry["score"] for entry in usable_entries]
    mean_score = sum(scores) / len(scores)
    max_score = max(scores)

    # Blend average evidence with peak threat signal to normalize influence across providers
    risk_score = int(round((0.50 * mean_score) + (0.50 * max_score)))
    risk_score = max(0, min(100, risk_score))

    severity = classify_severity(risk_score, has_usable_evidence=True)
    agreement, confidence, disagreement_note = _evaluate_agreement_and_confidence(
        usable_entries,
        supported_count=max(supported_count, len(usable_entries)),
    )

    if disagreement_note:
        contributing_factors.append(disagreement_note)

    malicious_count = sum(1 for e in usable_entries if e["verdict"] == "malicious")
    harmless_count = sum(1 for e in usable_entries if e["verdict"] == "harmless")

    if risk_score == 0:
        overall_verdict = "harmless"
    elif risk_score >= 60 or (malicious_count >= 1 and harmless_count == 0 and risk_score >= 30):
        overall_verdict = "malicious"
    else:
        overall_verdict = "suspicious"

    explanation = (
        f"Risk score {risk_score}/100 ({severity} severity, {confidence} confidence) "
        f"based on {len(usable_entries)} responding provider(s) with {agreement.lower()}."
    )
    if unavailable_names:
        explanation += f" Unavailable/incomplete: {', '.join(unavailable_names)}."

    return {
        "risk_score": risk_score,
        "severity": severity,
        "confidence": confidence,
        "overall_verdict": overall_verdict,
        "contributing_factors": contributing_factors,
        "provider_agreement": agreement,
        "explanation": explanation,
    }
