"""Threat intelligence provider integrations and response aggregation."""

from concurrent.futures import ThreadPoolExecutor

from intelligence.abuseipdb import query_abuseipdb
from intelligence.otx import query_otx
from intelligence.virustotal import query_virustotal


def _compute_overall_verdict(providers):
    """
    Aggregate individual provider verdicts without treating failures as clean.

    Returns a tuple of (overall_verdict, overall_summary).
    """
    verdicts = [p.get("verdict", "unknown") for p in providers]
    ok_providers = [p for p in providers if p.get("status") == "ok"]
    unavailable_providers = [
        p["provider"]
        for p in providers
        if p.get("status") in ("error", "rate_limited", "missing_key")
    ]

    if "malicious" in verdicts:
        overall = "malicious"
        summary = "One or more threat intelligence providers flagged this indicator as malicious."
    elif "suspicious" in verdicts:
        overall = "suspicious"
        summary = "One or more providers reported suspicious activity; no confirmed malicious verdict."
    elif ok_providers and any(p.get("verdict") == "harmless" for p in ok_providers):
        overall = "harmless"
        summary = (
            f"Responding providers ({len(ok_providers)}) found no malicious or suspicious indicators."
        )
    else:
        overall = "unknown"
        summary = "No conclusive threat intelligence could be obtained from available providers."

    if unavailable_providers:
        summary += f" Unavailable/incomplete: {', '.join(unavailable_providers)}."

    return overall, summary


def enrich_ioc(ioc_value, ioc_category, api_keys, timeout=10):
    """
    Query VirusTotal, AbuseIPDB, and AlienVault OTX concurrently for a validated IOC.

    Args:
        ioc_value: Normalized, validated IOC string.
        ioc_category: One of 'ip', 'domain', 'url', or 'hash'.
        api_keys: Dict with 'virustotal', 'abuseipdb', and 'otx' keys.
        timeout: Per-provider HTTP request timeout in seconds.

    Returns:
        Normalized dictionary with overall verdict and per-provider results.
    """
    tasks = [
        ("virustotal", query_virustotal, api_keys.get("virustotal", "")),
        ("abuseipdb", query_abuseipdb, api_keys.get("abuseipdb", "")),
        ("otx", query_otx, api_keys.get("otx", "")),
    ]

    results_by_id = {}
    with ThreadPoolExecutor(max_workers=3) as executor:
        future_map = {
            executor.submit(fn, ioc_value, ioc_category, key, timeout): (pid, fn.__name__)
            for pid, fn, key in tasks
        }
        for future, (pid, _fn_name) in future_map.items():
            try:
                results_by_id[pid] = future.result()
            except Exception:
                results_by_id[pid] = {
                    "provider": pid.upper(),
                    "provider_id": pid,
                    "supported": True,
                    "status": "error",
                    "verdict": "unknown",
                    "summary": "Unexpected error while querying provider.",
                    "metrics": {},
                    "details": [],
                }

    ordered_results = [
        results_by_id["virustotal"],
        results_by_id["abuseipdb"],
        results_by_id["otx"],
    ]

    overall_verdict, overall_summary = _compute_overall_verdict(ordered_results)

    return {
        "overall_verdict": overall_verdict,
        "overall_summary": overall_summary,
        "providers": ordered_results,
    }
