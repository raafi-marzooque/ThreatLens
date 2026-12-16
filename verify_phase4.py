"""Verification test suite for ThreatLens Phase 4: Evidence-Based Risk Scoring."""

import re
from unittest.mock import patch

from app import app
from core.risk_scorer import calculate_risk_score, classify_severity


def _vt(status="ok", malicious=0, suspicious=0, harmless=60, undetected=10, total_engines=70, metrics=None):
    verdict = "unknown"
    if status == "ok":
        if malicious > 0:
            verdict = "malicious"
        elif suspicious > 0:
            verdict = "suspicious"
        elif total_engines > 0:
            verdict = "harmless"

    return {
        "provider": "VirusTotal",
        "provider_id": "virustotal",
        "supported": True,
        "status": status,
        "verdict": verdict,
        "summary": "mock vt",
        "metrics": (
            metrics
            if metrics is not None
            else {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "total_engines": total_engines,
            }
        ),
        "details": [],
    }


def _abuse(status="ok", supported=True, score=0, total_reports=0, whitelisted=False, metrics=None):
    verdict = "unknown"
    if not supported or status == "unsupported":
        verdict = "unknown"
    elif status == "ok":
        if score >= 50:
            verdict = "malicious"
        elif score >= 10 or (total_reports > 0 and not whitelisted):
            verdict = "suspicious"
        else:
            verdict = "harmless"

    return {
        "provider": "AbuseIPDB",
        "provider_id": "abuseipdb",
        "supported": supported,
        "status": status,
        "verdict": verdict,
        "summary": "mock abuseipdb",
        "metrics": (
            metrics
            if metrics is not None
            else {
                "abuse_confidence_score": score,
                "total_reports": total_reports,
                "distinct_reporters": total_reports,
                "is_whitelisted": whitelisted,
            }
        ),
        "details": [],
    }


def _otx(status="ok", pulse_count=0, whitelisted=False, metrics=None):
    verdict = "unknown"
    if status == "ok":
        if whitelisted:
            verdict = "harmless"
        elif pulse_count >= 5:
            verdict = "malicious"
        elif pulse_count >= 1:
            verdict = "suspicious"
        else:
            verdict = "harmless"

    return {
        "provider": "AlienVault OTX",
        "provider_id": "otx",
        "supported": True,
        "status": status,
        "verdict": verdict,
        "summary": "mock otx",
        "metrics": (
            metrics
            if metrics is not None
            else {
                "pulse_count": pulse_count,
                "whitelisted": whitelisted,
            }
        ),
        "details": [],
    }


def test_severity_boundaries():
    """Verify exact severity classification boundaries."""
    assert classify_severity(100) == "Critical"
    assert classify_severity(80) == "Critical"
    assert classify_severity(79) == "High"
    assert classify_severity(60) == "High"
    assert classify_severity(59) == "Medium"
    assert classify_severity(30) == "Medium"
    assert classify_severity(29) == "Low"
    assert classify_severity(1) == "Low"
    assert classify_severity(0) == "Informational"
    assert classify_severity(0, has_usable_evidence=False) == "Unknown"


def test_all_providers_malicious():
    res = calculate_risk_score({
        "providers": [
            _vt(malicious=50, total_engines=70),
            _abuse(score=95, total_reports=80),
            _otx(pulse_count=16),
        ]
    })
    assert 80 <= res["risk_score"] <= 100
    assert res["severity"] == "Critical"
    assert res["overall_verdict"] == "malicious"
    assert res["confidence"] == "High"
    assert "Unanimous Agreement (Malicious)" in res["provider_agreement"]
    assert len(res["contributing_factors"]) >= 3


def test_mixed_malicious_and_harmless():
    res = calculate_risk_score({
        "providers": [
            _vt(malicious=40, total_engines=70),
            _abuse(score=0, total_reports=0),
            _otx(pulse_count=0),
        ]
    })
    assert 40 <= res["risk_score"] <= 79
    assert res["severity"] in ("Medium", "High")
    assert "Disagreement" in res["provider_agreement"]
    assert res["confidence"] == "Medium"
    assert any("Disagreement" in f for f in res["contributing_factors"])


def test_suspicious_evidence():
    res = calculate_risk_score({
        "providers": [
            _vt(malicious=0, suspicious=6, total_engines=70),
            _abuse(score=35, total_reports=8),
            _otx(pulse_count=2),
        ]
    })
    assert 1 <= res["risk_score"] <= 59
    assert res["severity"] in ("Low", "Medium")
    assert res["overall_verdict"] == "suspicious"
    assert res["confidence"] == "High"


def test_all_providers_harmless():
    res = calculate_risk_score({
        "providers": [
            _vt(malicious=0, suspicious=0, harmless=70, total_engines=70),
            _abuse(score=0, total_reports=200, whitelisted=True),
            _otx(pulse_count=12, whitelisted=True),
        ]
    })
    assert res["risk_score"] == 0
    assert res["severity"] == "Informational"
    assert res["overall_verdict"] == "harmless"
    assert res["confidence"] == "High"
    assert "Unanimous Agreement (Harmless)" in res["provider_agreement"]


def test_all_providers_unavailable():
    res = calculate_risk_score({
        "providers": [
            _vt(status="error"),
            _abuse(status="rate_limited"),
            _otx(status="not_found"),
        ]
    })
    assert res["risk_score"] == 0
    assert res["severity"] == "Unknown"
    assert res["overall_verdict"] == "unknown"
    assert res["confidence"] == "None"
    assert res["provider_agreement"] == "Insufficient Data"


def test_missing_api_keys():
    res = calculate_risk_score({
        "providers": [
            _vt(status="missing_key"),
            _abuse(status="missing_key"),
            _otx(status="missing_key"),
        ]
    })
    assert res["severity"] == "Unknown"
    assert res["overall_verdict"] == "unknown"
    assert res["confidence"] == "None"


def test_unsupported_providers_excluded():
    # Domain/URL/Hash scenario: AbuseIPDB unsupported, VT + OTX both harmless
    res = calculate_risk_score({
        "providers": [
            _vt(malicious=0, suspicious=0, total_engines=70),
            _abuse(status="unsupported", supported=False),
            _otx(pulse_count=0),
        ]
    })
    assert res["risk_score"] == 0
    assert res["severity"] == "Informational"
    assert res["confidence"] == "High"
    assert any("Not supported" in f for f in res["contributing_factors"])


def test_single_provider_responding():
    res = calculate_risk_score({
        "providers": [
            _vt(malicious=0, suspicious=0, total_engines=70),
            _abuse(status="error"),
            _otx(status="rate_limited"),
        ]
    })
    assert res["risk_score"] == 0
    assert res["severity"] == "Informational"
    assert res["confidence"] == "Low"
    assert "Single Provider Only" in res["provider_agreement"]


def test_provider_disagreement_two_providers():
    res = calculate_risk_score({
        "providers": [
            _vt(malicious=30, total_engines=70),
            _abuse(status="unsupported", supported=False),
            _otx(pulse_count=0),
        ]
    })
    assert "Disagreement" in res["provider_agreement"]
    assert res["confidence"] == "Low"
    assert res["risk_score"] > 0


def test_missing_and_malformed_metrics():
    res_all_bad = calculate_risk_score({
        "providers": [
            _vt(metrics={"malicious": "bad", "suspicious": None, "total_engines": 0}),
            _abuse(metrics={"abuse_confidence_score": float("nan")}),
            _otx(metrics="not-a-dict"),
        ]
    })
    assert res_all_bad["severity"] == "Unknown"
    assert res_all_bad["overall_verdict"] == "unknown"
    assert res_all_bad["confidence"] == "None"

    res_empty = calculate_risk_score({})
    assert res_empty["severity"] == "Unknown"
    assert res_empty["overall_verdict"] == "unknown"


def test_flask_scan_integration():
    client = app.test_client()

    # Dashboard HTML contains Phase 4 risk assessment containers
    home = client.get("/")
    assert home.status_code == 200
    html = home.get_data(as_text=True)
    assert "risk-assessment-card" in html
    assert "risk-score-value" in html
    assert "risk-severity-badge" in html

    csrf_match = re.search(r'<meta name="csrf-token" content="([^"]+)">', html)
    csrf_headers = {"X-CSRF-Token": csrf_match.group(1)} if csrf_match else {}

    # Invalid IOC must NOT receive a risk score
    invalid_resp = client.post(
        "/scan",
        json={"ioc_value": "999.999.1.1", "ioc_type": "auto"},
        headers=csrf_headers,
    )
    assert invalid_resp.status_code == 200
    invalid_json = invalid_resp.get_json()
    assert invalid_json["valid"] is False
    assert invalid_json["enrichment"] is None
    assert invalid_json["risk_assessment"] is None

    # Valid IOC integrates enrich_ioc + calculate_risk_score cleanly
    mock_enrichment = {
        "overall_verdict": "suspicious",
        "overall_summary": "mock summary",
        "providers": [
            _vt(malicious=0, suspicious=5, total_engines=70),
            _abuse(score=45, total_reports=6),
            _otx(pulse_count=3),
        ],
    }
    with patch("app.enrich_ioc", return_value=mock_enrichment):
        valid_resp = client.post(
            "/scan",
            json={"ioc_value": "8.8.8.8", "ioc_type": "ip"},
            headers=csrf_headers,
        )
        assert valid_resp.status_code == 200
        body = valid_resp.get_json()
        assert body["valid"] is True
        assert body["risk_assessment"] is not None
        assert 30 <= body["risk_assessment"]["risk_score"] <= 59
        assert body["risk_assessment"]["severity"] == "Medium"
        assert body["risk_assessment"]["confidence"] == "High"
        assert body["enrichment"]["overall_verdict"] == body["risk_assessment"]["overall_verdict"]


def run_all():
    tests = [
        test_severity_boundaries,
        test_all_providers_malicious,
        test_mixed_malicious_and_harmless,
        test_suspicious_evidence,
        test_all_providers_harmless,
        test_all_providers_unavailable,
        test_missing_api_keys,
        test_unsupported_providers_excluded,
        test_single_provider_responding,
        test_provider_disagreement_two_providers,
        test_missing_and_malformed_metrics,
        test_flask_scan_integration,
    ]
    for fn in tests:
        fn()
    print(f"Phase 4 risk scoring tests passed: {len(tests)}/{len(tests)}")


if __name__ == "__main__":
    run_all()
