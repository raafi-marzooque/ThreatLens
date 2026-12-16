"""Verification test suite for ThreatLens Phase 5: Investigation History and SQLite Database."""

from contextlib import closing
import os
import sqlite3
import tempfile
from unittest.mock import patch

from app import create_app
from config import Config
from database.db import (
    get_connection,
    get_investigation_by_id,
    get_investigations,
    init_db,
    save_investigation,
)


def _mock_scan_result(
    indicator="8.8.8.8",
    detected_type="IPv4 Address",
    risk_score=0,
    severity="Informational",
    verdict="harmless",
    confidence="High",
    agreement="Unanimous Agreement (Harmless)",
    explanation="Mock explanation.",
    secret_to_exclude=None,
):
    providers = [
        {
            "provider": "VirusTotal",
            "provider_id": "virustotal",
            "supported": True,
            "status": "ok",
            "verdict": verdict,
            "summary": "mock vt summary",
            "metrics": {"malicious": 0, "suspicious": 0, "total_engines": 70},
            "details": [{"label": "Malicious Detections", "value": "0"}],
        },
        {
            "provider": "AbuseIPDB",
            "provider_id": "abuseipdb",
            "supported": True,
            "status": "ok",
            "verdict": verdict,
            "summary": "mock abuse summary",
            "metrics": {"abuse_confidence_score": risk_score, "total_reports": 0},
            "details": [{"label": "Abuse Confidence", "value": f"{risk_score}%"}],
        },
    ]
    if secret_to_exclude:
        # Simulate accidental extra secret key in a provider dict; db layer must strip it
        providers[0]["api_key"] = secret_to_exclude

    return {
        "valid": True,
        "input": indicator,
        "detected_type": detected_type,
        "ioc_category": "ip",
        "enrichment": {
            "overall_verdict": verdict,
            "overall_summary": explanation,
            "providers": providers,
        },
        "risk_assessment": {
            "risk_score": risk_score,
            "severity": severity,
            "confidence": confidence,
            "overall_verdict": verdict,
            "contributing_factors": [f"Factor for {indicator}"],
            "provider_agreement": agreement,
            "explanation": explanation,
        },
    }


def _make_test_app(db_path):
    class Phase5TestConfig(Config):
        TESTING = True
        DATABASE_PATH = db_path
        VIRUSTOTAL_API_KEY = "test-vt-secret-never-save"
        ABUSEIPDB_API_KEY = "test-ab-secret-never-save"
        OTX_API_KEY = "test-otx-secret-never-save"

    return create_app(Phase5TestConfig)


def test_database_creation():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_threatlens.db")
        init_db(db_path)
        assert os.path.exists(db_path)

        with closing(get_connection(db_path)) as conn:
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(investigations)").fetchall()
            }
        required = {
            "id",
            "indicator",
            "ioc_type",
            "validation_status",
            "risk_score",
            "severity",
            "overall_verdict",
            "confidence",
            "provider_agreement",
            "provider_results",
            "contributing_factors",
            "created_at",
        }
        assert required.issubset(cols), f"Missing columns: {required - cols}"


def test_save_and_retrieve_investigation():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_threatlens.db")
        init_db(db_path)

        scan = _mock_scan_result(
            indicator="192.0.2.10",
            risk_score=72,
            severity="High",
            verdict="malicious",
            secret_to_exclude="super-secret-api-key",
        )
        inv_id = save_investigation(db_path, scan)
        assert inv_id == 1

        stored = get_investigation_by_id(db_path, inv_id)
        assert stored is not None
        assert stored["indicator"] == "192.0.2.10"
        assert stored["risk_score"] == 72
        assert stored["severity"] == "High"
        assert stored["overall_verdict"] == "malicious"
        assert len(stored["provider_results"]) == 2
        assert "api_key" not in stored["provider_results"][0]
        assert "super-secret-api-key" not in str(stored)
        assert stored["contributing_factors"] == ["Factor for 192.0.2.10"]


def test_search_filter_sort_and_pagination():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_threatlens.db")
        init_db(db_path)

        records = [
            ("8.8.8.8", "IPv4 Address", 0, "Informational", "harmless"),
            ("192.0.2.5", "IPv4 Address", 85, "Critical", "malicious"),
            ("example.com", "Domain", 0, "Informational", "harmless"),
            ("evil-test.example", "Domain", 65, "High", "malicious"),
            ("https://example.com/a", "URL", 35, "Medium", "suspicious"),
            ("https://test.example/b", "URL", 15, "Low", "suspicious"),
            ("d41d8cd98f00b204e9800998ecf8427e", "File Hash (MD5)", 0, "Informational", "harmless"),
            ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "File Hash (SHA-1)", 90, "Critical", "malicious"),
            ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "File Hash (SHA-256)", 0, "Informational", "harmless"),
            ("198.51.100.1", "IPv4 Address", 40, "Medium", "suspicious"),
            ("203.0.113.9", "IPv4 Address", 0, "Unknown", "unknown"),
            ("100%_literal_match.example", "Domain", 20, "Low", "suspicious"),
        ]
        for ind, t, score, sev, verd in records:
            save_investigation(
                db_path,
                _mock_scan_result(indicator=ind, detected_type=t, risk_score=score, severity=sev, verdict=verd),
            )

        # Search by indicator (and wildcard literal escaping)
        res_search = get_investigations(db_path, search="100%_literal")
        assert res_search["total"] == 1
        assert res_search["items"][0]["indicator"] == "100%_literal_match.example"

        # SQL injection attempt treated harmlessly as literal text
        res_sqli = get_investigations(db_path, search="' OR 1=1 --")
        assert res_sqli["total"] == 0

        # Filter by IOC type (hash matches MD5, SHA-1, and SHA-256)
        res_hash = get_investigations(db_path, ioc_type="hash")
        assert res_hash["total"] == 3

        # Filter by severity
        res_crit = get_investigations(db_path, severity="Critical")
        assert res_crit["total"] == 2

        # Combined filter
        res_combo = get_investigations(db_path, ioc_type="ip", severity="Medium")
        assert res_combo["total"] == 1 and res_combo["items"][0]["indicator"] == "198.51.100.1"

        # Sort newest vs oldest
        newest = get_investigations(db_path, sort="newest", per_page=5, page=1)
        oldest = get_investigations(db_path, sort="oldest", per_page=5, page=1)
        assert newest["items"][0]["id"] == 12
        assert oldest["items"][0]["id"] == 1

        # Pagination across 12 items with per_page=5 -> 3 pages
        assert newest["total"] == 12 and newest["total_pages"] == 3
        page2 = get_investigations(db_path, sort="oldest", per_page=5, page=2)
        page3 = get_investigations(db_path, sort="oldest", per_page=5, page=3)
        page_oob = get_investigations(db_path, sort="oldest", per_page=5, page=99)
        assert len(page2["items"]) == 5 and page2["items"][0]["id"] == 6
        assert len(page3["items"]) == 2 and page3["items"][0]["id"] == 11
        assert page_oob["page"] == 3


def test_flask_routes_scan_history_and_details():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "flask_test.db")
        test_app = _make_test_app(db_path)
        client = test_app.test_client()

        # Invalid IOC must not be saved
        bad_scan = client.post("/scan", json={"ioc_value": "999.1.1.1", "ioc_type": "auto"})
        assert bad_scan.status_code == 200
        bad_data = bad_scan.get_json()
        assert bad_data["valid"] is False
        assert bad_data["investigation_id"] is None
        assert bad_data["db_saved"] is False
        assert get_investigations(db_path)["total"] == 0

        # Valid IOC saves investigation without storing API keys
        mock_enrichment = {
            "overall_verdict": "harmless",
            "overall_summary": "mock",
            "providers": [
                {
                    "provider": "VirusTotal",
                    "provider_id": "virustotal",
                    "supported": True,
                    "status": "ok",
                    "verdict": "harmless",
                    "summary": "No detections",
                    "metrics": {"malicious": 0, "suspicious": 0, "total_engines": 70},
                    "details": [{"label": "Malicious Detections", "value": "0"}],
                }
            ],
        }
        with patch("app.enrich_ioc", return_value=mock_enrichment):
            ok_scan = client.post("/scan", json={"ioc_value": "8.8.8.8", "ioc_type": "ip"})
            assert ok_scan.status_code == 200
            ok_data = ok_scan.get_json()
            assert ok_data["valid"] is True
            assert ok_data["db_saved"] is True
            inv_id = ok_data["investigation_id"]
            assert isinstance(inv_id, int) and inv_id > 0

        # History page lists the saved investigation
        hist_resp = client.get("/history")
        assert hist_resp.status_code == 200
        hist_html = hist_resp.get_data(as_text=True)
        assert "8.8.8.8" in hist_html
        assert f"/investigation/{inv_id}" in hist_html
        assert hist_resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert "test-vt-secret-never-save" not in hist_html

        # Details page uses stored data only (no external API calls)
        with patch("app.enrich_ioc", side_effect=AssertionError("Must not call enrich_ioc!")):
            det_resp = client.get(f"/investigation/{inv_id}")
            assert det_resp.status_code == 200
            det_html = det_resp.get_data(as_text=True)
            assert "8.8.8.8" in det_html
            assert "Stored Snapshot" in det_html
            assert "test-vt-secret-never-save" not in det_html

        # Missing investigation ID -> 404
        missing_resp = client.get("/investigation/999999")
        assert missing_resp.status_code == 404
        assert "Investigation Not Found" in missing_resp.get_data(as_text=True)

        # Invalid investigation IDs -> 400
        for bad_id in ("abc", "0", "-5", "1;DROP"):
            inv_bad = client.get(f"/investigation/{bad_id}")
            assert inv_bad.status_code == 400, f"Expected 400 for {bad_id}, got {inv_bad.status_code}"
            assert "Invalid Investigation ID" in inv_bad.get_data(as_text=True)

        # Read-only GET enforcement (POST to detail page rejected with 405)
        post_det = client.post(f"/investigation/{inv_id}")
        assert post_det.status_code == 405


def test_database_error_handling():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "err_test.db")
        test_app = _make_test_app(db_path)
        client = test_app.test_client()

        # Scan still succeeds even if database write fails
        mock_enrichment = {
            "overall_verdict": "harmless",
            "overall_summary": "mock",
            "providers": [
                {
                    "provider": "VirusTotal",
                    "provider_id": "virustotal",
                    "supported": True,
                    "status": "ok",
                    "verdict": "harmless",
                    "summary": "No detections",
                    "metrics": {"malicious": 0, "suspicious": 0, "total_engines": 70},
                    "details": [],
                }
            ],
        }
        with patch("app.enrich_ioc", return_value=mock_enrichment), \
             patch("app.save_investigation", side_effect=sqlite3.OperationalError("disk locked")):
            resp = client.post("/scan", json={"ioc_value": "8.8.8.8", "ioc_type": "ip"})
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["valid"] is True
            assert data["risk_assessment"]["severity"] == "Informational"
            assert data["db_saved"] is False
            assert data["investigation_id"] is None
            assert "db_warning" in data

        # History page handles DB read errors gracefully
        with patch("app.get_investigations", side_effect=sqlite3.OperationalError("db down")):
            hist_err = client.get("/history")
            assert hist_err.status_code == 200
            assert "Unable to load investigation history" in hist_err.get_data(as_text=True)

        # Detail page handles DB read errors gracefully
        with patch("app.get_investigation_by_id", side_effect=sqlite3.OperationalError("db down")):
            det_err = client.get("/investigation/1")
            assert det_err.status_code == 500
            assert "Database Error" in det_err.get_data(as_text=True)


def test_default_project_database_exists():
    # Ensure default app initialization creates database/threatlens.db
    default_db = os.path.join(Config.BASE_DIR, "database", "threatlens.db")
    init_db(default_db)
    assert os.path.exists(default_db), f"Expected default DB at {default_db}"
    with closing(get_connection(default_db)) as conn:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='investigations'"
        ).fetchone()
    assert row is not None


def run_all():
    tests = [
        test_database_creation,
        test_save_and_retrieve_investigation,
        test_search_filter_sort_and_pagination,
        test_flask_routes_scan_history_and_details,
        test_database_error_handling,
        test_default_project_database_exists,
    ]
    for fn in tests:
        fn()
    print(f"Phase 5 database & history tests passed: {len(tests)}/{len(tests)}")


if __name__ == "__main__":
    run_all()
