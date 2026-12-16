"""Verification test suite for ThreatLens Phase 6: SOC Analytics and Dashboard."""

from contextlib import closing
import json
import os
import sqlite3
import tempfile
from unittest.mock import patch

from app import create_app
from config import Config
from core.analytics import get_dashboard_analytics
from database.db import get_connection, init_db


def _insert_mock_row(
    db_path,
    indicator,
    ioc_type,
    risk_score,
    severity,
    overall_verdict,
    provider_results,
    created_at,
):
    with closing(get_connection(db_path)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    indicator, ioc_type, validation_status, risk_score,
                    severity, overall_verdict, confidence, provider_agreement,
                    provider_results, contributing_factors, explanation, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    indicator,
                    ioc_type,
                    "Valid",
                    risk_score,
                    severity,
                    overall_verdict,
                    "High",
                    "Test",
                    provider_results if isinstance(provider_results, str) else json.dumps(provider_results),
                    json.dumps(["test factor"]),
                    "test explanation",
                    created_at,
                ),
            )


def _make_test_app(db_path):
    class Phase6TestConfig(Config):
        TESTING = True
        DATABASE_PATH = db_path
        VIRUSTOTAL_API_KEY = "test-vt-secret-key"
        ABUSEIPDB_API_KEY = "test-ab-secret-key"
        OTX_API_KEY = "test-otx-secret-key"

    return create_app(Phase6TestConfig)


def test_empty_database_analytics():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "empty.db")
        init_db(db_path)

        analytics = get_dashboard_analytics(db_path)
        assert analytics["has_data"] is False
        assert analytics["overview"] == {
            "total": 0,
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "unknown": 0,
        }
        assert all(v == 0 for v in analytics["severity_counts"].values())
        assert analytics["ioc_distribution"] == {"IP": 0, "Domain": 0, "URL": 0, "Hash": 0}
        assert analytics["activity_timeline"] == {"labels": [], "counts": []}
        assert analytics["recent_investigations"] == []
        assert len(analytics["provider_stats"]["providers"]) == 3


def test_populated_analytics_and_provider_stats():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "populated.db")
        init_db(db_path)

        # 1. Malicious IP on Day 1: VT ok, AbuseIPDB ok, OTX rate_limited
        _insert_mock_row(
            db_path, "192.0.2.10", "IPv4 Address", 88, "Critical", "malicious",
            [
                {"provider_id": "virustotal", "provider": "VirusTotal", "supported": True, "status": "ok"},
                {"provider_id": "abuseipdb", "provider": "AbuseIPDB", "supported": True, "status": "ok"},
                {"provider_id": "otx", "provider": "AlienVault OTX", "supported": True, "status": "rate_limited"},
            ],
            "2026-12-10 10:00:00 UTC",
        )
        # 2. High Domain on Day 1: VT ok, AbuseIPDB unsupported, OTX ok
        _insert_mock_row(
            db_path, "bad.example", "Domain", 65, "High", "malicious",
            [
                {"provider_id": "virustotal", "provider": "VirusTotal", "supported": True, "status": "ok"},
                {"provider_id": "abuseipdb", "provider": "AbuseIPDB", "supported": False, "status": "unsupported"},
                {"provider_id": "otx", "provider": "AlienVault OTX", "supported": True, "status": "ok"},
            ],
            "2026-12-10 12:00:00 UTC",
        )
        # 3. Medium URL on Day 2: VT not_found, AbuseIPDB unsupported, OTX ok
        _insert_mock_row(
            db_path, "https://example.org/p", "URL", 35, "Medium", "suspicious",
            [
                {"provider_id": "virustotal", "provider": "VirusTotal", "supported": True, "status": "not_found"},
                {"provider_id": "abuseipdb", "provider": "AbuseIPDB", "supported": False, "status": "unsupported"},
                {"provider_id": "otx", "provider": "AlienVault OTX", "supported": True, "status": "ok"},
            ],
            "2026-12-11 09:00:00 UTC",
        )
        # 4. Low Hash on Day 2: VT ok, AbuseIPDB unsupported, OTX error
        _insert_mock_row(
            db_path, "d41d8cd98f00b204e9800998ecf8427e", "File Hash (MD5)", 15, "Low", "suspicious",
            [
                {"provider_id": "virustotal", "provider": "VirusTotal", "supported": True, "status": "ok"},
                {"provider_id": "abuseipdb", "provider": "AbuseIPDB", "supported": False, "status": "unsupported"},
                {"provider_id": "otx", "provider": "AlienVault OTX", "supported": True, "status": "error"},
            ],
            "2026-12-11 15:00:00 UTC",
        )
        # 5. Harmless IP on Day 3: all 3 ok
        _insert_mock_row(
            db_path, "8.8.8.8", "IPv4 Address", 0, "Informational", "harmless",
            [
                {"provider_id": "virustotal", "provider": "VirusTotal", "supported": True, "status": "ok"},
                {"provider_id": "abuseipdb", "provider": "AbuseIPDB", "supported": True, "status": "ok"},
                {"provider_id": "otx", "provider": "AlienVault OTX", "supported": True, "status": "ok"},
            ],
            "2026-12-12 08:00:00 UTC",
        )
        # 6. Unknown IP on Day 3: missing_key / error / error
        _insert_mock_row(
            db_path, "198.51.100.7", "IPv4 Address", 0, "Unknown", "unknown",
            [
                {"provider_id": "virustotal", "provider": "VirusTotal", "supported": True, "status": "missing_key"},
                {"provider_id": "abuseipdb", "provider": "AbuseIPDB", "supported": True, "status": "error"},
                {"provider_id": "otx", "provider": "AlienVault OTX", "supported": True, "status": "error"},
            ],
            "2026-12-12 18:00:00 UTC",
        )

        analytics = get_dashboard_analytics(db_path)
        assert analytics["has_data"] is True
        assert analytics["overview"] == {
            "total": 6,
            "malicious": 2,
            "suspicious": 2,
            "harmless": 1,
            "unknown": 1,
        }
        assert analytics["severity_counts"] == {
            "Critical": 1,
            "High": 1,
            "Medium": 1,
            "Low": 1,
            "Informational": 1,
            "Unknown": 1,
        }
        assert analytics["ioc_distribution"] == {
            "IP": 3,
            "Domain": 1,
            "URL": 1,
            "Hash": 1,
        }

        # Chronological activity timeline
        assert analytics["activity_timeline"] == {
            "labels": ["2026-12-10", "2026-12-11", "2026-12-12"],
            "counts": [2, 2, 2],
        }

        # Recent activity ordering (newest first)
        recent = analytics["recent_investigations"]
        assert len(recent) == 6
        assert recent[0]["indicator"] == "198.51.100.7"
        assert recent[-1]["indicator"] == "192.0.2.10"

        # Provider stats (unsupported MUST NOT count as failed)
        by_id = {p["provider_id"]: p for p in analytics["provider_stats"]["providers"]}
        assert by_id["virustotal"]["successful"] == 4
        assert by_id["virustotal"]["not_found"] == 1
        assert by_id["virustotal"]["failed"] == 1
        assert by_id["virustotal"]["unsupported"] == 0

        assert by_id["abuseipdb"]["successful"] == 2
        assert by_id["abuseipdb"]["unsupported"] == 3
        assert by_id["abuseipdb"]["failed"] == 1

        assert by_id["otx"]["successful"] == 3
        assert by_id["otx"]["rate_limited"] == 1
        assert by_id["otx"]["failed"] == 2
        assert by_id["otx"]["unsupported"] == 0


def test_malformed_provider_metrics_handled_safely():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "malformed.db")
        init_db(db_path)

        # Corrupted JSON string + unexpected list items
        _insert_mock_row(
            db_path, "203.0.113.5", "IPv4 Address", 0, "Unknown", "unknown",
            "{not valid json", "2026-12-15 01:00:00 UTC",
        )
        _insert_mock_row(
            db_path, "example.net", "Domain", 0, "Informational", "harmless",
            ["not-a-dict", {"provider_id": "virustotal", "status": None}],
            "2026-12-15 02:00:00 UTC",
        )

        analytics = get_dashboard_analytics(db_path)
        assert analytics["overview"]["total"] == 2
        by_id = {p["provider_id"]: p for p in analytics["provider_stats"]["providers"]}
        assert by_id["virustotal"]["failed"] == 1


def test_dashboard_http_and_api_responses():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "http_test.db")
        init_db(db_path)
        test_app = _make_test_app(db_path)
        client = test_app.test_client()

        # Empty dashboard renders cleanly with empty states
        resp_empty = client.get("/dashboard")
        assert resp_empty.status_code == 200
        html_empty = resp_empty.get_data(as_text=True)
        assert "SOC Analytics Dashboard" in html_empty
        assert "No investigation data available for charts." in html_empty
        assert resp_empty.headers.get("X-Content-Type-Options") == "nosniff"
        assert "https://cdn.jsdelivr.net" in resp_empty.headers.get("Content-Security-Policy", "")
        assert "test-vt-secret-key" not in html_empty

        # Insert a record and verify both /dashboard and /api/analytics reflect it
        _insert_mock_row(
            db_path, "8.8.8.8", "IPv4 Address", 0, "Informational", "harmless",
            [{"provider_id": "virustotal", "provider": "VirusTotal", "supported": True, "status": "ok"}],
            "2026-12-15 10:00:00 UTC",
        )

        resp_dash = client.get("/dashboard")
        assert resp_dash.status_code == 200
        assert "8.8.8.8" in resp_dash.get_data(as_text=True)

        resp_api = client.get("/api/analytics")
        assert resp_api.status_code == 200
        api_data = resp_api.get_json()
        assert api_data["has_data"] is True
        assert api_data["overview"]["total"] == 1
        assert api_data["overview"]["harmless"] == 1
        assert "test-vt-secret-key" not in json.dumps(api_data)

        # Graceful DB error handling
        with patch("app.get_dashboard_analytics", side_effect=sqlite3.OperationalError("db locked")):
            err_dash = client.get("/dashboard")
            assert err_dash.status_code == 200
            assert "Unable to load SOC analytics" in err_dash.get_data(as_text=True)

            err_api = client.get("/api/analytics")
            assert err_api.status_code == 500
            assert "error" in err_api.get_json()


def run_all():
    tests = [
        test_empty_database_analytics,
        test_populated_analytics_and_provider_stats,
        test_malformed_provider_metrics_handled_safely,
        test_dashboard_http_and_api_responses,
    ]
    for fn in tests:
        fn()
    print(f"Phase 6 SOC analytics & dashboard tests passed: {len(tests)}/{len(tests)}")


if __name__ == "__main__":
    run_all()
