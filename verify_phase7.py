"""Verification test suite for ThreatLens Phase 7: PDF Investigation Report Generator."""

import base64
from contextlib import closing
import json
import os
import re
import tempfile
from unittest.mock import patch
import zlib

from app import create_app
from config import Config
from core.report_generator import generate_investigation_report
from database.db import get_connection, get_investigation_by_id, init_db, save_investigation


def _extract_pdf_text(pdf_bytes):
    """Extract readable text from ReportLab PDF streams (ASCII85Decode + FlateDecode)."""
    chunks = [pdf_bytes.decode("latin-1", errors="ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", pdf_bytes, re.DOTALL):
        raw_stream = match.group(1).strip()
        if raw_stream.endswith(b"~>"):
            raw_stream = raw_stream[:-2].strip()
        decoded = raw_stream
        try:
            decoded = base64.a85decode(raw_stream, adobe=False)
        except Exception:
            pass
        try:
            decoded = zlib.decompress(decoded)
        except zlib.error:
            pass
        chunks.append(decoded.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


def _make_test_app(db_path):
    class Phase7TestConfig(Config):
        TESTING = True
        DATABASE_PATH = db_path
        VIRUSTOTAL_API_KEY = "vt-secret-must-not-appear"
        ABUSEIPDB_API_KEY = "ab-secret-must-not-appear"
        OTX_API_KEY = "otx-secret-must-not-appear"

    return create_app(Phase7TestConfig)


def _insert_raw_row(
    db_path,
    indicator="8.8.8.8",
    ioc_type="IPv4 Address",
    risk_score=0,
    severity="Informational",
    verdict="harmless",
    confidence="High",
    agreement="Unanimous Agreement (Harmless)",
    provider_results_raw="[]",
    factors_raw="[]",
    explanation="",
    created_at="2026-12-15 12:00:00 UTC",
):
    with closing(get_connection(db_path)) as conn:
        with conn:
            cursor = conn.execute(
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
                    verdict,
                    confidence,
                    agreement,
                    provider_results_raw,
                    factors_raw,
                    explanation,
                    created_at,
                ),
            )
            return int(cursor.lastrowid)


def test_pdf_generation_signature_and_content():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "phase7.db")
        init_db(db_path)

        scan_result = {
            "valid": True,
            "input": "192.0.2.42",
            "detected_type": "IPv4 Address",
            "enrichment": {
                "overall_verdict": "malicious",
                "overall_summary": "Flagged by providers.",
                "providers": [
                    {
                        "provider": "VirusTotal",
                        "provider_id": "virustotal",
                        "supported": True,
                        "status": "ok",
                        "verdict": "malicious",
                        "summary": "Flagged malicious by 12 of 70 engines.",
                        "metrics": {"malicious": 12, "suspicious": 1, "total_engines": 70},
                        "details": [{"label": "Malicious Detections", "value": "12"}],
                    },
                    {
                        "provider": "AbuseIPDB",
                        "provider_id": "abuseipdb",
                        "supported": True,
                        "status": "ok",
                        "verdict": "malicious",
                        "summary": "High abuse confidence (82%).",
                        "metrics": {"abuse_confidence_score": 82, "total_reports": 19},
                        "details": [{"label": "Abuse Confidence", "value": "82%"}],
                    },
                    {
                        "provider": "AlienVault OTX",
                        "provider_id": "otx",
                        "supported": True,
                        "status": "rate_limited",
                        "verdict": "unknown",
                        "summary": "Rate limit reached.",
                        "metrics": {},
                        "details": [],
                    },
                ],
            },
            "risk_assessment": {
                "risk_score": 76,
                "severity": "High",
                "confidence": "Medium",
                "overall_verdict": "malicious",
                "contributing_factors": [
                    "VirusTotal: 12 malicious out of 70 engines.",
                    "AbuseIPDB: 82% abuse confidence across 19 reports.",
                    "AlienVault OTX: Status 'rate_limited' (excluded from scoring).",
                ],
                "provider_agreement": "Unanimous Agreement (Malicious)",
                "explanation": "Risk score 76/100 (High severity, Medium confidence).",
            },
        }
        inv_id = save_investigation(db_path, scan_result)
        record = get_investigation_by_id(db_path, inv_id)

        pdf_bytes = generate_investigation_report(record, generated_at="2026-12-15 22:30:00 UTC")
        assert pdf_bytes.startswith(b"%PDF-")
        assert b"%%EOF" in pdf_bytes[-64:]

        extracted = _extract_pdf_text(pdf_bytes)
        for expected in (
            "ThreatLens",
            f"#{inv_id}",
            "192.0.2.42",
            "76 / 100",
            "HIGH",
            "VirusTotal",
            "AbuseIPDB",
            "AlienVault OTX",
            "Rate Limited",
            "Evidence Analysis",
            "Investigation Summary",
            "CONFIDENTIALITY NOTICE",
            "Page 1 of",
        ):
            assert expected in extracted, f"Missing expected PDF text: {expected}"


def test_flask_report_download_and_detail_button():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "flask_pdf.db")
        init_db(db_path)
        inv_id = _insert_raw_row(
            db_path,
            indicator="example.com",
            ioc_type="Domain",
            risk_score=0,
            severity="Informational",
            verdict="harmless",
            provider_results_raw=json.dumps([
                {
                    "provider": "VirusTotal",
                    "provider_id": "virustotal",
                    "supported": True,
                    "status": "ok",
                    "verdict": "harmless",
                    "summary": "No detections",
                    "details": [{"label": "Malicious Detections", "value": "0"}],
                },
                {
                    "provider": "AbuseIPDB",
                    "provider_id": "abuseipdb",
                    "supported": False,
                    "status": "unsupported",
                    "verdict": "unknown",
                    "summary": "IPv4 only",
                    "details": [],
                },
            ]),
            factors_raw=json.dumps(["VirusTotal: 0 detections."]),
            explanation="Clean domain.",
        )

        test_app = _make_test_app(db_path)
        client = test_app.test_client()

        # Detail page includes Download PDF Report link
        detail_resp = client.get(f"/investigation/{inv_id}")
        assert detail_resp.status_code == 200
        detail_html = detail_resp.get_data(as_text=True)
        assert f"/investigation/{inv_id}/report" in detail_html
        assert "Download PDF Report" in detail_html

        # PDF download must not trigger external API calls or DB writes
        with patch("app.enrich_ioc", side_effect=AssertionError("Must not call enrich_ioc!")), \
             patch("app.save_investigation", side_effect=AssertionError("Must not modify DB!")):
            pdf_resp = client.get(f"/investigation/{inv_id}/report")
            assert pdf_resp.status_code == 200
            assert pdf_resp.headers.get("Content-Type") == "application/pdf"
            disposition = pdf_resp.headers.get("Content-Disposition", "")
            assert f"threatlens-investigation-{inv_id}.pdf" in disposition
            assert pdf_resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert pdf_resp.data.startswith(b"%PDF-")

            extracted = _extract_pdf_text(pdf_resp.data)
            assert "example.com" in extracted
            assert "vt-secret-must-not-appear" not in extracted
            assert "ab-secret-must-not-appear" not in extracted
            assert "otx-secret-must-not-appear" not in extracted


def test_missing_and_invalid_ids_for_report():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "ids.db")
        init_db(db_path)
        test_app = _make_test_app(db_path)
        client = test_app.test_client()

        missing = client.get("/investigation/99999/report")
        assert missing.status_code == 404

        for bad_id in ("abc", "0", "-3", "..etc"):
            resp = client.get(f"/investigation/{bad_id}/report")
            assert resp.status_code == 400, f"Expected 400 for {bad_id}, got {resp.status_code}"

        traversal = client.get("/investigation/..%2Fetc/report")
        assert traversal.status_code in (400, 404)


def test_empty_malformed_missing_fields_and_credential_exclusion():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "edge.db")
        init_db(db_path)

        # 1. Empty provider results & XML special chars in indicator
        id_empty = _insert_raw_row(
            db_path,
            indicator="https://example.com/?a=1&b=<script>",
            ioc_type="URL",
            risk_score=0,
            severity="Unknown",
            verdict="unknown",
            provider_results_raw="[]",
            factors_raw="[]",
            explanation="",
        )
        rec_empty = get_investigation_by_id(db_path, id_empty)
        pdf_empty = generate_investigation_report(rec_empty)
        assert pdf_empty.startswith(b"%PDF-")
        text_empty = _extract_pdf_text(pdf_empty)
        assert "Not Recorded" in text_empty
        assert "-- / 100" in text_empty

        # 2. Malformed stored JSON in SQLite columns
        id_malformed = _insert_raw_row(
            db_path,
            indicator="203.0.113.10",
            ioc_type="IPv4 Address",
            provider_results_raw="{corrupted json",
            factors_raw="not-a-json-array",
        )
        rec_malformed = get_investigation_by_id(db_path, id_malformed)
        pdf_malformed = generate_investigation_report(rec_malformed)
        assert pdf_malformed.startswith(b"%PDF-")

        # 3. Direct call with missing optional fields + sensitive dict keys that must be excluded
        pdf_creds = generate_investigation_report({
            "id": 77,
            "indicator": "test.example",
            "provider_results": [
                {
                    "provider": "VirusTotal",
                    "provider_id": "virustotal",
                    "status": "ok",
                    "verdict": "harmless",
                    "metrics": {
                        "api_key": "LEAKED_VT_KEY",
                        "secret_token": "LEAKED_SECRET",
                        "malicious": 0,
                    },
                    "details": [
                        {"label": "API Key", "value": "LEAKED_DETAIL_KEY"},
                        {"label": "Malicious Detections", "value": "0"},
                    ],
                }
            ],
        })
        assert pdf_creds.startswith(b"%PDF-")
        extracted_creds = _extract_pdf_text(pdf_creds)
        assert "LEAKED_VT_KEY" not in extracted_creds
        assert "LEAKED_SECRET" not in extracted_creds
        assert "LEAKED_DETAIL_KEY" not in extracted_creds
        assert "Malicious Detections" in extracted_creds


def run_all():
    tests = [
        test_pdf_generation_signature_and_content,
        test_flask_report_download_and_detail_button,
        test_missing_and_invalid_ids_for_report,
        test_empty_malformed_missing_fields_and_credential_exclusion,
    ]
    for fn in tests:
        fn()
    print(f"Phase 7 PDF report generator tests passed: {len(tests)}/{len(tests)}")


if __name__ == "__main__":
    run_all()
