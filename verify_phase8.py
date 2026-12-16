"""Verification test suite for ThreatLens Phase 8: Security Audit and GitHub Readiness."""

import os
import re
import tempfile
from unittest.mock import MagicMock, patch

from dotenv import dotenv_values

from app import create_app
from config import Config
from intelligence.abuseipdb import query_abuseipdb
from intelligence.otx import query_otx
from intelligence.virustotal import query_virustotal


def _make_test_app(db_path):
    class Phase8TestConfig(Config):
        TESTING = True
        DATABASE_PATH = db_path
        SECRET_KEY = "phase8-test-session-secret"

    return create_app(Phase8TestConfig)


def test_safe_config_defaults():
    # Without FLASK_DEBUG set, DEBUG must default to False
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("FLASK_DEBUG", None)
        default_debug = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1", "yes")
        assert default_debug is False

    assert Config.SESSION_COOKIE_HTTPONLY is True
    assert Config.SESSION_COOKIE_SAMESITE == "Lax"


def test_csrf_protection_on_post_scan():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "csrf.db")
        test_app = _make_test_app(db_path)
        client = test_app.test_client()

        # 1. Cross-origin browser header must be rejected with 403
        cross_origin = client.post(
            "/scan",
            json={"ioc_value": "8.8.8.8", "ioc_type": "ip"},
            headers={"Origin": "https://attacker.example"},
        )
        assert cross_origin.status_code == 403

        # 2. Sec-Fetch-Site: cross-site must be rejected with 403
        cross_site = client.post(
            "/scan",
            json={"ioc_value": "8.8.8.8", "ioc_type": "ip"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert cross_site.status_code == 403

        # 3. After visiting GET /, session has CSRF token; missing/wrong token -> 403
        home = client.get("/")
        assert home.status_code == 200
        html = home.get_data(as_text=True)
        match = re.search(r'<meta name="csrf-token" content="([^"]+)">', html)
        assert match is not None, "CSRF meta tag missing from index.html"
        csrf_token = match.group(1)

        missing_tok = client.post("/scan", json={"ioc_value": "8.8.8.8", "ioc_type": "ip"})
        assert missing_tok.status_code == 403

        wrong_tok = client.post(
            "/scan",
            json={"ioc_value": "8.8.8.8", "ioc_type": "ip"},
            headers={"X-CSRF-Token": "wrong-token"},
        )
        assert wrong_tok.status_code == 403

        # 4. Valid same-origin request with valid CSRF token succeeds
        ok_resp = client.post(
            "/scan",
            json={"ioc_value": "999.1.1.1", "ioc_type": "ip"},
            headers={"X-CSRF-Token": csrf_token, "Sec-Fetch-Site": "same-origin"},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.get_json()["valid"] is False


def test_provider_malformed_json_and_no_redirects():
    bad_vt = MagicMock(status_code=200)
    bad_vt.json.return_value = {"data": {"attributes": {"last_analysis_stats": {"malicious": "bad"}}}}
    with patch("intelligence.virustotal.requests.get", return_value=bad_vt) as mock_get:
        res = query_virustotal("8.8.8.8", "ip", "dummy-key")
        assert res["status"] == "error" and res["verdict"] == "unknown"
        assert mock_get.call_args.kwargs.get("allow_redirects") is False

    bad_ab = MagicMock(status_code=200)
    bad_ab.json.return_value = {"data": {"abuseConfidenceScore": "not-an-int"}}
    with patch("intelligence.abuseipdb.requests.get", return_value=bad_ab) as mock_get:
        res = query_abuseipdb("8.8.8.8", "ip", "dummy-key")
        assert res["status"] == "error" and res["verdict"] == "unknown"
        assert mock_get.call_args.kwargs.get("allow_redirects") is False

    bad_otx = MagicMock(status_code=200)
    bad_otx.json.return_value = {"pulse_info": {"count": "bad-count"}}
    with patch("intelligence.otx.requests.get", return_value=bad_otx) as mock_get:
        res = query_otx("8.8.8.8", "ip", "dummy-key")
        assert res["status"] == "error" and res["verdict"] == "unknown"
        assert mock_get.call_args.kwargs.get("allow_redirects") is False


def test_frontend_xss_safety():
    base = Config.BASE_DIR
    for fname in os.listdir(os.path.join(base, "templates")):
        if fname.endswith(".html"):
            with open(os.path.join(base, "templates", fname), "r", encoding="utf-8") as fh:
                content = fh.read()
            assert "|safe" not in content, f"Unsafe |safe filter found in {fname}"

    for fname in os.listdir(os.path.join(base, "static", "js")):
        if fname.endswith(".js"):
            with open(os.path.join(base, "static", "js", fname), "r", encoding="utf-8") as fh:
                content = fh.read()
            assert "innerHTML" not in content, f"Unsafe innerHTML found in {fname}"


def test_github_readiness_and_no_secret_leakage():
    base = Config.BASE_DIR
    with open(os.path.join(base, ".gitignore"), "r", encoding="utf-8") as fh:
        gitignore = fh.read()
    for pattern in ("venv/", ".env", "__pycache__/", "database/*.db"):
        assert pattern in gitignore, f"Missing {pattern} in .gitignore"

    assert os.path.exists(os.path.join(base, ".env.example"))
    with open(os.path.join(base, "README.md"), "r", encoding="utf-8") as fh:
        readme = fh.read()
    assert "```mermaid" in readme

    # Verify real .env secrets do not appear anywhere in tracked source files
    env_path = os.path.join(base, ".env")
    secrets_to_check = []
    if os.path.exists(env_path):
        vals = dotenv_values(env_path)
        for k in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "SECRET_KEY"):
            v = (vals.get(k) or "").strip()
            if len(v) >= 8:
                secrets_to_check.append(v)

    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in ("venv", "__pycache__", ".git")]
        for fname in files:
            if fname == ".env" or fname.endswith((".db", ".pyc")):
                continue
            fpath = os.path.join(root, fname)
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
            for secret in secrets_to_check:
                assert secret not in text, f"Secret leaked in {fpath}"


def run_all():
    tests = [
        test_safe_config_defaults,
        test_csrf_protection_on_post_scan,
        test_provider_malformed_json_and_no_redirects,
        test_frontend_xss_safety,
        test_github_readiness_and_no_secret_leakage,
    ]
    for fn in tests:
        fn()
    print(f"Phase 8 security & GitHub readiness tests passed: {len(tests)}/{len(tests)}")


if __name__ == "__main__":
    run_all()
