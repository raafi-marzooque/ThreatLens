import secrets
import sqlite3
from urllib.parse import urlparse
from flask import Flask, Response, jsonify, render_template, request, session
from config import Config
from core.analytics import SEVERITY_ORDER, get_dashboard_analytics
from core.ioc_validator import ALLOWED_IOC_TYPES, validate_ioc
from core.report_generator import generate_investigation_report
from core.risk_scorer import calculate_risk_score
from database.db import (
    ALLOWED_SEVERITIES,
    IOC_TYPE_FILTER_PATTERNS,
    get_investigation_by_id,
    get_investigations,
    init_db,
    save_investigation,
)
from intelligence import enrich_ioc


def create_app(config_class=Config):
    """Application factory for the ThreatLens Flask app."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    try:
        init_db(app.config["DATABASE_PATH"])
    except (sqlite3.Error, OSError):
        pass

    @app.after_request
    def apply_security_headers(response):
        """Attach basic HTTP security headers to every response."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "connect-src 'self'; img-src 'self' data:"
        )
        return response

    def _get_csrf_token():
        """Return or initialize a per-session CSRF token."""
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    def _is_valid_csrf_request():
        """Verify same-origin browser headers and session CSRF token on state-changing requests."""
        sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
            return False

        origin = request.headers.get("Origin")
        referer = request.headers.get("Referer")
        request_host = request.host

        if origin:
            if urlparse(origin).netloc != request_host:
                return False
        elif referer:
            if urlparse(referer).netloc != request_host:
                return False

        expected_token = session.get("_csrf_token")
        browser_headers_present = bool(origin or referer or sec_fetch_site)
        if expected_token or browser_headers_present:
            supplied_token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
            if not expected_token or not supplied_token:
                return False
            if not secrets.compare_digest(str(expected_token), str(supplied_token)):
                return False

        return True

    @app.route("/", methods=["GET"])
    def index():
        """Render the ThreatLens SOC dashboard homepage."""
        return render_template(
            "index.html",
            app_name=app.config["APP_NAME"],
            app_subtitle=app.config["APP_SUBTITLE"],
            ioc_types=app.config["SUPPORTED_IOC_TYPES"],
            csrf_token=_get_csrf_token(),
        )

    @app.route("/scan", methods=["POST"])
    def scan_ioc():
        """Validate a submitted IOC, enrich valid indicators, score risk, and store history."""
        if not _is_valid_csrf_request():
            return jsonify({
                "valid": False,
                "detected_type": "Unknown",
                "message": "CSRF verification failed. Refresh the page and try again.",
            }), 403
        if request.is_json:
            payload = request.get_json(silent=True)
            if payload is None or not isinstance(payload, dict):
                return jsonify({
                    "valid": False,
                    "detected_type": "Unknown",
                    "message": "Invalid JSON request body.",
                }), 400
            raw_value = payload.get("ioc_value", "")
            ioc_type = payload.get("ioc_type", "auto")
        else:
            raw_value = request.form.get("ioc_value", "")
            ioc_type = request.form.get("ioc_type", "auto")

        if not isinstance(ioc_type, str) or ioc_type.strip().lower() not in ALLOWED_IOC_TYPES:
            return jsonify({
                "valid": False,
                "detected_type": "Unknown",
                "message": "Unsupported IOC category requested.",
            }), 400

        result = validate_ioc(raw_value, expected_type=ioc_type)

        if result["valid"]:
            api_keys = {
                "virustotal": app.config.get("VIRUSTOTAL_API_KEY", ""),
                "abuseipdb": app.config.get("ABUSEIPDB_API_KEY", ""),
                "otx": app.config.get("OTX_API_KEY", ""),
            }
            enrichment = enrich_ioc(
                result["input"],
                result["ioc_category"],
                api_keys=api_keys,
                timeout=app.config.get("API_TIMEOUT_SECONDS", 10),
            )
            risk_assessment = calculate_risk_score(enrichment)
            enrichment["overall_verdict"] = risk_assessment["overall_verdict"]
            enrichment["overall_summary"] = risk_assessment["explanation"]
            result["enrichment"] = enrichment
            result["risk_assessment"] = risk_assessment

            try:
                investigation_id = save_investigation(app.config["DATABASE_PATH"], result)
                result["investigation_id"] = investigation_id
                result["db_saved"] = True
            except (sqlite3.Error, OSError):
                result["investigation_id"] = None
                result["db_saved"] = False
                result["db_warning"] = (
                    "Investigation completed, but could not be saved to local history."
                )
        else:
            result["enrichment"] = None
            result["risk_assessment"] = None
            result["investigation_id"] = None
            result["db_saved"] = False

        return jsonify(result), 200

    @app.route("/history", methods=["GET"])
    def history():
        """Render the searchable, filterable, paginated investigation history page."""
        search = request.args.get("q", "").strip()[:256]
        ioc_type = request.args.get("ioc_type", "").strip().lower()
        if ioc_type not in IOC_TYPE_FILTER_PATTERNS:
            ioc_type = ""

        severity = request.args.get("severity", "").strip()
        if severity not in ALLOWED_SEVERITIES:
            severity = ""

        sort = request.args.get("sort", "newest").strip().lower()
        if sort not in ("newest", "oldest"):
            sort = "newest"

        raw_page = request.args.get("page", "1").strip()
        page = int(raw_page) if raw_page.isdigit() and int(raw_page) > 0 else 1

        db_error = None
        history_data = {
            "items": [],
            "total": 0,
            "page": 1,
            "per_page": 10,
            "total_pages": 1,
        }

        try:
            history_data = get_investigations(
                app.config["DATABASE_PATH"],
                search=search,
                ioc_type=ioc_type,
                severity=severity,
                sort=sort,
                page=page,
                per_page=10,
            )
        except (sqlite3.Error, OSError):
            db_error = "Unable to load investigation history from the database."

        return render_template(
            "history.html",
            app_name=app.config["APP_NAME"],
            app_subtitle=app.config["APP_SUBTITLE"],
            items=history_data["items"],
            total=history_data["total"],
            page=history_data["page"],
            total_pages=history_data["total_pages"],
            search=search,
            selected_ioc_type=ioc_type,
            selected_severity=severity,
            selected_sort=sort,
            severities=sorted(ALLOWED_SEVERITIES),
            db_error=db_error,
        )

    def _parse_positive_id(raw_id):
        """Validate that an investigation route ID is a positive 64-bit integer."""
        if not isinstance(raw_id, str) or not raw_id.isdigit():
            return None
        parsed = int(raw_id)
        if parsed <= 0 or parsed > 2**63 - 1:
            return None
        return parsed

    @app.route("/investigation/<raw_id>", methods=["GET"])
    def investigation_detail(raw_id):
        """Render a read-only details page for a stored investigation by ID."""
        investigation_id = _parse_positive_id(raw_id)
        if investigation_id is None:
            return render_template(
                "investigation_detail.html",
                app_name=app.config["APP_NAME"],
                app_subtitle=app.config["APP_SUBTITLE"],
                investigation=None,
                error_title="Invalid Investigation ID",
                error_message="Investigation IDs must be positive integers.",
            ), 400

        try:
            record = get_investigation_by_id(app.config["DATABASE_PATH"], investigation_id)
        except (sqlite3.Error, OSError):
            return render_template(
                "investigation_detail.html",
                app_name=app.config["APP_NAME"],
                app_subtitle=app.config["APP_SUBTITLE"],
                investigation=None,
                error_title="Database Error",
                error_message="Unable to retrieve the stored investigation from the database.",
            ), 500

        if not record:
            return render_template(
                "investigation_detail.html",
                app_name=app.config["APP_NAME"],
                app_subtitle=app.config["APP_SUBTITLE"],
                investigation=None,
                error_title="Investigation Not Found",
                error_message=f"No stored investigation was found with ID #{investigation_id}.",
            ), 404

        return render_template(
            "investigation_detail.html",
            app_name=app.config["APP_NAME"],
            app_subtitle=app.config["APP_SUBTITLE"],
            investigation=record,
            error_title=None,
            error_message=None,
        ), 200

    @app.route("/investigation/<raw_id>/report", methods=["GET"])
    def investigation_report(raw_id):
        """Generate and download a PDF report from a stored investigation record."""
        investigation_id = _parse_positive_id(raw_id)
        if investigation_id is None:
            return render_template(
                "investigation_detail.html",
                app_name=app.config["APP_NAME"],
                app_subtitle=app.config["APP_SUBTITLE"],
                investigation=None,
                error_title="Invalid Investigation ID",
                error_message="Investigation IDs must be positive integers.",
            ), 400

        try:
            record = get_investigation_by_id(app.config["DATABASE_PATH"], investigation_id)
        except (sqlite3.Error, OSError):
            return render_template(
                "investigation_detail.html",
                app_name=app.config["APP_NAME"],
                app_subtitle=app.config["APP_SUBTITLE"],
                investigation=None,
                error_title="Database Error",
                error_message="Unable to retrieve the stored investigation from the database.",
            ), 500

        if not record:
            return render_template(
                "investigation_detail.html",
                app_name=app.config["APP_NAME"],
                app_subtitle=app.config["APP_SUBTITLE"],
                investigation=None,
                error_title="Investigation Not Found",
                error_message=f"No stored investigation was found with ID #{investigation_id}.",
            ), 404

        try:
            pdf_bytes = generate_investigation_report(record)
        except Exception:
            return render_template(
                "investigation_detail.html",
                app_name=app.config["APP_NAME"],
                app_subtitle=app.config["APP_SUBTITLE"],
                investigation=None,
                error_title="Report Generation Error",
                error_message="Unable to generate the PDF report for this investigation.",
            ), 500

        safe_filename = f"threatlens-investigation-{investigation_id}.pdf"
        return Response(
            pdf_bytes,
            status=200,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_filename}"',
                "Cache-Control": "no-store",
            },
        )

    @app.route("/dashboard", methods=["GET"])
    def dashboard():
        """Render the SOC Analytics Dashboard backed by SQLite data."""
        db_error = None
        analytics = {
            "has_data": False,
            "overview": {
                "total": 0,
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "unknown": 0,
            },
            "severity_counts": {sev: 0 for sev in SEVERITY_ORDER},
            "ioc_distribution": {"IP": 0, "Domain": 0, "URL": 0, "Hash": 0},
            "activity_timeline": {"labels": [], "counts": []},
            "provider_stats": {
                "providers": [],
                "totals": {
                    "successful": 0,
                    "not_found": 0,
                    "rate_limited": 0,
                    "failed": 0,
                    "unsupported": 0,
                },
            },
            "recent_investigations": [],
        }

        try:
            analytics = get_dashboard_analytics(app.config["DATABASE_PATH"])
        except (sqlite3.Error, OSError):
            db_error = "Unable to load SOC analytics from the database."

        return render_template(
            "dashboard.html",
            app_name=app.config["APP_NAME"],
            app_subtitle=app.config["APP_SUBTITLE"],
            analytics=analytics,
            db_error=db_error,
        )

    @app.route("/api/analytics", methods=["GET"])
    def api_analytics():
        """Return live SQLite dashboard analytics as JSON for refresh actions."""
        try:
            analytics = get_dashboard_analytics(app.config["DATABASE_PATH"])
            return jsonify(analytics), 200
        except (sqlite3.Error, OSError):
            return jsonify({
                "error": "Unable to load SOC analytics from the database.",
            }), 500

    @app.errorhandler(405)
    def method_not_allowed(_error):
        """Handle unsupported HTTP methods safely."""
        return jsonify({
            "valid": False,
            "detected_type": "Unknown",
            "message": "HTTP method not allowed for this endpoint.",
        }), 405

    @app.errorhandler(413)
    def payload_too_large(_error):
        """Handle requests exceeding MAX_CONTENT_LENGTH."""
        return jsonify({
            "valid": False,
            "detected_type": "Unknown",
            "message": "Request payload is too large.",
        }), 413

    @app.errorhandler(500)
    def internal_error(_error):
        """Handle unexpected server errors without exposing internal tracebacks."""
        return jsonify({
            "valid": False,
            "detected_type": "Unknown",
            "message": "An unexpected server error occurred while processing the request.",
        }), 500

    return app


app = create_app()

if __name__ == "__main__":
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["DEBUG"],
    )
