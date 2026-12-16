"""SQLite database helpers for ThreatLens investigation history."""

from contextlib import closing
from datetime import datetime, timezone
import json
import math
import os
import sqlite3

ALLOWED_SEVERITIES = {
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
    "Unknown",
}

IOC_TYPE_FILTER_PATTERNS = {
    "ip": ("LIKE", "IPv4%"),
    "domain": ("=", "Domain"),
    "url": ("=", "URL"),
    "hash": ("LIKE", "File Hash%"),
}

_SAFE_PROVIDER_KEYS = (
    "provider",
    "provider_id",
    "supported",
    "status",
    "verdict",
    "summary",
    "metrics",
    "details",
)


def get_connection(db_path):
    """Open a SQLite connection with dictionary-style row access."""
    parent_dir = os.path.dirname(os.path.abspath(db_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path):
    """Initialize the SQLite database and create the investigations table if needed."""
    with closing(get_connection(db_path)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    validation_status TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    overall_verdict TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    provider_agreement TEXT NOT NULL,
                    provider_results TEXT NOT NULL,
                    contributing_factors TEXT NOT NULL,
                    explanation TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_investigations_created_at ON investigations (created_at, id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_investigations_indicator ON investigations (indicator)"
            )


def _sanitize_provider_results(providers):
    """Copy only expected intelligence fields so credentials can never be persisted."""
    sanitized = []
    if not isinstance(providers, list):
        return sanitized
    for provider in providers:
        if not isinstance(provider, dict):
            continue
        sanitized.append({key: provider.get(key) for key in _SAFE_PROVIDER_KEYS})
    return sanitized


def save_investigation(db_path, scan_result):
    """
    Persist a validated IOC scan, provider enrichment, and risk assessment.

    Returns the newly created investigation ID.
    """
    enrichment = scan_result.get("enrichment") or {}
    risk = scan_result.get("risk_assessment") or {}

    indicator = str(scan_result.get("input", ""))
    ioc_type = str(scan_result.get("detected_type", "Unknown"))
    validation_status = "Valid" if scan_result.get("valid") else "Invalid"

    risk_score = int(risk.get("risk_score", 0) or 0)
    severity = str(risk.get("severity", "Unknown"))
    overall_verdict = str(risk.get("overall_verdict", enrichment.get("overall_verdict", "unknown")))
    confidence = str(risk.get("confidence", "None"))
    provider_agreement = str(risk.get("provider_agreement", "Insufficient Data"))
    explanation = str(risk.get("explanation", enrichment.get("overall_summary", "")))

    safe_providers = _sanitize_provider_results(enrichment.get("providers", []))
    factors = risk.get("contributing_factors", [])
    if not isinstance(factors, list):
        factors = []

    provider_results_json = json.dumps(safe_providers)
    contributing_factors_json = json.dumps([str(item) for item in factors])
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with closing(get_connection(db_path)) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO investigations (
                    indicator,
                    ioc_type,
                    validation_status,
                    risk_score,
                    severity,
                    overall_verdict,
                    confidence,
                    provider_agreement,
                    provider_results,
                    contributing_factors,
                    explanation,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    indicator,
                    ioc_type,
                    validation_status,
                    risk_score,
                    severity,
                    overall_verdict,
                    confidence,
                    provider_agreement,
                    provider_results_json,
                    contributing_factors_json,
                    explanation,
                    created_at,
                ),
            )
            return int(cursor.lastrowid)


def _escape_like(term):
    """Escape SQL LIKE wildcard characters so searches behave literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_json_list(raw_text):
    """Safely deserialize a JSON array column."""
    try:
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _row_to_dict(row, include_details=False):
    """Convert a sqlite3.Row into a plain dictionary."""
    record = {
        "id": row["id"],
        "indicator": row["indicator"],
        "ioc_type": row["ioc_type"],
        "validation_status": row["validation_status"],
        "risk_score": row["risk_score"],
        "severity": row["severity"],
        "overall_verdict": row["overall_verdict"],
        "confidence": row["confidence"],
        "provider_agreement": row["provider_agreement"],
        "explanation": row["explanation"],
        "created_at": row["created_at"],
    }
    if include_details:
        record["provider_results"] = _parse_json_list(row["provider_results"])
        record["contributing_factors"] = _parse_json_list(row["contributing_factors"])
    return record


def get_investigations(
    db_path,
    search="",
    ioc_type="",
    severity="",
    sort="newest",
    page=1,
    per_page=10,
):
    """
    Query stored investigations with search, filtering, sorting, and pagination.

    Uses parameterized SQL queries and strict allowlists for sorting and filtering.
    """
    clauses = []
    params = []

    cleaned_search = (search or "").strip()
    if cleaned_search:
        escaped = _escape_like(cleaned_search.lower())
        clauses.append("LOWER(indicator) LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped}%")

    cleaned_type = (ioc_type or "").strip().lower()
    if cleaned_type in IOC_TYPE_FILTER_PATTERNS:
        op, pattern = IOC_TYPE_FILTER_PATTERNS[cleaned_type]
        clauses.append(f"ioc_type {op} ?")
        params.append(pattern)

    cleaned_severity = (severity or "").strip()
    if cleaned_severity in ALLOWED_SEVERITIES:
        clauses.append("severity = ?")
        params.append(cleaned_severity)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order_sql = (
        "ORDER BY created_at ASC, id ASC"
        if str(sort).strip().lower() == "oldest"
        else "ORDER BY created_at DESC, id DESC"
    )

    per_page = max(1, min(50, int(per_page)))
    requested_page = max(1, int(page))

    with closing(get_connection(db_path)) as conn:
        count_row = conn.execute(
            f"SELECT COUNT(*) AS total FROM investigations {where_sql}",
            tuple(params),
        ).fetchone()
        total = int(count_row["total"]) if count_row else 0

        total_pages = max(1, math.ceil(total / per_page)) if total > 0 else 1
        current_page = min(requested_page, total_pages)
        offset = (current_page - 1) * per_page

        rows = conn.execute(
            f"""
            SELECT id, indicator, ioc_type, validation_status, risk_score,
                   severity, overall_verdict, confidence, provider_agreement,
                   explanation, created_at
            FROM investigations
            {where_sql}
            {order_sql}
            LIMIT ? OFFSET ?
            """,
            tuple(params) + (per_page, offset),
        ).fetchall()

    return {
        "items": [_row_to_dict(row, include_details=False) for row in rows],
        "total": total,
        "page": current_page,
        "per_page": per_page,
        "total_pages": total_pages,
    }


def get_investigation_by_id(db_path, investigation_id):
    """Fetch a single stored investigation by its positive integer ID."""
    if isinstance(investigation_id, bool) or not isinstance(investigation_id, int) or investigation_id <= 0:
        return None

    with closing(get_connection(db_path)) as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE id = ?",
            (investigation_id,),
        ).fetchone()

    if not row:
        return None
    return _row_to_dict(row, include_details=True)
