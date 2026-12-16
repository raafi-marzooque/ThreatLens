"""SOC analytics and provider performance calculations backed by SQLite."""

from contextlib import closing
import json

from database.db import get_connection

SEVERITY_ORDER = (
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
    "Unknown",
)

PROVIDER_ORDER = (
    ("virustotal", "VirusTotal"),
    ("abuseipdb", "AbuseIPDB"),
    ("otx", "AlienVault OTX"),
)


def _safe_parse_json_list(raw_text):
    """Parse a JSON array safely, returning an empty list on invalid data."""
    if not raw_text:
        return []
    try:
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _categorize_ioc_type(raw_ioc_type):
    """Map stored ioc_type strings to standardized IOC distribution buckets."""
    lowered = str(raw_ioc_type or "").strip().lower()
    if lowered.startswith("ipv4") or lowered == "ip":
        return "IP"
    if lowered == "domain":
        return "Domain"
    if lowered == "url":
        return "URL"
    if lowered.startswith("file hash") or lowered == "hash":
        return "Hash"
    return None


def _init_provider_buckets():
    """Create initial zeroed statistics buckets for each supported provider."""
    return {
        pid: {
            "provider_id": pid,
            "provider": display_name,
            "successful": 0,
            "not_found": 0,
            "rate_limited": 0,
            "failed": 0,
            "unsupported": 0,
            "total_queries": 0,
        }
        for pid, display_name in PROVIDER_ORDER
    }


def _aggregate_provider_stats(rows):
    """Compute provider lookup statistics from stored provider_results JSON rows."""
    buckets = _init_provider_buckets()
    totals = {
        "successful": 0,
        "not_found": 0,
        "rate_limited": 0,
        "failed": 0,
        "unsupported": 0,
    }

    for row in rows:
        provider_list = _safe_parse_json_list(row["provider_results"])
        for entry in provider_list:
            if not isinstance(entry, dict):
                continue

            pid = str(entry.get("provider_id", "")).strip().lower()
            if pid not in buckets:
                pname = str(entry.get("provider", "")).strip().lower()
                if pname == "virustotal":
                    pid = "virustotal"
                elif pname == "abuseipdb":
                    pid = "abuseipdb"
                elif pname in ("alienvault otx", "otx"):
                    pid = "otx"
                else:
                    continue

            bucket = buckets[pid]
            bucket["total_queries"] += 1

            supported = entry.get("supported", True)
            status = str(entry.get("status", "error")).strip().lower()

            # Unsupported lookups are tracked separately and never counted as failures
            if supported is False or status == "unsupported":
                bucket["unsupported"] += 1
                totals["unsupported"] += 1
            elif status == "ok":
                bucket["successful"] += 1
                totals["successful"] += 1
            elif status == "not_found":
                bucket["not_found"] += 1
                totals["not_found"] += 1
            elif status == "rate_limited":
                bucket["rate_limited"] += 1
                totals["rate_limited"] += 1
            else:
                bucket["failed"] += 1
                totals["failed"] += 1

    ordered_providers = []
    for pid, _name in PROVIDER_ORDER:
        item = buckets[pid]
        supported_attempts = item["total_queries"] - item["unsupported"]
        item["supported_attempts"] = supported_attempts
        item["success_rate"] = (
            round((item["successful"] / supported_attempts) * 100, 1)
            if supported_attempts > 0
            else None
        )
        ordered_providers.append(item)

    return {
        "providers": ordered_providers,
        "totals": totals,
    }


def get_dashboard_analytics(db_path, recent_limit=8, activity_days=14):
    """
    Calculate all SOC dashboard analytics directly from the SQLite database.

    Args:
        db_path: Path to the SQLite database file.
        recent_limit: Maximum number of recent investigations to return.
        activity_days: Maximum number of recent active UTC days in timeline chart.

    Returns:
        JSON-serializable dictionary of overview, severity, IOC distribution,
        activity timeline, provider performance, and recent investigations.
    """
    recent_limit = max(1, min(50, int(recent_limit)))
    activity_days = max(1, min(90, int(activity_days)))

    overview = {
        "total": 0,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "unknown": 0,
    }
    severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
    ioc_distribution = {"IP": 0, "Domain": 0, "URL": 0, "Hash": 0}

    with closing(get_connection(db_path)) as conn:
        # 1. Total and verdict counts
        verdict_rows = conn.execute(
            """
            SELECT LOWER(overall_verdict) AS verdict, COUNT(*) AS cnt
            FROM investigations
            GROUP BY LOWER(overall_verdict)
            """
        ).fetchall()

        for row in verdict_rows:
            verdict = row["verdict"] or "unknown"
            count = int(row["cnt"] or 0)
            overview["total"] += count
            if verdict in ("malicious", "suspicious", "harmless", "unknown"):
                overview[verdict] += count
            else:
                overview["unknown"] += count

        # 2. Severity distribution
        severity_rows = conn.execute(
            """
            SELECT severity, COUNT(*) AS cnt
            FROM investigations
            GROUP BY severity
            """
        ).fetchall()

        for row in severity_rows:
            sev = row["severity"]
            count = int(row["cnt"] or 0)
            if sev in severity_counts:
                severity_counts[sev] += count
            else:
                severity_counts["Unknown"] += count

        # 3. IOC type distribution
        ioc_rows = conn.execute(
            """
            SELECT ioc_type, COUNT(*) AS cnt
            FROM investigations
            GROUP BY ioc_type
            """
        ).fetchall()

        for row in ioc_rows:
            bucket = _categorize_ioc_type(row["ioc_type"])
            if bucket:
                ioc_distribution[bucket] += int(row["cnt"] or 0)

        # 4. Investigation activity timeline (grouped by UTC date, chronological order)
        timeline_rows = conn.execute(
            """
            SELECT substr(created_at, 1, 10) AS day_label, COUNT(*) AS cnt
            FROM investigations
            GROUP BY day_label
            ORDER BY day_label DESC
            LIMIT ?
            """,
            (activity_days,),
        ).fetchall()

        ordered_timeline = list(reversed(timeline_rows))
        activity_timeline = {
            "labels": [str(row["day_label"]) for row in ordered_timeline],
            "counts": [int(row["cnt"] or 0) for row in ordered_timeline],
        }

        # 5. Recent investigations (newest first)
        recent_rows = conn.execute(
            """
            SELECT id, indicator, ioc_type, risk_score, severity, overall_verdict, created_at
            FROM investigations
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (recent_limit,),
        ).fetchall()

        recent_investigations = [
            {
                "id": int(row["id"]),
                "indicator": row["indicator"],
                "ioc_type": row["ioc_type"],
                "risk_score": int(row["risk_score"] or 0),
                "severity": row["severity"],
                "overall_verdict": row["overall_verdict"],
                "created_at": row["created_at"],
            }
            for row in recent_rows
        ]

        # 6. Stored provider results for provider performance stats
        provider_rows = conn.execute(
            "SELECT provider_results FROM investigations"
        ).fetchall()

    provider_stats = _aggregate_provider_stats(provider_rows)

    return {
        "has_data": overview["total"] > 0,
        "overview": overview,
        "severity_counts": severity_counts,
        "ioc_distribution": ioc_distribution,
        "activity_timeline": activity_timeline,
        "provider_stats": provider_stats,
        "recent_investigations": recent_investigations,
    }
