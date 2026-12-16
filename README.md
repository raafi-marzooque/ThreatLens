# ThreatLens – IOC Threat Intelligence & Investigation Platform

**ThreatLens** is a Flask-based Security Operations Center (SOC) web application designed to validate, enrich, risk-score, store, analyze, and report on Indicators of Compromise (IOCs) across **VirusTotal**, **AbuseIPDB**, and **AlienVault OTX**.

---

## Project Objectives

- Provide a centralized, beginner-friendly yet security-hardened IOC triage workspace for SOC analysts and cybersecurity learners.
- Enforce strict syntactic validation of indicators before any external API query occurs.
- Aggregate multi-provider intelligence into a transparent, evidence-based risk score (`0–100`) without treating provider failures or unsupported lookups as clean.
- Maintain a persistent local SQLite investigation archive with analytics visualizations and downloadable PDF triage reports.

---

## Features

- **Automatic IOC Detection & Validation**: Validates IPv4 addresses, domain names, HTTP/HTTPS URLs, and MD5 / SHA-1 / SHA-256 file hashes.
- **Multi-Provider Enrichment**: Concurrently queries VirusTotal v3, AbuseIPDB v2, and AlienVault OTX v1 using read-only lookups and normalizes outputs into a common schema.
- **Evidence-Based Risk Scoring**: Calculates `0–100` risk score, severity (`Critical`, `High`, `Medium`, `Low`, `Informational`, `Unknown`), confidence level, provider agreement, and contributing factors.
- **Investigation History (`/history`, `/investigation/<id>`)**: Persists validated investigations in SQLite with indicator search, IOC type and severity filters, sorting, pagination, and read-only detail snapshots.
- **SOC Analytics Dashboard (`/dashboard`)**: Displays verdict totals, Chart.js severity/IOC/activity visualizations, recent investigations, and per-provider lookup statistics.
- **PDF Investigation Reports (`/investigation/<id>/report`)**: Generates ReportLab PDF reports strictly from stored SQLite snapshots without re-querying external APIs.

---

## Technologies Used

- **Backend**: Python 3, Flask `3.1.3`, `python-dotenv`, `requests`
- **Database**: SQLite (`sqlite3` with parameterized SQL)
- **PDF Generation**: ReportLab `5.1.3`, Pillow `13.0.0`
- **Frontend**: HTML5 (Jinja2), CSS3 (dark navy-blue SOC theme), Vanilla JavaScript, Chart.js `4.4.7` (CDN)

---

## Architecture Overview

```mermaid
flowchart TD
    User["SOC Analyst Browser"] -->|GET / , POST /scan| FlaskApp["Flask Application (app.py)"]
    User -->|GET /dashboard , /history , /investigation/id| FlaskApp
    User -->|GET /investigation/id/report| FlaskApp

    FlaskApp --> Validator["IOC Validator (core/ioc_validator.py)"]
    Validator -->|Valid IOC| Intel["Intelligence Aggregator (intelligence/__init__.py)"]

    Intel --> VT["VirusTotal Provider (virustotal.py)"]
    Intel --> Abuse["AbuseIPDB Provider (abuseipdb.py)"]
    Intel --> OTX["AlienVault OTX Provider (otx.py)"]

    Intel --> Scorer["Risk Scorer (core/risk_scorer.py)"]
    Scorer --> DB["SQLite Persistence (database/db.py)"]

    DB --> Analytics["SOC Analytics (core/analytics.py)"]
    DB --> PDFGen["PDF Report Generator (core/report_generator.py)"]
```

---

## Project Directory Structure

```text
ThreatLens/
├── app.py                        # Flask application factory, routes, CSRF & security headers
├── config.py                     # Environment-based configuration
├── requirements.txt              # Python package dependencies
├── .env.example                  # Sample environment variables (placeholders only)
├── .gitignore                    # Excludes .env, venv/, *.db, *.pdf, logs, caches
├── README.md                     # Project documentation
├── core/
│   ├── __init__.py
│   ├── ioc_validator.py          # IPv4, domain, URL, and file hash validator
│   ├── risk_scorer.py            # Evidence-based risk scoring & agreement engine
│   ├── analytics.py              # SQLite SOC telemetry & provider stats calculator
│   └── report_generator.py       # ReportLab PDF investigation report builder
├── database/
│   ├── __init__.py
│   └── db.py                     # SQLite initialization, saving, querying, pagination
├── intelligence/
│   ├── __init__.py               # Concurrent provider aggregator
│   ├── virustotal.py             # VirusTotal API v3 integration
│   ├── abuseipdb.py              # AbuseIPDB API v2 integration
│   └── otx.py                    # AlienVault OTX API v1 integration
├── templates/
│   ├── index.html                # Main IOC scanner & risk assessment console
│   ├── dashboard.html            # SOC analytics dashboard
│   ├── history.html              # Searchable/filterable investigation history
│   └── investigation_detail.html # Read-only investigation detail & PDF download view
├── static/
│   ├── css/styles.css            # Dark navy-blue SOC stylesheet
│   ├── js/main.js                # Scanner submission, CSRF, XSS-safe DOM rendering
│   ├── js/dashboard.js           # Chart.js rendering & live /api/analytics refresh
│   └── images/                   # Static image assets
├── verify_phase4.py              # Phase 4 risk scoring verification suite
├── verify_phase5.py              # Phase 5 SQLite & history verification suite
├── verify_phase6.py              # Phase 6 SOC analytics verification suite
├── verify_phase7.py              # Phase 7 PDF report verification suite
└── verify_phase8.py              # Phase 8 security & GitHub readiness suite
```

---

## Installation Instructions

1. **Clone the repository**:
   ```bash
   git clone https://github.com/raafi-marzooque/ThreatLens.git
   cd ThreatLens
   ```

2. **Virtual Environment Setup**:
   ```powershell
   # Windows PowerShell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
   ```bash
   # Linux / macOS
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Dependency Installation**:
   ```bash
   pip install -r requirements.txt
   ```

---

## Environment Variable Configuration

Copy `.env.example` to `.env` and populate your own API keys. **Never commit `.env` to version control.**

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
OTX_API_KEY=your_alienvault_otx_api_key_here

FLASK_DEBUG=False
FLASK_HOST=127.0.0.1
FLASK_PORT=5000
SECRET_KEY=replace_with_a_long_random_secret_key
API_TIMEOUT_SECONDS=10
```

> Providers without configured API keys safely return `missing_key` (`Unknown`) without crashing or reporting the indicator as harmless.

---

## How to Run the Application

```powershell
python app.py
```

Open your browser to:
- **IOC Scanner**: `http://127.0.0.1:5000/`
- **SOC Dashboard**: `http://127.0.0.1:5000/dashboard`
- **Investigation History**: `http://127.0.0.1:5000/history`

---

## How to Use IOC Investigation

1. Open `http://127.0.0.1:5000/` in your browser.
2. Select **Auto-Detect** or choose an explicit IOC category (**IPv4 Address**, **Domain**, **URL**, **File Hash**).
3. Enter an indicator (for example, `8.8.8.8` or `example.com`) and click **Scan IOC**.
4. Review the **IOC Validation Result**, **Evidence-Based Risk Assessment** (score, severity, confidence, agreement, contributing factors), and individual **VirusTotal**, **AbuseIPDB**, and **AlienVault OTX** cards.
5. Click the saved investigation link (e.g., `View Investigation #1`) to inspect the stored snapshot or export a PDF report.

---

## Threat Intelligence Integrations

| Provider | Supported IOCs | API Endpoints Used | Notes |
| :--- | :--- | :--- | :--- |
| **VirusTotal (v3)** | IPv4, Domain, URL, File Hash | `/ip_addresses/{id}`, `/domains/{id}`, `/urls/{base64_id}`, `/files/{id}` | Read-only lookups; URLs are base64-encoded for lookup and never visited. |
| **AbuseIPDB (v2)** | IPv4 Address | `/api/v2/check` | Non-IP indicators return `unsupported` and are excluded from scoring. |
| **AlienVault OTX (v1)** | IPv4, Domain, URL, File Hash | `/indicators/{type}/{ioc}/general` | Evaluates pulse count and OTX whitelist validation metadata. |

---

## Risk Scoring Explanation

1. **Per-Provider Normalization (`0–100`)**:
   - **VirusTotal**: Combines malicious and suspicious detection ratios into a bounded `0–100` score.
   - **AbuseIPDB**: Uses `abuseConfidenceScore` (`0–100`) directly to avoid double-counting report counts.
   - **AlienVault OTX**: Applies saturating logarithmic scaling `10 + 22 * log2(pulse_count)` (`0` when whitelisted).
2. **Aggregation**:
   - `risk_score = round(0.50 * mean(usable_scores) + 0.50 * max(usable_scores))`
   - Unavailable, rate-limited, missing-key, or unsupported providers are excluded from `usable_scores` and never counted as clean.
3. **Severity Classification**:
   - `80–100`: **Critical**
   - `60–79`: **High**
   - `30–59`: **Medium**
   - `1–29`: **Low**
   - `0` (with usable evidence): **Informational**
   - Insufficient/no usable evidence: **Unknown**
4. **Confidence & Agreement**: Calculated separately from risk based on responding provider count, metric quality, and cross-provider agreement or disagreement.

---

## Investigation History & Analytics

- **SQLite Storage (`database/threatlens.db`)**: Automatically created on startup (excluded from Git). Stores investigation metadata, `provider_results` JSON, and `contributing_factors` JSON in the `investigations` table.
- **History Console (`/history`)**: Supports keyword search on indicator, IOC type filter, severity filter, newest/oldest sorting, and pagination.
- **SOC Dashboard (`/dashboard`)**: Computes real-time statistics from SQLite (`core/analytics.py`) and visualizes severity doughnut, IOC category bar, and daily UTC activity charts via Chart.js plus per-provider performance metrics.

---

## PDF Report Generation

- Every saved investigation on `/investigation/<id>` includes a **Download PDF Report** button (`GET /investigation/<id>/report`).
- Reports are generated in memory via ReportLab (`core/report_generator.py`) strictly from stored SQLite snapshots without performing new API calls.
- Includes report header and confidentiality notice, IOC metadata, risk assessment, separate VirusTotal/AbuseIPDB/OTX findings, evidence analysis, technical summary, limitations, and `Page X of Y` footers.

---

## Testing Instructions

Run the automated test suites (uses temporary SQLite databases and mocked provider responses without making external API calls):

```powershell
# Run individual phase suites
python verify_phase4.py
python verify_phase5.py
python verify_phase6.py
python verify_phase7.py
python verify_phase8.py
```

---

## Security & Ethical-Use Disclaimer

- **Security Controls**: Parameterized SQLite queries, Jinja2 autoescaping + `textContent` DOM rendering, XML-escaped PDF text, CSRF same-origin + token checks on `POST /scan`, `HttpOnly; SameSite=Lax` session cookies, security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`), `allow_redirects=False` on outbound API calls, and `FLASK_DEBUG=False` by default.
- **Ethical Use**: ThreatLens is intended strictly for authorized defensive security operations, threat triage, and educational research. Do not submit confidential personal data without authorization, and respect upstream API provider terms of service and rate limits.

---

## Future Improvements

- IPv6 indicator validation and enrichment.
- Optional user authentication and role-based access control for shared deployments.
- Bulk IOC CSV upload and batch PDF/CSV export.
- Local caching with configurable TTL to conserve API rate limits.
- Bundling Chart.js locally for fully air-gapped environments.
