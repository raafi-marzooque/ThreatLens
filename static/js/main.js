document.addEventListener("DOMContentLoaded", () => {
    const navToggle = document.getElementById("nav-toggle");
    const primaryNav = document.getElementById("primary-nav");
    const typeButtons = document.querySelectorAll(".ioc-type-btn");
    const selectedTypeInput = document.getElementById("selected-ioc-type");
    const activeTypeBadge = document.getElementById("active-type-badge");
    const iocInput = document.getElementById("ioc-input");
    const searchForm = document.getElementById("ioc-search-form");
    const scanButton = document.getElementById("scan-ioc-btn");

    const resultPanel = document.getElementById("validation-result");
    const resultBadge = document.getElementById("result-status-badge");
    const resultDetectedType = document.getElementById("result-detected-type");
    const resultValidityText = document.getElementById("result-validity-text");
    const resultInputValue = document.getElementById("result-input-value");
    const resultMessage = document.getElementById("result-message");
    const savedRow = document.getElementById("saved-investigation-row");
    const savedText = document.getElementById("saved-investigation-text");
    const savedLink = document.getElementById("saved-investigation-link");

    const intelSection = document.getElementById("intelligence-results");
    const riskCard = document.getElementById("risk-assessment-card");
    const riskSeverityBadge = document.getElementById("risk-severity-badge");
    const overallVerdictBadge = document.getElementById("overall-verdict-badge");
    const riskScoreValue = document.getElementById("risk-score-value");
    const riskConfidenceValue = document.getElementById("risk-confidence-value");
    const riskAgreementValue = document.getElementById("risk-agreement-value");
    const overallSummary = document.getElementById("overall-summary");
    const riskFactorsList = document.getElementById("risk-factors-list");
    const providerCards = document.getElementById("provider-cards");

    const VERDICT_LABELS = {
        malicious: "Malicious",
        suspicious: "Suspicious",
        harmless: "Harmless",
        unknown: "Unknown",
    };

    const STATUS_LABELS = {
        not_found: "Not Found",
        missing_key: "Missing Credentials",
        rate_limited: "Rate Limited",
        unsupported: "Not Supported",
        error: "Unavailable",
    };

    const SEVERITY_CLASSES = {
        Critical: "severity-critical",
        High: "severity-high",
        Medium: "severity-medium",
        Low: "severity-low",
        Informational: "severity-informational",
        Unknown: "severity-unknown",
    };

    // Mobile navigation toggle
    if (navToggle && primaryNav) {
        navToggle.addEventListener("click", () => {
            const isOpen = primaryNav.classList.toggle("open");
            navToggle.setAttribute("aria-expanded", String(isOpen));
        });
    }

    // Handle IOC type tab selection
    typeButtons.forEach((button) => {
        button.addEventListener("click", () => {
            typeButtons.forEach((btn) => {
                btn.classList.remove("active");
                btn.setAttribute("aria-selected", "false");
            });

            button.classList.add("active");
            button.setAttribute("aria-selected", "true");

            const iocType = button.dataset.iocType || "auto";
            const iocLabel = button.dataset.iocLabel || "Auto-Detect";
            const placeholder = button.dataset.placeholder || "Enter indicator value";

            selectedTypeInput.value = iocType;
            activeTypeBadge.textContent = iocLabel;
            iocInput.placeholder = placeholder;
            iocInput.focus();
        });
    });

    function normalizeVerdict(verdict) {
        return VERDICT_LABELS[verdict] ? verdict : "unknown";
    }

    function getSeverityClass(severity) {
        return SEVERITY_CLASSES[severity] || "severity-unknown";
    }

    // Safely render validation output using textContent to prevent XSS
    function renderValidationResult(data, submittedRawValue) {
        const isValid = Boolean(data.valid);

        resultPanel.classList.remove("hidden", "result-valid", "result-invalid");
        resultPanel.classList.add(isValid ? "result-valid" : "result-invalid");

        resultBadge.classList.remove("valid", "invalid");
        resultBadge.classList.add(isValid ? "valid" : "invalid");
        resultBadge.textContent = isValid ? "Valid" : "Invalid";

        resultDetectedType.textContent = data.detected_type || "Unknown";
        resultValidityText.textContent = isValid ? "Valid IOC Format" : "Invalid IOC Format";
        resultInputValue.textContent = data.input || submittedRawValue || "(empty)";
        resultMessage.textContent = data.message || "Validation completed.";

        if (savedRow && savedText && savedLink) {
            if (isValid && data.db_saved && data.investigation_id) {
                savedText.textContent = "Investigation saved to local history.";
                savedLink.href = `/investigation/${encodeURIComponent(String(data.investigation_id))}`;
                savedLink.textContent = `View Investigation #${data.investigation_id}`;
                savedLink.classList.remove("hidden");
                savedRow.classList.remove("hidden");
            } else if (isValid && data.db_warning) {
                savedText.textContent = data.db_warning;
                savedLink.classList.add("hidden");
                savedRow.classList.remove("hidden");
            } else {
                savedRow.classList.add("hidden");
            }
        }
    }

    // Build a provider card using DOM APIs and textContent only
    function createProviderCard(provider) {
        const verdict = normalizeVerdict(provider.verdict);
        const card = document.createElement("article");
        card.className = `provider-card verdict-${verdict}`;

        const header = document.createElement("div");
        header.className = "provider-card-header";

        const title = document.createElement("h4");
        title.className = "provider-name";
        title.textContent = provider.provider || "Provider";

        const badge = document.createElement("span");
        badge.className = `verdict-badge verdict-${verdict}`;
        badge.textContent = VERDICT_LABELS[verdict];

        header.appendChild(title);
        header.appendChild(badge);
        card.appendChild(header);

        if (provider.status && provider.status !== "ok") {
            const statusTag = document.createElement("span");
            statusTag.className = "provider-status-tag";
            statusTag.textContent = STATUS_LABELS[provider.status] || "Status Notice";
            card.appendChild(statusTag);
        }

        const summary = document.createElement("p");
        summary.className = "provider-summary";
        summary.textContent = provider.summary || "No summary provided.";
        card.appendChild(summary);

        if (Array.isArray(provider.details) && provider.details.length > 0) {
            const list = document.createElement("ul");
            list.className = "provider-details-list";

            provider.details.forEach((item) => {
                const row = document.createElement("li");
                row.className = "provider-detail-row";

                const label = document.createElement("span");
                label.className = "provider-detail-label";
                label.textContent = item.label || "";

                const value = document.createElement("span");
                value.className = "provider-detail-value";
                value.textContent = item.value !== undefined && item.value !== null ? String(item.value) : "-";

                row.appendChild(label);
                row.appendChild(value);
                list.appendChild(row);
            });

            card.appendChild(list);
        }

        return card;
    }

    function renderRiskAssessment(riskAssessment, enrichment) {
        riskFactorsList.replaceChildren();

        const severity = (riskAssessment && riskAssessment.severity) || "Unknown";
        const severityClass = getSeverityClass(severity);
        const verdict = normalizeVerdict(
            (riskAssessment && riskAssessment.overall_verdict) ||
            (enrichment && enrichment.overall_verdict)
        );

        riskCard.className = `risk-card ${severityClass}`;
        riskSeverityBadge.className = `severity-badge ${severityClass}`;
        riskSeverityBadge.textContent = severity;

        overallVerdictBadge.className = `verdict-badge verdict-${verdict}`;
        overallVerdictBadge.textContent = VERDICT_LABELS[verdict];

        if (severity === "Unknown" || !riskAssessment) {
            riskScoreValue.textContent = "-- / 100";
        } else {
            const score = typeof riskAssessment.risk_score === "number" ? riskAssessment.risk_score : 0;
            riskScoreValue.textContent = `${score} / 100`;
        }

        riskConfidenceValue.textContent = (riskAssessment && riskAssessment.confidence) || "None";
        riskAgreementValue.textContent = (riskAssessment && riskAssessment.provider_agreement) || "Insufficient Data";
        overallSummary.textContent =
            (riskAssessment && riskAssessment.explanation) ||
            (enrichment && enrichment.overall_summary) ||
            "No assessment summary available.";

        const factors =
            riskAssessment && Array.isArray(riskAssessment.contributing_factors)
                ? riskAssessment.contributing_factors
                : [];

        factors.forEach((factorText) => {
            const item = document.createElement("li");
            item.className = "risk-factor-item";
            item.textContent = String(factorText);
            riskFactorsList.appendChild(item);
        });
    }

    function renderIntelligenceResults(enrichment, riskAssessment) {
        providerCards.replaceChildren();

        if (!enrichment || !Array.isArray(enrichment.providers)) {
            intelSection.classList.add("hidden");
            return;
        }

        renderRiskAssessment(riskAssessment, enrichment);

        enrichment.providers.forEach((provider) => {
            providerCards.appendChild(createProviderCard(provider));
        });

        intelSection.classList.remove("hidden");
    }

    // Submit the IOC to the Flask /scan endpoint
    if (searchForm) {
        searchForm.addEventListener("submit", async (event) => {
            event.preventDefault();

            const rawValue = iocInput.value;
            const iocType = selectedTypeInput.value || "auto";

            scanButton.disabled = true;
            scanButton.textContent = "Scanning...";

            try {
                const csrfMeta = document.querySelector('meta[name="csrf-token"]');
                const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";
                const headers = {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                };
                if (csrfToken) {
                    headers["X-CSRF-Token"] = csrfToken;
                }

                const response = await fetch("/scan", {
                    method: "POST",
                    headers,
                    body: JSON.stringify({
                        ioc_value: rawValue,
                        ioc_type: iocType,
                    }),
                });

                const data = await response.json();
                renderValidationResult(data, rawValue.trim());
                renderIntelligenceResults(data.enrichment, data.risk_assessment);
            } catch (_error) {
                renderValidationResult(
                    {
                        valid: false,
                        input: rawValue.trim(),
                        detected_type: "Unavailable",
                        message: "Unable to reach the ThreatLens backend. Confirm the Flask server is running.",
                    },
                    rawValue.trim()
                );
                renderIntelligenceResults(null, null);
            } finally {
                scanButton.disabled = false;
                scanButton.textContent = "Scan IOC";
            }
        });
    }
});
