document.addEventListener("DOMContentLoaded", () => {
    const navToggle = document.getElementById("nav-toggle");
    const primaryNav = document.getElementById("primary-nav");
    const refreshBtn = document.getElementById("refresh-dashboard-btn");
    const refreshStatus = document.getElementById("dashboard-refresh-status");
    const errorBanner = document.getElementById("dashboard-error-banner");

    const statTotal = document.getElementById("stat-total");
    const statMalicious = document.getElementById("stat-malicious");
    const statSuspicious = document.getElementById("stat-suspicious");
    const statHarmless = document.getElementById("stat-harmless");
    const statUnknown = document.getElementById("stat-unknown");

    const chartsEmptyState = document.getElementById("charts-empty-state");
    const chartsFallbackNotice = document.getElementById("charts-fallback-notice");
    const chartsGrid = document.getElementById("charts-grid");

    const providerStatsEmpty = document.getElementById("provider-stats-empty");
    const providerStatsGrid = document.getElementById("provider-stats-grid");

    const recentEmptyState = document.getElementById("recent-empty-state");
    const recentTableWrapper = document.getElementById("recent-table-wrapper");
    const recentBody = document.getElementById("recent-investigations-body");

    const severityCanvas = document.getElementById("severity-chart");
    const iocCanvas = document.getElementById("ioc-chart");
    const activityCanvas = document.getElementById("activity-chart");

    let severityChart = null;
    let iocChart = null;
    let activityChart = null;

    if (navToggle && primaryNav) {
        navToggle.addEventListener("click", () => {
            const isOpen = primaryNav.classList.toggle("open");
            navToggle.setAttribute("aria-expanded", String(isOpen));
        });
    }

    function readInitialAnalytics() {
        const scriptEl = document.getElementById("dashboard-analytics-json");
        if (!scriptEl) {
            return null;
        }
        try {
            return JSON.parse(scriptEl.textContent || "{}");
        } catch (_err) {
            return null;
        }
    }

    function renderOverview(overview) {
        const safe = overview || {};
        statTotal.textContent = String(safe.total ?? 0);
        statMalicious.textContent = String(safe.malicious ?? 0);
        statSuspicious.textContent = String(safe.suspicious ?? 0);
        statHarmless.textContent = String(safe.harmless ?? 0);
        statUnknown.textContent = String(safe.unknown ?? 0);
    }

    function destroyCharts() {
        if (severityChart) {
            severityChart.destroy();
            severityChart = null;
        }
        if (iocChart) {
            iocChart.destroy();
            iocChart = null;
        }
        if (activityChart) {
            activityChart.destroy();
            activityChart = null;
        }
    }

    function renderCharts(analytics) {
        const hasData = Boolean(analytics && analytics.has_data);

        if (!hasData) {
            destroyCharts();
            chartsEmptyState.classList.remove("hidden");
            chartsFallbackNotice.classList.add("hidden");
            chartsGrid.classList.add("hidden");
            return;
        }

        chartsEmptyState.classList.add("hidden");

        if (typeof window.Chart === "undefined") {
            chartsGrid.classList.add("hidden");
            chartsFallbackNotice.classList.remove("hidden");
            return;
        }

        chartsFallbackNotice.classList.add("hidden");
        chartsGrid.classList.remove("hidden");
        destroyCharts();

        const sevCounts = analytics.severity_counts || {};
        const sevLabels = ["Critical", "High", "Medium", "Low", "Informational", "Unknown"];
        const sevValues = sevLabels.map((label) => Number(sevCounts[label] || 0));
        const sevColors = ["#ef4444", "#f97316", "#f59e0b", "#38bdf8", "#94a3b8", "#475569"];

        severityChart = new window.Chart(severityCanvas, {
            type: "doughnut",
            data: {
                labels: sevLabels,
                datasets: [
                    {
                        data: sevValues,
                        backgroundColor: sevColors,
                        borderColor: "#0b1630",
                        borderWidth: 2,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: { color: "#cbd5e1", boxWidth: 12, padding: 14 },
                    },
                },
            },
        });

        const iocDist = analytics.ioc_distribution || {};
        const iocLabels = ["IP", "Domain", "URL", "Hash"];
        const iocValues = iocLabels.map((label) => Number(iocDist[label] || 0));

        iocChart = new window.Chart(iocCanvas, {
            type: "bar",
            data: {
                labels: iocLabels,
                datasets: [
                    {
                        label: "Investigations",
                        data: iocValues,
                        backgroundColor: ["#0ea5e9", "#38bdf8", "#6366f1", "#22d3ee"],
                        borderRadius: 6,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                },
                scales: {
                    x: {
                        ticks: { color: "#cbd5e1" },
                        grid: { color: "rgba(30, 53, 102, 0.45)" },
                    },
                    y: {
                        beginAtZero: true,
                        ticks: { color: "#cbd5e1", precision: 0 },
                        grid: { color: "rgba(30, 53, 102, 0.45)" },
                    },
                },
            },
        });

        const timeline = analytics.activity_timeline || {};
        const dayLabels = Array.isArray(timeline.labels) ? timeline.labels : [];
        const dayCounts = Array.isArray(timeline.counts) ? timeline.counts : [];

        activityChart = new window.Chart(activityCanvas, {
            type: "line",
            data: {
                labels: dayLabels,
                datasets: [
                    {
                        label: "Investigations",
                        data: dayCounts,
                        borderColor: "#38bdf8",
                        backgroundColor: "rgba(56, 189, 248, 0.16)",
                        fill: true,
                        tension: 0.25,
                        pointRadius: 4,
                        pointBackgroundColor: "#38bdf8",
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                },
                scales: {
                    x: {
                        ticks: { color: "#cbd5e1" },
                        grid: { color: "rgba(30, 53, 102, 0.45)" },
                    },
                    y: {
                        beginAtZero: true,
                        ticks: { color: "#cbd5e1", precision: 0 },
                        grid: { color: "rgba(30, 53, 102, 0.45)" },
                    },
                },
            },
        });
    }

    function createProviderStatRow(labelText, valueText, extraClass = "") {
        const li = document.createElement("li");
        li.className = "provider-detail-row";

        const label = document.createElement("span");
        label.className = "provider-detail-label";
        label.textContent = labelText;

        const value = document.createElement("span");
        value.className = `provider-detail-value ${extraClass}`.trim();
        value.textContent = String(valueText);

        li.appendChild(label);
        li.appendChild(value);
        return li;
    }

    function renderProviderStats(analytics) {
        providerStatsGrid.replaceChildren();
        const hasData = Boolean(analytics && analytics.has_data);
        const providers =
            analytics && analytics.provider_stats && Array.isArray(analytics.provider_stats.providers)
                ? analytics.provider_stats.providers
                : [];

        if (!hasData || providers.length === 0) {
            providerStatsEmpty.classList.remove("hidden");
            providerStatsGrid.classList.add("hidden");
            return;
        }

        providerStatsEmpty.classList.add("hidden");
        providerStatsGrid.classList.remove("hidden");

        providers.forEach((p) => {
            const card = document.createElement("article");
            card.className = "provider-card provider-stat-card";

            const header = document.createElement("div");
            header.className = "provider-card-header";

            const title = document.createElement("h3");
            title.className = "provider-name";
            title.textContent = p.provider || "Provider";

            const rateBadge = document.createElement("span");
            rateBadge.className = "provider-status-tag";
            rateBadge.textContent =
                p.success_rate !== null && p.success_rate !== undefined
                    ? `${p.success_rate}% Success`
                    : "No Supported Calls";

            header.appendChild(title);
            header.appendChild(rateBadge);
            card.appendChild(header);

            const list = document.createElement("ul");
            list.className = "provider-details-list";
            list.appendChild(createProviderStatRow("Successful Lookups", p.successful ?? 0, "stat-ok"));
            list.appendChild(createProviderStatRow("Rate-Limited", p.rate_limited ?? 0, "stat-warn"));
            list.appendChild(createProviderStatRow("Failed Lookups", p.failed ?? 0, "stat-fail"));
            list.appendChild(createProviderStatRow("Unsupported (Excluded)", p.unsupported ?? 0));
            list.appendChild(createProviderStatRow("Not Found", p.not_found ?? 0));

            card.appendChild(list);
            providerStatsGrid.appendChild(card);
        });
    }

    function renderRecentInvestigations(items) {
        recentBody.replaceChildren();

        if (!Array.isArray(items) || items.length === 0) {
            recentEmptyState.classList.remove("hidden");
            recentTableWrapper.classList.add("hidden");
            return;
        }

        recentEmptyState.classList.add("hidden");
        recentTableWrapper.classList.remove("hidden");

        items.forEach((item) => {
            const tr = document.createElement("tr");

            const tdId = document.createElement("td");
            const idLink = document.createElement("a");
            idLink.className = "id-link";
            idLink.href = `/investigation/${encodeURIComponent(String(item.id))}`;
            idLink.textContent = `#${item.id}`;
            tdId.appendChild(idLink);

            const tdIndicator = document.createElement("td");
            const code = document.createElement("code");
            code.className = "table-indicator";
            code.textContent = item.indicator || "";
            tdIndicator.appendChild(code);

            const tdType = document.createElement("td");
            tdType.textContent = item.ioc_type || "Unknown";

            const tdScore = document.createElement("td");
            tdScore.textContent = item.severity === "Unknown" ? "-- / 100" : `${item.risk_score} / 100`;

            const tdSeverity = document.createElement("td");
            const sevBadge = document.createElement("span");
            const sevLower = String(item.severity || "unknown").toLowerCase();
            sevBadge.className = `severity-badge severity-${sevLower}`;
            sevBadge.textContent = item.severity || "Unknown";
            tdSeverity.appendChild(sevBadge);

            const tdVerdict = document.createElement("td");
            const verdBadge = document.createElement("span");
            const verdLower = String(item.overall_verdict || "unknown").toLowerCase();
            verdBadge.className = `verdict-badge verdict-${verdLower}`;
            verdBadge.textContent = item.overall_verdict || "unknown";
            tdVerdict.appendChild(verdBadge);

            const tdDate = document.createElement("td");
            tdDate.className = "table-date";
            tdDate.textContent = item.created_at || "";

            const tdAction = document.createElement("td");
            const viewLink = document.createElement("a");
            viewLink.className = "detail-link";
            viewLink.href = `/investigation/${encodeURIComponent(String(item.id))}`;
            viewLink.textContent = "View";
            tdAction.appendChild(viewLink);

            tr.appendChild(tdId);
            tr.appendChild(tdIndicator);
            tr.appendChild(tdType);
            tr.appendChild(tdScore);
            tr.appendChild(tdSeverity);
            tr.appendChild(tdVerdict);
            tr.appendChild(tdDate);
            tr.appendChild(tdAction);

            recentBody.appendChild(tr);
        });
    }

    function renderAll(analytics) {
        if (!analytics) {
            return;
        }
        renderOverview(analytics.overview);
        renderCharts(analytics);
        renderProviderStats(analytics);
        renderRecentInvestigations(analytics.recent_investigations);
    }

    async function refreshAnalytics() {
        if (!refreshBtn) {
            return;
        }
        refreshBtn.disabled = true;
        refreshBtn.textContent = "Refreshing...";
        errorBanner.classList.add("hidden");

        try {
            const response = await fetch("/api/analytics", {
                headers: { Accept: "application/json" },
            });
            const payload = await response.json();
            if (!response.ok) {
                throw new Error(payload.error || "Unable to refresh analytics.");
            }
            renderAll(payload);
            const now = new Date();
            refreshStatus.textContent = `Updated ${now.toLocaleTimeString()}`;
        } catch (err) {
            errorBanner.textContent = err.message || "Failed to refresh SOC analytics.";
            errorBanner.classList.remove("hidden");
        } finally {
            refreshBtn.disabled = false;
            refreshBtn.textContent = "Refresh";
        }
    }

    if (refreshBtn) {
        refreshBtn.addEventListener("click", refreshAnalytics);
    }

    const initialData = readInitialAnalytics();
    renderAll(initialData);
});
