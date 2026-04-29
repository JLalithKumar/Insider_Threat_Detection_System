const ITDS = {
    token: localStorage.getItem("itds_token") || "",
    user: null,
    timer: null,
    authMode: "login",
};

document.addEventListener("DOMContentLoaded", async () => {
    const page = document.body.dataset.page;
    window.addEventListener("hashchange", () => {
        configureNavigation();
        applyModuleView();
    });

    if (page === "login") {
        await initLoginPage();
        return;
    }

    const ok = await hydrateSession();
    if (!ok) {
        redirectToLogin();
        return;
    }

    bindGlobalActions();
    configureNavigation();

    if (page === "admin") {
        await loadAdminDashboard();
        startAutoRefresh(loadAdminDashboard);
    } else if (page === "user") {
        await loadUserDashboard();
        startAutoRefresh(loadUserDashboard);
    } else if (page === "alerts") {
        await loadAlertsPage();
        startAutoRefresh(loadAlertsPage);
    } else if (page === "incidents") {
        await loadIncidentsPage();
        startAutoRefresh(loadIncidentsPage);
    }
});

async function initLoginPage() {
    bindAuthForm();
    const status = document.getElementById("login-status");
    const submit = document.getElementById("auth-submit");

    try {
        const response = await fetch("/api/auth/bootstrap/status");
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.detail || "Unable to load startup status");

        ITDS.authMode = payload.bootstrap_required ? "bootstrap" : "login";
        submit.textContent = payload.bootstrap_required ? "Create Admin" : "Sign In";
        status.textContent = payload.bootstrap_required
            ? "Create the initial administrator account to activate ITDS."
            : "Use your organization credentials to continue.";
        status.className = "status-message";
    } catch (error) {
        status.textContent = error.message;
        status.className = "status-message error";
    }
}

function bindAuthForm() {
    const form = document.getElementById("auth-form");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const username = document.getElementById("username").value.trim();
        const password = document.getElementById("password").value;
        const status = document.getElementById("login-status");
        const submit = document.getElementById("auth-submit");

        status.textContent = ITDS.authMode === "bootstrap" ? "Creating administrator..." : "Signing in...";
        status.className = "status-message";
        submit.disabled = true;

        try {
            const endpoint = ITDS.authMode === "bootstrap" ? "/api/auth/bootstrap" : "/api/auth/login";
            const response = await fetch(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username, password }),
            });
            const payload = await response.json();
            if (!response.ok) throw new Error(payload.detail || "Authentication failed");
            ITDS.token = payload.token;
            ITDS.user = payload.user;
            localStorage.setItem("itds_token", payload.token);
            window.location.href = payload.redirect;
        } catch (error) {
            status.textContent = error.message;
            status.className = "status-message error";
        } finally {
            submit.disabled = false;
        }
    });
}

async function hydrateSession() {
    if (!ITDS.token) return false;

    try {
        const payload = await api("/api/auth/me");
        ITDS.user = payload.user;
        decorateHeader();
        return true;
    } catch (_error) {
        localStorage.removeItem("itds_token");
        ITDS.token = "";
        return false;
    }
}

function bindGlobalActions() {
    document.getElementById("logout-button")?.addEventListener("click", async () => {
        try {
            await api("/api/auth/logout", { method: "POST" });
        } catch (_error) {
            // local cleanup still applies
        }
        localStorage.removeItem("itds_token");
        ITDS.token = "";
        ITDS.user = null;
        redirectToLogin();
    });

    document.getElementById("upload-form")?.addEventListener("submit", uploadLogs);
    document.getElementById("train-model-button")?.addEventListener("click", trainModel);
    document.getElementById("create-user-form")?.addEventListener("submit", createUser);
    document.getElementById("agent-settings-form")?.addEventListener("submit", saveAgentSettings);
    document.getElementById("rotate-agent-key-button")?.addEventListener("click", rotateAgentKey);
}

function startAutoRefresh(loader) {
    stopAutoRefresh();
    ITDS.timer = window.setInterval(() => loader().catch(() => undefined), 6000);
}

function stopAutoRefresh() {
    if (ITDS.timer) {
        window.clearInterval(ITDS.timer);
        ITDS.timer = null;
    }
}

function redirectToLogin() {
    window.location.href = "/login";
}

async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (ITDS.token) {
        headers.set("Authorization", `Bearer ${ITDS.token}`);
        headers.set("X-Auth-Token", ITDS.token);
    }
    const response = await fetch(path, { ...options, headers });
    const payload = response.headers.get("content-type")?.includes("application/json") ? await response.json() : null;
    if (!response.ok) {
        throw new Error((payload && payload.detail) || response.statusText || "Request failed");
    }
    return payload;
}

function decorateHeader() {
    document.querySelectorAll("[data-username]").forEach((element) => {
        element.textContent = ITDS.user?.username || "";
    });
    document.querySelectorAll("[data-role]").forEach((element) => {
        element.textContent = (ITDS.user?.role || "").toUpperCase();
    });
}

function configureNavigation() {
    decorateHeader();

    const page = document.body.dataset.page;
    const isAdmin = ITDS.user?.role === "admin";
    const moduleView = getCurrentModuleView(page);

    const dashboardLink = document.getElementById("nav-dashboard-link");
    const logsLink = document.getElementById("nav-logs-link");
    const alertsLink = document.getElementById("nav-alerts-link");
    const incidentsLink = document.getElementById("nav-incidents-link");
    const usersLink = document.getElementById("nav-users-link");
    const agentLink = document.getElementById("nav-agent-link");

    if (dashboardLink) dashboardLink.href = isAdmin ? "/admin" : "/user";
    if (logsLink) logsLink.href = isAdmin
        ? (page === "admin" ? "#logs-section" : "/admin#logs-section")
        : (page === "user" ? "#activity-logs-section" : "/user#activity-logs-section");
    if (alertsLink) alertsLink.href = "/alerts";
    if (incidentsLink) incidentsLink.href = "/incidents";

    if (usersLink) {
        usersLink.href = page === "admin" ? "#users-section" : "/admin#users-section";
        usersLink.classList.toggle("hidden", !isAdmin);
    }

    if (agentLink) {
        agentLink.href = page === "admin" ? "#agent-setup-section" : "/admin#agent-setup-section";
        agentLink.classList.toggle("hidden", !isAdmin);
    }

    [dashboardLink, logsLink, alertsLink, incidentsLink, usersLink, agentLink].forEach((link) => {
        link?.classList.remove("active");
    });

    if (page === "admin") {
        if (moduleView === "logs") {
            logsLink?.classList.add("active");
        } else if (moduleView === "users") {
            usersLink?.classList.add("active");
        } else if (moduleView === "agent") {
            agentLink?.classList.add("active");
        } else {
            dashboardLink?.classList.add("active");
        }
    } else if (page === "user") {
        if (moduleView === "logs") {
            logsLink?.classList.add("active");
        } else {
            dashboardLink?.classList.add("active");
        }
    } else if (page === "alerts") {
        alertsLink?.classList.add("active");
    } else if (page === "incidents") {
        incidentsLink?.classList.add("active");
    }
}

async function loadAdminDashboard() {
    if (ITDS.user?.role !== "admin") {
        redirectToLogin();
        return;
    }

    const payload = await api("/api/admin/dashboard");
    configureNavigation();

    setText("card-total-users", payload.total_users);
    setText("card-total-logs", payload.total_logs);
    setText("card-active-alerts", payload.active_alerts);
    setText("card-high-risk-users", payload.high_risk_users);

    ITDSCharts.renderBarChart("risk-distribution-chart", payload.risk_distribution, {
        palette: ["#22C55E", "#F59E0B", "#FB923C", "#EF4444"],
        emptyMessage: "No risk data available yet.",
    });

    renderTable("recent-alerts-table", payload.recent_alerts, [
        "id", "username", "risk_score", "risk_level", "status", "timestamp",
    ], "No alerts detected.");

    renderTable("incident-summary-table", payload.incidents, [
        "id", "username", "title", "severity", "status", "updated_at",
    ], "No incidents found.");

    renderTable("top-risk-users-table", payload.top_risky_users, [
        "username", "risk_score", "risk_level", "score_label", "created_at",
    ], "No high-risk users identified.");

    renderTable("user-directory-table", payload.users, [
        "user_id", "username", "role", "department", "created_at",
    ], "No user accounts created yet.");

    renderTable("recent-logs-table", payload.recent_logs, [
        "timestamp", "username", "event_type", "action", "status", "location",
    ], "No logs available yet. Upload logs or start the agent.");

    renderTable("timeline-table", payload.timeline, [
        "timestamp", "username", "event_type", "action", "status", "location",
    ], "No logs available yet. Upload logs or start the agent.");

    renderUserCards(payload.top_risky_users || []);
    renderModelPanel(payload);
    renderAgentSettings(payload.agent_settings || {});
    applyModuleView();
}

async function loadUserDashboard() {
    const payload = await api("/api/user/dashboard");
    configureNavigation();

    const risk = payload.risk || {};
    setText("employee-risk-score", risk.risk_score || 0);
    setText("employee-risk-level", risk.risk_level || "Low");

    renderDefinitionList("employee-feature-list", [
        ["Login Frequency", formatNumber(risk.features?.login_frequency)],
        ["Failed Login Count", risk.features?.failed_login_count ?? 0],
        ["Denied Access Count", risk.features?.denied_access_count ?? 0],
        ["IP Diversity", risk.features?.ip_diversity ?? 0],
        ["Device Diversity", risk.features?.device_diversity ?? 0],
        ["Unusual Login Time", risk.features?.unusual_login_time ?? 0],
        ["File Access Count", risk.features?.file_access_count ?? 0],
        ["Download Volume", formatBytes(risk.features?.download_volume || 0)],
        ["Location Change", risk.features?.location_change ?? 0],
        ["Sensitive File Access", risk.features?.sensitive_file_access_count ?? 0],
    ]);

    renderTable("employee-alerts-table", payload.recent_alerts || [], [
        "id", "risk_score", "risk_level", "status", "timestamp",
    ], "No alerts detected.");

    renderTable("employee-timeline-table", payload.timeline || [], [
        "timestamp", "event_type", "action", "status", "location",
    ], "No logs available yet. Upload logs or start the agent.");

    renderTable("employee-logs-table", payload.recent_logs || [], [
        "timestamp", "event_type", "action", "status", "location",
    ], "No logs available yet. Upload logs or start the agent.");

    applyModuleView();
}

async function loadAlertsPage() {
    const payload = await api("/api/alerts");
    configureNavigation();

    const container = document.getElementById("alerts-page-table");
    if (!container) return;

    const alerts = payload.alerts || [];
    if (!alerts.length) {
        container.innerHTML = '<div class="empty-state">No alerts detected.</div>';
        return;
    }

    if (ITDS.user?.role === "admin") {
        container.innerHTML = `
            <table class="data-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>User</th>
                        <th>Score</th>
                        <th>Risk</th>
                        <th>Status</th>
                        <th>Time</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    ${alerts.map((alert) => `
                        <tr>
                            <td>${alert.id}</td>
                            <td>${escapeHtml(alert.username)}</td>
                            <td>${alert.risk_score}</td>
                            <td>${formatRiskBadge(alert.risk_level)}</td>
                            <td>${escapeHtml(alert.status)}</td>
                            <td>${escapeHtml(formatDate(alert.timestamp))}</td>
                            <td class="action-cell">
                                <button class="mini-button" onclick="window.updateAlertStatus(${alert.id}, 'Resolved')">Resolve</button>
                                <button class="mini-button secondary" onclick="window.createIncident(${alert.id})">Incident</button>
                            </td>
                        </tr>
                    `).join("")}
                </tbody>
            </table>
        `;
    } else {
        renderTable("alerts-page-table", alerts, [
            "id", "risk_score", "risk_level", "status", "timestamp",
        ], "No alerts detected.");
    }
}

async function loadIncidentsPage() {
    const payload = await api("/api/incidents");
    configureNavigation();

    const container = document.getElementById("incidents-page-table");
    if (!container) return;

    const incidents = payload.incidents || [];
    if (!incidents.length) {
        container.innerHTML = '<div class="empty-state">No incidents found.</div>';
        return;
    }

    if (ITDS.user?.role === "admin") {
        container.innerHTML = `
            <table class="data-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>User</th>
                        <th>Title</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Updated</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    ${incidents.map((incident) => `
                        <tr>
                            <td>${incident.id}</td>
                            <td>${escapeHtml(incident.username)}</td>
                            <td>${escapeHtml(incident.title)}</td>
                            <td>${formatRiskBadge(incident.severity)}</td>
                            <td>${escapeHtml(incident.status)}</td>
                            <td>${escapeHtml(formatDate(incident.updated_at))}</td>
                            <td class="action-cell">
                                <button class="mini-button" onclick="window.updateIncident(${incident.id}, 'In Progress')">In Progress</button>
                                <button class="mini-button secondary" onclick="window.updateIncident(${incident.id}, 'Resolved')">Resolve</button>
                            </td>
                        </tr>
                    `).join("")}
                </tbody>
            </table>
        `;
    } else {
        renderTable("incidents-page-table", incidents, [
            "id", "title", "severity", "status", "updated_at",
        ], "No incidents found.");
    }
}

async function uploadLogs(event) {
    event.preventDefault();
    const input = document.getElementById("log-file");
    const status = document.getElementById("upload-status");

    if (!input?.files?.length) {
        status.textContent = "Select a CSV or JSON log file first.";
        status.className = "status-message error";
        return;
    }

    const formData = new FormData();
    formData.append("file", input.files[0]);

    status.textContent = "Uploading logs...";
    status.className = "status-message";

    try {
        const payload = await api("/api/logs/upload", {
            method: "POST",
            body: formData,
        });
        status.textContent = `Uploaded ${payload.records} records. Alerts: ${payload.alerts_created || 0}.`;
        status.className = "status-message success";
        await loadAdminDashboard();
    } catch (error) {
        status.textContent = error.message;
        status.className = "status-message error";
    }
}

async function trainModel() {
    const status = document.getElementById("model-status");
    if (!status) return;

    status.textContent = "Training model...";
    status.className = "status-message";

    try {
        const payload = await api("/api/model/train", { method: "POST" });
        renderModelStatus(payload.model || {});
        await loadAdminDashboard();
    } catch (error) {
        status.textContent = error.message;
        status.className = "status-message error";
    }
}

async function createUser(event) {
    event.preventDefault();
    const status = document.getElementById("create-user-status");
    const username = document.getElementById("new-username").value.trim();
    const password = document.getElementById("new-password").value;
    const role = document.getElementById("new-role").value;
    const department = document.getElementById("new-department").value.trim();

    status.textContent = "Creating user...";
    status.className = "status-message";

    try {
        await api("/api/users", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password, role, department }),
        });
        document.getElementById("create-user-form").reset();
        status.textContent = "User account created.";
        status.className = "status-message success";
        await loadAdminDashboard();
    } catch (error) {
        status.textContent = error.message;
        status.className = "status-message error";
    }
}

async function saveAgentSettings(event) {
    event.preventDefault();
    const status = document.getElementById("agent-settings-status");
    const apiKey = document.getElementById("agent-api-key").value.trim();

    status.textContent = "Saving agent key...";
    status.className = "status-message";

    try {
        const payload = await api("/api/settings/agent", {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ api_key: apiKey }),
        });
        renderAgentSettings(payload.agent_settings || {});
        status.textContent = "Agent key saved.";
        status.className = "status-message success";
    } catch (error) {
        status.textContent = error.message;
        status.className = "status-message error";
    }
}

async function rotateAgentKey() {
    const status = document.getElementById("agent-settings-status");

    status.textContent = "Generating agent key...";
    status.className = "status-message";

    try {
        const payload = await api("/api/settings/agent/rotate", { method: "POST" });
        renderAgentSettings(payload.agent_settings || {});
        status.textContent = "New agent key generated.";
        status.className = "status-message success";
    } catch (error) {
        status.textContent = error.message;
        status.className = "status-message error";
    }
}

function renderModelPanel(_payload) {
    const panel = document.getElementById("model-training-panel");
    if (panel) panel.remove();
}

function applyModuleView() {
    const page = document.body.dataset.page;
    const moduleView = getCurrentModuleView(page);

    if (page === "admin") {
        toggleVisibility("admin-overview", moduleView === "dashboard");
        toggleVisibility("logs-module-view", moduleView === "logs");
        toggleVisibility("users-module-view", moduleView === "users");
        toggleVisibility("agent-module-view", moduleView === "agent");
    } else if (page === "user") {
        toggleVisibility("user-overview", moduleView === "dashboard");
        toggleVisibility("user-logs-view", moduleView === "logs");
    }
}

function getCurrentModuleView(page) {
    const hash = (window.location.hash || "").toLowerCase();

    if (page === "admin") {
        if (hash === "#logs-section") return "logs";
        if (hash === "#users-section") return "users";
        if (hash === "#agent-setup-section") return "agent";
        return "dashboard";
    }

    if (page === "user") {
        return hash === "#activity-logs-section" ? "logs" : "dashboard";
    }

    return "dashboard";
}

function toggleVisibility(id, visible) {
    const element = document.getElementById(id);
    if (!element) return;
    element.classList.toggle("hidden", !visible);
}

function renderModelStatus(metadata) {
    const status = document.getElementById("model-status");
    if (!status) return;

    if (!metadata || !Object.keys(metadata).length) {
        status.textContent = "Collect logs to train the behavior model.";
        status.className = "status-message";
        return;
    }

    status.textContent = metadata.trained
        ? `Model ready. Samples: ${metadata.sample_count || 0}.`
        : (metadata.message || "Collect more logs to train the model.");
    status.className = `status-message ${metadata.trained ? "success" : "warning"}`;
}

function renderAgentSettings(settings) {
    const keyInput = document.getElementById("agent-api-key");
    const endpointInput = document.getElementById("agent-ingest-endpoint");
    const commandPreview = document.getElementById("agent-command-preview");
    const status = document.getElementById("agent-settings-status");
    if (!keyInput || !endpointInput || !commandPreview || !status) return;

    keyInput.value = settings.api_key || "";
    endpointInput.value = settings.ingest_endpoint || "";
    commandPreview.value = settings.agent_command || "";

    if (settings.configured) {
        status.textContent = `Agent key configured. ${settings.key_preview || ""}`.trim();
        status.className = "status-message success";
    } else {
        status.textContent = "No agent key configured yet.";
        status.className = "status-message warning";
    }
}

function renderTable(containerId, rows, columns, emptyMessage) {
    const container = document.getElementById(containerId);
    if (!container) return;

    if (!rows || !rows.length) {
        container.innerHTML = `<div class="empty-state">${escapeHtml(emptyMessage || "No data available.")}</div>`;
        return;
    }

    container.innerHTML = `
        <table class="data-table">
            <thead>
                <tr>${columns.map((column) => `<th>${escapeHtml(column.replace(/_/g, " "))}</th>`).join("")}</tr>
            </thead>
            <tbody>
                ${rows.map((row) => `
                    <tr>
                        ${columns.map((column) => `<td>${formatCell(column, row[column])}</td>`).join("")}
                    </tr>
                `).join("")}
            </tbody>
        </table>
    `;
}

function renderUserCards(rows) {
    const container = document.getElementById("user-risk-cards");
    if (!container) return;

    if (!rows || !rows.length) {
        container.innerHTML = '<div class="empty-state">No high-risk users identified.</div>';
        return;
    }

    container.innerHTML = rows.map((row) => `
        <div class="user-card">
            <div class="user-card-header">
                <h3>${escapeHtml(row.username)}</h3>
                ${formatRiskBadge(row.risk_level)}
            </div>
            <div class="user-card-score">${escapeHtml(String(row.risk_score))}</div>
        </div>
    `).join("");
}

function renderDefinitionList(containerId, rows) {
    const container = document.getElementById(containerId);
    if (!container) return;

    container.innerHTML = rows.map(([label, value]) => `
        <div class="definition-row">
            <span>${escapeHtml(label)}</span>
            <strong>${escapeHtml(String(value))}</strong>
        </div>
    `).join("");
}

function formatCell(column, value) {
    if (value === null || value === undefined || value === "") return "--";

    if (column === "risk_level" || column === "severity") {
        return formatRiskBadge(value);
    }

    if (typeof value === "number") {
        return escapeHtml(String(Number(value).toFixed(value % 1 === 0 ? 0 : 2)));
    }

    if (String(value).includes("T") && String(value).includes(":")) {
        return escapeHtml(formatDate(value));
    }

    return escapeHtml(String(value));
}

function formatRiskBadge(value) {
    const label = escapeHtml(String(value || "Low"));
    const css = riskClass(value);
    return `<span class="risk-badge ${css}">${label}</span>`;
}

function setText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = String(value ?? "0");
}

function formatDate(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value || "");
    return `${date.toLocaleDateString()} ${date.toLocaleTimeString()}`;
}

function formatBytes(value) {
    const number = Number(value || 0);
    if (number < 1024) return `${number.toFixed(0)} B`;
    if (number < 1024 * 1024) return `${(number / 1024).toFixed(1)} KB`;
    if (number < 1024 * 1024 * 1024) return `${(number / (1024 * 1024)).toFixed(1)} MB`;
    return `${(number / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function formatNumber(value) {
    return Number(value || 0).toFixed(2);
}

function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
    }[character]));
}

function riskClass(level) {
    return String(level || "low").toLowerCase().replace(/\s+/g, "-");
}

window.updateAlertStatus = async (alertId, status) => {
    await api(`/api/alerts/${alertId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
    });
    await loadAlertsPage();
};

window.createIncident = async (alertId) => {
    await api(`/api/incidents/from-alert/${alertId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note: "Converted from alert." }),
    });
    await loadAlertsPage();
};

window.updateIncident = async (incidentId, status) => {
    const resolution = status === "Resolved" ? "Investigation completed." : null;
    await api(`/api/incidents/${incidentId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            status,
            note: `Status changed to ${status}.`,
            resolution_notes: resolution,
        }),
    });
    await loadIncidentsPage();
};
