window.ITDSCharts = (() => {
    function renderBarChart(containerId, rows, options = {}) {
        const container = document.getElementById(containerId);
        if (!container) return;

        const palette = options.palette || ["#22C55E", "#F59E0B", "#FB923C", "#EF4444"];
        const entries = Array.isArray(rows)
            ? rows
            : Object.entries(rows || {}).map(([label, value]) => ({ label, value }));

        if (!entries.length || entries.every((item) => Number(item.value || 0) === 0)) {
            container.innerHTML = `<div class="empty-state">${escapeHtml(options.emptyMessage || "No data available yet.")}</div>`;
            return;
        }

        const maxValue = Math.max(...entries.map((item) => Number(item.value || 0)), 1);
        container.innerHTML = entries.map((item, index) => {
            const value = Number(item.value || 0);
            const width = Math.max(8, (value / maxValue) * 100);
            return `
                <div class="chart-row">
                    <div class="chart-label">${escapeHtml(item.label)}</div>
                    <div class="chart-bar-track">
                        <div class="chart-bar-fill" style="width:${width}%; background:${palette[index % palette.length]}"></div>
                    </div>
                    <div class="chart-value">${value}</div>
                </div>
            `;
        }).join("");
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

    return {
        renderBarChart,
    };
})();
