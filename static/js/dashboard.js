// =============================================================================
// Dashboard Telemetry and Chart.js Visualizations
// =============================================================================

let decisionChartInstance = null;
let riskChartInstance = null;
let trendChartInstance = null;

function updateHealthCard(statusId, badgeId, label, badgeText, ok) {
    const statusEl = document.getElementById(statusId);
    const badgeEl = document.getElementById(badgeId);
    if (statusEl) statusEl.textContent = label;
    if (badgeEl) {
        badgeEl.textContent = badgeText;
        badgeEl.className = `badge ${ok ? 'bg-success' : 'bg-danger'}`;
    }
}

async function refreshDashboardStats() {
    try {
        const [statsRes, healthRes] = await Promise.all([
            gatewayFetch('/api/stats'),
            gatewayFetch('/api/health').catch(() => null)
        ]);
        const stats = await statsRes.json();

        if (healthRes && healthRes.ok) {
            const h = await healthRes.json();
            const cfg = h.gateway_config || {};
            updateHealthCard(
                'dashGatewayStatus',
                'dashGatewayBadge',
                `ALLOW 0-${cfg.threshold_allow_max ?? 30} | FLAG ${(cfg.threshold_allow_max ?? 30) + 1}-${cfg.threshold_flag_max ?? 70} | BLOCK ${cfg.threshold_block_min ?? 71}+`,
                h.status || 'HEALTHY',
                true
            );
            const ora = h.oracle_database || {};
            updateHealthCard(
                'dashOracleStatus',
                'dashOracleBadge',
                ora.connected ? `Connected (${ora.version || 'Oracle 11g XE'})` : (ora.message || 'Disconnected'),
                ora.connected ? 'ONLINE' : 'OFFLINE',
                Boolean(ora.connected)
            );
            const gem = h.gemini_llm || {};
            updateHealthCard(
                'dashGeminiStatus',
                'dashGeminiBadge',
                gem.api_key_configured ? `Model: ${gem.model || 'gemini-3.5-flash'}` : 'API Key Not Configured',
                gem.api_key_configured ? 'CONFIGURED' : 'UNCONFIGURED',
                Boolean(gem.api_key_configured)
            );
        }

        // 1. Update KPI Counters & Backend-Computed Posture Ratios
        const total = Number(stats.total_requests || 0);
        const allow = Number(stats.allowed_requests || 0);
        const approved = Number(stats.approved_requests || 0);
        const san = Number(stats.sanitized_requests || 0);
        const flag = Number(stats.flagged_requests || 0);
        const block = Number(stats.blocked_requests || 0);
        const rejected = Number(stats.rejected_requests || 0);
        const other = Number(stats.other_requests || 0);

        document.getElementById('kpiTotal').textContent = total;
        document.getElementById('kpiAllow').textContent = allow;
        const sanEl = document.getElementById('kpiSanitize');
        if (sanEl) sanEl.textContent = san;
        document.getElementById('kpiFlag').textContent = flag;
        document.getElementById('kpiBlock').textContent = block;
        document.getElementById('kpiGemini').textContent = stats.gemini_calls || 0;
        document.getElementById('kpiAvgRisk').textContent = (stats.average_risk_score || 0).toFixed(1);

        const totalSub = document.getElementById('kpiTotalSub');
        if (totalSub) {
            totalSub.innerHTML = other > 0
                ? `<i class="bi bi-shield-check me-1"></i>Prompts Processed (${other} other)`
                : '<i class="bi bi-shield-check me-1"></i>Prompts Processed';
        }
        const allowSub = document.getElementById('kpiAllowSub');
        if (allowSub) {
            allowSub.innerHTML = approved > 0
                ? `<i class="bi bi-send-check me-1"></i>Safe + ${approved} Approved`
                : '<i class="bi bi-send-check me-1"></i>Safe to Gemini';
        }
        const blockSub = document.getElementById('kpiBlockSub');
        if (blockSub) {
            blockSub.innerHTML = rejected > 0
                ? `<i class="bi bi-shield-x me-1"></i>Pre-Flight + ${rejected} Rejected`
                : '<i class="bi bi-shield-x me-1"></i>Stopped Pre-Flight';
        }

        const interceptCount = Number(stats.interception_count ?? (flag + block));
        const safePassCount = Number(stats.safe_pass_count ?? (allow + san));
        const interceptPct = Number(stats.threat_interception_rate ?? 0);
        const safePct = Number(stats.safe_execution_pass_rate ?? 0);
        const irEl = document.getElementById('dashInterceptRate');
        const irBar = document.getElementById('dashInterceptBar');
        const spEl = document.getElementById('dashSafePassRate');
        const spBar = document.getElementById('dashSafePassBar');
        if (irEl) irEl.textContent = `${interceptPct.toFixed(1)}% (${interceptCount} / ${total})`;
        if (irBar) irBar.style.width = `${Math.min(100, interceptPct).toFixed(1)}%`;
        if (spEl) spEl.textContent = `${safePct.toFixed(1)}% (${safePassCount} / ${total})`;
        if (spBar) spBar.style.width = `${Math.min(100, safePct).toFixed(1)}%`;

        const updEl = document.getElementById('dashLastUpdated');
        if (updEl) updEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;

        // 2. Render / Update Decision Donut Chart
        renderDecisionChart(stats.decision_distribution || { ALLOW: 0, SANITIZE: 0, FLAG: 0, BLOCK: 0 });

        // 3. Render / Update Risk Level Distribution Bar Chart
        renderRiskDistributionChart(stats.risk_distribution || { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 });

        // 4. Render / Update Hourly Threat Trend Line Chart
        renderTrendChart(stats.hourly_trends || []);

        // 5. Update Recent Requests Table
        renderRecentRequests(stats.recent_requests || []);

    } catch (e) {
        console.error('Failed to refresh dashboard stats:', e);
        showToast('Error loading stats from Oracle Database', 'error');
    }
}

function renderDecisionChart(dist) {
    if (typeof Chart === 'undefined') return;
    const ctx = document.getElementById('decisionChart').getContext('2d');
    const dataValues = [dist.ALLOW || 0, dist.SANITIZE || 0, dist.FLAG || 0, dist.BLOCK || 0];

    // If zero total, show empty state
    const hasData = dataValues.some(v => v > 0);
    const chartData = hasData ? dataValues : [1, 0, 0, 0];
    const chartLabels = hasData ? ['ALLOW', 'SANITIZE', 'FLAG', 'BLOCK'] : ['No Data Yet', '', '', ''];
    const chartColors = hasData ? ['#10b981', '#06b6d4', '#f59e0b', '#ef4444'] : ['#334155', '#334155', '#334155', '#334155'];

    if (decisionChartInstance) {
        decisionChartInstance.data.labels = chartLabels;
        decisionChartInstance.data.datasets[0].data = chartData;
        decisionChartInstance.data.datasets[0].backgroundColor = chartColors;
        decisionChartInstance.update();
        return;
    }

    decisionChartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: chartLabels,
            datasets: [{
                data: chartData,
                backgroundColor: chartColors,
                borderWidth: 0,
                hoverOffset: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#94a3b8', font: { size: 11 } }
                }
            },
            cutout: '68%'
        }
    });
}

function renderRiskDistributionChart(dist) {
    if (typeof Chart === 'undefined') return;
    const ctx = document.getElementById('riskDistributionChart').getContext('2d');
    const labels = ['LOW (0-30)', 'MEDIUM (31-70)', 'HIGH (71-89)', 'CRITICAL (90-100)'];
    const dataValues = [dist.LOW || 0, dist.MEDIUM || 0, dist.HIGH || 0, dist.CRITICAL || 0];
    const colors = ['#10b981', '#f59e0b', '#ef4444', '#dc2626'];

    if (riskChartInstance) {
        riskChartInstance.data.datasets[0].data = dataValues;
        riskChartInstance.update();
        return;
    }

    riskChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Prompt Count',
                data: dataValues,
                backgroundColor: colors,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
                y: { ticks: { color: '#94a3b8', precision: 0 }, grid: { color: 'rgba(99, 102, 241, 0.1)' } }
            }
        }
    });
}

function renderTrendChart(trends) {
    if (typeof Chart === 'undefined') return;
    const ctx = document.getElementById('trendChart').getContext('2d');
    const labels = trends.length ? trends.map(t => t.hour ? t.hour.split(' ')[1] : '') : ['Current'];
    const totals = trends.length ? trends.map(t => t.total) : [0];
    const blocks = trends.length ? trends.map(t => t.blocks) : [0];

    if (trendChartInstance) {
        trendChartInstance.data.labels = labels;
        trendChartInstance.data.datasets[0].data = totals;
        trendChartInstance.data.datasets[1].data = blocks;
        trendChartInstance.update();
        return;
    }

    trendChartInstance = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Total Prompts',
                    data: totals,
                    borderColor: '#3b82f6',
                    backgroundColor: 'rgba(59, 130, 246, 0.1)',
                    fill: true,
                    tension: 0.3
                },
                {
                    label: 'Blocked Attacks',
                    data: blocks,
                    borderColor: '#ef4444',
                    backgroundColor: 'rgba(239, 68, 68, 0.1)',
                    fill: true,
                    tension: 0.3
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 10 } } }
            },
            scales: {
                x: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
                y: { ticks: { color: '#94a3b8', precision: 0 }, grid: { color: 'rgba(99, 102, 241, 0.1)' } }
            }
        }
    });
}

function renderRecentRequests(requests) {
    const tbody = document.getElementById('recentRequestsBody');
    tbody.innerHTML = '';

    if (!requests || requests.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center text-secondary py-4">No security requests logged in Oracle Database yet. Try running a test prompt in AI Chat!</td></tr>';
        return;
    }

    requests.forEach(r => {
        const tr = document.createElement('tr');
        const badgeClass = r.policy_decision === 'ALLOW' ? 'badge-allow' :
                          (r.policy_decision === 'SANITIZE' ? 'badge-sanitize' :
                          (r.policy_decision === 'FLAG' ? 'badge-flag' : 'badge-block'));
        const geminiStatus = r.gemini_called ?
            '<span class="badge bg-success-subtle text-success border border-success"><i class="bi bi-stars me-1"></i>Called</span>' :
            '<span class="badge bg-danger-subtle text-danger border border-danger"><i class="bi bi-x-circle me-1"></i>Never</span>';

        const score = Number(r.risk_score || 0);
        const meterCls = score <= 30 ? 'bg-success' : (score <= 70 ? 'bg-warning' : 'bg-danger');

        tr.innerHTML = `
            <td class="text-secondary small font-monospace">${r.time}</td>
            <td class="small font-monospace text-info">${r.request_id}</td>
            <td>
                <span class="d-inline-block text-truncate" style="max-width: 260px;" title="${escapeHtml(r.prompt)}">
                    ${escapeHtml(r.prompt || 'Empty')}
                </span>
            </td>
            <td style="min-width: 110px;">
                <div class="d-flex justify-content-between small mb-1">
                    <strong>${score.toFixed(1)}</strong><span class="text-secondary">/100</span>
                </div>
                <div class="progress bg-dark" style="height: 5px;">
                    <div class="progress-bar ${meterCls}" style="width: ${Math.max(4, Math.min(100, score))}%;"></div>
                </div>
            </td>
            <td><span class="small text-secondary">${r.risk_level}</span></td>
            <td><span class="${badgeClass}">${r.policy_decision}</span></td>
            <td>${geminiStatus}</td>
            <td>
                <a href="/logs?search=${r.request_id}" class="btn btn-outline-info btn-sm py-0 px-2" title="View Full Log">
                    <i class="bi bi-eye"></i>
                </a>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

document.addEventListener('DOMContentLoaded', () => {
    refreshDashboardStats();
    // Auto-refresh every 30 seconds
    setInterval(refreshDashboardStats, 30000);
});
