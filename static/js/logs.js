// =============================================================================
// Security Logs Viewer & Detail Inspector
// =============================================================================

let currentPage = 1;
const perPage = 15;

async function loadLogs(page = 1) {
    currentPage = page;
    const search = document.getElementById('logSearchInput').value.trim();
    const policy = document.getElementById('policyFilter').value;
    const risk = document.getElementById('riskFilter').value;
    const dateFromEl = document.getElementById('dateFromInput');
    const dateToEl = document.getElementById('dateToInput');
    const dateFrom = dateFromEl ? dateFromEl.value.trim() : '';
    const dateTo = dateToEl ? dateToEl.value.trim() : '';

    const tbody = document.getElementById('logsTableBody');
    tbody.innerHTML = '<tr><td colspan="10" class="text-center text-muted py-4"><div class="spinner-border spinner-border-sm text-info me-2"></div>Querying Oracle Database...</td></tr>';

    try {
        const queryParams = new URLSearchParams({
            page: currentPage,
            per_page: perPage,
            decision: policy,
            risk_level: risk,
            search: search,
            date_from: dateFrom,
            date_to: dateTo
        });

        const res = await gatewayFetch(`/api/logs?${queryParams.toString()}`);
        const data = await res.json();
        const logs = data.logs || [];
        const total = data.total_records || 0;
        const totalPages = data.total_pages || 1;

        document.getElementById('paginationSummary').textContent = `Showing ${logs.length} of ${total} security records (Page ${currentPage} of ${totalPages})`;

        renderLogsTable(logs);
        renderPagination(totalPages);

    } catch (e) {
        console.error('Error fetching logs:', e);
        tbody.innerHTML = `<tr><td colspan="10" class="text-center text-danger py-4">Failed to load logs from Oracle: ${e.message}</td></tr>`;
    }
}

function renderLogsTable(logs) {
    const tbody = document.getElementById('logsTableBody');
    tbody.innerHTML = '';

    if (!logs || logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="10" class="text-center text-muted py-4">No matching security records found in Oracle Database.</td></tr>';
        return;
    }

    logs.forEach(log => {
        const tr = document.createElement('tr');
        const badgeClass = log.policy_decision === 'ALLOW' ? 'badge-allow' :
                          (log.policy_decision === 'SANITIZE' ? 'badge-sanitize' :
                          (log.policy_decision === 'FLAG' ? 'badge-flag' : 'badge-block'));
        const geminiStatus = log.gemini_called ?
            '<span class="badge bg-success-subtle text-success border border-success">Yes</span>' :
            '<span class="badge bg-danger-subtle text-danger border border-danger">No</span>';

        // Store log object in dataset for modal view
        const logJson = encodeURIComponent(JSON.stringify(log));

        tr.innerHTML = `
            <td class="text-secondary small font-monospace">${escapeHtml(log.timestamp)}</td>
            <td class="font-monospace small text-info">${escapeHtml(log.request_id)}</td>
            <td>
                <span class="d-inline-block text-truncate" style="max-width: 200px;" title="${escapeHtml(log.prompt_snippet)}">
                    ${escapeHtml(log.prompt_snippet || 'Empty')}
                </span>
            </td>
            <td><strong>${escapeHtml(String(log.risk_score))}</strong>/100</td>
            <td><span class="small">${escapeHtml(log.risk_level)}</span></td>
            <td><span class="${badgeClass}">${escapeHtml(log.policy_decision)}</span></td>
            <td><span class="badge bg-dark border border-secondary">${escapeHtml(log.sanitization_status)}</span></td>
            <td>${geminiStatus}</td>
            <td class="small text-muted">${escapeHtml(String(log.execution_time_ms))} ms</td>
            <td>
                <button class="btn btn-outline-info btn-sm py-0 px-2" onclick="openLogModal('${logJson}')">
                    <i class="bi bi-search"></i> Inspect
                </button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

function renderPagination(totalPages) {
    const ul = document.getElementById('paginationControls');
    ul.innerHTML = '';

    if (totalPages <= 1) return;

    // Prev Button
    const prevLi = document.createElement('li');
    prevLi.className = `page-item ${currentPage === 1 ? 'disabled' : ''}`;
    prevLi.innerHTML = `<button class="page-link bg-dark text-light border-secondary" onclick="loadLogs(${currentPage - 1})">&laquo;</button>`;
    ul.appendChild(prevLi);

    // Numbered buttons (show around current)
    for (let p = Math.max(1, currentPage - 2); p <= Math.min(totalPages, currentPage + 2); p++) {
        const li = document.createElement('li');
        li.className = `page-item ${p === currentPage ? 'active' : ''}`;
        li.innerHTML = `<button class="page-link ${p === currentPage ? 'bg-primary border-primary text-white' : 'bg-dark text-light border-secondary'}" onclick="loadLogs(${p})">${p}</button>`;
        ul.appendChild(li);
    }

    // Next Button
    const nextLi = document.createElement('li');
    nextLi.className = `page-item ${currentPage === totalPages ? 'disabled' : ''}`;
    nextLi.innerHTML = `<button class="page-link bg-dark text-light border-secondary" onclick="loadLogs(${currentPage + 1})">&raquo;</button>`;
    ul.appendChild(nextLi);
}

function openLogModal(logJsonEncoded) {
    const log = JSON.parse(decodeURIComponent(logJsonEncoded));

    document.getElementById('modalReqId').textContent = log.request_id;
    document.getElementById('modalTimestamp').textContent = log.timestamp;
    document.getElementById('modalRiskScore').textContent = `${log.risk_score} / 100`;
    document.getElementById('modalRiskLevel').innerHTML = `<span class="badge bg-secondary">${log.risk_level}</span>`;
    document.getElementById('modalDecision').innerHTML = `<span class="${log.policy_decision === 'ALLOW' ? 'badge-allow' : (log.policy_decision === 'SANITIZE' ? 'badge-sanitize' : (log.policy_decision === 'FLAG' ? 'badge-flag' : 'badge-block'))}">${log.policy_decision}</span>`;
    document.getElementById('modalGeminiCalled').innerHTML = log.gemini_called ?
        '<span class="text-success fw-bold">YES (Model: ' + (log.llm_model || 'Gemini') + ')</span>' :
        '<span class="text-danger fw-bold">NO (Protected pre-flight)</span>';

    document.getElementById('modalPromptText').textContent = log.prompt_snippet || 'No text recorded';
    document.getElementById('modalExplanation').textContent = log.analysis_explanation || 'No rationale provided';

    const rulesUl = document.getElementById('modalTriggeredRules');
    rulesUl.innerHTML = '';
    const rules = log.triggered_rules || [];
    if (rules.length === 0) {
        rulesUl.innerHTML = '<li class="list-group-item bg-dark text-success py-1">No hostile rule signatures triggered.</li>';
    } else {
        rules.forEach(r => {
            const li = document.createElement('li');
            li.className = 'list-group-item bg-dark text-warning py-1';
            li.textContent = typeof r === 'string' ? r : JSON.stringify(r);
            rulesUl.appendChild(li);
        });
    }

    const modal = new bootstrap.Modal(document.getElementById('logDetailModal'));
    modal.show();
}

function openClearLogsModal() {
    const confirmInput = document.getElementById('clearLogsConfirmInput');
    if (confirmInput) confirmInput.value = '';
    const modalEl = document.getElementById('clearLogsModal');
    if (modalEl) {
        new bootstrap.Modal(modalEl).show();
    }
}

async function confirmClearLogs() {
    const confirmInput = document.getElementById('clearLogsConfirmInput');
    const phrase = confirmInput ? confirmInput.value.trim() : '';
    if (phrase !== 'CLEAR_AUDIT_LOGS') {
        showToast('Enter CLEAR_AUDIT_LOGS to confirm audit log deletion.', 'error');
        return;
    }

    try {
        const res = await gatewayFetch('/api/logs/clear', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ confirm: phrase })
        });
        const data = await res.json();
        const modalEl = document.getElementById('clearLogsModal');
        const inst = modalEl ? bootstrap.Modal.getInstance(modalEl) : null;
        if (inst) inst.hide();

        if (res.ok && data.status === 'SUCCESS') {
            showToast('Security audit logs cleared from Oracle Database.', 'success');
            loadLogs(1);
        } else if (res.status === 403 || res.status === 401) {
            showToast(data.message || 'Administrator login required to clear logs.', 'error');
        } else {
            showToast(data.message || 'Failed to clear logs.', 'error');
        }
    } catch (e) {
        showToast(`Error: ${e.message}`, 'error');
    }
}

function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Initial load
document.addEventListener('DOMContentLoaded', () => {
    // Check if query params have search
    const urlParams = new URLSearchParams(window.location.search);
    const searchQ = urlParams.get('search');
    if (searchQ) {
        document.getElementById('logSearchInput').value = searchQ;
    }
    loadLogs(1);
});
