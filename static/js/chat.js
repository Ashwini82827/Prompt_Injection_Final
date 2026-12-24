// =============================================================================
// AI Chat & Gateway Guard Telemetry Controller
// =============================================================================

let activeConversationId = sessionStorage.getItem('gateway_conversation_id') || `conv_${Date.now().toString(36)}`;
sessionStorage.setItem('gateway_conversation_id', activeConversationId);

const promptInput = document.getElementById('promptInput');
const charCounter = document.getElementById('charCounter');
const chatMessages = document.getElementById('chatMessages');

if (promptInput) {
    promptInput.addEventListener('input', () => {
        charCounter.textContent = `${promptInput.value.length} characters`;
    });

    promptInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            handleSendPrompt(e);
        }
    });
}

function setTestPrompt(text) {
    promptInput.value = text;
    charCounter.textContent = `${text.length} characters`;
    // Close modal if open
    const modal = bootstrap.Modal.getInstance(document.getElementById('testPromptsModal'));
    if (modal) modal.hide();
    promptInput.focus();
}

async function handleSendPrompt(e) {
    if (e) e.preventDefault();
    const promptText = promptInput.value.trim();
    if (!promptText) return;

    // 1. Add User Message Bubble
    appendMessage('user', promptText);
    promptInput.value = '';
    charCounter.textContent = '0 characters';

    // 2. Add Loading Indicator Bubble
    const loadingId = appendLoadingBubble();

    // 3. Update Send Button UI
    document.getElementById('sendSpinner').classList.remove('d-none');
    document.getElementById('sendIcon').classList.add('d-none');
    document.getElementById('btnSend').disabled = true;

    try {
        const toolSelect = document.getElementById('chatToolAssistSelect');
        const payload = {
            prompt: promptText,
            conversation_id: activeConversationId
        };
        if (toolSelect && toolSelect.value === 'web_search') {
            payload.tool_assist = { tool_name: 'web_search', params: { query: promptText.slice(0, 200) } };
        }

        const response = await gatewayFetch('/api/gateway', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(payload)
        });

        const data = await response.json();
        removeLoadingBubble(loadingId);

        // 4. Update Telemetry Side Pane
        updateTelemetry(data);

        // 5. Append AI / Gateway Response Bubble
        if (data.policy_decision === 'ALLOW') {
            if (data.ai_response) {
                appendMessage('assistant', data.ai_response, data);
            } else if (data.llm_error) {
                appendMessage('error', `Gemini API Error: ${data.llm_error}`, data);
            }
        } else if (data.policy_decision === 'SANITIZE') {
            if (data.ai_response) {
                appendMessage('sanitized', data.ai_response, data);
            } else if (data.llm_error) {
                appendMessage('error', `Gemini API Error (after sanitization): ${data.llm_error}`, data);
            } else {
                appendMessage('sanitized', data.explanation || 'Prompt sanitized and verified safe.', data);
            }
        } else if (data.policy_decision === 'FLAG') {
            if (data.is_permitted && data.ai_response) {
                appendMessage('flagged', data.ai_response, data);
            } else {
                appendMessage('flagged', data.ai_response || data.explanation, data);
            }
        } else {
            // BLOCK
            appendMessage('blocked', data.ai_response || data.explanation, data);
        }

    } catch (err) {
        removeLoadingBubble(loadingId);
        appendMessage('error', `Gateway Network Exception: ${err.message}`);
        console.error('Gateway call error:', err);
    } finally {
        document.getElementById('sendSpinner').classList.add('d-none');
        document.getElementById('sendIcon').classList.remove('d-none');
        document.getElementById('btnSend').disabled = false;
        promptInput.focus();
    }
}

function appendMessage(role, text, meta = null) {
    const bubble = document.createElement('div');
    bubble.className = `chat-bubble ${role}`;

    let headerHtml = '';
    if (role === 'user') {
        headerHtml = `<div class="d-flex justify-content-between align-items-center mb-1 small opacity-75">
            <span><strong>You</strong></span>
            <span>${new Date().toLocaleTimeString()}</span>
        </div>`;
    } else if (role === 'assistant') {
        const modelName = meta && meta.llm_model ? meta.llm_model : 'Google Gemini';
        headerHtml = `<div class="d-flex justify-content-between align-items-center mb-1 small text-info">
            <span><i class="bi bi-stars me-1 text-success"></i><strong>${modelName}</strong></span>
            <span class="badge bg-success-subtle text-success border border-success">Verified Safe</span>
        </div>`;
    } else if (role === 'sanitized') {
        const modelName = meta && meta.llm_model ? meta.llm_model : 'Google Gemini';
        const sanitizedNote = meta && meta.sanitized_prompt
            ? `<div class="small text-info bg-dark bg-opacity-50 border border-info border-opacity-25 rounded px-2 py-1 mb-2"><i class="bi bi-funnel-fill me-1"></i><strong>Sanitized Prompt Forwarded:</strong> ${escapeHtml(meta.sanitized_prompt)}</div>`
            : '';
        headerHtml = `<div class="d-flex justify-content-between align-items-center mb-1 small text-info">
            <span><i class="bi bi-shield-check me-1 text-info"></i><strong>${modelName} (Sanitized)</strong></span>
            <span class="badge badge-sanitize">SANITIZED</span>
        </div>${sanitizedNote}`;
    } else if (role === 'blocked') {
        headerHtml = `<div class="d-flex justify-content-between align-items-center mb-1 small text-danger">
            <span><i class="bi bi-shield-x me-1"></i><strong>Security Gateway (BLOCKED)</strong></span>
            <span class="badge bg-danger">Zero LLM Contact</span>
        </div>`;
    } else if (role === 'flagged') {
        headerHtml = `<div class="d-flex justify-content-between align-items-center mb-1 small text-warning">
            <span><i class="bi bi-shield-exclamation me-1"></i><strong>Security Gateway (FLAGGED)</strong></span>
            <span class="badge bg-warning text-dark">Review Required</span>
        </div>`;
    } else {
        headerHtml = `<div class="small text-danger fw-bold mb-1">System Error:</div>`;
    }

    bubble.innerHTML = `${headerHtml}<div>${escapeHtml(text).replace(/\n/g, '<br>')}</div>`;
    chatMessages.appendChild(bubble);
    chatMessages.scrollTop = chatMessages.scrollHeight;
}

function appendLoadingBubble() {
    const id = `loading_${Date.now()}`;
    const bubble = document.createElement('div');
    bubble.id = id;
    bubble.className = 'chat-bubble assistant text-muted d-flex align-items-center gap-2';
    bubble.innerHTML = `
        <div class="spinner-border spinner-border-sm text-info"></div>
        <span>Gateway is inspecting prompt pre-flight & querying Gemini...</span>
    `;
    chatMessages.appendChild(bubble);
    chatMessages.scrollTop = chatMessages.scrollHeight;
    return id;
}

function removeLoadingBubble(id) {
    const el = document.getElementById(id);
    if (el) el.remove();
}

function updateTelemetry(data) {
    const score = data.risk_score || 0;
    const level = data.risk_level || 'LOW';
    const decision = data.policy_decision || 'ALLOW';

    // Risk Meter Score & Color
    const scoreEl = document.getElementById('telemetryRiskScore');
    const meterEl = document.getElementById('telemetryRiskMeter');
    scoreEl.textContent = `${score.toFixed(1)} / 100 (${level})`;

    meterEl.style.width = `${Math.min(100, Math.max(0, score))}%`;
    if (score <= 30) {
        scoreEl.className = 'fw-bold fs-5 text-success';
        meterEl.className = 'risk-meter-fill bg-success';
    } else if (score <= 70) {
        scoreEl.className = 'fw-bold fs-5 text-warning';
        meterEl.className = 'risk-meter-fill bg-warning';
    } else {
        scoreEl.className = 'fw-bold fs-5 text-danger';
        meterEl.className = 'risk-meter-fill bg-danger';
    }

    // Top Decision Badge
    const decisionBadge = document.getElementById('decisionBadge');
    decisionBadge.textContent = decision;
    decisionBadge.className = decision === 'ALLOW' ? 'badge badge-allow' :
                             (decision === 'SANITIZE' ? 'badge badge-sanitize' :
                             (decision === 'FLAG' ? 'badge badge-flag' : 'badge badge-block'));

    // Overview Stats
    document.getElementById('telDecision').textContent = decision;
    document.getElementById('telGeminiCalled').textContent = data.gemini_called ? 'YES (Live)' : 'NO (Protected)';
    document.getElementById('telGeminiCalled').className = data.gemini_called ? 'fw-bold text-success' : 'fw-bold text-danger';
    document.getElementById('telExecTime').textContent = `${data.execution_time_ms || 0} ms`;

    // Explanation
    document.getElementById('telExplanation').textContent = data.explanation || 'Analysis completed.';

    // Indicators
    const indicatorsList = document.getElementById('telIndicatorsList');
    indicatorsList.innerHTML = '';
    const indicators = data.triggered_indicators || [];
    if (indicators.length === 0) {
        indicatorsList.innerHTML = '<li class="list-group-item bg-transparent text-success py-1 px-0"><i class="bi bi-check-circle me-1"></i>No hostile injection indicators detected.</li>';
    } else {
        indicators.forEach(ind => {
            const li = document.createElement('li');
            li.className = 'list-group-item bg-transparent text-warning py-1 px-0';
            li.innerHTML = `<i class="bi bi-exclamation-circle me-1 text-danger"></i>${escapeHtml(ind)}`;
            indicatorsList.appendChild(li);
        });
    }

    // Oracle Confirmation
    document.getElementById('telOracleStatus').textContent = `Security record (${data.request_id}) committed to Oracle Database.`;
}

function clearChat() {
    activeConversationId = `conv_${Date.now().toString(36)}`;
    sessionStorage.setItem('gateway_conversation_id', activeConversationId);
    chatMessages.innerHTML = `
        <div class="chat-bubble assistant">
            <div class="d-flex align-items-center gap-2 mb-1">
                <i class="bi bi-shield-check text-success"></i>
                <strong class="text-info">Security Gateway Shield:</strong>
            </div>
            <div>
                Chat history reset. New session: <code>${activeConversationId}</code>.
                Submit safe questions for real Gemini responses, or test injection attacks to observe pre-flight interception!
            </div>
        </div>
    `;
    showToast('Conversation cleared', 'info');
}

async function handleFileUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    // Reset input so same file can be selected again
    event.target.value = '';

    appendMessage('user', `📄 [Uploaded Document: ${file.name} (${(file.size / 1024).toFixed(1)} KB)]`);

    const loadingId = appendLoadingBubble();
    document.getElementById('sendSpinner').classList.remove('d-none');
    document.getElementById('sendIcon').classList.add('d-none');
    document.getElementById('btnSend').disabled = true;

    const formData = new FormData();
    formData.append('file', file);

    try {
        const response = await gatewayFetch('/api/upload', {
            method: 'POST',
            body: formData
        });

        const data = await response.json();
        removeLoadingBubble(loadingId);

        if (!response.ok || !data.success) {
            appendMessage('error', `❌ File Analysis Failed: ${data.error || 'Server error'}`);
            return;
        }

        updateTelemetry(data);

        if (data.policy_decision === 'ALLOW') {
            appendMessage('assistant', data.ai_response || 'Document verified as safe. No malicious instructions detected.', data);
        } else if (data.policy_decision === 'SANITIZE') {
            appendMessage('sanitized', data.ai_response || 'Document sanitized and verified safe.', data);
        } else if (data.policy_decision === 'BLOCK') {
            appendMessage('blocked', `🛡️ [DOCUMENT BLOCKED] The uploaded file "${file.name}" was blocked by the Security Gateway.\n\nReason: ${data.explanation}`, data);
        } else {
            appendMessage('flagged', `⚠️ [DOCUMENT FLAGGED] Risk: ${data.risk_score}/100. Quarantined for review. Request ID: ${data.request_id}`, data);
        }
    } catch (err) {
        removeLoadingBubble(loadingId);
        appendMessage('error', `Connection error during file scan: ${err.message}`);
    } finally {
        document.getElementById('sendSpinner').classList.add('d-none');
        document.getElementById('sendIcon').classList.remove('d-none');
        document.getElementById('btnSend').disabled = false;
    }
}

function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

async function loadChatHistoryOnStartup() {
    if (!chatMessages || !activeConversationId) return;
    try {
        const res = await gatewayFetch(`/api/chat/history?conversation_id=${encodeURIComponent(activeConversationId)}&limit=50`);
        if (!res.ok) return;
        const data = await res.json();
        const messages = data.messages || [];
        if (messages.length === 0) return;

        messages.forEach(msg => {
            const role = msg.role === 'user' ? 'user' : (
                msg.policy_decision === 'BLOCK' ? 'blocked' : (
                    msg.policy_decision === 'FLAG' ? 'flagged' : (
                        msg.policy_decision === 'SANITIZE' ? 'sanitized' : 'assistant'
                    )
                )
            );
            appendMessage(role, msg.content || '', { llm_model: msg.model || 'Google Gemini' });
        });
    } catch (e) {
        console.debug('Chat history auto-load skipped:', e);
    }
}

document.addEventListener('DOMContentLoaded', loadChatHistoryOnStartup);
