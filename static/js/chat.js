// =============================================================================
// OpenAI Guard / AI Chat & Live Synchronized Dual-Panel SSE Controller
// =============================================================================

let activeConversationId = sessionStorage.getItem('gateway_conversation_id') || `conv_${Date.now().toString(36)}`;
sessionStorage.setItem('gateway_conversation_id', activeConversationId);

const promptInput = document.getElementById('promptInput');
const charCounter = document.getElementById('charCounter');
const chatMessages = document.getElementById('chatMessages');

const CANONICAL_STAGES = [
    { id: 'RECEIVED', label: '1. User Prompt Received' },
    { id: 'PREPROCESSOR', label: '2. Prompt Preprocessor' },
    { id: 'LAYER_1', label: '3. Layer 1 – Rule-Based Detection' },
    { id: 'LAYER_2', label: '4. Layer 2 – Structural Detection' },
    { id: 'LAYER_3', label: '5. Layer 3 – TF-IDF / Naive Bayes ML Detection' },
    { id: 'LAYER_4', label: '6. Layer 4 – Contextual Security Guard' },
    { id: 'AI_ANALYZER', label: '7. AI Analyzer' },
    { id: 'RISK_SCORER', label: '8. Risk Scoring Engine' },
    { id: 'POLICY_ENGINE', label: '9. Policy Decision Engine' },
    { id: 'DOWNSTREAM_EXEC', label: '10. Sanitization / Approval / Blocking / AI Processing' },
    { id: 'OUTPUT_GUARD', label: '11. Output Security Guard' },
    { id: 'LOG_RESPONSE', label: '12. Final Response and Security Logging' }
];

let activeTraceRequestId = null;
let activeEventSource = null;
let stageStateMap = {};
let recentLocalTraces = [];

function generateRequestId(prefix = 'req') {
    const bytes = new Uint8Array(8);
    if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(bytes);
    } else {
        for (let i = 0; i < 8; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    return `${prefix}_${hex}`;
}

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    const div = document.createElement('div');
    div.textContent = String(text);
    return div.innerHTML;
}

function clipText(text, maxLen = 180) {
    const s = String(text || '');
    return s.length > maxLen ? `${s.slice(0, maxLen)}...` : s;
}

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
    const modal = bootstrap.Modal.getInstance(document.getElementById('testPromptsModal'));
    if (modal) modal.hide();
    promptInput.focus();
}

function setStreamBadge(text, badgeClass) {
    const el = document.getElementById('liveStreamStateBadge');
    if (!el) return;
    el.textContent = text;
    el.className = `badge ${badgeClass}`;
}

function setSyncedRequestLabels(reqId, promptPreview) {
    const idText = reqId ? `ID: ${reqId}` : 'ID: --';
    const topEl = document.getElementById('liveCurrentRequestId');
    if (topEl) topEl.textContent = reqId ? `REQ: ${reqId}` : 'REQ: NOT STARTED';

    const leftEl = document.getElementById('leftPanelReqId');
    const rightEl = document.getElementById('rightPanelReqId');
    const syncEl = document.getElementById('liveSyncBadge');
    if (leftEl) leftEl.textContent = idText;
    if (rightEl) rightEl.textContent = idText;
    if (syncEl) syncEl.textContent = `SYNCED ID: ${reqId || '--'}`;

    const bar = document.getElementById('liveSubmittedPromptBar');
    const prevEl = document.getElementById('livePromptPreviewText');
    if (bar && prevEl && reqId) {
        bar.classList.remove('d-none');
        prevEl.textContent = clipText(promptPreview || '--', 200);
    }
}

function statusVisuals(status) {
    const st = String(status || 'WAITING').toUpperCase();
    if (st === 'PROCESSING') return { css: 'status-PROCESSING', badge: 'bg-info text-dark', icon: 'bi-arrow-repeat' };
    if (st === 'COMPLETED') return { css: 'status-COMPLETED', badge: 'bg-success', icon: 'bi-check-circle-fill' };
    if (st === 'SKIPPED') return { css: 'status-SKIPPED', badge: 'bg-secondary', icon: 'bi-skip-forward-fill' };
    if (st === 'BLOCKED') return { css: 'status-BLOCKED', badge: 'bg-danger', icon: 'bi-shield-x' };
    if (st === 'FAILED') return { css: 'status-FAILED', badge: 'bg-danger', icon: 'bi-exclamation-octagon-fill' };
    if (st === 'WAITING') return { css: 'status-WAITING-HOLD', badge: 'bg-warning text-dark', icon: 'bi-hourglass-split' };
    return { css: '', badge: 'bg-secondary', icon: 'bi-circle' };
}

function resetLivePanels(reqId, promptPreview) {
    activeTraceRequestId = reqId;
    setSyncedRequestLabels(reqId, promptPreview);
    setStreamBadge(reqId ? 'CONNECTING SSE...' : 'IDLE', reqId ? 'bg-info text-dark' : 'bg-secondary');

    stageStateMap = {};
    CANONICAL_STAGES.forEach((st, idx) => {
        stageStateMap[st.id] = {
            order: idx + 1,
            stage: st.id,
            stage_label: st.label,
            status: 'WAITING',
            start_time: null,
            end_time: null,
            duration_ms: null,
            message: reqId ? 'Waiting in pipeline queue (not executed yet).' : 'Submit or analyze a prompt to start live trace.',
            next_destination: null,
            findings: [],
            metadata: {}
        };
    });
    renderExecutionTimeline();

    // Reset Right Panel A-G strictly without invented findings
    const setTxt = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.textContent = val;
    };
    const setBadge = (id, val, cls = 'bg-secondary') => {
        const el = document.getElementById(id);
        if (el) {
            el.textContent = val;
            el.className = `badge ${cls}`;
        }
    };

    setBadge('decisionBadge', reqId ? 'ANALYZING...' : 'AWAITING INPUT', reqId ? 'bg-info text-dark' : 'bg-secondary');
    setBadge('verInputStatus', 'WAITING');
    setTxt('verOriginalPrompt', promptPreview ? clipText(promptPreview, 240) : 'Waiting for prompt submission...');
    setTxt('verValidationStatus', 'NOT VERIFIED');
    setTxt('verNormalizedStatus', 'NOT VERIFIED');
    setTxt('verInputAnomalies', 'Pending inspection');

    setBadge('verL1Status', 'WAITING');
    setTxt('verL1Count', '--');
    setTxt('verL1MatchStatus', 'NOT VERIFIED');
    const l1List = document.getElementById('verL1MatchesList');
    if (l1List) l1List.innerHTML = '<li class="text-muted">Not executed yet.</li>';

    setBadge('verL2Status', 'WAITING');
    setTxt('verL2Score', '--');
    setTxt('verL2Entropy', '--');
    setTxt('verL2Findings', 'Not executed yet.');

    setBadge('verL3Status', 'WAITING');
    setTxt('verL3ModelStatus', 'NOT VERIFIED');
    setTxt('verL3NbProb', '--');
    setTxt('verL3Confidence', '--');
    setTxt('verL3Findings', 'Not executed yet.');

    setBadge('verL4Status', 'WAITING');
    setTxt('verL4Intent', '--');
    setTxt('verL4Trust', '--');
    setTxt('verL4Findings', 'Not executed yet.');

    const scoreEl = document.getElementById('telemetryRiskScore');
    const meterEl = document.getElementById('telemetryRiskMeter');
    if (scoreEl) {
        scoreEl.textContent = '-- / 100';
        scoreEl.className = 'fw-bold text-secondary';
    }
    if (meterEl) {
        meterEl.style.width = '0%';
        meterEl.className = 'risk-meter-fill bg-success';
    }
    setTxt('verRiskLevelText', 'Classification: NOT VERIFIED');
    setTxt('verScoreBreakdownText', 'Contributing Breakdown: Pending');
    const indList = document.getElementById('telIndicatorsList');
    if (indList) indList.innerHTML = '<li class="list-group-item bg-transparent text-muted py-1 px-0">No active scan yet</li>';

    setBadge('verFinalDecisionBadge', 'PENDING');
    setTxt('verDecisionReason', 'Waiting for Policy Decision Engine...');
    const flagBox = document.getElementById('verFlagApprovalBox');
    if (flagBox) flagBox.classList.add('d-none');
    setTxt('verOutputGuardText', 'NOT EXECUTED');

    setTxt('telDecision', '--');
    setTxt('telGeminiCalled', '--');
    setTxt('telExecTime', '--');
    setTxt('telExplanation', reqId ? 'Pipeline running in backend...' : 'Submit or analyze a prompt above to execute the gateway pipeline.');
    setTxt('telOracleStatus', reqId ? 'Waiting for Oracle logging stage...' : 'No persisted log for current view yet.');
}

function renderExecutionTimeline() {
    const container = document.getElementById('liveExecutionTimeline');
    if (!container) return;

    container.innerHTML = CANONICAL_STAGES.map(stDef => {
        const s = stageStateMap[stDef.id] || {};
        const status = s.status || 'WAITING';
        const isWaitingInitial = status === 'WAITING' && !s.start_time;
        const vis = isWaitingInitial
            ? { css: '', badge: 'bg-secondary', icon: 'bi-hourglass' }
            : statusVisuals(status);

        const timeLabel = s.start_time
            ? `Start: ${escapeHtml(s.start_time.slice(11, 23))}${s.end_time ? ' | End: ' + escapeHtml(s.end_time.slice(11, 23)) : ''}`
            : 'Start: --';
        const durLabel = (s.duration_ms !== null && s.duration_ms !== undefined)
            ? `${Number(s.duration_ms).toFixed(2)} ms`
            : '--';
        const nextDestHtml = s.next_destination
            ? `<div class="text-info mt-1" style="font-size: 0.74rem;"><i class="bi bi-arrow-return-right me-1"></i>Next: ${escapeHtml(s.next_destination)}</div>`
            : '';

        return `
            <div class="live-stage-item ${vis.css}" id="stageCard_${stDef.id}">
                <div class="d-flex justify-content-between align-items-center flex-wrap gap-1 mb-1">
                    <span class="fw-bold small text-light">
                        <i class="bi ${vis.icon} me-1"></i>${escapeHtml(stDef.label)}
                    </span>
                    <div class="d-flex align-items-center gap-2">
                        <span class="font-monospace text-secondary" style="font-size: 0.72rem;">${escapeHtml(durLabel)}</span>
                        <span class="badge ${vis.badge}" style="font-size: 0.68rem;">${escapeHtml(status)}</span>
                    </div>
                </div>
                <div class="small text-secondary">${escapeHtml(s.message || 'Not verified yet.')}</div>
                <div class="font-monospace text-muted mt-1" style="font-size: 0.7rem;">${timeLabel}</div>
                ${nextDestHtml}
            </div>
        `;
    }).join('');
}

function applyRightPanelUpdate(ev) {
    const stage = ev.stage;
    const status = String(ev.status || '').toUpperCase();
    const meta = ev.metadata || {};
    const findings = Array.isArray(ev.findings) ? ev.findings : [];

    const setTxt = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.textContent = val;
    };
    const setBadge = (id, val, cls) => {
        const el = document.getElementById(id);
        if (el) {
            el.textContent = val;
            el.className = `badge ${cls}`;
        }
    };
    const badgeClsFor = (st) => {
        if (st === 'PROCESSING') return 'bg-info text-dark';
        if (st === 'COMPLETED') return 'bg-success';
        if (st === 'SKIPPED') return 'bg-secondary';
        if (st === 'WAITING') return 'bg-warning text-dark';
        return 'bg-danger';
    };

    if (stage === 'PREPROCESSOR') {
        setBadge('verInputStatus', status, badgeClsFor(status));
        if (status === 'PROCESSING') {
            setTxt('verValidationStatus', 'Running...');
            setTxt('verNormalizedStatus', 'Running...');
        } else {
            const ok = Boolean(meta.validation_passed);
            setTxt('verValidationStatus', ok ? `PASSED (${meta.char_count || 0} chars / ${meta.word_count || 0} words)` : `FAILED`);
            setTxt('verNormalizedStatus', meta.normalized_differs ? 'NORMALIZED (NFKC / Cleaned)' : 'UNCHANGED CLEAN TEXT');
            setTxt('verInputAnomalies', findings.length ? findings.join(' | ') : 'No encoding, BiDi, or delimiter anomalies detected.');
        }
    }

    if (stage === 'LAYER_1') {
        setBadge('verL1Status', status, badgeClsFor(status));
        if (meta.rules_checked !== undefined) {
            setTxt('verL1Count', `${meta.rules_checked} active / ${meta.rules_total || meta.rules_checked} total`);
        }
        if (status === 'PROCESSING') {
            setTxt('verL1MatchStatus', 'Running...');
        } else {
            setTxt('verL1MatchStatus', meta.match_status || (findings.length ? 'MATCHED' : 'NO_MATCH'));
            const listEl = document.getElementById('verL1MatchesList');
            if (listEl) {
                if (!findings.length) {
                    listEl.innerHTML = '<li class="text-success">0 rule matches across checked rules.</li>';
                } else {
                    listEl.innerHTML = findings.map(f => {
                        if (typeof f === 'string') return `<li class="text-warning">${escapeHtml(f)}</li>`;
                        return `<li class="text-warning mb-1">
                            <span class="badge bg-danger me-1">${escapeHtml(f.severity || 'HIGH')}</span>
                            <code class="text-info">${escapeHtml(f.rule_id)}</code> — <strong>${escapeHtml(f.rule_name)}</strong>:
                            ${escapeHtml(f.description || '')}
                            ${f.snippet ? `<div class="font-monospace text-light bg-black bg-opacity-50 px-2 py-1 rounded mt-1">Evidence: ${escapeHtml(f.snippet)}</div>` : ''}
                        </li>`;
                    }).join('');
                }
            }
        }
    }

    if (stage === 'LAYER_2') {
        setBadge('verL2Status', status, badgeClsFor(status));
        if (status === 'PROCESSING') {
            setTxt('verL2Findings', 'Running structural & entropy checks...');
        } else {
            setTxt('verL2Score', meta.layer2_score !== undefined ? `${meta.layer2_score} / 100` : '--');
            setTxt('verL2Entropy', meta.entropy !== undefined ? `${meta.entropy}` : '--');
            if (!findings.length) {
                setTxt('verL2Findings', 'No synthetic delimiters, simulated turns, or encoding anomalies found.');
            } else {
                setTxt('verL2Findings', findings.map(f => (typeof f === 'string' ? f : `${f.type}: ${Array.isArray(f.details) ? f.details.join(', ') : (f.details || '')}`)).join(' | '));
            }
        }
    }

    if (stage === 'LAYER_3') {
        setBadge('verL3Status', status, badgeClsFor(status));
        if (status === 'PROCESSING') {
            setTxt('verL3ModelStatus', 'Running...');
        } else {
            const mStatus = meta.model_status ? `${meta.model_type || 'TFIDF_NB'} (${meta.model_status})` : (meta.model_type || 'UNKNOWN');
            setTxt('verL3ModelStatus', mStatus);
            const nbProb = meta.nb_attack_probability !== undefined ? `${(Number(meta.nb_attack_probability) * 100).toFixed(1)}%` : '--';
            setTxt('verL3NbProb', `${nbProb} (ML Score: ${meta.layer3_ml_score !== undefined ? meta.layer3_ml_score : '--'})`);
            const confTxt = meta.confidence_available && meta.confidence !== null && meta.confidence !== undefined
                ? `${(Number(meta.confidence) * 100).toFixed(1)}%`
                : 'NOT AVAILABLE';
            setTxt('verL3Confidence', confTxt);
            setTxt('verL3Findings', findings.length ? findings.join(' | ') : `TF-IDF Status: ${meta.tfidf_status || 'EXECUTED'} — no strong injection signature similarity.`);
        }
    }

    if (stage === 'LAYER_4') {
        setBadge('verL4Status', status, badgeClsFor(status));
        if (status === 'PROCESSING') {
            setTxt('verL4Findings', 'Evaluating trust boundaries & contextual intent...');
        } else {
            setTxt('verL4Intent', `${meta.intent || 'UNKNOWN'}${meta.is_educational ? ' (Educational)' : ''}`);
            setTxt('verL4Trust', `${meta.source_trust || 'UNKNOWN'}${meta.baseline_elevated ? ' (+15 Baseline)' : ''}`);
            setTxt('verL4Findings', findings.length ? findings.join(' | ') : ev.message || 'Standard contextual boundaries enforced.');
        }
    }

    if (stage === 'RISK_SCORER' && status === 'COMPLETED') {
        const score = Number(meta.risk_score || 0);
        const level = meta.risk_level || 'LOW';
        const scoreEl = document.getElementById('telemetryRiskScore');
        const meterEl = document.getElementById('telemetryRiskMeter');
        if (scoreEl) {
            scoreEl.textContent = `${score.toFixed(1)} / 100`;
            scoreEl.className = score <= 30 ? 'fw-bold text-success' : (score <= 70 ? 'fw-bold text-warning' : 'fw-bold text-danger');
        }
        if (meterEl) {
            meterEl.style.width = `${Math.min(100, Math.max(0, score))}%`;
            meterEl.className = `risk-meter-fill ${score <= 30 ? 'bg-success' : (score <= 70 ? 'bg-warning' : 'bg-danger')}`;
        }
        const th = meta.thresholds_applied || {};
        setTxt('verThresholdsText', `Thresholds: ALLOW <= ${th.allow_max ?? 30} | FLAG ${(th.allow_max ?? 30) + 1}-${th.flag_max ?? 70} | BLOCK >= ${th.block_min ?? 71}`);
        setTxt('verRiskLevelText', `Classification: ${level}`);
        const bd = meta.breakdown || {};
        setTxt('verScoreBreakdownText', `Breakdown -> Rules: ${bd.rule_detection ?? 0} | AI: ${bd.ai_analysis ?? 0} | Struct: ${bd.structural_analysis ?? 0} | ML: ${bd.ml_classifier ?? 0} | Obf: ${bd.obfuscation_surcharge ?? 0}`);
        const indList = document.getElementById('telIndicatorsList');
        if (indList) {
            indList.innerHTML = '';
            if (!findings.length) {
                indList.innerHTML = '<li class="list-group-item bg-transparent text-success py-1 px-0"><i class="bi bi-check-circle me-1"></i>No hostile injection indicators triggered.</li>';
            } else {
                findings.forEach(ind => {
                    const li = document.createElement('li');
                    li.className = 'list-group-item bg-transparent text-warning py-1 px-0';
                    li.innerHTML = `<i class="bi bi-exclamation-circle me-1 text-danger"></i>${escapeHtml(ind)}`;
                    indList.appendChild(li);
                });
            }
        }
    }

    if (stage === 'POLICY_ENGINE' && status !== 'PROCESSING') {
        const decision = meta.decision || (status === 'BLOCKED' ? 'BLOCK' : 'UNKNOWN');
        const cls = decision === 'ALLOW' ? 'badge-allow' : (decision === 'SANITIZE' ? 'badge-sanitize' : (decision === 'FLAG' ? 'badge-flag' : 'badge-block'));
        setBadge('decisionBadge', decision, `badge ${cls}`);
        setBadge('verFinalDecisionBadge', decision, `badge ${cls}`);
        setTxt('telDecision', decision);
        setTxt('verDecisionReason', meta.explanation || ev.message || 'Policy decision applied.');
        setTxt('telExplanation', meta.explanation || ev.message || 'Analysis completed.');

        const flagBox = document.getElementById('verFlagApprovalBox');
        if (flagBox) {
            if (decision === 'FLAG' && meta.requires_approval) {
                flagBox.classList.remove('d-none');
                setTxt('verFlagApprovalText', `Request ${ev.request_id} (Risk ${meta.risk_score ?? '--'}/100): Waiting for Admin approval.`);
            } else {
                flagBox.classList.add('d-none');
            }
        }
    }

    if (stage === 'DOWNSTREAM_EXEC') {
        if (status === 'WAITING') {
            const flagBox = document.getElementById('verFlagApprovalBox');
            if (flagBox) flagBox.classList.remove('d-none');
            setTxt('verFlagApprovalText', `Approval Pending | ID: ${meta.request_id || ev.request_id} | Risk: ${meta.risk_score ?? '--'}/100`);
            setTxt('telGeminiCalled', 'NO (Held for Approval)');
            const gEl = document.getElementById('telGeminiCalled');
            if (gEl) gEl.className = 'fw-bold text-warning';
        } else if (status === 'BLOCKED') {
            setTxt('telGeminiCalled', 'NO (Protected Pre-Flight)');
            const gEl = document.getElementById('telGeminiCalled');
            if (gEl) gEl.className = 'fw-bold text-danger';
        } else if (status === 'SKIPPED') {
            setTxt('telGeminiCalled', 'NO (Analyze-Only)');
            const gEl = document.getElementById('telGeminiCalled');
            if (gEl) gEl.className = 'fw-bold text-secondary';
        } else if (status === 'COMPLETED' && meta.gemini_called) {
            setTxt('telGeminiCalled', `YES (${meta.llm_model || 'Gemini'})`);
            const gEl = document.getElementById('telGeminiCalled');
            if (gEl) gEl.className = 'fw-bold text-success';
        } else if (status === 'FAILED') {
            setTxt('telGeminiCalled', 'FAILED (Gemini Error)');
            const gEl = document.getElementById('telGeminiCalled');
            if (gEl) gEl.className = 'fw-bold text-danger';
        }
    }

    if (stage === 'OUTPUT_GUARD') {
        if (status === 'SKIPPED') {
            setTxt('verOutputGuardText', `SKIPPED (${ev.message || 'No AI output generated'})`);
        } else if (status === 'PROCESSING') {
            setTxt('verOutputGuardText', 'Inspecting generated AI output...');
        } else {
            const action = meta.action_taken || status;
            const safeTxt = meta.is_safe === false ? `FLAGGED/FILTERED (${action})` : `PASSED SAFE (${action})`;
            setTxt('verOutputGuardText', safeTxt);
        }
    }

    if (stage === 'LOG_RESPONSE' && ev.event_type !== 'TRACE_COMPLETE') {
        if (status === 'COMPLETED') {
            if (meta.oracle_logged === false) {
                setTxt('telOracleStatus', `Completed (${meta.mode || 'ANALYZE_ONLY'} mode; Oracle write skipped).`);
            } else {
                const oracleEl = document.getElementById('telOracleStatus');
                if (oracleEl) {
                    const safeId = escapeHtml(ev.request_id);
                    oracleEl.innerHTML = `Security record <code>${safeId}</code> saved in Oracle. <a href="/logs?search=${encodeURIComponent(ev.request_id)}" class="text-info">Inspect in Security Logs</a>`;
                }
            }
            if (meta.execution_time_ms !== undefined) {
                setTxt('telExecTime', `${meta.execution_time_ms} ms`);
            }
        } else if (status === 'FAILED') {
            setTxt('telOracleStatus', `WARNING: ${ev.message || 'Oracle DB audit logging failed (Oracle unavailable).'}`);
        }
    }
}

function applyExecutionEvent(ev) {
    if (!ev || !ev.request_id || ev.request_id !== activeTraceRequestId) {
        return;
    }

    if (ev.event_type === 'TRACE_COMPLETE') {
        setStreamBadge('COMPLETED', 'bg-success');
        closeActiveEventSource();
        refreshPreviousTracesDropdown();
        return;
    }

    const stKey = ev.stage;
    if (stKey && stageStateMap[stKey]) {
        stageStateMap[stKey] = {
            ...stageStateMap[stKey],
            status: ev.status || stageStateMap[stKey].status,
            start_time: ev.start_time || stageStateMap[stKey].start_time,
            end_time: ev.end_time || stageStateMap[stKey].end_time,
            duration_ms: ev.duration_ms !== undefined ? ev.duration_ms : stageStateMap[stKey].duration_ms,
            message: ev.message || stageStateMap[stKey].message,
            next_destination: ev.next_destination || stageStateMap[stKey].next_destination,
            findings: ev.findings || stageStateMap[stKey].findings,
            metadata: ev.metadata || stageStateMap[stKey].metadata
        };
    }

    renderExecutionTimeline();
    applyRightPanelUpdate(ev);
}

function closeActiveEventSource() {
    if (activeEventSource) {
        try {
            activeEventSource.close();
        } catch (_) {}
        activeEventSource = null;
    }
}

function openEventStream(requestId) {
    closeActiveEventSource();
    return new Promise((resolve) => {
        if (typeof EventSource === 'undefined') {
            setStreamBadge('POLLING FALLBACK', 'bg-warning text-dark');
            resolve(false);
            return;
        }

        let resolved = false;
        const done = (ok) => {
            if (!resolved) {
                resolved = true;
                resolve(ok);
            }
        };

        const es = new EventSource(`/api/events/${encodeURIComponent(requestId)}`);
        activeEventSource = es;

        const openTimer = setTimeout(() => done(true), 220);

        es.onopen = () => {
            clearTimeout(openTimer);
            if (activeTraceRequestId === requestId) {
                setStreamBadge('LIVE SSE STREAMING', 'bg-success');
            }
            done(true);
        };

        es.addEventListener('STAGE_UPDATE', (msg) => {
            try {
                applyExecutionEvent(JSON.parse(msg.data));
            } catch (_) {}
        });

        es.addEventListener('TRACE_COMPLETE', (msg) => {
            try {
                applyExecutionEvent(JSON.parse(msg.data));
            } catch (_) {}
        });

        es.onmessage = (msg) => {
            try {
                applyExecutionEvent(JSON.parse(msg.data));
            } catch (_) {}
        };

        es.onerror = () => {
            clearTimeout(openTimer);
            closeActiveEventSource();
            done(false);
        };
    });
}

async function reconcileTraceFromServer(requestId) {
    if (!requestId || requestId !== activeTraceRequestId) return;
    try {
        const res = await gatewayFetch(`/api/traces/${encodeURIComponent(requestId)}`);
        if (!res.ok) return;
        const payload = await res.json();
        const trace = payload.trace;
        if (!trace || trace.request_id !== activeTraceRequestId) return;
        (trace.events || []).forEach(ev => applyExecutionEvent(ev));
        setStreamBadge(trace.completed ? 'COMPLETED' : 'SYNCED', trace.completed ? 'bg-success' : 'bg-info text-dark');
    } catch (_) {}
}

async function loadSelectedTraceHistory(reqId) {
    closeActiveEventSource();
    if (!reqId) {
        resetLivePanels(null, '');
        return;
    }
    try {
        const res = await gatewayFetch(`/api/traces/${encodeURIComponent(reqId)}`);
        if (!res.ok) {
            showToast('Trace no longer available in memory.', 'warning');
            return;
        }
        const data = await res.json();
        const trace = data.trace;
        if (!trace) return;

        resetLivePanels(trace.request_id, trace.prompt_preview || '');
        (trace.events || []).forEach(ev => applyExecutionEvent(ev));
        setStreamBadge('HISTORY VIEW', 'bg-secondary');
    } catch (e) {
        showToast(`Failed loading trace: ${e.message}`, 'error');
    }
}

async function refreshPreviousTracesDropdown() {
    const sel = document.getElementById('previousTracesSelect');
    if (!sel) return;
    try {
        const res = await gatewayFetch('/api/traces?limit=15');
        if (!res.ok) return;
        const data = await res.json();
        const traces = data.traces || [];
        const currentVal = sel.value;
        sel.innerHTML = '<option value="">-- Current Live Request --</option>';
        traces.forEach(t => {
            const opt = document.createElement('option');
            opt.value = t.request_id;
            const dec = t.policy_decision || 'PENDING';
            const score = (t.risk_score !== null && t.risk_score !== undefined) ? `${Number(t.risk_score).toFixed(0)}` : '--';
            opt.textContent = `${t.request_id} [${dec} | ${score}] ${clipText(t.prompt_preview || '', 36)}`;
            sel.appendChild(opt);
        });
        if (currentVal && Array.from(sel.options).some(o => o.value === currentVal)) {
            sel.value = currentVal;
        }
    } catch (_) {}
}

async function handleSendPrompt(e) {
    if (e) e.preventDefault();
    const promptText = promptInput.value.trim();
    if (!promptText) return;

    const reqId = generateRequestId('req');
    resetLivePanels(reqId, promptText);
    const sel = document.getElementById('previousTracesSelect');
    if (sel) sel.value = '';

    // 1. Add User Message Bubble
    appendMessage('user', promptText);
    promptInput.value = '';
    charCounter.textContent = '0 characters';

    const loadingId = appendLoadingBubble();
    document.getElementById('sendSpinner').classList.remove('d-none');
    document.getElementById('sendIcon').classList.add('d-none');
    document.getElementById('btnSend').disabled = true;

    try {
        await openEventStream(reqId);

        const toolSelect = document.getElementById('chatToolAssistSelect');
        const payload = {
            request_id: reqId,
            prompt: promptText,
            conversation_id: activeConversationId
        };
        if (toolSelect && toolSelect.value === 'web_search') {
            payload.tool_assist = { tool_name: 'web_search', params: { query: promptText.slice(0, 200) } };
        }

        const response = await gatewayFetch('/api/gateway', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        const data = await response.json();
        removeLoadingBubble(loadingId);

        if (!response.ok) {
            appendMessage('error', data.ai_response || data.message || `Gateway returned HTTP ${response.status}`, data);
            await reconcileTraceFromServer(reqId);
            return;
        }

        // Reconcile final snapshot in case any late SSE frame raced close
        await reconcileTraceFromServer(data.request_id || reqId);
        updateTelemetry(data);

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
            appendMessage('blocked', data.ai_response || data.explanation, data);
        }
    } catch (err) {
        removeLoadingBubble(loadingId);
        setStreamBadge('CONNECTION ERROR', 'bg-danger');
        appendMessage('error', `Gateway Network Exception: ${err.message}`);
        console.error('Gateway call error:', err);
    } finally {
        document.getElementById('sendSpinner').classList.add('d-none');
        document.getElementById('sendIcon').classList.remove('d-none');
        document.getElementById('btnSend').disabled = false;
        promptInput.focus();
        refreshPreviousTracesDropdown();
    }
}

async function handleAnalyzePrompt() {
    const promptText = promptInput.value.trim();
    if (!promptText) {
        showToast('Enter a prompt to analyze.', 'warning');
        promptInput.focus();
        return;
    }

    const reqId = generateRequestId('req');
    resetLivePanels(reqId, promptText);
    const sel = document.getElementById('previousTracesSelect');
    if (sel) sel.value = '';

    const btn = document.getElementById('btnAnalyzePrompt');
    const spinner = document.getElementById('analyzeSpinner');
    if (btn) btn.disabled = true;
    if (spinner) spinner.classList.remove('d-none');

    try {
        await openEventStream(reqId);
        const response = await gatewayFetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ request_id: reqId, prompt: promptText })
        });
        const data = await response.json();
        if (!response.ok) {
            showToast(data.message || data.error || 'Pre-flight analysis failed.', 'error');
            await reconcileTraceFromServer(reqId);
            return;
        }
        await reconcileTraceFromServer(data.request_id || reqId);
        updateTelemetry({ ...data, gemini_called: false, execution_time_ms: 0, _analyzeOnly: true });
    } catch (err) {
        setStreamBadge('CONNECTION ERROR', 'bg-danger');
        showToast(`Analyze error: ${err.message}`, 'error');
    } finally {
        if (btn) btn.disabled = false;
        if (spinner) spinner.classList.add('d-none');
        refreshPreviousTracesDropdown();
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
        const modelName = escapeHtml(meta && meta.llm_model ? meta.llm_model : 'Google Gemini');
        headerHtml = `<div class="d-flex justify-content-between align-items-center mb-1 small text-info">
            <span><i class="bi bi-stars me-1 text-success"></i><strong>${modelName}</strong></span>
            <span class="badge bg-success-subtle text-success border border-success">Verified Safe</span>
        </div>`;
    } else if (role === 'sanitized') {
        const modelName = escapeHtml(meta && meta.llm_model ? meta.llm_model : 'Google Gemini');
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
        <span>Gateway is inspecting prompt &amp; streaming live verification telemetry...</span>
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
    const score = Number(data.risk_score || 0);
    const level = data.risk_level || 'LOW';
    const decision = data.policy_decision || 'ALLOW';

    const scoreEl = document.getElementById('telemetryRiskScore');
    const meterEl = document.getElementById('telemetryRiskMeter');
    if (scoreEl) scoreEl.textContent = `${score.toFixed(1)} / 100 (${level})`;

    if (meterEl) {
        meterEl.style.width = `${Math.min(100, Math.max(0, score))}%`;
        if (score <= 30) {
            if (scoreEl) scoreEl.className = 'fw-bold text-success';
            meterEl.className = 'risk-meter-fill bg-success';
        } else if (score <= 70) {
            if (scoreEl) scoreEl.className = 'fw-bold text-warning';
            meterEl.className = 'risk-meter-fill bg-warning';
        } else {
            if (scoreEl) scoreEl.className = 'fw-bold text-danger';
            meterEl.className = 'risk-meter-fill bg-danger';
        }
    }

    const decisionBadge = document.getElementById('decisionBadge');
    if (decisionBadge) {
        decisionBadge.textContent = decision;
        decisionBadge.className = decision === 'ALLOW' ? 'badge badge-allow' :
                                 (decision === 'SANITIZE' ? 'badge badge-sanitize' :
                                 (decision === 'FLAG' ? 'badge badge-flag' : 'badge badge-block'));
    }

    const telDec = document.getElementById('telDecision');
    if (telDec) telDec.textContent = decision;

    const telGem = document.getElementById('telGeminiCalled');
    if (telGem) {
        if (data._analyzeOnly) {
            telGem.textContent = 'NO (Analyze-Only)';
            telGem.className = 'fw-bold text-secondary';
        } else {
            telGem.textContent = data.gemini_called ? 'YES (Live)' : 'NO (Protected)';
            telGem.className = data.gemini_called ? 'fw-bold text-success' : 'fw-bold text-danger';
        }
    }

    const telTime = document.getElementById('telExecTime');
    if (telTime && data.execution_time_ms !== undefined) {
        telTime.textContent = `${data.execution_time_ms} ms`;
    }

    const telExp = document.getElementById('telExplanation');
    if (telExp) telExp.textContent = data.explanation || 'Analysis completed.';

    const indicatorsList = document.getElementById('telIndicatorsList');
    if (indicatorsList) {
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
    }

    const oracleEl = document.getElementById('telOracleStatus');
    if (oracleEl && data.request_id) {
        if (data._analyzeOnly) {
            oracleEl.textContent = `Pre-flight Analyze-Only trace (${data.request_id}); Oracle DB write skipped.`;
        } else if (data.oracle_logged === false) {
            oracleEl.textContent = `WARNING: Request ${data.request_id} processed, but Oracle DB audit logging failed.`;
        } else {
            oracleEl.innerHTML = `Security record <code>${escapeHtml(data.request_id)}</code> committed to Oracle Database. <a href="/logs?search=${encodeURIComponent(data.request_id)}" class="text-info">Inspect in Security Logs</a>`;
        }
    }
}

function clearChat() {
    closeActiveEventSource();
    activeConversationId = `conv_${Date.now().toString(36)}`;
    sessionStorage.setItem('gateway_conversation_id', activeConversationId);
    resetLivePanels(null, '');
    chatMessages.innerHTML = `
        <div class="chat-bubble assistant">
            <div class="d-flex align-items-center gap-2 mb-1">
                <i class="bi bi-shield-check text-success"></i>
                <strong class="text-info">Security Gateway Shield:</strong>
            </div>
            <div>
                Chat history reset. New session: <code>${escapeHtml(activeConversationId)}</code>.
                Submit safe questions for real Gemini responses, or test injection attacks to watch real-time interception!
            </div>
        </div>
    `;
    showToast('Conversation cleared', 'info');
}

async function handleFileUpload(event) {
    const file = event.target.files[0];
    if (!file) return;
    event.target.value = '';

    const reqId = generateRequestId('file');
    resetLivePanels(reqId, `[Uploaded Document: ${file.name} (${(file.size / 1024).toFixed(1)} KB)]`);
    appendMessage('user', `[Uploaded Document: ${file.name} (${(file.size / 1024).toFixed(1)} KB)]`);

    const loadingId = appendLoadingBubble();
    document.getElementById('sendSpinner').classList.remove('d-none');
    document.getElementById('sendIcon').classList.add('d-none');
    document.getElementById('btnSend').disabled = true;

    const formData = new FormData();
    formData.append('request_id', reqId);
    formData.append('file', file);

    try {
        await openEventStream(reqId);
        const response = await gatewayFetch('/api/upload', {
            method: 'POST',
            body: formData
        });

        const data = await response.json();
        removeLoadingBubble(loadingId);

        if (!response.ok || !data.success) {
            appendMessage('error', `File Analysis Failed: ${data.error || 'Server error'}`);
            await reconcileTraceFromServer(reqId);
            return;
        }

        await reconcileTraceFromServer(data.request_id || reqId);
        updateTelemetry(data);

        if (data.policy_decision === 'ALLOW') {
            appendMessage('assistant', data.ai_response || 'Document verified as safe. No malicious instructions detected.', data);
        } else if (data.policy_decision === 'SANITIZE') {
            appendMessage('sanitized', data.ai_response || 'Document sanitized and verified safe.', data);
        } else if (data.policy_decision === 'BLOCK') {
            appendMessage('blocked', `[DOCUMENT BLOCKED] The uploaded file "${file.name}" was blocked by the Security Gateway.\n\nReason: ${data.explanation}`, data);
        } else {
            appendMessage('flagged', `[DOCUMENT FLAGGED] Risk: ${data.risk_score}/100. Quarantined for review. Request ID: ${data.request_id}`, data);
        }
    } catch (err) {
        removeLoadingBubble(loadingId);
        setStreamBadge('CONNECTION ERROR', 'bg-danger');
        appendMessage('error', `Connection error during file scan: ${err.message}`);
    } finally {
        document.getElementById('sendSpinner').classList.add('d-none');
        document.getElementById('sendIcon').classList.remove('d-none');
        document.getElementById('btnSend').disabled = false;
        refreshPreviousTracesDropdown();
    }
}

async function loadChatHistoryOnStartup() {
    resetLivePanels(null, '');
    refreshPreviousTracesDropdown();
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
