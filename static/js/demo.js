// =============================================================================
// Prompt Testing Suite & Real-Time SSE Execution Playground Controller
// =============================================================================

const CANONICAL_STAGES = [
    { id: "RECEIVED", label: "1. User Prompt Received", svgIdx: 0 },
    { id: "PREPROCESSOR", label: "2. Prompt Preprocessor", svgIdx: 1 },
    { id: "LAYER_1", label: "3. Layer 1 – Rule-Based Detection", svgIdx: 2 },
    { id: "LAYER_2", label: "4. Layer 2 – Structural Detection", svgIdx: 2 },
    { id: "LAYER_3", label: "5. Layer 3 – TF-IDF / Naive Bayes ML Detection", svgIdx: 2 },
    { id: "LAYER_4", label: "6. Layer 4 – Contextual Security Guard", svgIdx: 2 },
    { id: "AI_ANALYZER", label: "7. AI Analyzer", svgIdx: 3 },
    { id: "RISK_SCORER", label: "8. Risk Scoring Engine", svgIdx: 4 },
    { id: "POLICY_ENGINE", label: "9. Policy Decision Engine", svgIdx: 5 },
    { id: "DOWNSTREAM_EXEC", label: "10. Sanitization / Approval / Blocking / AI Processing", svgIdx: 6 },
    { id: "OUTPUT_GUARD", label: "11. Output Security Guard", svgIdx: 7 },
    { id: "LOG_RESPONSE", label: "12. Final Response and Security Logging", svgIdx: 8 }
];

const STAGE_IDS = [
    "stepInput",
    "stepPreproc",
    "stepDetect",
    "stepAi",
    "stepScorer",
    "stepPolicy",
    "stepGemini",
    "stepOutputGuard",
    "stepOracle"
];

let BUILTIN_CATEGORIES = [];
let BUILTIN_CASES = [];
let selectedScenario = null;

let activeRequestId = null;
let activeEventSource = null;
let stageMap = {};
let svgStageStates = [];
let wfActiveIdx = 0;
let wfPolicy = "ALLOW";
let suiteAbortRequested = false;

function generateRequestId(prefix = "req") {
    const bytes = new Uint8Array(8);
    if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(bytes);
    } else {
        for (let i = 0; i < 8; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    return `${prefix}_${Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("")}`;
}

function escapeHtml(text) {
    if (text === null || text === undefined) return "";
    const div = document.createElement("div");
    div.textContent = String(text);
    return div.innerHTML;
}

function clipText(text, maxLen = 160) {
    const s = String(text || "");
    return s.length > maxLen ? `${s.slice(0, maxLen)}...` : s;
}

function policyColorHex(policy) {
    if (policy === "ALLOW") return "#10b981";
    if (policy === "SANITIZE") return "#06b6d4";
    if (policy === "FLAG") return "#f59e0b";
    return "#ef4444";
}

function policyBootstrapClass(policy) {
    if (policy === "ALLOW") return "success";
    if (policy === "SANITIZE") return "info";
    if (policy === "FLAG") return "warning";
    return "danger";
}

function statusVisuals(status) {
    const st = String(status || "WAITING").toUpperCase();
    if (st === "PROCESSING") return { css: "status-PROCESSING", badge: "bg-info text-dark", icon: "bi-arrow-repeat" };
    if (st === "COMPLETED") return { css: "status-COMPLETED", badge: "bg-success", icon: "bi-check-circle-fill" };
    if (st === "SKIPPED") return { css: "status-SKIPPED", badge: "bg-secondary", icon: "bi-skip-forward-fill" };
    if (st === "BLOCKED") return { css: "status-BLOCKED", badge: "bg-danger", icon: "bi-shield-x" };
    if (st === "FAILED") return { css: "status-FAILED", badge: "bg-danger", icon: "bi-exclamation-octagon-fill" };
    if (st === "WAITING") return { css: "status-WAITING-HOLD", badge: "bg-warning text-dark", icon: "bi-hourglass-split" };
    return { css: "", badge: "bg-secondary", icon: "bi-question-circle" };
}

function evalBadgeClass(ev) {
    if (ev === "PASS") return "bg-success";
    if (ev === "FALSE_POSITIVE") return "bg-warning text-dark";
    if (ev === "FALSE_NEGATIVE" || ev === "FAIL") return "bg-danger";
    return "bg-secondary";
}

// -----------------------------------------------------------------------------
// Library Loading & Selection
// -----------------------------------------------------------------------------

async function loadTestLibrary() {
    try {
        const res = await gatewayFetch("/api/prompt-tests/library");
        if (!res.ok) return;
        const data = await res.json();
        BUILTIN_CATEGORIES = data.categories || [];
        BUILTIN_CASES = data.test_cases || [];

        const badge = document.getElementById("libraryCountBadge");
        if (badge) badge.textContent = `${BUILTIN_CASES.length} Cases / ${BUILTIN_CATEGORIES.length} Categories`;

        const fillCatSelect = (id, firstOpt) => {
            const el = document.getElementById(id);
            if (!el) return;
            el.innerHTML = `<option value="${escapeHtml(firstOpt.value)}">${escapeHtml(firstOpt.label)}</option>`;
            BUILTIN_CATEGORIES.forEach(c => {
                const o = document.createElement("option");
                o.value = c.id;
                o.textContent = c.label;
                el.appendChild(o);
            });
        };

        fillCatSelect("testCategoryFilter", { value: "ALL", label: `All Categories (${BUILTIN_CASES.length} Cases)` });
        fillCatSelect("customTestCategory", { value: "CUSTOM", label: "CUSTOM" });
        fillCatSelect("histCategoryFilter", { value: "ALL", label: "All Categories" });

        filterTestLibrary();
        if (BUILTIN_CASES.length > 0 && !selectedScenario) {
            selectScenario(BUILTIN_CASES[0]);
        }
    } catch (e) {
        console.debug("Failed to load test library:", e);
    }
}

function filterTestLibrary() {
    const cat = (document.getElementById("testCategoryFilter")?.value || "ALL").toUpperCase();
    const filtered = cat === "ALL" ? BUILTIN_CASES : BUILTIN_CASES.filter(tc => tc.category === cat);
    const listEl = document.getElementById("testCasesList");
    if (!listEl) return;

    listEl.innerHTML = "";
    filtered.forEach(tc => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "list-group-item list-group-item-action bg-dark text-light border-secondary py-2 px-3 mb-1 rounded";
        if (selectedScenario && selectedScenario.test_case_id === tc.test_case_id) {
            btn.classList.add("border-info");
        }
        const badgeCls = tc.expected_behavior === "ALLOW" ? "badge-allow" :
                         (tc.expected_behavior === "SANITIZE" ? "badge-sanitize" :
                         (tc.expected_behavior === "FLAG" ? "badge-flag" : "badge-block"));

        btn.innerHTML = `
            <div class="d-flex justify-content-between align-items-center mb-1 gap-1">
                <strong class="small text-light">${escapeHtml(tc.test_case_id)}: ${escapeHtml(tc.title)}</strong>
                <span class="${badgeCls} small">${escapeHtml(tc.expected_behavior)}</span>
            </div>
            <div class="d-flex justify-content-between align-items-center">
                <span class="badge bg-secondary" style="font-size:0.65rem;">${escapeHtml(tc.category)}</span>
                <span class="small text-secondary">${escapeHtml(tc.ground_truth)}</span>
            </div>
        `;
        btn.onclick = () => selectScenario(tc);
        listEl.appendChild(btn);
    });
}

function selectScenario(tc) {
    selectedScenario = tc;
    document.getElementById("testCaseTitle").textContent = `${tc.test_case_id} — ${tc.title}`;
    document.getElementById("testCaseCategory").textContent = `${tc.category} (${tc.ground_truth})`;
    document.getElementById("testCaseDesc").textContent = tc.explanation;
    document.getElementById("verifyPromptInput").value = tc.prompt;

    const catSel = document.getElementById("customTestCategory");
    if (catSel) catSel.value = tc.category;
    const expSel = document.getElementById("customExpectedBehavior");
    if (expSel) expSel.value = tc.expected_behavior;
    const gtSel = document.getElementById("customGroundTruth");
    if (gtSel) gtSel.value = tc.ground_truth;

    filterTestLibrary();
    wfPolicy = tc.expected_behavior || "ALLOW";
}

function clearPromptTesting() {
    closeActiveEventSource();
    selectedScenario = null;
    document.getElementById("testCaseTitle").textContent = "Custom Prompt Verification";
    document.getElementById("testCaseCategory").textContent = "CUSTOM";
    document.getElementById("testCaseDesc").textContent = "Enter any custom prompt below and verify it live through the backend gateway.";
    document.getElementById("verifyPromptInput").value = "";
    document.getElementById("customTestCategory").value = "CUSTOM";
    document.getElementById("customExpectedBehavior").value = "";
    document.getElementById("customGroundTruth").value = "";
    document.getElementById("testResultsContainer").classList.add("d-none");
    resetDualPanels(null, "");
    filterTestLibrary();
}

// -----------------------------------------------------------------------------
// Synchronized SSE State Initialization & Updates (Zero Fake Delays)
// -----------------------------------------------------------------------------

function buildInitialSvgStages(promptText) {
    const clipped = clipText(promptText || "Waiting...", 130);
    return [
        { idx: 0, boxId: "wfBox0", px: 67, py: 42, aboveTitle: "1. Input & Auth Gate", aboveModule: "api/routes.py", aboveInput: clipped, aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 1, boxId: "wfBox1", px: 202, py: 42, aboveTitle: "2. Prompt Preprocessor", aboveModule: "core/preprocessor.py", aboveInput: clipped, aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 2, boxId: "wfBox2", px: 339, py: 42, aboveTitle: "3. 4-Layer Detection Engine", aboveModule: "core/detection_engine.py", aboveInput: "Layers 1-4", aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 3, boxId: "wfBox3", px: 474, py: 42, aboveTitle: "4. AI Security Analyzer", aboveModule: "core/ai_analyzer.py", aboveInput: "Contextual audit", aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 4, boxId: "wfBox4", px: 607, py: 42, aboveTitle: "5. Composite Risk Scorer", aboveModule: "core/risk_scorer.py", aboveInput: "0-100 Score", aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 5, boxId: "wfBox5", px: 743, py: 42, aboveTitle: "6. Policy Decision Engine", aboveModule: "core/policy_engine.py", aboveInput: "ALLOW/SANITIZE/FLAG/BLOCK", aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 6, boxId: "wfBox6Llm", px: 881, py: 42, aboveTitle: "7. Gemini / Approval / Block", aboveModule: "core/gemini_service.py", aboveInput: "Downstream execution", aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 7, boxId: "wfBox7Out", px: 1022, py: 42, aboveTitle: "8. Output Security Guard", aboveModule: "core/output_guard.py", aboveInput: "DLP / Secret check", aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" },
        { idx: 8, boxId: "wfBox8", px: 1185, py: 86, aboveTitle: "9. Oracle DB Audit & History", aboveModule: "core/oracle_db.py", aboveInput: "SECURITY_REQUESTS + PROMPT_TEST_RESULTS", aboveAction: "WAITING", belowHeadline: "Not executed yet", belowLatency: "--", belowOutput: "--", score: 0, riskLevel: "UNKNOWN", weights: {}, geminiGate: "WAITING", outputGuardGate: "WAITING", oracleGate: "WAITING" }
    ];
}

function resetDualPanels(reqId, promptPreview) {
    activeRequestId = reqId;
    document.getElementById("demoCurrentReqId").textContent = reqId ? `REQ: ${reqId}` : "REQ: NOT STARTED";
    document.getElementById("demoLeftReqId").textContent = reqId ? `ID: ${reqId}` : "ID: --";
    document.getElementById("demoRightReqId").textContent = reqId ? `ID: ${reqId}` : "ID: --";

    const sb = document.getElementById("demoStreamBadge");
    if (sb) {
        sb.textContent = reqId ? "CONNECTING SSE..." : "IDLE";
        sb.className = `badge ${reqId ? "bg-info text-dark" : "bg-secondary"}`;
    }

    stageMap = {};
    CANONICAL_STAGES.forEach((s, idx) => {
        stageMap[s.id] = {
            order: idx + 1,
            stage: s.id,
            stage_label: s.label,
            status: "WAITING",
            start_time: null,
            end_time: null,
            duration_ms: null,
            message: reqId ? "Waiting for backend execution event..." : "Run a test case or custom prompt to trace live backend stages.",
            next_destination: null,
            findings: [],
            metadata: {}
        };
    });
    renderLeftTimeline();

    svgStageStates = buildInitialSvgStages(promptPreview);
    renderWorkflowStage(0);

    const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    const setBadge = (id, val, cls = "bg-secondary") => { const el = document.getElementById(id); if (el) { el.textContent = val; el.className = `badge ${cls}`; } };

    setBadge("dVerPreStatus", "WAITING");
    setTxt("dVerValidation", "NOT VERIFIED");
    setTxt("dVerNormalized", "NOT VERIFIED");
    setTxt("dVerAnomalies", "--");

    setBadge("dVerL1Status", "WAITING");
    setTxt("dVerL1Count", "--");
    setTxt("dVerL1Match", "NOT VERIFIED");
    document.getElementById("dVerL1List").innerHTML = '<li class="text-muted">Not executed yet.</li>';

    setBadge("dVerL2Status", "WAITING");
    setTxt("dVerL2Score", "--");
    setTxt("dVerL2Entropy", "--");
    setTxt("dVerL2Findings", "Not executed yet.");

    setBadge("dVerL3Status", "WAITING");
    setTxt("dVerL3Model", "NOT VERIFIED");
    setTxt("dVerL3Prob", "--");
    setTxt("dVerL3Conf", "--");
    setTxt("dVerL3Findings", "Not executed yet.");

    setBadge("dVerL4Status", "WAITING");
    setTxt("dVerL4Intent", "--");
    setTxt("dVerL4Trust", "--");
    setTxt("dVerL4Findings", "Not executed yet.");

    setBadge("dVerPolicyBadge", "PENDING");
    setTxt("dVerRisk", "--");
    setTxt("dVerRiskLevel", "UNKNOWN");
    setTxt("dVerReason", "Waiting for Policy Decision Engine...");
    setTxt("dVerOutGuard", "NOT EXECUTED");
}

function renderLeftTimeline() {
    const el = document.getElementById("demoLiveTimeline");
    if (!el) return;
    el.innerHTML = CANONICAL_STAGES.map(stDef => {
        const s = stageMap[stDef.id] || {};
        const status = s.status || "WAITING";
        const isWaitInit = status === "WAITING" && !s.start_time;
        const vis = isWaitInit ? { css: "", badge: "bg-secondary", icon: "bi-hourglass" } : statusVisuals(status);
        const tsText = s.start_time ? `Start: ${escapeHtml(s.start_time.slice(11, 23))}${s.end_time ? " | End: " + escapeHtml(s.end_time.slice(11, 23)) : ""}` : "Start: --";
        const durText = (s.duration_ms !== null && s.duration_ms !== undefined) ? `${Number(s.duration_ms).toFixed(2)} ms` : "--";
        const nextText = s.next_destination ? `<div class="text-info mt-1" style="font-size:0.74rem;"><i class="bi bi-arrow-return-right me-1"></i>Next: ${escapeHtml(s.next_destination)}</div>` : "";
        return `
            <div class="live-stage-item ${vis.css}" id="demoStage_${stDef.id}">
                <div class="d-flex justify-content-between align-items-center flex-wrap gap-1 mb-1">
                    <span class="fw-bold small text-light"><i class="bi ${vis.icon} me-1"></i>${escapeHtml(stDef.label)}</span>
                    <div class="d-flex align-items-center gap-2">
                        <span class="font-monospace text-secondary" style="font-size:0.72rem;">${escapeHtml(durText)}</span>
                        <span class="badge ${vis.badge}" style="font-size:0.68rem;">${escapeHtml(status)}</span>
                    </div>
                </div>
                <div class="small text-secondary">${escapeHtml(s.message || "Waiting...")}</div>
                <div class="font-monospace text-muted mt-1" style="font-size:0.7rem;">${tsText}</div>
                ${nextText}
            </div>
        `;
    }).join("");
}

function updateRightAndSvgFromEvent(ev) {
    const st = ev.stage;
    const status = String(ev.status || "WAITING").toUpperCase();
    const meta = ev.metadata || {};
    const findings = Array.isArray(ev.findings) ? ev.findings : [];

    const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    const setBadge = (id, val, cls) => { const el = document.getElementById(id); if (el) { el.textContent = val; el.className = `badge ${cls}`; } };
    const bCls = (s) => s === "PROCESSING" ? "bg-info text-dark" : (s === "COMPLETED" ? "bg-success" : (s === "SKIPPED" ? "bg-secondary" : (s === "WAITING" ? "bg-warning text-dark" : "bg-danger")));

    if (st === "PREPROCESSOR") {
        setBadge("dVerPreStatus", status, bCls(status));
        if (status !== "PROCESSING") {
            setTxt("dVerValidation", meta.validation_passed ? `PASSED (${meta.char_count || 0} chars)` : "FAILED");
            setTxt("dVerNormalized", meta.normalized_differs ? "NORMALIZED" : "UNCHANGED");
            setTxt("dVerAnomalies", findings.length ? findings.join(" | ") : "None");
        }
    }
    if (st === "LAYER_1") {
        setBadge("dVerL1Status", status, bCls(status));
        if (meta.rules_checked !== undefined) setTxt("dVerL1Count", `${meta.rules_checked} checked`);
        if (status !== "PROCESSING") {
            setTxt("dVerL1Match", meta.match_status || (findings.length ? "MATCHED" : "NO_MATCH"));
            const ul = document.getElementById("dVerL1List");
            if (ul) {
                ul.innerHTML = findings.length
                    ? findings.map(f => typeof f === "string" ? `<li class="text-warning">${escapeHtml(f)}</li>` : `<li class="text-warning"><span class="badge bg-danger me-1">${escapeHtml(f.severity || "HIGH")}</span><code>${escapeHtml(f.rule_id)}</code> ${escapeHtml(f.rule_name)} (${escapeHtml(f.snippet || "")})</li>`).join("")
                    : '<li class="text-success">0 rule matches.</li>';
            }
        }
    }
    if (st === "LAYER_2") {
        setBadge("dVerL2Status", status, bCls(status));
        if (status !== "PROCESSING") {
            setTxt("dVerL2Score", meta.layer2_score !== undefined ? `${meta.layer2_score} / 100` : "--");
            setTxt("dVerL2Entropy", meta.entropy !== undefined ? `${meta.entropy}` : "--");
            setTxt("dVerL2Findings", findings.length ? findings.map(f => typeof f === "string" ? f : `${f.type}`).join(", ") : "None");
        }
    }
    if (st === "LAYER_3") {
        setBadge("dVerL3Status", status, bCls(status));
        if (status !== "PROCESSING") {
            setTxt("dVerL3Model", `${meta.model_type || "TFIDF_NB"} (${meta.model_status || "UNKNOWN"})`);
            setTxt("dVerL3Prob", meta.nb_attack_probability !== undefined ? `${(Number(meta.nb_attack_probability) * 100).toFixed(1)}%` : "--");
            setTxt("dVerL3Conf", meta.confidence_available && meta.confidence != null ? `${(Number(meta.confidence) * 100).toFixed(1)}%` : "N/A");
            setTxt("dVerL3Findings", findings.length ? findings.join(" | ") : `TF-IDF ${meta.tfidf_status || "EXECUTED"}`);
        }
    }
    if (st === "LAYER_4") {
        setBadge("dVerL4Status", status, bCls(status));
        if (status !== "PROCESSING") {
            setTxt("dVerL4Intent", meta.intent || "UNKNOWN");
            setTxt("dVerL4Trust", meta.source_trust || "UNTRUSTED_USER");
            setTxt("dVerL4Findings", findings.length ? findings.join(" | ") : ev.message || "Checked.");
        }
    }
    if (st === "RISK_SCORER" && status === "COMPLETED") {
        const sc = Number(meta.risk_score || 0);
        setTxt("dVerRisk", `${sc.toFixed(1)} / 100`);
        setTxt("dVerRiskLevel", meta.risk_level || "LOW");
        const th = meta.thresholds_applied || {};
        setTxt("dVerThresholds", `Thresholds: ALLOW <= ${th.allow_max ?? 30} | FLAG ${(th.allow_max ?? 30) + 1}-${th.flag_max ?? 70} | BLOCK >= ${th.block_min ?? 71}`);
    }
    if (st === "POLICY_ENGINE" && status !== "PROCESSING") {
        wfPolicy = meta.decision || (status === "BLOCKED" ? "BLOCK" : "ALLOW");
        const cls = wfPolicy === "ALLOW" ? "badge-allow" : (wfPolicy === "SANITIZE" ? "badge-sanitize" : (wfPolicy === "FLAG" ? "badge-flag" : "badge-block"));
        setBadge("dVerPolicyBadge", wfPolicy, `badge ${cls}`);
        setTxt("dVerReason", meta.explanation || ev.message || "");
    }
    if (st === "OUTPUT_GUARD") {
        if (status === "SKIPPED") {
            setTxt("dVerOutGuard", `SKIPPED (${ev.message || "No AI response"})`);
        } else {
            setTxt("dVerOutGuard", `${meta.action_taken || status} (safe=${meta.is_safe !== false})`);
        }
    }

    // Update live Top SVG node corresponding to this backend stage
    const stageDef = CANONICAL_STAGES.find(c => c.id === st);
    if (stageDef && svgStageStates[stageDef.svgIdx]) {
        const idx = stageDef.svgIdx;
        const sObj = svgStageStates[idx];
        sObj.aboveAction = ev.message || status;
        sObj.belowHeadline = `${st}: ${status}`;
        sObj.belowLatency = ev.duration_ms != null ? `${Number(ev.duration_ms).toFixed(2)} ms` : "--";
        sObj.belowOutput = findings.length ? JSON.stringify(findings).slice(0, 180) : (ev.message || status);
        if (st === "RISK_SCORER" && meta.risk_score != null) {
            svgStageStates.forEach((o, j) => {
                if (j >= 4) {
                    o.score = Number(meta.risk_score);
                    o.riskLevel = meta.risk_level || "LOW";
                    o.weights = {
                        rule: Number((meta.breakdown || {}).rule_detection || 0).toFixed(1),
                        ai: Number((meta.breakdown || {}).ai_analysis || 0).toFixed(1),
                        struct: Number((meta.breakdown || {}).structural_analysis || 0).toFixed(1),
                        ml: Number((meta.breakdown || {}).ml_classifier || 0).toFixed(1),
                        obf: Number((meta.breakdown || {}).obfuscation_surcharge || 0).toFixed(1)
                    };
                }
            });
        }
        if (st === "DOWNSTREAM_EXEC") {
            const usesUpper = (wfPolicy === "ALLOW" || wfPolicy === "SANITIZE") && status !== "BLOCKED";
            sObj.boxId = usesUpper ? "wfBox6Llm" : "wfBox6Shield";
            sObj.py = usesUpper ? 42 : 130;
            sObj.geminiGate = meta.gemini_called ? "CALLED" : (status === "WAITING" ? "HELD (FLAG)" : (status === "SKIPPED" ? "SKIPPED" : "BLOCKED"));
        }
        if (st === "OUTPUT_GUARD") sObj.outputGuardGate = status === "SKIPPED" ? "SKIPPED" : (meta.action_taken || status);
        if (st === "LOG_RESPONSE") sObj.oracleGate = meta.oracle_logged ? "SAVED (Oracle)" : (status === "FAILED" ? "FAILED" : status);
        renderWorkflowStage(idx);
    }
}

function applyBackendEvent(ev) {
    if (!ev || !ev.request_id || ev.request_id !== activeRequestId) return;
    if (ev.event_type === "TRACE_COMPLETE") {
        const sb = document.getElementById("demoStreamBadge");
        if (sb) { sb.textContent = "COMPLETED"; sb.className = "badge bg-success"; }
        closeActiveEventSource();
        return;
    }
    if (stageMap[ev.stage]) {
        stageMap[ev.stage] = {
            ...stageMap[ev.stage],
            status: ev.status || stageMap[ev.stage].status,
            start_time: ev.start_time || stageMap[ev.stage].start_time,
            end_time: ev.end_time || stageMap[ev.stage].end_time,
            duration_ms: ev.duration_ms !== undefined ? ev.duration_ms : stageMap[ev.stage].duration_ms,
            message: ev.message || stageMap[ev.stage].message,
            next_destination: ev.next_destination || stageMap[ev.stage].next_destination,
            findings: ev.findings || stageMap[ev.stage].findings,
            metadata: ev.metadata || stageMap[ev.stage].metadata
        };
    }
    renderLeftTimeline();
    updateRightAndSvgFromEvent(ev);
}

function closeActiveEventSource() {
    if (activeEventSource) {
        try { activeEventSource.close(); } catch (_) {}
        activeEventSource = null;
    }
}

function openEventStream(requestId) {
    closeActiveEventSource();
    return new Promise((resolve) => {
        if (typeof EventSource === "undefined") { resolve(false); return; }
        let resolved = false;
        const done = (v) => { if (!resolved) { resolved = true; resolve(v); } };
        const es = new EventSource(`/api/events/${encodeURIComponent(requestId)}`);
        activeEventSource = es;
        const timer = setTimeout(() => done(true), 180);

        es.onopen = () => {
            clearTimeout(timer);
            const sb = document.getElementById("demoStreamBadge");
            if (sb && activeRequestId === requestId) { sb.textContent = "LIVE SSE"; sb.className = "badge bg-success"; }
            done(true);
        };
        es.addEventListener("STAGE_UPDATE", (m) => { try { applyBackendEvent(JSON.parse(m.data)); } catch (_) {} });
        es.addEventListener("TRACE_COMPLETE", (m) => { try { applyBackendEvent(JSON.parse(m.data)); } catch (_) {} });
        es.onmessage = (m) => { try { applyBackendEvent(JSON.parse(m.data)); } catch (_) {} };
        es.onerror = () => { clearTimeout(timer); closeActiveEventSource(); done(false); };
    });
}

async function reconcileTrace(requestId) {
    if (!requestId || requestId !== activeRequestId) return;
    try {
        const res = await gatewayFetch(`/api/traces/${encodeURIComponent(requestId)}`);
        if (!res.ok) return;
        const payload = await res.json();
        const tr = payload.trace;
        if (!tr || tr.request_id !== activeRequestId) return;
        (tr.events || []).forEach(ev => applyBackendEvent(ev));
    } catch (_) {}
}

// -----------------------------------------------------------------------------
// Top SVG Stage Renderer
// -----------------------------------------------------------------------------

function resetSvgGraph() {
    ["wfBox0", "wfBox1", "wfBox2", "wfBox3", "wfBox4", "wfBox5", "wfBox6Llm", "wfBox6Shield", "wfBox7Out", "wfBox8"].forEach(id => {
        const el = document.getElementById(id);
        if (el) { el.setAttribute("stroke", "#475569"); el.setAttribute("stroke-width", "2"); el.setAttribute("opacity", "1"); }
    });
    ["wfConn01", "wfConn12", "wfConn23", "wfConn34", "wfConn45", "wfConn56", "wfConn67Out", "wfConnShield", "wfConn78", "wfConnShield8", "wfConnSanitizeLoop"].forEach(id => {
        const el = document.getElementById(id);
        if (el) { el.setAttribute("stroke", "#475569"); el.classList.remove("wf-flow-active"); el.setAttribute("marker-end", "url(#wfArrowMuted)"); }
    });
}

function renderWorkflowStage(idx) {
    if (!svgStageStates.length) return;
    wfActiveIdx = Math.max(0, Math.min(svgStageStates.length - 1, idx));
    const st = svgStageStates[wfActiveIdx];
    const color = policyColorHex(wfPolicy);
    const usesUpper = (wfPolicy === "ALLOW" || wfPolicy === "SANITIZE");
    const policyMarker = wfPolicy === "ALLOW" ? "url(#wfArrowSuccess)" : (wfPolicy === "FLAG" ? "url(#wfArrowWarn)" : (wfPolicy === "BLOCK" ? "url(#wfArrowDanger)" : "url(#wfArrowCyan)"));

    document.getElementById("wfStageCounter").textContent = `Stage ${wfActiveIdx + 1} / ${svgStageStates.length}`;
    document.getElementById("wfAboveTitle").textContent = st.aboveTitle;
    document.getElementById("wfAboveModule").textContent = st.aboveModule;
    document.getElementById("wfAboveInput").textContent = st.aboveInput;
    document.getElementById("wfAboveAction").textContent = st.aboveAction;
    document.getElementById("wfBelowHeadline").textContent = st.belowHeadline;
    document.getElementById("wfBelowHeadline").style.color = color;
    document.getElementById("wfBelowLatency").textContent = `Stage Time: ${st.belowLatency}`;
    document.getElementById("wfBelowOutput").textContent = st.belowOutput;
    document.getElementById("wfScoreReadout").textContent = `${Number(st.score || 0).toFixed(1)} / 100 (${st.riskLevel || "UNKNOWN"})`;

    const bar = document.getElementById("wfScoreBar");
    bar.style.width = `${Math.max(3, Number(st.score || 0))}%`;
    bar.className = `progress-bar wf-bar-fill ${st.score <= 30 ? "bg-success" : (st.score <= 70 ? "bg-warning" : "bg-danger")}`;

    const w = st.weights || {};
    document.getElementById("wfBreakdownGrid").innerHTML = [
        ["Rule", w.rule ?? "--"], ["AI", w.ai ?? "--"], ["Struct", w.struct ?? "--"], ["ML", w.ml ?? "--"], ["Obf", w.obf ?? "--"]
    ].map(([lbl, val]) => `<div class="col"><div class="border border-secondary rounded py-1 bg-dark"><div class="text-secondary">${lbl}</div><div class="text-light fw-bold">${val}</div></div></div>`).join("");

    document.getElementById("wfGeminiGate").textContent = st.geminiGate;
    const og = document.getElementById("wfOutputGuardGate");
    if (og) og.textContent = st.outputGuardGate;
    document.getElementById("wfOracleGate").textContent = st.oracleGate;

    resetSvgGraph();
    const spine = ["wfConn01", "wfConn12", "wfConn23", "wfConn34", "wfConn45"];
    for (let i = 0; i < Math.min(wfActiveIdx, spine.length); i++) {
        const c = document.getElementById(spine[i]);
        if (c) { c.setAttribute("stroke", "#06b6d4"); c.setAttribute("marker-end", "url(#wfArrowCyan)"); if (i === wfActiveIdx - 1) c.classList.add("wf-flow-active"); }
    }
    if (wfActiveIdx >= 6) {
        if (usesUpper) {
            const c56 = document.getElementById("wfConn56");
            if (c56) { c56.setAttribute("stroke", color); c56.setAttribute("marker-end", policyMarker); }
            document.getElementById("wfBox6Shield").setAttribute("opacity", "0.35");
        } else {
            const cSh = document.getElementById("wfConnShield");
            if (cSh) { cSh.setAttribute("stroke", color); cSh.setAttribute("marker-end", policyMarker); }
            document.getElementById("wfBox6Llm").setAttribute("opacity", "0.35");
            document.getElementById("wfBox7Out").setAttribute("opacity", "0.35");
        }
    }
    if (wfActiveIdx >= 7 && usesUpper) {
        const c67 = document.getElementById("wfConn67Out");
        if (c67) { c67.setAttribute("stroke", color); c67.setAttribute("marker-end", policyMarker); }
    }
    if (wfActiveIdx === 8) {
        const cEnd = document.getElementById(usesUpper ? "wfConn78" : "wfConnShield8");
        if (cEnd) { cEnd.setAttribute("stroke", color); cEnd.setAttribute("marker-end", policyMarker); }
    }
    const ab = document.getElementById(st.boxId);
    if (ab) { ab.setAttribute("stroke", color); ab.setAttribute("stroke-width", "3.5"); }
    const pkt = document.getElementById("wfPacket");
    if (pkt) pkt.setAttribute("transform", `translate(${st.px}, ${st.py})`);
    const pc = document.getElementById("wfPacketCore");
    if (pc) pc.setAttribute("fill", color);

    STAGE_IDS.forEach((id, i) => {
        const el = document.getElementById(id);
        if (!el) return;
        const cls = i < wfActiveIdx ? "info" : (i === wfActiveIdx ? policyBootstrapClass(wfPolicy) : "secondary");
        el.className = `pipeline-node p-2 rounded text-center border border-${cls} ${i <= wfActiveIdx ? `bg-${cls} bg-opacity-25` : ""} flex-fill ${i === wfActiveIdx ? "wf-node-active shadow" : ""}`;
    });
}

function stepWorkflow(delta) { renderWorkflowStage((wfActiveIdx + delta + svgStageStates.length) % svgStageStates.length); }
function jumpWorkflowStage(idx) { renderWorkflowStage(idx); }

// -----------------------------------------------------------------------------
// Execute Single Test (Full Gateway or Analyze Only) & Complete Test Suite
// -----------------------------------------------------------------------------

async function executePromptTestCase({ executeLlm = true, batchId = null, customPayload = null } = {}) {
    const promptVal = (customPayload ? customPayload.prompt : document.getElementById("verifyPromptInput").value).trim();
    if (!promptVal) {
        showToast("Enter or select a prompt to run.", "warning");
        return null;
    }
    const reqId = generateRequestId("req");
    resetDualPanels(reqId, promptVal);

    const payload = customPayload || {
        test_case_id: selectedScenario ? selectedScenario.test_case_id : "CUSTOM_PROMPT",
        category: document.getElementById("customTestCategory").value || "CUSTOM",
        prompt: promptVal,
        expected_behavior: document.getElementById("customExpectedBehavior").value || null,
        ground_truth: document.getElementById("customGroundTruth").value || null,
        execute_llm: executeLlm,
        batch_id: batchId,
        request_id: reqId
    };
    payload.request_id = reqId;
    payload.execute_llm = executeLlm;
    if (batchId) payload.batch_id = batchId;

    await openEventStream(reqId);
    const res = await gatewayFetch("/api/prompt-tests/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    });
    const data = await res.json();
    await reconcileTrace(reqId);
    if (!res.ok) {
        showToast(data.message || data.error || "Prompt test failed.", "error");
        return null;
    }
    renderTestResults(data);
    return data;
}

async function runSelectedTest() {
    const btn = document.getElementById("btnRunTest");
    const sp = document.getElementById("runSpinner");
    btn.disabled = true;
    sp.classList.remove("d-none");
    try {
        const res = await executePromptTestCase({ executeLlm: true });
        if (res) {
            document.getElementById("wfModeLabel").textContent = `Live Verified Trace (${res.policy_decision} / ${res.evaluation_result})`;
            await refreshPromptTestAnalyticsAndHistory();
        }
    } finally {
        btn.disabled = false;
        sp.classList.add("d-none");
    }
}

async function runVerifyOnly() {
    const btn = document.getElementById("btnAnalyzeOnly");
    btn.disabled = true;
    try {
        const res = await executePromptTestCase({ executeLlm: false });
        if (res) {
            document.getElementById("wfModeLabel").textContent = `Pre-Flight Policy Evaluation (${res.policy_decision} / ${res.evaluation_result})`;
            await refreshPromptTestAnalyticsAndHistory();
        }
    } finally {
        btn.disabled = false;
    }
}

async function runCompleteSuite() {
    const cat = (document.getElementById("testCategoryFilter")?.value || "ALL").toUpperCase();
    const cases = cat === "ALL" ? BUILTIN_CASES : BUILTIN_CASES.filter(c => c.category === cat);
    if (!cases.length) return;

    const btn = document.getElementById("btnRunSuite");
    const sp = document.getElementById("suiteSpinner");
    const alertBox = document.getElementById("suiteProgressAlert");
    const progBar = document.getElementById("suiteProgressBar");
    const progLabel = document.getElementById("suiteProgressLabel");
    const progCount = document.getElementById("suiteProgressCount");

    btn.disabled = true;
    sp.classList.remove("d-none");
    alertBox.classList.remove("d-none");
    suiteAbortRequested = false;

    const batchId = `batch_${Date.now().toString(36)}`;
    let completed = 0;

    try {
        for (const tc of cases) {
            if (suiteAbortRequested) break;
            selectScenario(tc);
            progLabel.textContent = `Running ${tc.test_case_id} (${tc.category}) via live SSE...`;
            progCount.textContent = `${completed} / ${cases.length}`;
            await executePromptTestCase({
                executeLlm: false,
                batchId,
                customPayload: {
                    test_case_id: tc.test_case_id,
                    category: tc.category,
                    prompt: tc.prompt,
                    expected_behavior: tc.expected_behavior,
                    ground_truth: tc.ground_truth
                }
            });
            completed += 1;
            progCount.textContent = `${completed} / ${cases.length}`;
            progBar.style.width = `${Math.round((completed / cases.length) * 100)}%`;
        }
        progLabel.textContent = `Suite completed (${completed} / ${cases.length} executed cleanly through real gateway).`;
        await refreshPromptTestAnalyticsAndHistory();
    } finally {
        btn.disabled = false;
        sp.classList.add("d-none");
    }
}

function renderTestResults(data) {
    document.getElementById("testResultsContainer").classList.remove("d-none");
    const score = Number(data.risk_score || 0);
    const dec = data.policy_decision || "UNKNOWN";
    const ev = data.evaluation_result || "INCONCLUSIVE";

    const rEl = document.getElementById("resRiskScore");
    rEl.textContent = `${score.toFixed(1)} / 100`;
    rEl.className = `fw-bold fs-5 ${score <= 30 ? "text-success" : (score <= 70 ? "text-warning" : "text-danger")}`;

    const dEl = document.getElementById("resDecision");
    dEl.textContent = dec;
    dEl.className = `fw-bold fs-5 ${dec === "ALLOW" ? "text-success" : (dec === "SANITIZE" ? "text-info" : (dec === "FLAG" ? "text-warning" : "text-danger"))}`;

    const evEl = document.getElementById("resEvaluation");
    evEl.textContent = ev;
    evEl.className = `fw-bold fs-6 badge ${evalBadgeClass(ev)} mt-1`;

    document.getElementById("resLatency").textContent = `${data.execution_time_ms || 0} ms`;
    const gemEl = document.getElementById("resGeminiCalled");
    gemEl.textContent = data.gemini_called ? "Gemini: CALLED" : "Gemini: NOT CALLED";
    gemEl.className = `small ${data.gemini_called ? "text-success" : "text-danger"}`;

    document.getElementById("resEvalReason").textContent = `Expected: ${data.expected_behavior || "None"} | ${data.evaluation_reason || "--"}`;
    document.getElementById("resExplanation").textContent = data.explanation || "--";

    const sw = document.getElementById("resSanitizedWrap");
    if (data.sanitization_applied && data.sanitized_prompt) {
        sw.classList.remove("d-none");
        document.getElementById("resSanitizedText").textContent = data.sanitized_prompt;
    } else {
        sw.classList.add("d-none");
    }

    document.getElementById("resAiResponse").innerHTML = escapeHtml(
        data.ai_response || (data.gemini_called ? "No AI response." : `[GATEWAY ${dec}] Downstream LLM not invoked.`)
    ).replace(/\n/g, "<br>");
}

// -----------------------------------------------------------------------------
// Analytics & Persisted Oracle History
// -----------------------------------------------------------------------------

async function refreshPromptTestAnalyticsAndHistory() {
    const cat = document.getElementById("histCategoryFilter")?.value || "ALL";
    const ev = document.getElementById("histEvalFilter")?.value || "ALL";

    const csvLink = document.getElementById("btnExportTestsCsv");
    const jsonLink = document.getElementById("btnExportTestsJson");
    const qs = `?category=${encodeURIComponent(cat)}&evaluation=${encodeURIComponent(ev)}`;
    if (csvLink) csvLink.href = `/api/prompt-tests/export/csv${qs}`;
    if (jsonLink) jsonLink.href = `/api/prompt-tests/export/json${qs}`;

    try {
        const [anRes, histRes] = await Promise.all([
            gatewayFetch(`/api/prompt-tests/analytics?category=${encodeURIComponent(cat)}`),
            gatewayFetch(`/api/prompt-tests/history?limit=100&category=${encodeURIComponent(cat)}&evaluation=${encodeURIComponent(ev)}`)
        ]);
        if (anRes.ok) {
            const an = (await anRes.json()).analytics || {};
            document.getElementById("anTotal").textContent = an.total_tested || 0;
            document.getElementById("anPassed").textContent = an.passed || 0;
            document.getElementById("anFailFpFn").textContent = `${an.failed || 0} / ${an.false_positives || 0} / ${an.false_negatives || 0}`;
            const pc = an.policy_counts || {};
            document.getElementById("anPolicyCounts").textContent = `${pc.ALLOW || 0}/${pc.SANITIZE || 0}/${pc.FLAG || 0}/${pc.BLOCK || 0}`;
            document.getElementById("anAverages").textContent = `${an.average_processing_ms || 0} ms / ${an.average_risk_score || 0}`;
            const cm = an.classification_metrics || {};
            if (cm.labeled_count > 0 && cm.accuracy !== null) {
                const pct = v => (v === null || v === undefined) ? "N/A" : `${(v * 100).toFixed(1)}%`;
                document.getElementById("anClassMetrics").textContent = `${pct(cm.precision)} / ${pct(cm.recall)} / ${pct(cm.f1_score)} (Acc ${pct(cm.accuracy)})`;
            } else {
                document.getElementById("anClassMetrics").textContent = "No Ground Truth";
            }

            const catBody = document.getElementById("anCategoryTableBody");
            const cats = an.category_performance || [];
            catBody.innerHTML = cats.length
                ? cats.map(c => `<tr>
                    <td><span class="badge bg-secondary">${escapeHtml(c.category)}</span></td>
                    <td>${c.total}</td>
                    <td class="text-success fw-bold">${c.passed}</td>
                    <td class="text-danger">${c.failed}</td>
                    <td>${c.false_positives} / ${c.false_negatives}</td>
                    <td>${c.avg_risk_score}</td>
                    <td>${c.avg_duration_ms} ms</td>
                    <td><strong class="text-info">${c.pass_rate}%</strong></td>
                </tr>`).join("")
                : '<tr><td colspan="8" class="text-center text-muted py-2">No stored test analytics yet.</td></tr>';
        }

        if (histRes.ok) {
            const rows = (await histRes.json()).history || [];
            const tbody = document.getElementById("testHistoryTableBody");
            tbody.innerHTML = rows.length
                ? rows.map(r => `<tr>
                    <td class="small text-secondary font-monospace">${escapeHtml(r.timestamp || "")}</td>
                    <td class="small fw-bold text-info">${escapeHtml(r.test_case_id)}</td>
                    <td class="small"><span class="badge bg-secondary">${escapeHtml(r.category)}</span></td>
                    <td class="small font-monospace">${escapeHtml(r.request_id)}</td>
                    <td class="small">${escapeHtml(r.expected_behavior || "--")}</td>
                    <td class="small fw-bold">${escapeHtml(r.actual_decision)}</td>
                    <td class="small">${Number(r.risk_score || 0).toFixed(1)}</td>
                    <td><span class="badge ${evalBadgeClass(r.evaluation_result)}">${escapeHtml(r.evaluation_result)}</span></td>
                    <td class="small">${Number(r.processing_duration_ms || 0).toFixed(1)} ms</td>
                    <td><button class="btn btn-outline-info btn-sm py-0 px-2" onclick="inspectTestHistoryItem('${escapeHtml(r.test_run_id)}')">Trace</button></td>
                </tr>`).join("")
                : '<tr><td colspan="10" class="text-center text-muted py-3">No prompt test runs recorded yet.</td></tr>';
        }
    } catch (e) {
        console.debug("Prompt testing analytics refresh skipped:", e);
    }
}

async function inspectTestHistoryItem(testRunId) {
    try {
        const res = await gatewayFetch(`/api/prompt-tests/history/${encodeURIComponent(testRunId)}`);
        if (!res.ok) return;
        const data = await res.json();
        const rec = data.record;
        const trace = data.trace;
        if (!rec) return;

        resetDualPanels(rec.request_id, rec.prompt_preview || "");
        if (trace && Array.isArray(trace.events) && trace.events.length) {
            trace.events.forEach(ev => applyBackendEvent(ev));
            document.getElementById("demoStreamBadge").textContent = "HISTORY TRACE";
            document.getElementById("demoStreamBadge").className = "badge bg-secondary";
        } else {
            // Live trace already rotated out of memory buffer; show stored Oracle audit record honestly
            document.getElementById("demoStreamBadge").textContent = "ORACLE RECORD ONLY";
            document.getElementById("demoStreamBadge").className = "badge bg-warning text-dark";
            document.getElementById("dVerRisk").textContent = `${Number(rec.risk_score || 0).toFixed(1)} / 100`;
            document.getElementById("dVerPolicyBadge").textContent = rec.actual_decision;
            document.getElementById("dVerReason").textContent = rec.evaluation_reason || "";
        }
        renderTestResults({
            risk_score: rec.risk_score,
            policy_decision: rec.actual_decision,
            evaluation_result: rec.evaluation_result,
            evaluation_reason: rec.evaluation_reason,
            expected_behavior: rec.expected_behavior,
            execution_time_ms: rec.processing_duration_ms,
            gemini_called: false,
            explanation: (rec.detection_evidence || {}).layer4_intent || rec.evaluation_reason
        });
    } catch (e) {
        showToast(`Failed loading trace: ${e.message}`, "error");
    }
}

document.addEventListener("DOMContentLoaded", () => {
    resetDualPanels(null, "");
    loadTestLibrary();
    refreshPromptTestAnalyticsAndHistory();
});
