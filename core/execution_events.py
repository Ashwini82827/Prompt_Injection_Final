"""
Real-time per-request Execution Event Broker for Prompt Injection Security Gateway.

Tracks genuine execution transitions emitted inline by Preprocessor, 4-Layer Detection
Engine, AI Analyzer, Risk Scorer, Policy Engine, Gemini/Downstream routing, Output
Security Guard, and Oracle DB logging.

Supports Server-Sent Events (SSE) subscriptions, late-subscriber replay, bounded
trace retention for inspecting consecutive/previous requests without mixing streams,
and privacy-safe payload handling.
"""

from collections import OrderedDict
import copy
from datetime import datetime, timezone
import queue
import re
import threading
import time
from typing import Any, Callable, Dict, Generator, List, Optional, Set
import uuid


CANONICAL_STAGES: List[Dict[str, str]] = [
    {"id": "RECEIVED", "label": "1. User Prompt Received"},
    {"id": "PREPROCESSOR", "label": "2. Prompt Preprocessor"},
    {"id": "LAYER_1", "label": "3. Layer 1 – Rule-Based Detection"},
    {"id": "LAYER_2", "label": "4. Layer 2 – Structural Detection"},
    {"id": "LAYER_3", "label": "5. Layer 3 – TF-IDF / Naive Bayes ML Detection"},
    {"id": "LAYER_4", "label": "6. Layer 4 – Contextual Security Guard"},
    {"id": "AI_ANALYZER", "label": "7. AI Analyzer"},
    {"id": "RISK_SCORER", "label": "8. Risk Scoring Engine"},
    {"id": "POLICY_ENGINE", "label": "9. Policy Decision Engine"},
    {"id": "DOWNSTREAM_EXEC", "label": "10. Sanitization / Approval / Blocking / AI Processing"},
    {"id": "OUTPUT_GUARD", "label": "11. Output Security Guard"},
    {"id": "LOG_RESPONSE", "label": "12. Final Response and Security Logging"},
]

STAGE_LABELS: Dict[str, str] = {s["id"]: s["label"] for s in CANONICAL_STAGES}

VALID_STAGE_STATUSES = {
    "WAITING",
    "PROCESSING",
    "COMPLETED",
    "SKIPPED",
    "FAILED",
    "BLOCKED",
}

_VALID_REQ_ID_RE = re.compile(r"^(req|file)_[a-zA-Z0-9_-]{8,32}$")


def normalize_request_id(candidate: Optional[str], prefix: str = "req") -> str:
    """Validate client-provided correlation ID or generate a fresh request_id."""
    if isinstance(candidate, str):
        cleaned = candidate.strip()
        if _VALID_REQ_ID_RE.match(cleaned):
            return cleaned
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def _utc_iso(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _make_initial_stages() -> Dict[str, Dict[str, Any]]:
    stages: Dict[str, Dict[str, Any]] = {}
    for idx, st in enumerate(CANONICAL_STAGES, start=1):
        stages[st["id"]] = {
            "order": idx,
            "stage": st["id"],
            "stage_label": st["label"],
            "status": "WAITING",
            "start_time": None,
            "end_time": None,
            "duration_ms": None,
            "message": "Waiting in gateway pipeline.",
            "next_destination": None,
            "findings": [],
            "metadata": {},
        }
    return stages


class ExecutionEventBroker:
    """Thread-safe event bus and per-request trace store for live SSE streaming."""

    def __init__(self, max_traces: int = 200):
        self.max_traces = max(20, int(max_traces))
        self._lock = threading.RLock()
        self._traces: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._subscribers: Dict[str, Set[queue.Queue]] = {}

    def _ensure_trace_unlocked(
        self,
        request_id: str,
        source_app: str = "WEB_CHAT",
        prompt_preview: str = "",
    ) -> Dict[str, Any]:
        trace = self._traces.get(request_id)
        if trace is None:
            while len(self._traces) >= self.max_traces:
                old_id, _ = self._traces.popitem(last=False)
                self._subscribers.pop(old_id, None)
            trace = {
                "request_id": request_id,
                "source_app": source_app,
                "prompt_preview": prompt_preview,
                "created_at": _utc_iso(),
                "completed": False,
                "event_seq": 0,
                "stages": _make_initial_stages(),
                "events": [],
                "summary": {},
            }
            self._traces[request_id] = trace
        else:
            if source_app:
                trace["source_app"] = source_app
            if prompt_preview:
                trace["prompt_preview"] = prompt_preview
        return trace

    def start_trace(
        self,
        request_id: str,
        source_app: str = "WEB_CHAT",
        prompt_preview: str = "",
        privacy_redact: bool = False,
    ) -> str:
        """Initialize trace state for a new request while keeping early SSE subscribers."""
        req_id = normalize_request_id(request_id)
        safe_preview = "[REDACTED FOR PRIVACY]" if privacy_redact else str(prompt_preview or "")[:240]
        with self._lock:
            self._ensure_trace_unlocked(
                req_id,
                source_app=str(source_app or "WEB_CHAT")[:64],
                prompt_preview=safe_preview,
            )
        return req_id

    def make_callback(self, request_id: str) -> Callable[[Dict[str, Any]], None]:
        """Return an inline callback suitable for passing into core pipeline engines."""
        def _callback(payload: Dict[str, Any]) -> None:
            if not isinstance(payload, dict):
                return
            self.emit(
                request_id=request_id,
                stage=str(payload.get("stage") or "RECEIVED"),
                status=str(payload.get("status") or "PROCESSING"),
                message=str(payload.get("message") or ""),
                duration_ms=payload.get("duration_ms"),
                findings=payload.get("findings"),
                metadata=payload.get("metadata"),
                next_destination=payload.get("next_destination"),
                event_type=str(payload.get("event_type") or "STAGE_UPDATE"),
            )
        return _callback

    def emit(
        self,
        request_id: str,
        stage: str,
        status: str,
        message: str,
        *,
        duration_ms: Optional[float] = None,
        findings: Optional[List[Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        next_destination: Optional[str] = None,
        event_type: str = "STAGE_UPDATE",
    ) -> Dict[str, Any]:
        """Record a real execution event and broadcast it to SSE subscribers."""
        norm_status = str(status or "PROCESSING").upper()
        if norm_status not in VALID_STAGE_STATUSES:
            norm_status = "PROCESSING"

        now = time.time()
        now_iso = _utc_iso(now)

        with self._lock:
            trace = self._ensure_trace_unlocked(request_id)
            trace["event_seq"] += 1
            seq = trace["event_seq"]
            event_id = f"evt_{seq:04d}_{uuid.uuid4().hex[:6]}"

            stage_entry = trace["stages"].get(stage)
            if stage_entry is None:
                stage_entry = {
                    "order": len(trace["stages"]) + 1,
                    "stage": stage,
                    "stage_label": STAGE_LABELS.get(stage, stage),
                    "status": "WAITING",
                    "start_time": None,
                    "end_time": None,
                    "duration_ms": None,
                    "message": "",
                    "next_destination": None,
                    "findings": [],
                    "metadata": {},
                }
                trace["stages"][stage] = stage_entry

            if norm_status == "PROCESSING":
                stage_entry["_start_perf"] = time.perf_counter()
                stage_entry["start_time"] = now_iso
                stage_entry["end_time"] = None
                stage_entry["duration_ms"] = None
            else:
                if not stage_entry.get("start_time"):
                    stage_entry["start_time"] = now_iso
                stage_entry["end_time"] = now_iso
                if duration_ms is not None:
                    stage_entry["duration_ms"] = round(float(duration_ms), 2)
                elif stage_entry.get("_start_perf") is not None:
                    stage_entry["duration_ms"] = round(
                        (time.perf_counter() - float(stage_entry["_start_perf"])) * 1000.0, 2
                    )
                elif stage_entry.get("duration_ms") is None:
                    stage_entry["duration_ms"] = 0.0

            stage_entry["status"] = norm_status
            stage_entry["message"] = str(message or "")
            if next_destination is not None:
                stage_entry["next_destination"] = next_destination
            if findings is not None:
                stage_entry["findings"] = copy.deepcopy(findings)
            if metadata is not None:
                merged = dict(stage_entry.get("metadata") or {})
                merged.update(copy.deepcopy(metadata))
                stage_entry["metadata"] = merged

            event_record = {
                "request_id": request_id,
                "event_id": event_id,
                "stage": stage,
                "stage_label": STAGE_LABELS.get(stage, stage),
                "event_type": event_type,
                "status": norm_status,
                "timestamp": now_iso,
                "start_time": stage_entry.get("start_time"),
                "end_time": stage_entry.get("end_time"),
                "duration_ms": stage_entry.get("duration_ms"),
                "message": str(message or ""),
                "next_destination": stage_entry.get("next_destination"),
                "findings": copy.deepcopy(findings if findings is not None else stage_entry.get("findings", [])),
                "metadata": copy.deepcopy(stage_entry.get("metadata", {})),
            }
            trace["events"].append(event_record)

            subs = list(self._subscribers.get(request_id, ()))

        for sub_q in subs:
            try:
                sub_q.put_nowait(event_record)
            except queue.Full:
                pass

        return event_record

    def finish_trace(self, request_id: str, final_summary: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Mark request execution completed and signal all SSE listeners to close."""
        now_iso = _utc_iso()
        with self._lock:
            trace = self._ensure_trace_unlocked(request_id)
            trace["completed"] = True
            trace["summary"] = copy.deepcopy(final_summary or {})
            trace["event_seq"] += 1
            complete_event = {
                "request_id": request_id,
                "event_id": f"evt_{trace['event_seq']:04d}_end",
                "stage": "LOG_RESPONSE",
                "stage_label": STAGE_LABELS["LOG_RESPONSE"],
                "event_type": "TRACE_COMPLETE",
                "status": trace["stages"]["LOG_RESPONSE"]["status"],
                "timestamp": now_iso,
                "duration_ms": trace["summary"].get("execution_time_ms"),
                "message": "Gateway execution trace finished.",
                "findings": [],
                "metadata": copy.deepcopy(trace["summary"]),
            }
            trace["events"].append(complete_event)
            subs = list(self._subscribers.get(request_id, ()))

        for sub_q in subs:
            try:
                sub_q.put_nowait(complete_event)
            except queue.Full:
                pass

        return complete_event

    def subscribe(self, request_id: str, timeout_s: float = 45.0) -> Generator[Optional[Dict[str, Any]], None, None]:
        """
        Subscribe to real-time execution events for one request_id.
        Replays buffered events atomically first; yields None as periodic keepalive.
        """
        req_id = normalize_request_id(request_id)
        sub_q: queue.Queue = queue.Queue(maxsize=256)

        with self._lock:
            trace = self._traces.get(req_id)
            replay = list(trace["events"]) if trace else []
            already_completed = bool(trace and trace.get("completed"))
            if not already_completed:
                self._subscribers.setdefault(req_id, set()).add(sub_q)

        try:
            for ev in replay:
                yield ev
                if ev.get("event_type") == "TRACE_COMPLETE":
                    return

            if already_completed:
                return

            deadline = time.time() + max(5.0, float(timeout_s))
            while time.time() < deadline:
                wait_slice = min(10.0, max(0.2, deadline - time.time()))
                try:
                    ev = sub_q.get(timeout=wait_slice)
                except queue.Empty:
                    yield None
                    continue
                yield ev
                if ev.get("event_type") == "TRACE_COMPLETE":
                    return
        finally:
            with self._lock:
                subs = self._subscribers.get(req_id)
                if subs is not None:
                    subs.discard(sub_q)
                    if not subs:
                        self._subscribers.pop(req_id, None)

    def _clean_stages(self, stages: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        cleaned = {}
        for k, v in stages.items():
            entry = {sk: sv for sk, sv in v.items() if not sk.startswith("_")}
            cleaned[k] = copy.deepcopy(entry)
        return cleaned

    def get_trace(self, request_id: str, redact_prompt: bool = False) -> Optional[Dict[str, Any]]:
        """Return full isolated snapshot for a request_id."""
        with self._lock:
            trace = self._traces.get(request_id)
            if not trace:
                return None
            return {
                "request_id": trace["request_id"],
                "source_app": trace["source_app"],
                "prompt_preview": "[REDACTED FOR PRIVACY]" if redact_prompt else trace["prompt_preview"],
                "created_at": trace["created_at"],
                "completed": trace["completed"],
                "stages": self._clean_stages(trace["stages"]),
                "events": copy.deepcopy(trace["events"]),
                "summary": copy.deepcopy(trace["summary"]),
            }

    def list_traces(self, limit: int = 15, redact_prompt: bool = False) -> List[Dict[str, Any]]:
        """List recent traces in reverse chronological order without exposing private bodies."""
        max_items = max(1, min(100, int(limit)))
        with self._lock:
            recent = list(reversed(list(self._traces.values())))[:max_items]
            return [
                {
                    "request_id": t["request_id"],
                    "source_app": t["source_app"],
                    "prompt_preview": "[REDACTED FOR PRIVACY]" if redact_prompt else t["prompt_preview"],
                    "created_at": t["created_at"],
                    "completed": t["completed"],
                    "policy_decision": t["summary"].get("policy_decision"),
                    "risk_score": t["summary"].get("risk_score"),
                    "gemini_called": t["summary"].get("gemini_called"),
                    "mode": t["summary"].get("mode"),
                }
                for t in recent
            ]
