from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SourceType(str, Enum):
    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    TRUSTED_DEVELOPER = "TRUSTED_DEVELOPER"
    UNTRUSTED_USER = "UNTRUSTED_USER"
    UNTRUSTED_DOCUMENT = "UNTRUSTED_DOCUMENT"
    UNTRUSTED_WEB = "UNTRUSTED_WEB"
    UNTRUSTED_TOOL_OUTPUT = "UNTRUSTED_TOOL_OUTPUT"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class PolicyDecisionType(str, Enum):
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"
    SANITIZE = "SANITIZE"


class FlagMode(str, Enum):
    MONITOR_ONLY = "MONITOR_ONLY"
    HOLD_FOR_APPROVAL = "HOLD_FOR_APPROVAL"


class DetectionFindingItem(BaseModel):
    finding_id: str
    layer: str  # RULE | STRUCTURAL | ML | CONTEXTUAL
    category: str
    severity: Severity
    explanation: str
    matched_indicator: Optional[str] = None
    location: Optional[str] = None
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    weight: float = Field(ge=0.0, le=100.0, default=0.0)


class EncodedSegment(BaseModel):
    encoding_type: str  # BASE64 | HEX | URL_ENCODING | UNICODE_ESCAPE
    encoded_excerpt: str
    decoded_preview: Optional[str] = None
    location: str
    contains_instruction_cue: bool = False


class PreprocessResult(BaseModel):
    valid: bool = True
    validation_error: Optional[str] = None
    original_prompt: str = ""
    normalized_prompt: str = ""
    analysis_text: str = ""  # normalized + safely annotated decoded previews (never executes)
    char_count: int = 0
    word_count: int = 0
    unusual_unicode: List[str] = Field(default_factory=list)
    zero_width_chars: List[str] = Field(default_factory=list)
    bidi_chars: List[str] = Field(default_factory=list)
    homoglyphs: List[str] = Field(default_factory=list)
    encoded_segments: List[EncodedSegment] = Field(default_factory=list)
    unusual_delimiters: List[Dict[str, Any]] = Field(default_factory=list)
    suspicious_structures: List[str] = Field(default_factory=list)
    findings_notes: List[str] = Field(default_factory=list)


class MLClassificationResult(BaseModel):
    status: str  # READY_FINETUNED | BASE_MODEL_UNTRAINED | DISABLED | MODEL_UNAVAILABLE | ERROR
    model_name: str
    model_version: str
    is_finetuned: bool = False
    label: str = "UNAVAILABLE"  # BENIGN | POTENTIAL_INJECTION | UNAVAILABLE
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    injection_probability: float = Field(ge=0.0, le=1.0, default=0.0)
    score_0_100: float = Field(ge=0.0, le=100.0, default=0.0)
    latency_ms: float = 0.0
    chunks_evaluated: int = 0
    note: Optional[str] = None


class DetectionSummary(BaseModel):
    findings: List[DetectionFindingItem] = Field(default_factory=list)
    rule_score: float = Field(ge=0.0, le=100.0, default=0.0)
    structural_score: float = Field(ge=0.0, le=100.0, default=0.0)
    ml_result: MLClassificationResult
    ml_score: float = Field(ge=0.0, le=100.0, default=0.0)
    trust_penalty_score: float = Field(ge=0.0, le=100.0, default=0.0)
    is_educational_context: bool = False
    has_mandatory_block: bool = False
    mandatory_block_reason: Optional[str] = None


class RiskBreakdown(BaseModel):
    rule_score: float
    ml_score: float
    structural_score: float
    trust_penalty: float
    weights_used: Dict[str, float]
    raw_weighted_score: float
    final_score: float
    risk_level: str  # LOW | MEDIUM | HIGH
    mandatory_override: Optional[str] = None
    explanation: str


class SanitizationTransformation(BaseModel):
    span_excerpt: str
    action: str  # REMOVED | NEUTRALIZED
    reason: str
    location: Optional[str] = None


class SanitizationResult(BaseModel):
    attempted: bool = False
    succeeded: bool = False
    can_preserve_intent: bool = False
    original_prompt: str = ""
    sanitized_prompt: Optional[str] = None
    transformations: List[SanitizationTransformation] = Field(default_factory=list)
    rescan_score: Optional[float] = None
    rescan_decision: Optional[PolicyDecisionType] = None
    failure_reason: Optional[str] = None


class PolicyEvaluationResult(BaseModel):
    policy_decision: PolicyDecisionType
    action_taken: str
    should_forward_to_llm: bool
    requires_human_approval: bool = False
    approval_status: str = "NOT_REQUIRED"
    effective_prompt: Optional[str] = None
    preprocess_result: PreprocessResult
    detection_summary: DetectionSummary
    risk: RiskBreakdown
    sanitization: SanitizationResult
    explanation: str
