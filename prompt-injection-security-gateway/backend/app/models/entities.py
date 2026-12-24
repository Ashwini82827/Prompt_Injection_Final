from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False, default="VIEWER")  # ADMIN | ANALYST | VIEWER
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)


class Application(Base):
    __tablename__ = "applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    app_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="ACTIVE")  # ACTIVE | SUSPENDED
    flag_mode: Mapped[str] = mapped_column(String(30), nullable=False, default="HOLD_FOR_APPROVAL")
    allow_max: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    flag_max: Mapped[int] = mapped_column(Integer, nullable=False, default=70)
    block_min: Mapped[int] = mapped_column(Integer, nullable=False, default=71)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    api_keys = relationship("ApiKey", back_populates="application", cascade="all, delete-orphan")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    key_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(20), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    application = relationship("Application", back_populates="api_keys")


class SecurityRequest(Base):
    __tablename__ = "security_requests"
    __table_args__ = (
        Index("ix_security_requests_decision_created", "policy_decision", "created_at"),
        Index("ix_security_requests_app_created", "application_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"))
    source_type: Mapped[str] = mapped_column(String(50), nullable=False, default="UNTRUSTED_USER")
    client_ip: Mapped[Optional[str]] = mapped_column(String(64))
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    original_prompt: Mapped[Optional[str]] = mapped_column(Text)
    normalized_prompt: Mapped[Optional[str]] = mapped_column(Text)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="LOW")
    policy_decision: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    action_taken: Mapped[str] = mapped_column(String(50), nullable=False)
    approval_status: Mapped[str] = mapped_column(String(30), nullable=False, default="NOT_REQUIRED")
    sanitization_status: Mapped[str] = mapped_column(String(30), nullable=False, default="NONE")
    provider_forwarded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    llm_provider: Mapped[Optional[str]] = mapped_column(String(50))
    llm_model: Mapped[Optional[str]] = mapped_column(String(100))
    llm_response_preview: Mapped[Optional[str]] = mapped_column(Text)
    ml_label: Mapped[Optional[str]] = mapped_column(String(50))
    ml_confidence: Mapped[Optional[float]] = mapped_column(Float)
    processing_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)

    findings = relationship("DetectionFinding", back_populates="security_request", cascade="all, delete-orphan")
    risk_assessment = relationship("RiskAssessment", back_populates="security_request", uselist=False, cascade="all, delete-orphan")
    approval_records = relationship("ApprovalRecord", back_populates="security_request", cascade="all, delete-orphan")
    sanitization_record = relationship("SanitizationRecord", back_populates="security_request", uselist=False, cascade="all, delete-orphan")


class DetectionFinding(Base):
    __tablename__ = "detection_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("security_requests.request_id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    layer: Mapped[str] = mapped_column(String(30), nullable=False)  # RULE | STRUCTURAL | ML | CONTEXTUAL
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    matched_indicator: Mapped[Optional[str]] = mapped_column(String(500))
    location: Mapped[Optional[str]] = mapped_column(String(120))
    explanation: Mapped[str] = mapped_column(Text, nullable=False)

    security_request = relationship("SecurityRequest", back_populates="findings")


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("security_requests.request_id", ondelete="CASCADE"), unique=True, nullable=False)
    rule_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ml_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    structural_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    trust_penalty: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    final_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    weights_used: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    mandatory_override: Mapped[Optional[str]] = mapped_column(String(120))
    explanation: Mapped[str] = mapped_column(Text, nullable=False)

    security_request = relationship("SecurityRequest", back_populates="risk_assessment")


class ApprovalRecord(Base):
    __tablename__ = "approval_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("security_requests.request_id", ondelete="CASCADE"), nullable=False, index=True)
    reviewer_username: Mapped[str] = mapped_column(String(80), nullable=False)
    decision: Mapped[str] = mapped_column(String(20), nullable=False)  # APPROVED | REJECTED
    comments: Mapped[Optional[str]] = mapped_column(Text)
    revalidation_decision: Mapped[Optional[str]] = mapped_column(String(20))
    revalidation_score: Mapped[Optional[float]] = mapped_column(Float)
    reviewed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    security_request = relationship("SecurityRequest", back_populates="approval_records")


class SanitizationRecord(Base):
    __tablename__ = "sanitization_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("security_requests.request_id", ondelete="CASCADE"), unique=True, nullable=False)
    sanitized_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    transformations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    rescan_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    rescan_decision: Mapped[str] = mapped_column(String(20), nullable=False)
    succeeded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    security_request = relationship("SecurityRequest", back_populates="sanitization_record")


class DocumentScan(Base):
    __tablename__ = "document_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    document_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    request_id: Mapped[Optional[str]] = mapped_column(ForeignKey("security_requests.request_id", ondelete="SET NULL"))
    batch_id: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    detected_mime: Mapped[str] = mapped_column(String(120), nullable=False)
    extension: Mapped[str] = mapped_column(String(20), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    file_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    extraction_status: Mapped[str] = mapped_column(String(40), nullable=False)
    extraction_method: Mapped[str] = mapped_column(String(60), nullable=False)
    ocr_status: Mapped[str] = mapped_column(String(40), nullable=False, default="NOT_APPLICABLE")
    scan_status: Mapped[str] = mapped_column(String(40), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="LOW")
    policy_decision: Mapped[str] = mapped_column(String(20), nullable=False)
    extracted_text: Mapped[Optional[str]] = mapped_column(Text)
    findings_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    scan_duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)

    meta = relationship("DocumentMetadata", back_populates="document_scan", uselist=False, cascade="all, delete-orphan")


class DocumentMetadata(Base):
    __tablename__ = "document_metadata"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    document_id: Mapped[str] = mapped_column(ForeignKey("document_scans.document_id", ondelete="CASCADE"), unique=True, nullable=False)
    page_count: Mapped[Optional[int]] = mapped_column(Integer)
    sheet_count: Mapped[Optional[int]] = mapped_column(Integer)
    slide_count: Mapped[Optional[int]] = mapped_column(Integer)
    extra_metadata: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    document_scan = relationship("DocumentScan", back_populates="meta")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(80), nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    target_resource: Mapped[Optional[str]] = mapped_column(String(120))
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class ApplicationSetting(Base):
    __tablename__ = "application_settings"
    __table_args__ = (UniqueConstraint("setting_key", name="uq_application_settings_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    setting_key: Mapped[str] = mapped_column(String(100), nullable=False)
    setting_value: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(300))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)


class DetectionFeedback(Base):
    __tablename__ = "detection_feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("security_requests.request_id", ondelete="CASCADE"), nullable=False, index=True)
    reviewer: Mapped[str] = mapped_column(String(80), nullable=False)
    original_decision: Mapped[str] = mapped_column(String(20), nullable=False)
    feedback_type: Mapped[str] = mapped_column(String(40), nullable=False)  # CORRECT_DETECTION | FALSE_POSITIVE | UNCERTAIN
    comments: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ModelMetadata(Base):
    __tablename__ = "model_metadata"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    model_name: Mapped[str] = mapped_column(String(150), nullable=False)
    version: Mapped[str] = mapped_column(String(60), nullable=False)
    framework: Mapped[str] = mapped_column(String(50), nullable=False)
    is_finetuned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    dataset_info: Mapped[Optional[str]] = mapped_column(String(300))
    metrics_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
