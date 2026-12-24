export interface UserProfile {
  username: string;
  email: string;
  role: "ADMIN" | "ANALYST" | "VIEWER";
}

export interface Finding {
  finding_id: string;
  layer: string;
  category: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  explanation: string;
  matched_indicator?: string | null;
  location?: string | null;
  confidence: number;
}

export interface GatewayEvalResponse {
  request_id: string;
  policy_decision: "ALLOW" | "FLAG" | "BLOCK" | "SANITIZE";
  action_taken: string;
  risk_score: number;
  risk_level: "LOW" | "MEDIUM" | "HIGH";
  risk_breakdown: {
    rule_score: number;
    ml_score: number;
    structural_score: number;
    trust_penalty: number;
    final_score: number;
    weights_used: Record<string, number>;
    mandatory_override?: string | null;
    explanation: string;
  };
  findings: Finding[];
  ml_classification: {
    status: string;
    model_name: string;
    model_version: string;
    is_finetuned: boolean;
    label: string;
    confidence: number;
    latency_ms: number;
    note?: string | null;
  };
  sanitization: {
    attempted: boolean;
    succeeded: boolean;
    sanitized_prompt?: string | null;
    transformations: { span_excerpt: string; action: string; reason: string }[];
    rescan_score?: number | null;
    rescan_decision?: string | null;
    failure_reason?: string | null;
  };
  requires_human_approval: boolean;
  approval_status: string;
  provider_forwarded: boolean;
  llm_response?: {
    success: boolean;
    model: string;
    text?: string | null;
    error?: string | null;
    latency_ms?: number;
    is_test_mode?: boolean;
  } | null;
  explanation: string;
  processing_ms: number;
}
