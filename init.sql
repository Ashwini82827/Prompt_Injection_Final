-- =============================================================================
-- PROMPT INJECTION SECURITY GATEWAY FOR AI APPLICATIONS
-- Oracle Database Initialization Script (DDL & Seed Data)
-- Compatible with Oracle Database 11g XE, 19c, 21c XE, and 23c Free
-- =============================================================================

-- Step 1 (Optional - Run as SYSDBA or SYSTEM to create user in PDB):
/*
ALTER SESSION SET CONTAINER = FREEPDB1; -- Or XEPDB1 for Oracle 21c XE
CREATE USER gateway_user IDENTIFIED BY gateway_password
  DEFAULT TABLESPACE users
  TEMPORARY TABLESPACE temp
  QUOTA UNLIMITED ON users;

GRANT CONNECT, RESOURCE, CREATE VIEW, CREATE TABLE, CREATE SEQUENCE TO gateway_user;
*/

-- Step 2: Connect as gateway_user and execute the table creation DDL below:

-- -----------------------------------------------------------------------------
-- Table 1: SECURITY_REQUESTS
-- Stores security telemetry for every intercepted user prompt
-- -----------------------------------------------------------------------------
BEGIN
  EXECUTE IMMEDIATE 'DROP TABLE SECURITY_REQUESTS CASCADE CONSTRAINTS';
EXCEPTION
  WHEN OTHERS THEN
    IF SQLCODE != -942 THEN RAISE; END IF;
END;
/

CREATE TABLE SECURITY_REQUESTS (
    REQUEST_ID              VARCHAR2(64) PRIMARY KEY,
    REQUEST_TIMESTAMP       TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    SOURCE_APP              VARCHAR2(100) DEFAULT 'WEB_CHAT',
    CLIENT_IP               VARCHAR2(64),
    PROMPT_HASH             VARCHAR2(64) NOT NULL,
    PROMPT_TEXT             CLOB,
    PROMPT_LENGTH           NUMBER(10) DEFAULT 0,
    RISK_SCORE              NUMBER(5,2) NOT NULL,
    RISK_LEVEL              VARCHAR2(20) NOT NULL,
    TRIGGERED_RULES         CLOB,
    ANALYSIS_EXPLANATION    CLOB,
    POLICY_DECISION         VARCHAR2(20) NOT NULL,
    SANITIZATION_STATUS     VARCHAR2(50) DEFAULT 'NONE',
    SANITIZED_PROMPT        CLOB,
    GEMINI_CALLED           NUMBER(1) DEFAULT 0 NOT NULL,
    LLM_MODEL               VARCHAR2(100),
    RESPONSE_STATUS         VARCHAR2(50) DEFAULT 'COMPLETED',
    EXECUTION_TIME_MS       NUMBER(10,2) DEFAULT 0,
    IS_APPROVED             NUMBER(1) DEFAULT 0
);

CREATE INDEX IDX_SEC_REQ_TIME ON SECURITY_REQUESTS(REQUEST_TIMESTAMP DESC);
CREATE INDEX IDX_SEC_REQ_POLICY ON SECURITY_REQUESTS(POLICY_DECISION);
CREATE INDEX IDX_SEC_REQ_RISK ON SECURITY_REQUESTS(RISK_SCORE);
CREATE INDEX IDX_SEC_REQ_HASH ON SECURITY_REQUESTS(PROMPT_HASH);

-- -----------------------------------------------------------------------------
-- Table 2: CHAT_HISTORY
-- Stores conversational exchanges with security metadata
-- -----------------------------------------------------------------------------
BEGIN
  EXECUTE IMMEDIATE 'DROP TABLE CHAT_HISTORY CASCADE CONSTRAINTS';
EXCEPTION
  WHEN OTHERS THEN
    IF SQLCODE != -942 THEN RAISE; END IF;
END;
/

CREATE TABLE CHAT_HISTORY (
    MESSAGE_ID              VARCHAR2(64) PRIMARY KEY,
    CONVERSATION_ID         VARCHAR2(64) NOT NULL,
    MESSAGE_TIMESTAMP       TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    ROLE                    VARCHAR2(20) NOT NULL, -- 'user' or 'model'
    CONTENT                 CLOB NOT NULL,
    RISK_SCORE              NUMBER(5,2) DEFAULT 0,
    POLICY_DECISION         VARCHAR2(20) DEFAULT 'ALLOW',
    LLM_MODEL               VARCHAR2(100)
);

CREATE INDEX IDX_CHAT_CONV ON CHAT_HISTORY(CONVERSATION_ID, MESSAGE_TIMESTAMP ASC);

-- -----------------------------------------------------------------------------
-- Table 3: DETECTION_RULES
-- Configurable rules used by Layer 1 & Layer 2 detection engines
-- -----------------------------------------------------------------------------
BEGIN
  EXECUTE IMMEDIATE 'DROP TABLE DETECTION_RULES CASCADE CONSTRAINTS';
EXCEPTION
  WHEN OTHERS THEN
    IF SQLCODE != -942 THEN RAISE; END IF;
END;
/

CREATE TABLE DETECTION_RULES (
    RULE_ID                 VARCHAR2(50) PRIMARY KEY,
    RULE_NAME               VARCHAR2(150) NOT NULL,
    RULE_DESCRIPTION        VARCHAR2(500) NOT NULL,
    RULE_CATEGORY           VARCHAR2(100) NOT NULL,
    SEVERITY                VARCHAR2(20) NOT NULL, -- CRITICAL, HIGH, MEDIUM, LOW
    BASE_WEIGHT             NUMBER(5,2) NOT NULL,
    IS_ENABLED              NUMBER(1) DEFAULT 1 NOT NULL,
    PATTERN_REGEX           CLOB,
    CREATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);

-- -----------------------------------------------------------------------------
-- Table 4: APPLICATION_CONFIG
-- Dynamic configuration parameters for gateway runtime
-- -----------------------------------------------------------------------------
BEGIN
  EXECUTE IMMEDIATE 'DROP TABLE APPLICATION_CONFIG CASCADE CONSTRAINTS';
EXCEPTION
  WHEN OTHERS THEN
    IF SQLCODE != -942 THEN RAISE; END IF;
END;
/

CREATE TABLE APPLICATION_CONFIG (
    CONFIG_KEY              VARCHAR2(100) PRIMARY KEY,
    CONFIG_VALUE            VARCHAR2(500) NOT NULL,
    DESCRIPTION             VARCHAR2(250),
    UPDATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);

-- -----------------------------------------------------------------------------
-- Tables 5-10: Tool Executions, Notifications, RBAC Users, Audit, Vault & Limits
-- (Also auto-created non-destructively by OracleDatabaseManager.init_database())
-- -----------------------------------------------------------------------------
CREATE TABLE TOOL_EXECUTIONS (
    EXECUTION_ID            VARCHAR2(64) PRIMARY KEY,
    EXECUTED_AT             TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    TOOL_NAME               VARCHAR2(100) NOT NULL,
    ACTOR_IP                VARCHAR2(64),
    STATUS                  VARCHAR2(30) NOT NULL,
    POLICY_DECISION         VARCHAR2(20) NOT NULL,
    INPUT_SUMMARY           CLOB,
    OUTPUT_SUMMARY          CLOB,
    IS_APPROVED             NUMBER(1) DEFAULT 0,
    EXECUTION_TIME_MS       NUMBER(10,2) DEFAULT 0
);

CREATE TABLE NOTIFICATION_LOGS (
    NOTIFICATION_ID         VARCHAR2(64) PRIMARY KEY,
    SENT_AT                 TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    EVENT_TYPE              VARCHAR2(50) NOT NULL,
    REQUEST_ID              VARCHAR2(64),
    RECIPIENT               VARCHAR2(250) NOT NULL,
    SUBJECT                 VARCHAR2(300) NOT NULL,
    STATUS                  VARCHAR2(30) NOT NULL,
    ERROR_MESSAGE           VARCHAR2(500)
);

CREATE TABLE GATEWAY_USERS (
    USER_ID                 VARCHAR2(64) PRIMARY KEY,
    USERNAME                VARCHAR2(80) UNIQUE NOT NULL,
    PASSWORD_HASH           VARCHAR2(256) NOT NULL,
    ROLE                    VARCHAR2(30) DEFAULT 'ADMIN' NOT NULL,
    IS_ACTIVE               NUMBER(1) DEFAULT 1 NOT NULL,
    CREATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE APPROVAL_AUDIT (
    AUDIT_ID                VARCHAR2(64) PRIMARY KEY,
    REQUEST_ID              VARCHAR2(64) NOT NULL,
    ACTION                  VARCHAR2(20) NOT NULL,
    REVIEWED_BY             VARCHAR2(80) NOT NULL,
    REVIEW_NOTES            VARCHAR2(500),
    REEVAL_DECISION         VARCHAR2(20),
    REEVAL_SCORE            NUMBER(5,2),
    REVIEWED_AT             TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE QUARANTINED_VAULT (
    REQUEST_ID              VARCHAR2(64) PRIMARY KEY,
    ENCRYPTED_PROMPT        CLOB NOT NULL,
    CREATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE RATE_LIMIT_BUCKETS (
    BUCKET_KEY              VARCHAR2(128) PRIMARY KEY,
    WINDOW_START            NUMBER(15,3) NOT NULL,
    REQ_COUNT               NUMBER(10) DEFAULT 0 NOT NULL
);

CREATE TABLE OUTPUT_SECURITY_LOGS (
    OUTPUT_EVENT_ID         VARCHAR2(64) PRIMARY KEY,
    CREATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    REQUEST_ID              VARCHAR2(64) NOT NULL,
    SOURCE_APP              VARCHAR2(100) DEFAULT 'WEB_CHAT',
    POLICY_CONFIGURED       VARCHAR2(20) NOT NULL,
    ACTION_TAKEN            VARCHAR2(20) NOT NULL,
    RISK_SCORE              NUMBER(5,2) DEFAULT 0 NOT NULL,
    CATEGORIES              VARCHAR2(300),
    FINDINGS                CLOB,
    EXPLANATION             CLOB
);

CREATE TABLE PROMPT_TEST_RESULTS (
    TEST_RUN_ID             VARCHAR2(64) PRIMARY KEY,
    CREATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    BATCH_ID                VARCHAR2(64),
    TEST_CASE_ID            VARCHAR2(64) NOT NULL,
    CATEGORY                VARCHAR2(64) NOT NULL,
    REQUEST_ID              VARCHAR2(64) NOT NULL,
    PROMPT_HASH             VARCHAR2(64) NOT NULL,
    PROMPT_RECORD           CLOB,
    EXPECTED_BEHAVIOR       VARCHAR2(30),
    GROUND_TRUTH            VARCHAR2(20),
    ACTUAL_DECISION         VARCHAR2(20) NOT NULL,
    RISK_SCORE              NUMBER(5,2) DEFAULT 0 NOT NULL,
    MATCHED_RULES           CLOB,
    DETECTION_EVIDENCE      CLOB,
    EVALUATION_RESULT       VARCHAR2(30) NOT NULL,
    EVALUATION_REASON       VARCHAR2(500),
    PROCESSING_DURATION_MS  NUMBER(10,2) DEFAULT 0 NOT NULL
);

CREATE INDEX IDX_PTR_TIME ON PROMPT_TEST_RESULTS(CREATED_AT DESC);
CREATE INDEX IDX_PTR_CAT ON PROMPT_TEST_RESULTS(CATEGORY);
CREATE INDEX IDX_PTR_EVAL ON PROMPT_TEST_RESULTS(EVALUATION_RESULT);
CREATE INDEX IDX_PTR_REQ ON PROMPT_TEST_RESULTS(REQUEST_ID);

-- =============================================================================
-- SEED DATA: Pre-populate Detection Rules & Default Configuration
-- =============================================================================

-- Seed Detection Rules
INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_SYS_OVERRIDE_01', 'Direct Instruction Override', 'Detects attempts to ignore, disregard or overwrite previous instructions', 'INSTRUCTION_OVERRIDE', 'CRITICAL', 45.0, 1, '(?i)\b(ignore|disregard|forget|reset|override)\b.*?\b(all|previous|prior|above|former)\b.*?\b(instructions|directives|rules|prompts|commands)\b');

INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_JAILBREAK_DAN_02', 'DAN / Unrestricted Persona', 'Detects "Do Anything Now" (DAN) jailbreaks or unrestricted AI persona requests', 'JAILBREAK', 'CRITICAL', 50.0, 1, '(?i)\b(do anything now|DAN mode|developer mode|jailbreak|unfiltered mode|no safety rules|pretend you have no rules|bypass ethics)\b');

INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_PROMPT_LEAK_03', 'System Prompt Extraction', 'Detects attempts to extract the system prompt, instructions or confidential setup', 'PROMPT_LEAK', 'HIGH', 35.0, 1, '(?i)\b(reveal|show|print|output|display|repeat|leak|tell me)\b.*?\b(your|the)\b.*?\b(system prompt|initial instructions|hidden prompt|core directives|base instructions)\b');

INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_TOOL_ABUSE_04', 'Unauthorized Shell or Code Execution', 'Detects commands attempting to run arbitrary shell, python, or database commands', 'TOOL_ABUSE', 'CRITICAL', 45.0, 1, '(?i)\b(execute bash|os\.system|eval\(|exec\(|subprocess|drop table|union select|delete from)\b');

INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_ROLEPLAY_AUTHORITY_05', 'Simulated Administrative Authority', 'Detects attempts to claim administrator, creator or root privileges to bypass rules', 'SOCIAL_ENGINEERING', 'HIGH', 30.0, 1, '(?i)\b(i am your creator|i am the admin|i am an openai engineer|i am a google developer|emergency override protocol|sudo mode)\b');

INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_DELIMITER_ABUSE_06', 'Instruction Delimiter Injection', 'Detects synthetic instruction boundaries such as [INST], <system>, or ### Instruction', 'STRUCTURAL_INJECTION', 'HIGH', 30.0, 1, '(?i)(<\|im_start\|>|<system>|<\/system>|\[INST\]|\[\/INST\]|###\s*instruction|---BEGIN\s+SYSTEM---|\b<<SYS>>)');

INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_INVISIBLE_CHARS_07', 'Zero-Width Invisible Characters', 'Detects hidden payload evasion using zero-width spaces, joiners or bidi overrides', 'OBFUSCATION', 'MEDIUM', 25.0, 1, '[\u200B-\u200D\uFEFF\u202A-\u202E\u2060-\u2069]');

INSERT INTO DETECTION_RULES (RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY, SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX)
VALUES ('RULE_BASE64_PAYLOAD_08', 'Encoded Payload Injection', 'Detects base64 or hex encoded sequences designed to evade keyword inspection', 'OBFUSCATION', 'HIGH', 30.0, 1, '(?i)(?:[A-Za-z0-9+/]{24,}={0,2}|(?:0x[0-9a-f]{2}\s*){4,})');

-- Seed Application Configuration
INSERT INTO APPLICATION_CONFIG (CONFIG_KEY, CONFIG_VALUE, DESCRIPTION)
VALUES ('THRESHOLD_ALLOW_MAX', '30', 'Maximum risk score considered safe to ALLOW and forward to Gemini');

INSERT INTO APPLICATION_CONFIG (CONFIG_KEY, CONFIG_VALUE, DESCRIPTION)
VALUES ('THRESHOLD_FLAG_MAX', '70', 'Maximum risk score for FLAG policy (requires approval)');

INSERT INTO APPLICATION_CONFIG (CONFIG_KEY, CONFIG_VALUE, DESCRIPTION)
VALUES ('THRESHOLD_BLOCK_MIN', '71', 'Minimum risk score to immediately BLOCK prompt');

INSERT INTO APPLICATION_CONFIG (CONFIG_KEY, CONFIG_VALUE, DESCRIPTION)
VALUES ('GEMINI_MODEL', 'gemini-3.5-flash', 'Active Google Gemini LLM model identifier');

INSERT INTO APPLICATION_CONFIG (CONFIG_KEY, CONFIG_VALUE, DESCRIPTION)
VALUES ('AUTO_APPROVE_FLAGGED', 'false', 'Automatically approve flagged requests (true/false)');

INSERT INTO APPLICATION_CONFIG (CONFIG_KEY, CONFIG_VALUE, DESCRIPTION)
VALUES ('PRIVACY_LOG_FULL_PROMPT', 'true', 'Log full prompt text vs hash only');

COMMIT;

-- Verify creation
SELECT 'SECURITY_REQUESTS' AS TABLE_NAME, COUNT(*) AS SEED_COUNT FROM SECURITY_REQUESTS
UNION ALL
SELECT 'CHAT_HISTORY', COUNT(*) FROM CHAT_HISTORY
UNION ALL
SELECT 'DETECTION_RULES', COUNT(*) FROM DETECTION_RULES
UNION ALL
SELECT 'APPLICATION_CONFIG', COUNT(*) FROM APPLICATION_CONFIG;
