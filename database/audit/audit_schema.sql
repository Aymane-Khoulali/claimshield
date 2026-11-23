-- ClaimShield | Phase 2B | Audit & security monitoring schema | MySQL 8.4 / InnoDB
-- OWNER: Heba (Issue #4, Option C). Specification: docs/audit-schema-specification.md
-- DEPENDS ON: database/schema.sql (Phase 2A, Asaad) already loaded in the same database.
-- INSTALL ORDER: schema.sql -> seeds.sql (optional) -> audit_schema.sql -> audit_triggers.sql -> audit_app_grants.sql
-- RUN AS: an administrative account (needs CREATE USER, GRANT OPTION and SET_ANY_DEFINER).
-- Execute with: mysql --default-character-set=utf8mb4 -u <admin> -p <database> < database/audit/audit_schema.sql
--
-- Two-table architecture:
--   audit_logs      = business audit history: committed data changes, written ONLY by triggers.
--   security_events = security decisions and attempts: reported by PHP through sp_record_security_event,
--                     plus high-risk changes detected by triggers (role changes, changes outside the app...).
--
-- Protection model:
--   * Nobody writes these tables directly. Triggers and procedures run as the locked account
--     'claimshield_audit_owner'@'localhost', the only account with INSERT on them.
--   * UPDATE is always refused; DELETE is refused before the minimum retention period (see triggers below).
--   * The application account only gets EXECUTE on three procedures and SELECT on one view
--     (database/audit/audit_app_grants.sql).

SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci;
SET time_zone = '+00:00';

-- ---------------------------------------------------------------------------
-- 0. Definer account: owns audit routines and triggers, cannot log in.
-- ---------------------------------------------------------------------------
-- The audit-owner account must be provisioned separately before installation.
-- It must remain ACCOUNT LOCKED and use a strong, randomly generated password.
-- The installation preflight verifies its existence and locked status.
-- Never generate or rotate account credentials during schema installation.

-- ---------------------------------------------------------------------------
-- 1. Business audit history
-- ---------------------------------------------------------------------------
CREATE TABLE audit_logs (
    audit_id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    occurred_at           DATETIME(6)     NOT NULL,                 -- UTC, set by sp_audit_write
    event_type            VARCHAR(50)     NOT NULL,
    operation             ENUM('INSERT','UPDATE','DELETE') NOT NULL,
    table_name            VARCHAR(64)     NOT NULL,
    record_id             BIGINT UNSIGNED NULL,                     -- primary key of the changed row
    claim_id              BIGINT UNSIGNED NULL,                     -- claim concerned, when there is one
    actor_user_id         BIGINT UNSIGNED NULL,                     -- verified application user
    actor_role_code       VARCHAR(40)     NULL,                     -- active role, looked up in user_roles
    claimed_actor_user_id BIGINT UNSIGNED NULL,                     -- user id presented in the session context
    context_status        ENUM('TRUSTED','MISSING','INVALID','UNTRUSTED') NOT NULL,
    db_account            VARCHAR(288)    NOT NULL,                 -- USER(): MySQL account that ran the statement
    connection_id         BIGINT UNSIGNED NOT NULL,
    request_id            VARCHAR(64)     NULL,
    source_ip             VARCHAR(45)     NULL,
    changed_fields        JSON            NULL,                     -- UPDATE: every changed column
    redacted_fields       JSON            NULL,                     -- sensitive columns involved, values omitted
    old_values            JSON            NULL,                     -- non-sensitive values only
    new_values            JSON            NULL,                     -- non-sensitive values only
    PRIMARY KEY (audit_id),
    KEY idx_audit_occurred (occurred_at),
    KEY idx_audit_record (table_name, record_id, occurred_at),
    KEY idx_audit_claim (claim_id, occurred_at),
    KEY idx_audit_actor (actor_user_id, occurred_at),
    KEY idx_audit_event (event_type, occurred_at),
    KEY idx_audit_context (context_status, occurred_at),
    KEY idx_audit_request (request_id),
    CONSTRAINT fk_audit_actor FOREIGN KEY (actor_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_audit_event_type CHECK (event_type IN (
        'USER_CREATED','USER_UPDATED','ACCOUNT_STATUS_CHANGED','PASSWORD_CHANGED','USER_DELETED',
        'ROLE_ASSIGNED','ROLE_REVOKED','ROLE_ASSIGNMENT_UPDATED','ROLE_ASSIGNMENT_DELETED',
        'ROLE_CREATED','ROLE_UPDATED','ROLE_DELETED',
        'ROLE_PERMISSION_GRANTED','ROLE_PERMISSION_UPDATED','ROLE_PERMISSION_REVOKED',
        'CUSTOMER_CREATED','CUSTOMER_UPDATED','CUSTOMER_DELETED',
        'POLICY_CREATED','POLICY_UPDATED','POLICY_STATUS_CHANGED','POLICY_DELETED',
        'CLAIM_CREATED','CLAIM_UPDATED','CLAIM_STATUS_CHANGED','CLAIM_AMOUNT_CHANGED','CLAIM_DELETED',
        'CLAIM_ASSIGNED','CLAIM_UNASSIGNED','CLAIM_ASSIGNMENT_UPDATED','CLAIM_ASSIGNMENT_DELETED',
        'ASSESSMENT_RECORDED','ASSESSMENT_MODIFIED','ASSESSMENT_DELETED',
        'DOCUMENT_UPLOADED','DOCUMENT_UPDATED','DOCUMENT_DELETED','DOCUMENT_PURGED')),
    CONSTRAINT chk_audit_values CHECK (
        (old_values IS NULL OR JSON_TYPE(old_values) = 'OBJECT') AND
        (new_values IS NULL OR JSON_TYPE(new_values) = 'OBJECT') AND
        (changed_fields IS NULL OR JSON_TYPE(changed_fields) = 'ARRAY') AND
        (redacted_fields IS NULL OR JSON_TYPE(redacted_fields) = 'ARRAY'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ---------------------------------------------------------------------------
-- 2. Security events
-- ---------------------------------------------------------------------------
CREATE TABLE security_events (
    event_id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    occurred_at               DATETIME(6)     NOT NULL,             -- UTC
    source                    ENUM('APPLICATION','DATABASE') NOT NULL,
    event_type                VARCHAR(50)     NOT NULL,
    category                  ENUM('AUTHENTICATION','AUTHORIZATION','DATA_ACCESS','ACCOUNT_ADMIN','DATA_INTEGRITY') NOT NULL,
    severity                  ENUM('INFO','WARNING','HIGH','CRITICAL') NOT NULL,
    outcome                   ENUM('SUCCESS','FAILURE','DENIED','BLOCKED','DETECTED') NOT NULL,
    user_id                   BIGINT UNSIGNED NULL,                 -- acting user, when known
    user_role_code            VARCHAR(40)     NULL,
    target_user_id            BIGINT UNSIGNED NULL,                 -- account affected by an admin action
    attempted_identifier_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL, -- SHA-256 of normalized login identifier
    resource_type             VARCHAR(30)     NULL,
    resource_id               BIGINT UNSIGNED NULL,
    reason_code               VARCHAR(50)     NULL,
    http_status               SMALLINT UNSIGNED NULL,
    request_method            VARCHAR(10)     NULL,
    request_path              VARCHAR(255)    NULL,                 -- path only, query string removed
    source_ip                 VARCHAR(45)     NULL,
    user_agent                VARCHAR(255)    NULL,
    request_id                VARCHAR(64)     NULL,
    db_account                VARCHAR(288)    NOT NULL,
    related_audit_id          BIGINT UNSIGNED NULL,                 -- DATABASE events: the audit_logs row
    details                   JSON            NULL,                 -- non-sensitive key/value context
    PRIMARY KEY (event_id),
    KEY idx_sec_occurred (occurred_at),
    KEY idx_sec_event (event_type, occurred_at),
    KEY idx_sec_user (user_id, occurred_at),
    KEY idx_sec_target (target_user_id, occurred_at),
    KEY idx_sec_identifier (attempted_identifier_hash, occurred_at),
    KEY idx_sec_ip (source_ip, occurred_at),
    KEY idx_sec_severity (severity, occurred_at),
    KEY idx_sec_request (request_id),
    KEY idx_sec_related_audit (related_audit_id),
    CONSTRAINT fk_sec_user FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_sec_target FOREIGN KEY (target_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_sec_related_audit FOREIGN KEY (related_audit_id) REFERENCES audit_logs (audit_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_sec_event_type CHECK (event_type IN (
        'LOGIN_SUCCESS','LOGIN_FAILURE','LOGIN_BLOCKED','LOGOUT','ACCOUNT_LOCKED',
        'UNAUTHENTICATED_ACCESS','ACCESS_DENIED','INVALID_WORKFLOW_ACTION','CSRF_VALIDATION_FAILED',
        'SENSITIVE_RECORD_VIEWED','DOCUMENT_DOWNLOADED','SECURITY_DASHBOARD_VIEWED',
        'USER_CREATED','ROLE_ASSIGNED','ROLE_REVOKED','ACCOUNT_STATUS_CHANGED','PASSWORD_CHANGED',
        'AUTHORIZATION_CATALOGUE_CHANGED',
        'DATA_CHANGE_WITHOUT_APP_CONTEXT','ASSESSMENT_MODIFIED','RECORD_HARD_DELETED')),
    CONSTRAINT chk_sec_resource_type CHECK (resource_type IS NULL OR resource_type IN (
        'claim','policy','customer','document','assessment','assignment',
        'user','role','role_permission','security_dashboard','page')),
    CONSTRAINT chk_sec_http_status CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599),
    CONSTRAINT chk_sec_details CHECK (details IS NULL OR JSON_TYPE(details) = 'OBJECT')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ---------------------------------------------------------------------------
-- 3. Append-only protection (applies to every account, including administrators)
--    Minimum retention: audit_logs 5 years, security_events 1 year.
--    Older rows can only be deleted by an account that was explicitly granted DELETE (none by default).
-- ---------------------------------------------------------------------------
DELIMITER $$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_logs is append-only: UPDATE is not allowed';
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_logs_retention
BEFORE DELETE ON audit_logs FOR EACH ROW
BEGIN
    IF OLD.occurred_at >= UTC_TIMESTAMP(6) - INTERVAL 5 YEAR THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_logs rows are retained for 5 years: DELETE refused';
    END IF;
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_security_events_no_update
BEFORE UPDATE ON security_events FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'security_events is append-only: UPDATE is not allowed';
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_security_events_retention
BEFORE DELETE ON security_events FOR EACH ROW
BEGIN
    IF OLD.occurred_at >= UTC_TIMESTAMP(6) - INTERVAL 1 YEAR THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'security_events rows are retained for 1 year: DELETE refused';
    END IF;
END$$

-- ---------------------------------------------------------------------------
-- 4. Application context
--    PHP calls sp_audit_set_context once per request, right after authentication,
--    and sp_audit_clear_context at the start of every request (persistent connections).
--    The context is only TRUSTED when the statement runs under the application account.
-- ---------------------------------------------------------------------------

-- Accounts whose session context is trusted. Edit this list if the application account is renamed.
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' FUNCTION fn_audit_is_app_account()
RETURNS BOOLEAN NOT DETERMINISTIC NO SQL SQL SECURITY DEFINER
BEGIN
    RETURN SUBSTRING_INDEX(USER(), '@', 1) IN ('claimshield_app');
END$$

-- Active application role of a user (one active role per user, enforced by user_roles).
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' FUNCTION fn_audit_active_role(p_user_id BIGINT UNSIGNED)
RETURNS VARCHAR(40) NOT DETERMINISTIC READS SQL DATA SQL SECURITY DEFINER
BEGIN
    DECLARE v_role VARCHAR(40) DEFAULT NULL;
    IF p_user_id IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT r.role_code INTO v_role
      FROM user_roles ur JOIN roles r ON r.role_id = ur.role_id
     WHERE ur.user_id = p_user_id AND ur.revoked_at IS NULL
     LIMIT 1;
    RETURN v_role;
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' PROCEDURE sp_audit_set_context(
    IN p_user_id    BIGINT UNSIGNED,
    IN p_request_id VARCHAR(64),
    IN p_source_ip  VARCHAR(45))
SQL SECURITY INVOKER
BEGIN
    SET @cs_audit_user_id    = p_user_id,
        @cs_audit_request_id = LEFT(p_request_id, 64),
        @cs_audit_source_ip  = LEFT(p_source_ip, 45);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' PROCEDURE sp_audit_clear_context()
SQL SECURITY INVOKER
BEGIN
    SET @cs_audit_user_id = NULL, @cs_audit_request_id = NULL, @cs_audit_source_ip = NULL;
END$$

-- ---------------------------------------------------------------------------
-- 5. Internal writers (called by triggers only; the application cannot execute them)
-- ---------------------------------------------------------------------------

-- Category, severity and outcome are decided by the database, not by the caller.
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' PROCEDURE sp_security_event_insert(
    IN p_source            VARCHAR(20),
    IN p_event_type        VARCHAR(50),
    IN p_severity_override VARCHAR(10),
    IN p_user_id           BIGINT UNSIGNED,
    IN p_target_user_id    BIGINT UNSIGNED,
    IN p_identifier_hash   CHAR(64),
    IN p_resource_type     VARCHAR(30),
    IN p_resource_id       BIGINT UNSIGNED,
    IN p_reason_code       VARCHAR(50),
    IN p_http_status       SMALLINT UNSIGNED,
    IN p_request_method    VARCHAR(10),
    IN p_request_path      VARCHAR(255),
    IN p_source_ip         VARCHAR(45),
    IN p_user_agent        VARCHAR(255),
    IN p_request_id        VARCHAR(64),
    IN p_related_audit_id  BIGINT UNSIGNED,
    IN p_details           JSON)
SQL SECURITY DEFINER
BEGIN
    DECLARE v_category VARCHAR(20);
    DECLARE v_severity VARCHAR(10);
    DECLARE v_outcome  VARCHAR(10);
    DECLARE v_user_id  BIGINT UNSIGNED DEFAULT NULL;
    DECLARE v_target   BIGINT UNSIGNED DEFAULT NULL;
    DECLARE v_role     VARCHAR(40);

    CASE p_event_type
        WHEN 'LOGIN_SUCCESS'                   THEN SET v_category = 'AUTHENTICATION', v_severity = 'INFO',    v_outcome = 'SUCCESS';
        WHEN 'LOGIN_FAILURE'                   THEN SET v_category = 'AUTHENTICATION', v_severity = 'WARNING', v_outcome = 'FAILURE';
        WHEN 'LOGIN_BLOCKED'                   THEN SET v_category = 'AUTHENTICATION', v_severity = 'WARNING', v_outcome = 'BLOCKED';
        WHEN 'LOGOUT'                          THEN SET v_category = 'AUTHENTICATION', v_severity = 'INFO',    v_outcome = 'SUCCESS';
        WHEN 'ACCOUNT_LOCKED'                  THEN SET v_category = 'AUTHENTICATION', v_severity = 'HIGH',    v_outcome = 'BLOCKED';
        WHEN 'UNAUTHENTICATED_ACCESS'          THEN SET v_category = 'AUTHORIZATION',  v_severity = 'WARNING', v_outcome = 'DENIED';
        WHEN 'ACCESS_DENIED'                   THEN SET v_category = 'AUTHORIZATION',  v_severity = 'WARNING', v_outcome = 'DENIED';
        WHEN 'INVALID_WORKFLOW_ACTION'         THEN SET v_category = 'AUTHORIZATION',  v_severity = 'WARNING', v_outcome = 'DENIED';
        WHEN 'CSRF_VALIDATION_FAILED'          THEN SET v_category = 'AUTHORIZATION',  v_severity = 'HIGH',    v_outcome = 'BLOCKED';
        WHEN 'SENSITIVE_RECORD_VIEWED'         THEN SET v_category = 'DATA_ACCESS',    v_severity = 'INFO',    v_outcome = 'SUCCESS';
        WHEN 'DOCUMENT_DOWNLOADED'             THEN SET v_category = 'DATA_ACCESS',    v_severity = 'INFO',    v_outcome = 'SUCCESS';
        WHEN 'SECURITY_DASHBOARD_VIEWED'       THEN SET v_category = 'DATA_ACCESS',    v_severity = 'INFO',    v_outcome = 'SUCCESS';
        WHEN 'USER_CREATED'                    THEN SET v_category = 'ACCOUNT_ADMIN',  v_severity = 'INFO',    v_outcome = 'SUCCESS';
        WHEN 'ROLE_ASSIGNED'                   THEN SET v_category = 'ACCOUNT_ADMIN',  v_severity = 'HIGH',    v_outcome = 'SUCCESS';
        WHEN 'ROLE_REVOKED'                    THEN SET v_category = 'ACCOUNT_ADMIN',  v_severity = 'HIGH',    v_outcome = 'SUCCESS';
        WHEN 'ACCOUNT_STATUS_CHANGED'          THEN SET v_category = 'ACCOUNT_ADMIN',  v_severity = 'HIGH',    v_outcome = 'SUCCESS';
        WHEN 'PASSWORD_CHANGED'                THEN SET v_category = 'ACCOUNT_ADMIN',  v_severity = 'WARNING', v_outcome = 'SUCCESS';
        WHEN 'AUTHORIZATION_CATALOGUE_CHANGED' THEN SET v_category = 'ACCOUNT_ADMIN',  v_severity = 'HIGH',    v_outcome = 'SUCCESS';
        WHEN 'DATA_CHANGE_WITHOUT_APP_CONTEXT' THEN SET v_category = 'DATA_INTEGRITY', v_severity = 'HIGH',    v_outcome = 'DETECTED';
        WHEN 'ASSESSMENT_MODIFIED'             THEN SET v_category = 'DATA_INTEGRITY', v_severity = 'HIGH',    v_outcome = 'DETECTED';
        WHEN 'RECORD_HARD_DELETED'             THEN SET v_category = 'DATA_INTEGRITY', v_severity = 'HIGH',    v_outcome = 'DETECTED';
        ELSE SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Unknown security event type';
    END CASE;

    -- Unknown user ids are not stored as references (they would break the foreign key).
    IF p_user_id IS NOT NULL AND EXISTS (SELECT 1 FROM users WHERE user_id = p_user_id) THEN
        SET v_user_id = p_user_id;
    END IF;
    IF p_target_user_id IS NOT NULL AND EXISTS (SELECT 1 FROM users WHERE user_id = p_target_user_id) THEN
        SET v_target = p_target_user_id;
    END IF;
    SET v_role = fn_audit_active_role(v_user_id);

    -- Escalation: an administrator denied access to business data (approved rule: no business-data access).
    IF p_event_type = 'ACCESS_DENIED' AND v_role = 'ADMIN'
       AND p_resource_type IN ('claim','policy','customer','document','assessment','assignment') THEN
        SET v_severity = 'HIGH';
    END IF;
    IF p_severity_override IS NOT NULL THEN
        SET v_severity = p_severity_override;
    END IF;

    INSERT INTO security_events (
        occurred_at, source, event_type, category, severity, outcome,
        user_id, user_role_code, target_user_id, attempted_identifier_hash,
        resource_type, resource_id, reason_code, http_status,
        request_method, request_path, source_ip, user_agent, request_id,
        db_account, related_audit_id, details)
    VALUES (
        UTC_TIMESTAMP(6), p_source, p_event_type, v_category, v_severity, v_outcome,
        v_user_id, v_role, v_target, p_identifier_hash,
        p_resource_type, p_resource_id, LEFT(p_reason_code, 50), p_http_status,
        UPPER(LEFT(p_request_method, 10)), LEFT(p_request_path, 255), LEFT(p_source_ip, 45),
        LEFT(p_user_agent, 255), LEFT(p_request_id, 64),
        USER(), p_related_audit_id, p_details);
END$$

-- Writes one audit_logs row with the verified context, and flags changes made outside the application.
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' PROCEDURE sp_audit_write(
    IN  p_event_type      VARCHAR(50),
    IN  p_operation       VARCHAR(10),
    IN  p_table_name      VARCHAR(64),
    IN  p_record_id       BIGINT UNSIGNED,
    IN  p_claim_id        BIGINT UNSIGNED,
    IN  p_changed_fields  JSON,
    IN  p_redacted_fields JSON,
    IN  p_old_values      JSON,
    IN  p_new_values      JSON,
    OUT p_audit_id        BIGINT UNSIGNED)
SQL SECURITY DEFINER
BEGIN
    DECLARE v_claimed BIGINT UNSIGNED DEFAULT NULL;
    DECLARE v_actor   BIGINT UNSIGNED DEFAULT NULL;
    DECLARE v_status  VARCHAR(10);
    DECLARE v_req     VARCHAR(64) DEFAULT NULL;
    DECLARE v_ip      VARCHAR(45) DEFAULT NULL;

    IF @cs_audit_user_id IS NOT NULL AND CAST(@cs_audit_user_id AS CHAR) REGEXP '^[0-9]{1,19}$' THEN
        SET v_claimed = CAST(@cs_audit_user_id AS UNSIGNED);
    END IF;

    IF NOT fn_audit_is_app_account() THEN
        SET v_status = 'UNTRUSTED';                 -- context ignored: any client can set session variables
    ELSE
        SET v_req = LEFT(@cs_audit_request_id, 64), v_ip = LEFT(@cs_audit_source_ip, 45);
        IF v_claimed IS NULL THEN
            SET v_status = 'MISSING';
        ELSEIF EXISTS (SELECT 1 FROM users WHERE user_id = v_claimed) THEN
            SET v_status = 'TRUSTED', v_actor = v_claimed;
        ELSE
            SET v_status = 'INVALID';
        END IF;
    END IF;

    INSERT INTO audit_logs (
        occurred_at, event_type, operation, table_name, record_id, claim_id,
        actor_user_id, actor_role_code, claimed_actor_user_id, context_status,
        db_account, connection_id, request_id, source_ip,
        changed_fields, redacted_fields, old_values, new_values)
    VALUES (
        UTC_TIMESTAMP(6), p_event_type, p_operation, p_table_name, p_record_id, p_claim_id,
        v_actor, fn_audit_active_role(v_actor), v_claimed, v_status,
        USER(), CONNECTION_ID(), v_req, v_ip,
        p_changed_fields, p_redacted_fields, p_old_values, p_new_values);

    SET p_audit_id = LAST_INSERT_ID();

    IF v_status <> 'TRUSTED' THEN
        CALL sp_security_event_insert('DATABASE', 'DATA_CHANGE_WITHOUT_APP_CONTEXT',
            IF(v_status = 'UNTRUSTED', 'HIGH', 'WARNING'),
            v_actor, NULL, NULL, NULL, NULL, CONCAT('CONTEXT_', v_status), NULL,
            NULL, NULL, v_ip, NULL, v_req, p_audit_id,
            JSON_OBJECT('table_name', p_table_name, 'operation', p_operation, 'record_id', p_record_id));
    END IF;
END$$

-- ---------------------------------------------------------------------------
-- 6. Public entry point for PHP security events (login failures, 403 denials, ...)
--    Call it OUTSIDE any business transaction (autocommit, or after ROLLBACK).
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' PROCEDURE sp_record_security_event(
    IN p_event_type           VARCHAR(50),
    IN p_user_id              BIGINT UNSIGNED,
    IN p_target_user_id       BIGINT UNSIGNED,
    IN p_attempted_identifier VARCHAR(254),   -- raw login identifier; stored only as a SHA-256 hash
    IN p_resource_type        VARCHAR(30),
    IN p_resource_id          BIGINT UNSIGNED,
    IN p_reason_code          VARCHAR(50),
    IN p_http_status          SMALLINT UNSIGNED,
    IN p_request_method       VARCHAR(10),
    IN p_request_path         VARCHAR(2048),
    IN p_source_ip            VARCHAR(45),
    IN p_user_agent           VARCHAR(1024),
    IN p_request_id           VARCHAR(64),
    IN p_details              JSON)
SQL SECURITY DEFINER
BEGIN
    DECLARE v_details JSON DEFAULT p_details;
    DECLARE v_hash    CHAR(64) DEFAULT NULL;

    -- Events that only the database may produce cannot be reported (or forged) by the application.
    IF p_event_type IN ('ROLE_ASSIGNED','ROLE_REVOKED','ACCOUNT_STATUS_CHANGED','PASSWORD_CHANGED',
                        'USER_CREATED','AUTHORIZATION_CATALOGUE_CHANGED','DATA_CHANGE_WITHOUT_APP_CONTEXT',
                        'ASSESSMENT_MODIFIED','RECORD_HARD_DELETED') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'This security event type is recorded by the database only';
    END IF;

    IF p_attempted_identifier IS NOT NULL AND TRIM(p_attempted_identifier) <> '' THEN
        SET v_hash = SHA2(LOWER(TRIM(p_attempted_identifier)), 256);
    END IF;

    -- Redaction: details must be a small object without secret-looking keys.
    IF v_details IS NOT NULL THEN
        IF JSON_TYPE(v_details) <> 'OBJECT'
           OR JSON_STORAGE_SIZE(v_details) > 2048
           OR LOWER(CAST(JSON_KEYS(v_details) AS CHAR)) REGEXP 'pass|pwd|secret|token|csrf|cookie|session|authorization|hash|iban|card' THEN
            SET v_details = JSON_OBJECT('details_redacted', TRUE);
        END IF;
    END IF;

    CALL sp_security_event_insert('APPLICATION', p_event_type, NULL,
        p_user_id, p_target_user_id, v_hash, p_resource_type, p_resource_id, p_reason_code, p_http_status,
        p_request_method, SUBSTRING_INDEX(SUBSTRING_INDEX(p_request_path, '?', 1), '#', 1),
        p_source_ip, p_user_agent, p_request_id, NULL, v_details);
END$$

DELIMITER ;

-- ---------------------------------------------------------------------------
-- 7. Read model for the administrator security dashboard (FR-09).
--    Metadata only: no audit values, no identifier hashes, no user agents.
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' SQL SECURITY DEFINER VIEW v_security_dashboard AS
SELECT event_id, occurred_at, source, event_type, category, severity, outcome,
       user_id, user_role_code, target_user_id, resource_type, resource_id,
       reason_code, http_status, request_method, request_path, source_ip, request_id
  FROM security_events;

-- ---------------------------------------------------------------------------
-- 8. Privileges of the definer account (least privilege; no UPDATE/DELETE anywhere)
-- ---------------------------------------------------------------------------
-- TRIGGER is required so the append-only triggers above can fire (the definer must hold it).
GRANT SELECT, INSERT, TRIGGER ON audit_logs      TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, INSERT, TRIGGER ON security_events TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT ON users          TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT ON roles          TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT ON user_roles     TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT ON claims         TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT ON claim_statuses TO 'claimshield_audit_owner'@'localhost';
GRANT EXECUTE ON FUNCTION  fn_audit_is_app_account  TO 'claimshield_audit_owner'@'localhost';
GRANT EXECUTE ON FUNCTION  fn_audit_active_role     TO 'claimshield_audit_owner'@'localhost';
GRANT EXECUTE ON PROCEDURE sp_audit_write           TO 'claimshield_audit_owner'@'localhost';
GRANT EXECUTE ON PROCEDURE sp_security_event_insert TO 'claimshield_audit_owner'@'localhost';
GRANT EXECUTE ON PROCEDURE sp_record_security_event TO 'claimshield_audit_owner'@'localhost';  -- required for SQL SECURITY DEFINER
-- TRIGGER on the audited tables is granted in audit_triggers.sql, next to the triggers.
