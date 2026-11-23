-- ClaimShield | Phase 2B | Audit triggers | MySQL 8.4
-- OWNER: Heba (Issue #4). Specification: docs/audit-schema-specification.md
-- DEPENDS ON: database/schema.sql and database/audit/audit_schema.sql in the same database.
-- RUN AS: an administrative account (CREATE TRIGGER with DEFINER needs SET_ANY_DEFINER).
-- Execute with: mysql --default-character-set=utf8mb4 -u <admin> -p <database> < database/audit/audit_triggers.sql
--
-- Every audited table has AFTER INSERT / UPDATE / DELETE triggers that call sp_audit_write.
--   * AFTER triggers: a row is only logged if the change itself succeeded. If the business transaction
--     is rolled back, its audit row is rolled back too (nothing happened, nothing to audit).
--   * Sensitive columns (column class R) are listed in redacted_fields; their values are never stored.
--   * password_hash is only ever reported as changed (PASSWORD_CHANGED); no hash is written anywhere.
--   * Technical columns (timestamps, row_version, generated columns) are ignored; an UPDATE that only
--     touches them produces no audit row.
--   * claim_status_history is not audited: it is itself an append-only history written by the application,
--     and the matching change on claims.status_id is already audited.
--
-- Column classification (V = value logged, R = redacted, I = ignored):
--   users              V: account_status, email_verified_at
--                      R: email, password_hash
--   roles              V: role_code, role_name, description, is_system_role
--                      R: -
--   user_roles         V: user_id, role_id, assigned_by_user_id, assigned_at, revoked_at
--                      R: -
--   role_permissions   V: role_id, permission_id
--                      R: -
--   customers          V: user_id, customer_number, country_code
--                      R: first_name, last_name, phone, email_contact, address_line_1, address_line_2, city, postal_code, date_of_birth
--   policies           V: customer_id, policy_number, policy_type, policy_status, effective_date, expiry_date, coverage_limit, deductible, currency_code, premium_amount
--                      R: -
--   claims             V: claim_number, policy_id, customer_id, status_id, incident_date, submitted_at, claim_type, claimed_amount, currency_code
--                      R: description
--   claim_assignments  V: claim_id, adjuster_user_id, assigned_by_user_id, assigned_at, unassigned_at
--                      R: assignment_note
--   claim_assessments  V: claim_id, assignment_id, assessor_user_id, assessment_version, recommended_decision, recommended_amount
--                      R: findings
--   claim_documents    V: claim_id, uploaded_by_user_id, detected_mime_type, file_size_bytes, sha256_hash, uploaded_at, deleted_at
--                      R: storage_key, original_filename

SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci;

-- When a trigger fires, its definer must hold TRIGGER on the table and SELECT to read OLD/NEW values.
-- 'claimshield_audit_owner' is ACCOUNT LOCKED: nobody can log in with these privileges.
GRANT SELECT, TRIGGER ON users TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON roles TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON user_roles TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON role_permissions TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON customers TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON policies TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON claims TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON claim_assignments TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON claim_assessments TO 'claimshield_audit_owner'@'localhost';
GRANT SELECT, TRIGGER ON claim_documents TO 'claimshield_audit_owner'@'localhost';

DELIMITER $$

-- ---------------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_users_ai
AFTER INSERT ON users FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF NEW.email IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'email'); END IF;
    IF NEW.password_hash IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'password_hash'); END IF;
    CALL sp_audit_write('USER_CREATED', 'INSERT', 'users', NEW.user_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'account_status', NEW.account_status,
            'email_verified_at', NEW.email_verified_at),
        v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'USER_CREATED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NEW.user_id, NULL,
        'user', NEW.user_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, NULL);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_users_au
AFTER UPDATE ON users FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.email <=> NEW.email) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'email');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'email');
    END IF;
    IF NOT (OLD.password_hash <=> NEW.password_hash) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'password_hash');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'password_hash');
    END IF;
    IF NOT (OLD.account_status <=> NEW.account_status) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'account_status');
        SET v_old = JSON_SET(v_old, '$.account_status', OLD.account_status), v_new = JSON_SET(v_new, '$.account_status', NEW.account_status);
    END IF;
    IF NOT (OLD.email_verified_at <=> NEW.email_verified_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'email_verified_at');
        SET v_old = JSON_SET(v_old, '$.email_verified_at', OLD.email_verified_at), v_new = JSON_SET(v_new, '$.email_verified_at', NEW.email_verified_at);
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write(IF(NOT (OLD.account_status <=> NEW.account_status), 'ACCOUNT_STATUS_CHANGED', IF(NOT (OLD.password_hash <=> NEW.password_hash), 'PASSWORD_CHANGED', 'USER_UPDATED')), 'UPDATE', 'users', NEW.user_id, NULL,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
    IF NOT (OLD.account_status <=> NEW.account_status) THEN
        CALL sp_security_event_insert('DATABASE', 'ACCOUNT_STATUS_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NEW.user_id, NULL,
            'user', NEW.user_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('old_status', OLD.account_status, 'new_status', NEW.account_status));
    END IF;
    IF NOT (OLD.password_hash <=> NEW.password_hash) THEN
        CALL sp_security_event_insert('DATABASE', 'PASSWORD_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NEW.user_id, NULL,
            'user', NEW.user_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, NULL);
    END IF;
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_users_ad
AFTER DELETE ON users FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF OLD.email IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'email'); END IF;
    IF OLD.password_hash IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'password_hash'); END IF;
    CALL sp_audit_write('USER_DELETED', 'DELETE', 'users', OLD.user_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'account_status', OLD.account_status,
            'email_verified_at', OLD.email_verified_at),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'user', OLD.user_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'users'));
END$$

-- ---------------------------------------------------------------------------
-- roles
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_roles_ai
AFTER INSERT ON roles FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('ROLE_CREATED', 'INSERT', 'roles', NEW.role_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'role_code', NEW.role_code,
            'role_name', NEW.role_name,
            'description', NEW.description,
            'is_system_role', NEW.is_system_role),
        v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'AUTHORIZATION_CATALOGUE_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'role', NEW.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'roles', 'operation', 'INSERT'));
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_roles_au
AFTER UPDATE ON roles FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.role_code <=> NEW.role_code) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'role_code');
        SET v_old = JSON_SET(v_old, '$.role_code', OLD.role_code), v_new = JSON_SET(v_new, '$.role_code', NEW.role_code);
    END IF;
    IF NOT (OLD.role_name <=> NEW.role_name) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'role_name');
        SET v_old = JSON_SET(v_old, '$.role_name', OLD.role_name), v_new = JSON_SET(v_new, '$.role_name', NEW.role_name);
    END IF;
    IF NOT (OLD.description <=> NEW.description) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'description');
        SET v_old = JSON_SET(v_old, '$.description', OLD.description), v_new = JSON_SET(v_new, '$.description', NEW.description);
    END IF;
    IF NOT (OLD.is_system_role <=> NEW.is_system_role) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'is_system_role');
        SET v_old = JSON_SET(v_old, '$.is_system_role', OLD.is_system_role), v_new = JSON_SET(v_new, '$.is_system_role', NEW.is_system_role);
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write('ROLE_UPDATED', 'UPDATE', 'roles', NEW.role_id, NULL,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'AUTHORIZATION_CATALOGUE_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'role', NEW.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'roles', 'operation', 'UPDATE'));
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_roles_ad
AFTER DELETE ON roles FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('ROLE_DELETED', 'DELETE', 'roles', OLD.role_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'role_code', OLD.role_code,
            'role_name', OLD.role_name,
            'description', OLD.description,
            'is_system_role', OLD.is_system_role),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'AUTHORIZATION_CATALOGUE_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'role', OLD.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'roles', 'operation', 'DELETE'));
END$$

-- ---------------------------------------------------------------------------
-- user_roles
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_user_roles_ai
AFTER INSERT ON user_roles FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('ROLE_ASSIGNED', 'INSERT', 'user_roles', NEW.user_role_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'user_id', NEW.user_id,
            'role_id', NEW.role_id,
            'assigned_by_user_id', NEW.assigned_by_user_id,
            'assigned_at', NEW.assigned_at,
            'revoked_at', NEW.revoked_at,
            'role_code', (SELECT role_code FROM roles WHERE role_id = NEW.role_id)),
        v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'ROLE_ASSIGNED', IF((SELECT role_code FROM roles WHERE role_id = NEW.role_id) = 'ADMIN' OR NEW.assigned_by_user_id = NEW.user_id, 'CRITICAL', NULL), (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NEW.user_id, NULL,
        'role', NEW.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('role_code', (SELECT role_code FROM roles WHERE role_id = NEW.role_id)));
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_user_roles_au
AFTER UPDATE ON user_roles FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.user_id <=> NEW.user_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'user_id');
        SET v_old = JSON_SET(v_old, '$.user_id', OLD.user_id), v_new = JSON_SET(v_new, '$.user_id', NEW.user_id);
    END IF;
    IF NOT (OLD.role_id <=> NEW.role_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'role_id');
        SET v_old = JSON_SET(v_old, '$.role_id', OLD.role_id), v_new = JSON_SET(v_new, '$.role_id', NEW.role_id);
    END IF;
    IF NOT (OLD.assigned_by_user_id <=> NEW.assigned_by_user_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assigned_by_user_id');
        SET v_old = JSON_SET(v_old, '$.assigned_by_user_id', OLD.assigned_by_user_id), v_new = JSON_SET(v_new, '$.assigned_by_user_id', NEW.assigned_by_user_id);
    END IF;
    IF NOT (OLD.assigned_at <=> NEW.assigned_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assigned_at');
        SET v_old = JSON_SET(v_old, '$.assigned_at', OLD.assigned_at), v_new = JSON_SET(v_new, '$.assigned_at', NEW.assigned_at);
    END IF;
    IF NOT (OLD.revoked_at <=> NEW.revoked_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'revoked_at');
        SET v_old = JSON_SET(v_old, '$.revoked_at', OLD.revoked_at), v_new = JSON_SET(v_new, '$.revoked_at', NEW.revoked_at);
    END IF;
    IF JSON_LENGTH(v_old) > 0 THEN
        SET v_old = JSON_SET(v_old, '$.role_code', (SELECT role_code FROM roles WHERE role_id = OLD.role_id)),
            v_new = JSON_SET(v_new, '$.role_code', (SELECT role_code FROM roles WHERE role_id = NEW.role_id));
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write(IF(OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL, 'ROLE_REVOKED', 'ROLE_ASSIGNMENT_UPDATED'), 'UPDATE', 'user_roles', NEW.user_role_id, NULL,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
    IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
        CALL sp_security_event_insert('DATABASE', 'ROLE_REVOKED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NEW.user_id, NULL,
            'role', NEW.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('role_code', (SELECT role_code FROM roles WHERE role_id = NEW.role_id)));
    END IF;
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_user_roles_ad
AFTER DELETE ON user_roles FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('ROLE_ASSIGNMENT_DELETED', 'DELETE', 'user_roles', OLD.user_role_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'user_id', OLD.user_id,
            'role_id', OLD.role_id,
            'assigned_by_user_id', OLD.assigned_by_user_id,
            'assigned_at', OLD.assigned_at,
            'revoked_at', OLD.revoked_at,
            'role_code', (SELECT role_code FROM roles WHERE role_id = OLD.role_id)),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'user', OLD.user_role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'user_roles'));
END$$

-- ---------------------------------------------------------------------------
-- role_permissions
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_role_permissions_ai
AFTER INSERT ON role_permissions FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('ROLE_PERMISSION_GRANTED', 'INSERT', 'role_permissions', NEW.role_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'role_id', NEW.role_id,
            'permission_id', NEW.permission_id),
        v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'AUTHORIZATION_CATALOGUE_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'role', NEW.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'role_permissions', 'operation', 'INSERT'));
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_role_permissions_au
AFTER UPDATE ON role_permissions FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.role_id <=> NEW.role_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'role_id');
        SET v_old = JSON_SET(v_old, '$.role_id', OLD.role_id), v_new = JSON_SET(v_new, '$.role_id', NEW.role_id);
    END IF;
    IF NOT (OLD.permission_id <=> NEW.permission_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'permission_id');
        SET v_old = JSON_SET(v_old, '$.permission_id', OLD.permission_id), v_new = JSON_SET(v_new, '$.permission_id', NEW.permission_id);
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write('ROLE_PERMISSION_UPDATED', 'UPDATE', 'role_permissions', NEW.role_id, NULL,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'AUTHORIZATION_CATALOGUE_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'role', NEW.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'role_permissions', 'operation', 'UPDATE'));
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_role_permissions_ad
AFTER DELETE ON role_permissions FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('ROLE_PERMISSION_REVOKED', 'DELETE', 'role_permissions', OLD.role_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'role_id', OLD.role_id,
            'permission_id', OLD.permission_id),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'AUTHORIZATION_CATALOGUE_CHANGED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'role', OLD.role_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'role_permissions', 'operation', 'DELETE'));
END$$

-- ---------------------------------------------------------------------------
-- customers
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_customers_ai
AFTER INSERT ON customers FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF NEW.first_name IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'first_name'); END IF;
    IF NEW.last_name IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'last_name'); END IF;
    IF NEW.phone IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'phone'); END IF;
    IF NEW.email_contact IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'email_contact'); END IF;
    IF NEW.address_line_1 IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'address_line_1'); END IF;
    IF NEW.address_line_2 IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'address_line_2'); END IF;
    IF NEW.city IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'city'); END IF;
    IF NEW.postal_code IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'postal_code'); END IF;
    IF NEW.date_of_birth IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'date_of_birth'); END IF;
    CALL sp_audit_write('CUSTOMER_CREATED', 'INSERT', 'customers', NEW.customer_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'user_id', NEW.user_id,
            'customer_number', NEW.customer_number,
            'country_code', NEW.country_code),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_customers_au
AFTER UPDATE ON customers FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.user_id <=> NEW.user_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'user_id');
        SET v_old = JSON_SET(v_old, '$.user_id', OLD.user_id), v_new = JSON_SET(v_new, '$.user_id', NEW.user_id);
    END IF;
    IF NOT (OLD.customer_number <=> NEW.customer_number) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'customer_number');
        SET v_old = JSON_SET(v_old, '$.customer_number', OLD.customer_number), v_new = JSON_SET(v_new, '$.customer_number', NEW.customer_number);
    END IF;
    IF NOT (OLD.first_name <=> NEW.first_name) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'first_name');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'first_name');
    END IF;
    IF NOT (OLD.last_name <=> NEW.last_name) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'last_name');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'last_name');
    END IF;
    IF NOT (OLD.phone <=> NEW.phone) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'phone');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'phone');
    END IF;
    IF NOT (OLD.email_contact <=> NEW.email_contact) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'email_contact');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'email_contact');
    END IF;
    IF NOT (OLD.address_line_1 <=> NEW.address_line_1) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'address_line_1');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'address_line_1');
    END IF;
    IF NOT (OLD.address_line_2 <=> NEW.address_line_2) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'address_line_2');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'address_line_2');
    END IF;
    IF NOT (OLD.city <=> NEW.city) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'city');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'city');
    END IF;
    IF NOT (OLD.postal_code <=> NEW.postal_code) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'postal_code');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'postal_code');
    END IF;
    IF NOT (OLD.country_code <=> NEW.country_code) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'country_code');
        SET v_old = JSON_SET(v_old, '$.country_code', OLD.country_code), v_new = JSON_SET(v_new, '$.country_code', NEW.country_code);
    END IF;
    IF NOT (OLD.date_of_birth <=> NEW.date_of_birth) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'date_of_birth');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'date_of_birth');
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write('CUSTOMER_UPDATED', 'UPDATE', 'customers', NEW.customer_id, NULL,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_customers_ad
AFTER DELETE ON customers FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF OLD.first_name IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'first_name'); END IF;
    IF OLD.last_name IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'last_name'); END IF;
    IF OLD.phone IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'phone'); END IF;
    IF OLD.email_contact IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'email_contact'); END IF;
    IF OLD.address_line_1 IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'address_line_1'); END IF;
    IF OLD.address_line_2 IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'address_line_2'); END IF;
    IF OLD.city IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'city'); END IF;
    IF OLD.postal_code IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'postal_code'); END IF;
    IF OLD.date_of_birth IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'date_of_birth'); END IF;
    CALL sp_audit_write('CUSTOMER_DELETED', 'DELETE', 'customers', OLD.customer_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'user_id', OLD.user_id,
            'customer_number', OLD.customer_number,
            'country_code', OLD.country_code),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'customer', OLD.customer_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'customers'));
END$$

-- ---------------------------------------------------------------------------
-- policies
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_policies_ai
AFTER INSERT ON policies FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('POLICY_CREATED', 'INSERT', 'policies', NEW.policy_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'customer_id', NEW.customer_id,
            'policy_number', NEW.policy_number,
            'policy_type', NEW.policy_type,
            'policy_status', NEW.policy_status,
            'effective_date', NEW.effective_date,
            'expiry_date', NEW.expiry_date,
            'coverage_limit', NEW.coverage_limit,
            'deductible', NEW.deductible,
            'currency_code', NEW.currency_code,
            'premium_amount', NEW.premium_amount),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_policies_au
AFTER UPDATE ON policies FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.customer_id <=> NEW.customer_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'customer_id');
        SET v_old = JSON_SET(v_old, '$.customer_id', OLD.customer_id), v_new = JSON_SET(v_new, '$.customer_id', NEW.customer_id);
    END IF;
    IF NOT (OLD.policy_number <=> NEW.policy_number) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'policy_number');
        SET v_old = JSON_SET(v_old, '$.policy_number', OLD.policy_number), v_new = JSON_SET(v_new, '$.policy_number', NEW.policy_number);
    END IF;
    IF NOT (OLD.policy_type <=> NEW.policy_type) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'policy_type');
        SET v_old = JSON_SET(v_old, '$.policy_type', OLD.policy_type), v_new = JSON_SET(v_new, '$.policy_type', NEW.policy_type);
    END IF;
    IF NOT (OLD.policy_status <=> NEW.policy_status) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'policy_status');
        SET v_old = JSON_SET(v_old, '$.policy_status', OLD.policy_status), v_new = JSON_SET(v_new, '$.policy_status', NEW.policy_status);
    END IF;
    IF NOT (OLD.effective_date <=> NEW.effective_date) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'effective_date');
        SET v_old = JSON_SET(v_old, '$.effective_date', OLD.effective_date), v_new = JSON_SET(v_new, '$.effective_date', NEW.effective_date);
    END IF;
    IF NOT (OLD.expiry_date <=> NEW.expiry_date) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'expiry_date');
        SET v_old = JSON_SET(v_old, '$.expiry_date', OLD.expiry_date), v_new = JSON_SET(v_new, '$.expiry_date', NEW.expiry_date);
    END IF;
    IF NOT (OLD.coverage_limit <=> NEW.coverage_limit) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'coverage_limit');
        SET v_old = JSON_SET(v_old, '$.coverage_limit', OLD.coverage_limit), v_new = JSON_SET(v_new, '$.coverage_limit', NEW.coverage_limit);
    END IF;
    IF NOT (OLD.deductible <=> NEW.deductible) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'deductible');
        SET v_old = JSON_SET(v_old, '$.deductible', OLD.deductible), v_new = JSON_SET(v_new, '$.deductible', NEW.deductible);
    END IF;
    IF NOT (OLD.currency_code <=> NEW.currency_code) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'currency_code');
        SET v_old = JSON_SET(v_old, '$.currency_code', OLD.currency_code), v_new = JSON_SET(v_new, '$.currency_code', NEW.currency_code);
    END IF;
    IF NOT (OLD.premium_amount <=> NEW.premium_amount) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'premium_amount');
        SET v_old = JSON_SET(v_old, '$.premium_amount', OLD.premium_amount), v_new = JSON_SET(v_new, '$.premium_amount', NEW.premium_amount);
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write(IF(NOT (OLD.policy_status <=> NEW.policy_status), 'POLICY_STATUS_CHANGED', 'POLICY_UPDATED'), 'UPDATE', 'policies', NEW.policy_id, NULL,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_policies_ad
AFTER DELETE ON policies FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    CALL sp_audit_write('POLICY_DELETED', 'DELETE', 'policies', OLD.policy_id, NULL,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'customer_id', OLD.customer_id,
            'policy_number', OLD.policy_number,
            'policy_type', OLD.policy_type,
            'policy_status', OLD.policy_status,
            'effective_date', OLD.effective_date,
            'expiry_date', OLD.expiry_date,
            'coverage_limit', OLD.coverage_limit,
            'deductible', OLD.deductible,
            'currency_code', OLD.currency_code,
            'premium_amount', OLD.premium_amount),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'policy', OLD.policy_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'policies'));
END$$

-- ---------------------------------------------------------------------------
-- claims
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claims_ai
AFTER INSERT ON claims FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF NEW.description IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'description'); END IF;
    CALL sp_audit_write('CLAIM_CREATED', 'INSERT', 'claims', NEW.claim_id, NEW.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'claim_number', NEW.claim_number,
            'policy_id', NEW.policy_id,
            'customer_id', NEW.customer_id,
            'status_id', NEW.status_id,
            'incident_date', NEW.incident_date,
            'submitted_at', NEW.submitted_at,
            'claim_type', NEW.claim_type,
            'claimed_amount', NEW.claimed_amount,
            'currency_code', NEW.currency_code,
            'status_code', (SELECT status_code FROM claim_statuses WHERE status_id = NEW.status_id)),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claims_au
AFTER UPDATE ON claims FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.claim_number <=> NEW.claim_number) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'claim_number');
        SET v_old = JSON_SET(v_old, '$.claim_number', OLD.claim_number), v_new = JSON_SET(v_new, '$.claim_number', NEW.claim_number);
    END IF;
    IF NOT (OLD.policy_id <=> NEW.policy_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'policy_id');
        SET v_old = JSON_SET(v_old, '$.policy_id', OLD.policy_id), v_new = JSON_SET(v_new, '$.policy_id', NEW.policy_id);
    END IF;
    IF NOT (OLD.customer_id <=> NEW.customer_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'customer_id');
        SET v_old = JSON_SET(v_old, '$.customer_id', OLD.customer_id), v_new = JSON_SET(v_new, '$.customer_id', NEW.customer_id);
    END IF;
    IF NOT (OLD.status_id <=> NEW.status_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'status_id');
        SET v_old = JSON_SET(v_old, '$.status_id', OLD.status_id), v_new = JSON_SET(v_new, '$.status_id', NEW.status_id);
    END IF;
    IF NOT (OLD.incident_date <=> NEW.incident_date) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'incident_date');
        SET v_old = JSON_SET(v_old, '$.incident_date', OLD.incident_date), v_new = JSON_SET(v_new, '$.incident_date', NEW.incident_date);
    END IF;
    IF NOT (OLD.submitted_at <=> NEW.submitted_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'submitted_at');
        SET v_old = JSON_SET(v_old, '$.submitted_at', OLD.submitted_at), v_new = JSON_SET(v_new, '$.submitted_at', NEW.submitted_at);
    END IF;
    IF NOT (OLD.claim_type <=> NEW.claim_type) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'claim_type');
        SET v_old = JSON_SET(v_old, '$.claim_type', OLD.claim_type), v_new = JSON_SET(v_new, '$.claim_type', NEW.claim_type);
    END IF;
    IF NOT (OLD.description <=> NEW.description) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'description');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'description');
    END IF;
    IF NOT (OLD.claimed_amount <=> NEW.claimed_amount) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'claimed_amount');
        SET v_old = JSON_SET(v_old, '$.claimed_amount', OLD.claimed_amount), v_new = JSON_SET(v_new, '$.claimed_amount', NEW.claimed_amount);
    END IF;
    IF NOT (OLD.currency_code <=> NEW.currency_code) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'currency_code');
        SET v_old = JSON_SET(v_old, '$.currency_code', OLD.currency_code), v_new = JSON_SET(v_new, '$.currency_code', NEW.currency_code);
    END IF;
    IF JSON_LENGTH(v_old) > 0 THEN
        SET v_old = JSON_SET(v_old, '$.status_code', (SELECT status_code FROM claim_statuses WHERE status_id = OLD.status_id)),
            v_new = JSON_SET(v_new, '$.status_code', (SELECT status_code FROM claim_statuses WHERE status_id = NEW.status_id));
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write(IF(NOT (OLD.status_id <=> NEW.status_id), 'CLAIM_STATUS_CHANGED', IF(NOT (OLD.claimed_amount <=> NEW.claimed_amount), 'CLAIM_AMOUNT_CHANGED', 'CLAIM_UPDATED')), 'UPDATE', 'claims', NEW.claim_id, NEW.claim_id,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claims_ad
AFTER DELETE ON claims FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF OLD.description IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'description'); END IF;
    CALL sp_audit_write('CLAIM_DELETED', 'DELETE', 'claims', OLD.claim_id, OLD.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'claim_number', OLD.claim_number,
            'policy_id', OLD.policy_id,
            'customer_id', OLD.customer_id,
            'status_id', OLD.status_id,
            'incident_date', OLD.incident_date,
            'submitted_at', OLD.submitted_at,
            'claim_type', OLD.claim_type,
            'claimed_amount', OLD.claimed_amount,
            'currency_code', OLD.currency_code,
            'status_code', (SELECT status_code FROM claim_statuses WHERE status_id = OLD.status_id)),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'claim', OLD.claim_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'claims'));
END$$

-- ---------------------------------------------------------------------------
-- claim_assignments
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_assignments_ai
AFTER INSERT ON claim_assignments FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF NEW.assignment_note IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'assignment_note'); END IF;
    CALL sp_audit_write('CLAIM_ASSIGNED', 'INSERT', 'claim_assignments', NEW.assignment_id, NEW.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'claim_id', NEW.claim_id,
            'adjuster_user_id', NEW.adjuster_user_id,
            'assigned_by_user_id', NEW.assigned_by_user_id,
            'assigned_at', NEW.assigned_at,
            'unassigned_at', NEW.unassigned_at),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_assignments_au
AFTER UPDATE ON claim_assignments FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.claim_id <=> NEW.claim_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'claim_id');
        SET v_old = JSON_SET(v_old, '$.claim_id', OLD.claim_id), v_new = JSON_SET(v_new, '$.claim_id', NEW.claim_id);
    END IF;
    IF NOT (OLD.adjuster_user_id <=> NEW.adjuster_user_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'adjuster_user_id');
        SET v_old = JSON_SET(v_old, '$.adjuster_user_id', OLD.adjuster_user_id), v_new = JSON_SET(v_new, '$.adjuster_user_id', NEW.adjuster_user_id);
    END IF;
    IF NOT (OLD.assigned_by_user_id <=> NEW.assigned_by_user_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assigned_by_user_id');
        SET v_old = JSON_SET(v_old, '$.assigned_by_user_id', OLD.assigned_by_user_id), v_new = JSON_SET(v_new, '$.assigned_by_user_id', NEW.assigned_by_user_id);
    END IF;
    IF NOT (OLD.assigned_at <=> NEW.assigned_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assigned_at');
        SET v_old = JSON_SET(v_old, '$.assigned_at', OLD.assigned_at), v_new = JSON_SET(v_new, '$.assigned_at', NEW.assigned_at);
    END IF;
    IF NOT (OLD.unassigned_at <=> NEW.unassigned_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'unassigned_at');
        SET v_old = JSON_SET(v_old, '$.unassigned_at', OLD.unassigned_at), v_new = JSON_SET(v_new, '$.unassigned_at', NEW.unassigned_at);
    END IF;
    IF NOT (OLD.assignment_note <=> NEW.assignment_note) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assignment_note');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'assignment_note');
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write(IF(OLD.unassigned_at IS NULL AND NEW.unassigned_at IS NOT NULL, 'CLAIM_UNASSIGNED', 'CLAIM_ASSIGNMENT_UPDATED'), 'UPDATE', 'claim_assignments', NEW.assignment_id, NEW.claim_id,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_assignments_ad
AFTER DELETE ON claim_assignments FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF OLD.assignment_note IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'assignment_note'); END IF;
    CALL sp_audit_write('CLAIM_ASSIGNMENT_DELETED', 'DELETE', 'claim_assignments', OLD.assignment_id, OLD.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'claim_id', OLD.claim_id,
            'adjuster_user_id', OLD.adjuster_user_id,
            'assigned_by_user_id', OLD.assigned_by_user_id,
            'assigned_at', OLD.assigned_at,
            'unassigned_at', OLD.unassigned_at),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'assignment', OLD.assignment_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'claim_assignments'));
END$$

-- ---------------------------------------------------------------------------
-- claim_assessments
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_assessments_ai
AFTER INSERT ON claim_assessments FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF NEW.findings IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'findings'); END IF;
    CALL sp_audit_write('ASSESSMENT_RECORDED', 'INSERT', 'claim_assessments', NEW.assessment_id, NEW.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'claim_id', NEW.claim_id,
            'assignment_id', NEW.assignment_id,
            'assessor_user_id', NEW.assessor_user_id,
            'assessment_version', NEW.assessment_version,
            'recommended_decision', NEW.recommended_decision,
            'recommended_amount', NEW.recommended_amount,
            'claim_claimed_amount', (SELECT claimed_amount FROM claims WHERE claim_id = NEW.claim_id)),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_assessments_au
AFTER UPDATE ON claim_assessments FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.claim_id <=> NEW.claim_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'claim_id');
        SET v_old = JSON_SET(v_old, '$.claim_id', OLD.claim_id), v_new = JSON_SET(v_new, '$.claim_id', NEW.claim_id);
    END IF;
    IF NOT (OLD.assignment_id <=> NEW.assignment_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assignment_id');
        SET v_old = JSON_SET(v_old, '$.assignment_id', OLD.assignment_id), v_new = JSON_SET(v_new, '$.assignment_id', NEW.assignment_id);
    END IF;
    IF NOT (OLD.assessor_user_id <=> NEW.assessor_user_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assessor_user_id');
        SET v_old = JSON_SET(v_old, '$.assessor_user_id', OLD.assessor_user_id), v_new = JSON_SET(v_new, '$.assessor_user_id', NEW.assessor_user_id);
    END IF;
    IF NOT (OLD.assessment_version <=> NEW.assessment_version) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'assessment_version');
        SET v_old = JSON_SET(v_old, '$.assessment_version', OLD.assessment_version), v_new = JSON_SET(v_new, '$.assessment_version', NEW.assessment_version);
    END IF;
    IF NOT (OLD.findings <=> NEW.findings) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'findings');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'findings');
    END IF;
    IF NOT (OLD.recommended_decision <=> NEW.recommended_decision) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'recommended_decision');
        SET v_old = JSON_SET(v_old, '$.recommended_decision', OLD.recommended_decision), v_new = JSON_SET(v_new, '$.recommended_decision', NEW.recommended_decision);
    END IF;
    IF NOT (OLD.recommended_amount <=> NEW.recommended_amount) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'recommended_amount');
        SET v_old = JSON_SET(v_old, '$.recommended_amount', OLD.recommended_amount), v_new = JSON_SET(v_new, '$.recommended_amount', NEW.recommended_amount);
    END IF;
    IF JSON_LENGTH(v_old) > 0 THEN
        SET v_old = JSON_SET(v_old, '$.claim_claimed_amount', (SELECT claimed_amount FROM claims WHERE claim_id = OLD.claim_id)),
            v_new = JSON_SET(v_new, '$.claim_claimed_amount', (SELECT claimed_amount FROM claims WHERE claim_id = NEW.claim_id));
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write('ASSESSMENT_MODIFIED', 'UPDATE', 'claim_assessments', NEW.assessment_id, NEW.claim_id,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'ASSESSMENT_MODIFIED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'assessment', NEW.assessment_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('claim_id', NEW.claim_id, 'changed_fields', v_changed));
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_assessments_ad
AFTER DELETE ON claim_assessments FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF OLD.findings IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'findings'); END IF;
    CALL sp_audit_write('ASSESSMENT_DELETED', 'DELETE', 'claim_assessments', OLD.assessment_id, OLD.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'claim_id', OLD.claim_id,
            'assignment_id', OLD.assignment_id,
            'assessor_user_id', OLD.assessor_user_id,
            'assessment_version', OLD.assessment_version,
            'recommended_decision', OLD.recommended_decision,
            'recommended_amount', OLD.recommended_amount,
            'claim_claimed_amount', (SELECT claimed_amount FROM claims WHERE claim_id = OLD.claim_id)),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'assessment', OLD.assessment_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'claim_assessments'));
END$$

-- ---------------------------------------------------------------------------
-- claim_documents
-- ---------------------------------------------------------------------------
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_documents_ai
AFTER INSERT ON claim_documents FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF NEW.storage_key IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'storage_key'); END IF;
    IF NEW.original_filename IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'original_filename'); END IF;
    CALL sp_audit_write('DOCUMENT_UPLOADED', 'INSERT', 'claim_documents', NEW.document_id, NEW.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL), NULL,
        JSON_OBJECT(
            'claim_id', NEW.claim_id,
            'uploaded_by_user_id', NEW.uploaded_by_user_id,
            'detected_mime_type', NEW.detected_mime_type,
            'file_size_bytes', NEW.file_size_bytes,
            'sha256_hash', NEW.sha256_hash,
            'uploaded_at', NEW.uploaded_at,
            'deleted_at', NEW.deleted_at),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_documents_au
AFTER UPDATE ON claim_documents FOR EACH ROW
trg: BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_changed  JSON DEFAULT JSON_ARRAY();
    DECLARE v_redacted JSON DEFAULT JSON_ARRAY();
    DECLARE v_old      JSON DEFAULT JSON_OBJECT();
    DECLARE v_new      JSON DEFAULT JSON_OBJECT();
    IF NOT (OLD.claim_id <=> NEW.claim_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'claim_id');
        SET v_old = JSON_SET(v_old, '$.claim_id', OLD.claim_id), v_new = JSON_SET(v_new, '$.claim_id', NEW.claim_id);
    END IF;
    IF NOT (OLD.uploaded_by_user_id <=> NEW.uploaded_by_user_id) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'uploaded_by_user_id');
        SET v_old = JSON_SET(v_old, '$.uploaded_by_user_id', OLD.uploaded_by_user_id), v_new = JSON_SET(v_new, '$.uploaded_by_user_id', NEW.uploaded_by_user_id);
    END IF;
    IF NOT (OLD.storage_key <=> NEW.storage_key) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'storage_key');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'storage_key');
    END IF;
    IF NOT (OLD.original_filename <=> NEW.original_filename) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'original_filename');
        SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'original_filename');
    END IF;
    IF NOT (OLD.detected_mime_type <=> NEW.detected_mime_type) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'detected_mime_type');
        SET v_old = JSON_SET(v_old, '$.detected_mime_type', OLD.detected_mime_type), v_new = JSON_SET(v_new, '$.detected_mime_type', NEW.detected_mime_type);
    END IF;
    IF NOT (OLD.file_size_bytes <=> NEW.file_size_bytes) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'file_size_bytes');
        SET v_old = JSON_SET(v_old, '$.file_size_bytes', OLD.file_size_bytes), v_new = JSON_SET(v_new, '$.file_size_bytes', NEW.file_size_bytes);
    END IF;
    IF NOT (OLD.sha256_hash <=> NEW.sha256_hash) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'sha256_hash');
        SET v_old = JSON_SET(v_old, '$.sha256_hash', OLD.sha256_hash), v_new = JSON_SET(v_new, '$.sha256_hash', NEW.sha256_hash);
    END IF;
    IF NOT (OLD.uploaded_at <=> NEW.uploaded_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'uploaded_at');
        SET v_old = JSON_SET(v_old, '$.uploaded_at', OLD.uploaded_at), v_new = JSON_SET(v_new, '$.uploaded_at', NEW.uploaded_at);
    END IF;
    IF NOT (OLD.deleted_at <=> NEW.deleted_at) THEN
        SET v_changed = JSON_ARRAY_APPEND(v_changed, '$', 'deleted_at');
        SET v_old = JSON_SET(v_old, '$.deleted_at', OLD.deleted_at), v_new = JSON_SET(v_new, '$.deleted_at', NEW.deleted_at);
    END IF;
    IF JSON_LENGTH(v_changed) = 0 THEN
        LEAVE trg;   -- only technical columns changed (timestamps, row_version, generated columns)
    END IF;
    CALL sp_audit_write(IF(OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL, 'DOCUMENT_DELETED', 'DOCUMENT_UPDATED'), 'UPDATE', 'claim_documents', NEW.document_id, NEW.claim_id,
        v_changed, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        IF(JSON_LENGTH(v_old) > 0, v_old, NULL), IF(JSON_LENGTH(v_new) > 0, v_new, NULL),
        v_audit_id);
END$$

CREATE DEFINER = 'claimshield_audit_owner'@'localhost' TRIGGER trg_audit_claim_documents_ad
AFTER DELETE ON claim_documents FOR EACH ROW
BEGIN
    DECLARE v_audit_id BIGINT UNSIGNED;
    DECLARE v_redacted JSON DEFAULT NULL;
    SET v_redacted = JSON_ARRAY();
    IF OLD.storage_key IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'storage_key'); END IF;
    IF OLD.original_filename IS NOT NULL THEN SET v_redacted = JSON_ARRAY_APPEND(v_redacted, '$', 'original_filename'); END IF;
    CALL sp_audit_write('DOCUMENT_PURGED', 'DELETE', 'claim_documents', OLD.document_id, OLD.claim_id,
        NULL, IF(JSON_LENGTH(v_redacted) > 0, v_redacted, NULL),
        JSON_OBJECT(
            'claim_id', OLD.claim_id,
            'uploaded_by_user_id', OLD.uploaded_by_user_id,
            'detected_mime_type', OLD.detected_mime_type,
            'file_size_bytes', OLD.file_size_bytes,
            'sha256_hash', OLD.sha256_hash,
            'uploaded_at', OLD.uploaded_at,
            'deleted_at', OLD.deleted_at),
        NULL, v_audit_id);
    CALL sp_security_event_insert('DATABASE', 'RECORD_HARD_DELETED', NULL, (SELECT actor_user_id FROM audit_logs WHERE audit_id = v_audit_id), NULL, NULL,
        'document', OLD.document_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, v_audit_id, JSON_OBJECT('table_name', 'claim_documents'));
END$$

DELIMITER ;
