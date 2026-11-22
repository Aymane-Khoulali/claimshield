-- ClaimShield | Phase 2B | Audit privileges for the PHP application account | MySQL 8.4
-- OWNER: Heba (Issue #4). Run AFTER audit_schema.sql and audit_triggers.sql, once the application account exists.
-- The account itself (and its business-table privileges) is created by the database-privileges work, not here.
--
-- The application account receives NO privilege on audit_logs or security_events.
-- It can only:
--   * set / clear its request context            -> sp_audit_set_context, sp_audit_clear_context
--   * report application security events          -> sp_record_security_event
--   * read the administrator dashboard read model -> v_security_dashboard (metadata only)
--
-- Adjust the account name here if it differs, and in fn_audit_is_app_account (audit_schema.sql).

SET @app_account = '''claimshield_app''@''localhost''';

SET @sql = CONCAT('GRANT EXECUTE ON PROCEDURE sp_audit_set_context TO ', @app_account);
PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;

SET @sql = CONCAT('GRANT EXECUTE ON PROCEDURE sp_audit_clear_context TO ', @app_account);
PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;

SET @sql = CONCAT('GRANT EXECUTE ON PROCEDURE sp_record_security_event TO ', @app_account);
PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;

SET @sql = CONCAT('GRANT SELECT ON v_security_dashboard TO ', @app_account);
PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;

-- Verification (expected: no INSERT/UPDATE/DELETE/ALTER/DROP/TRIGGER on the audit objects):
-- SHOW GRANTS FOR 'claimshield_app'@'localhost';
