-- ClaimShield | Phase 2B | Audit application privileges | MySQL 8.4
-- Original audit implementation: Heba Dahmane
--
-- Run after audit_schema.sql and audit_triggers.sql.
-- The application account must already exist.
--
-- The application account may:
--   1. Set and clear request audit context.
--   2. Record application security events.
--
-- It must NOT read or directly modify audit_logs or security_events.
-- It must NOT read v_security_dashboard.
--
-- Administrator dashboard access requires a separate, restricted
-- database account and PHP-level ADMIN authorization.

SET @app_account = '''claimshield_app''@''localhost''';

SET @sql = CONCAT(
    'GRANT EXECUTE ON PROCEDURE sp_audit_set_context TO ',
    @app_account
);
PREPARE s FROM @sql;
EXECUTE s;
DEALLOCATE PREPARE s;

SET @sql = CONCAT(
    'GRANT EXECUTE ON PROCEDURE sp_audit_clear_context TO ',
    @app_account
);
PREPARE s FROM @sql;
EXECUTE s;
DEALLOCATE PREPARE s;

SET @sql = CONCAT(
    'GRANT EXECUTE ON PROCEDURE sp_record_security_event TO ',
    @app_account
);
PREPARE s FROM @sql;
EXECUTE s;
DEALLOCATE PREPARE s;

-- No dashboard SELECT privilege is granted to the application account.
-- Fresh installations therefore deny direct dashboard access.
-- Existing installations with an earlier dashboard grant require a
-- separate privilege migration to revoke that grant.

-- Verification:
-- SHOW GRANTS FOR 'claimshield_app'@'localhost';
