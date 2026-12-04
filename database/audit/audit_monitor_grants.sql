-- ClaimShield | Phase 3 | Security monitoring privileges | MySQL 8.4
-- Owner: Heba (Phase 3 PHP audit integration). Additive: no change to audit tables, triggers or procedures.
--
-- Run after audit_schema.sql. The monitor account must already exist: provision it separately
-- with a strong generated secret, never in this file and never in version control, e.g.
--   CREATE USER 'claimshield_monitor'@'localhost' IDENTIFIED BY '<generated secret>';
--
-- claimshield_monitor is used ONLY by GET /admin/security-events, after PHP enforced the ADMIN role.
-- It may:
--   * SELECT v_security_dashboard (metadata only, SQL SECURITY DEFINER view)
-- It must NOT:
--   * read audit_logs or security_events directly (no identifier hashes, user agents or details)
--   * write anything, execute audit procedures, or touch business tables
--
-- The shared claimshield_app account still receives NO dashboard privilege.

SET @monitor_account = '''claimshield_monitor''@''localhost''';

SET @sql = CONCAT(
    'GRANT SELECT ON v_security_dashboard TO ',
    @monitor_account
);
PREPARE s FROM @sql;
EXECUTE s;
DEALLOCATE PREPARE s;

-- Verification (expected: USAGE ON *.* and SELECT ON <db>.v_security_dashboard only):
-- SHOW GRANTS FOR 'claimshield_monitor'@'localhost';
