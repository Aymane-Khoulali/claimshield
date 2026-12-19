-- Installed in the selected ClaimShield database by the database administrator.
-- Existing account and audit procedure grants are prerequisites.
GRANT SELECT, INSERT, UPDATE (account_status) ON users TO 'claimshield_app'@'localhost';
GRANT SELECT ON roles TO 'claimshield_app'@'localhost';
GRANT SELECT, INSERT, UPDATE (revoked_at) ON user_roles TO 'claimshield_app'@'localhost';
GRANT SELECT ON customers TO 'claimshield_app'@'localhost';
GRANT SELECT ON policies TO 'claimshield_app'@'localhost';
GRANT SELECT ON claim_statuses TO 'claimshield_app'@'localhost';
GRANT SELECT, INSERT, UPDATE (status_id, row_version, updated_at) ON claims TO 'claimshield_app'@'localhost';
GRANT SELECT, INSERT, UPDATE (unassigned_at) ON claim_assignments TO 'claimshield_app'@'localhost';
GRANT SELECT, INSERT ON claim_assessments TO 'claimshield_app'@'localhost';
GRANT SELECT, INSERT ON claim_status_history TO 'claimshield_app'@'localhost';
GRANT SELECT, INSERT ON claim_documents TO 'claimshield_app'@'localhost';
