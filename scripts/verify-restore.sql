-- Executed against the source and restored test databases.
SELECT 'users', COUNT(*) FROM users
UNION ALL SELECT 'customers', COUNT(*) FROM customers
UNION ALL SELECT 'policies', COUNT(*) FROM policies
UNION ALL SELECT 'claims', COUNT(*) FROM claims
UNION ALL SELECT 'assignments', COUNT(*) FROM claim_assignments
UNION ALL SELECT 'assessments', COUNT(*) FROM claim_assessments
UNION ALL SELECT 'history', COUNT(*) FROM claim_status_history
UNION ALL SELECT 'documents', COUNT(*) FROM claim_documents
UNION ALL SELECT 'audit', COUNT(*) FROM audit_logs
UNION ALL SELECT 'security_events', COUNT(*) FROM security_events
UNION ALL SELECT 'roles', COUNT(*) FROM roles
UNION ALL SELECT 'permissions', COUNT(*) FROM permissions
UNION ALL SELECT 'role_permissions', COUNT(*) FROM role_permissions
UNION ALL SELECT 'user_roles', COUNT(*) FROM user_roles
UNION ALL SELECT 'claim_statuses', COUNT(*) FROM claim_statuses
UNION ALL SELECT 'login_rate_limits', COUNT(*) FROM login_rate_limits;
CHECKSUM TABLE users, user_roles, customers, policies, claims, claim_assignments,
    claim_assessments, claim_status_history, claim_documents, security_events,
    roles, permissions, role_permissions, claim_statuses, login_rate_limits;
-- Audit rows are compared logically by verify-audit-restore.py: JSON decimal storage may change during import.
SELECT TRIGGER_NAME, EVENT_MANIPULATION, EVENT_OBJECT_TABLE
FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() ORDER BY TRIGGER_NAME;
SELECT ROUTINE_NAME, ROUTINE_TYPE FROM information_schema.ROUTINES
WHERE ROUTINE_SCHEMA = DATABASE() ORDER BY ROUTINE_NAME;
