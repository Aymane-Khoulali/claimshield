-- ClaimShield | Phase 2A | Fictional demo data | MySQL 8.4
-- Execute ONCE, after schema.sql, inside the isolated DISPOSABLE test database.
-- All accounts / names / email domains / documents are synthetic.
-- Test-only passwords were hashed with PHP password_hash(..., PASSWORD_BCRYPT, cost=12).
-- DO NOT use these fixtures, emails or credentials in production.

SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci;
SET time_zone = '+00:00';
START TRANSACTION;

INSERT INTO roles (role_id, role_code, role_name, description) VALUES
 (1, 'CUSTOMER', 'Customer', 'Access only own customer resources'),
 (2, 'ADJUSTER', 'Adjuster', 'Assess assigned claims; no final decisions'),
 (3, 'MANAGER', 'Manager', 'Assign claims and make final decisions'),
 (4, 'ADMIN', 'Administrator', 'Manage accounts and roles; no implicit claim decisions');

INSERT INTO claim_statuses (status_id, status_code, label, is_terminal, display_order) VALUES
 (1, 'SUBMITTED', 'Submitted', FALSE, 1),
 (2, 'UNDER_REVIEW', 'Under review', FALSE, 2),
 (3, 'RECOMMENDED', 'Recommended', FALSE, 3),
 (4, 'APPROVED', 'Approved', TRUE, 4),
 (5, 'REJECTED', 'Rejected', TRUE, 5);

INSERT INTO users
 (user_id, email, password_hash, account_status, email_verified_at, created_at, updated_at) VALUES
 (11, 'alice.customer@example.invalid', '$2y$12$yBQu.cqVkqK4EMCyeNJjY.xE8.MAEQ4L0f1P5YPcfLZE2GQq6Wy9S', 'active', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000'),
 (12, 'bob.customer@example.invalid', '$2y$12$gn/By0C9vYDiKDL89pG6NOrLULewWxCaKtF62YVYnv39NWlnJSuHi', 'active', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000'),
 (21, 'jordan.adjuster@example.invalid', '$2y$12$iAy9FvCabumdni.ukrqn6eZ0BTrNYUrg1vEtmhtCCknCOd43VGXQG', 'active', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000'),
 (22, 'casey.adjuster@example.invalid', '$2y$12$.T4w3CXYkKjSWAvop9ysIeXVCXDDtLiV9rZfgMP63w1i6OktwYS1u', 'active', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000'),
 (31, 'morgan.manager@example.invalid', '$2y$12$4iaEbyD/So9qQ6GSgyXkzOCfESNffgzmh5WVNdIBEtvOsblYrXItO', 'active', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000'),
 (41, 'taylor.admin@example.invalid', '$2y$12$mO8/aCL2wvRrszcfoY.6gOX/sTfJIdCfNq9CujAuFBWGjTWjpjmtC', 'active', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000'),
 (51, 'robin.disabled@example.invalid', '$2y$12$SLKCfnJBvw1gZIgZP1yy/ulKlVSQy8WqOHoxswIQuF/PDz9GImK6y', 'disabled', NULL, '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000'),
 (61, 'avery.pending@example.invalid', '$2y$12$.7qHad3eA6SaiGyxpl2SGugMBPyraIVayDyKAbFV8tpiueUAUeQqm', 'pending', NULL, '2026-10-01 10:00:00.000000', '2026-10-01 10:00:00.000000');

-- Jordan's previous CUSTOMER role is revoked; original row is kept for evidence.
-- Every ACTIVE seeded account (except pending Avery) has exactly one active role.
INSERT INTO user_roles
 (user_role_id, user_id, role_id, assigned_by_user_id, assigned_at, revoked_at) VALUES
 (101, 11, 1, NULL, '2026-10-01 10:05:00.000000', NULL),
 (102, 12, 1, NULL, '2026-10-01 10:05:00.000000', NULL),
 (103, 21, 1, NULL, '2026-10-01 10:05:00.000000', '2026-10-15 10:00:00.000000'),
 (104, 21, 2, 41, '2026-10-15 10:00:00.000000', NULL),
 (105, 22, 2, 41, '2026-10-01 10:05:00.000000', NULL),
 (106, 31, 3, 41, '2026-10-01 10:05:00.000000', NULL),
 (107, 41, 4, NULL, '2026-10-01 10:05:00.000000', NULL),
 (108, 51, 1, 41, '2026-10-01 10:05:00.000000', NULL);

INSERT INTO customers
 (customer_id, user_id, customer_number, first_name, last_name, city, country_code) VALUES
 (101, 11, 'CUST-001', 'Alice', 'Demo', 'Sample City', 'US'),
 (102, 12, 'CUST-002', 'Bob', 'Example', 'Sample City', 'US'),
 (103, NULL, 'CUST-003', 'Pat', 'Offline', 'Sample City', 'US');

INSERT INTO policies
 (policy_id, customer_id, policy_number, policy_type, policy_status,
  effective_date, expiry_date, coverage_limit, deductible, currency_code, premium_amount) VALUES
 (201, 101, 'POL-ALICE-001', 'Home', 'active', '2026-01-01', '2027-01-01', 100000.00, 500.00, 'USD', 1200.00),
 (202, 102, 'POL-BOB-001', 'Auto', 'active', '2026-01-01', '2027-01-01', 35000.00, 300.00, 'USD', 900.00),
 (203, 101, 'POL-ALICE-EXPIRED', 'Travel', 'expired', '2025-01-01', '2025-12-31', 10000.00, 100.00, 'USD', 150.00);

INSERT INTO claims
 (claim_id, claim_number, policy_id, customer_id, status_id, incident_date,
  submitted_at, claim_type, description, claimed_amount, currency_code, row_version) VALUES
 (301, 'CLM-001-SUBMITTED', 201, 101, 1, '2026-11-02', '2026-11-03 10:00:00.000000',
  'Water damage', 'Synthetic claim: a fictional household leak.', 1800.00, 'USD', 1),
 (302, 'CLM-002-REVIEW', 201, 101, 2, '2026-10-29', '2026-11-01 10:00:00.000000',
  'Storm damage', 'Synthetic claim: fictional damaged window.', 2500.00, 'USD', 2),
 (303, 'CLM-003-RECOMMENDED', 202, 102, 3, '2026-10-25', '2026-11-01 10:30:00.000000',
  'Vehicle incident', 'Synthetic claim: fictional minor collision.', 1800.00, 'USD', 5),
 (304, 'CLM-004-APPROVED', 202, 102, 4, '2026-10-27', '2026-11-01 11:00:00.000000',
  'Glass damage', 'Synthetic claim: fictional windshield damage.', 1200.00, 'USD', 4),
 (305, 'CLM-005-REJECTED', 201, 101, 5, '2026-10-31', '2026-11-03 12:00:00.000000',
  'Electrical damage', 'Synthetic claim: fictional loss and review.', 800.00, 'USD', 4);

-- An unassigned new claim (301), two actively assigned claims (302,303),
-- a re-assigned claim (303), and closed assignments for terminal claims (304,305).
INSERT INTO claim_assignments
 (assignment_id, claim_id, adjuster_user_id, assigned_by_user_id, assigned_at, unassigned_at, assignment_note) VALUES
 (501, 302, 21, 31, '2026-11-02 09:00:00.000000', NULL, 'Active assignment to Jordan'),
 (502, 303, 21, 31, '2026-11-02 09:20:00.000000', '2026-11-05 09:00:00.000000', 'Previous assignment kept for history'),
 (503, 303, 22, 31, '2026-11-05 09:00:00.000000', NULL, 'Active reassignment to Casey'),
 (504, 304, 22, 31, '2026-11-02 09:45:00.000000', '2026-11-08 15:00:00.000000', 'Assignment closed after approval'),
 (505, 305, 21, 31, '2026-11-04 09:00:00.000000', '2026-11-09 16:00:00.000000', 'Assignment closed after rejection');

-- Claim 303 has two versions, each associated with its actual historic assignment.
INSERT INTO claim_assessments
 (assessment_id, claim_id, assignment_id, assessor_user_id, assessment_version,
  findings, recommended_decision, recommended_amount, created_at) VALUES
 (601, 303, 502, 21, 1, 'Synthetic initial inspection; preliminary recommendation.', 'APPROVE', 900.00, '2026-11-04 11:00:00.000000'),
 (602, 303, 503, 22, 2, 'Synthetic reinspection; revised recommendation.', 'REJECT', 0.00, '2026-11-06 10:00:00.000000'),
 (603, 304, 504, 22, 1, 'Synthetic windshield assessment.', 'APPROVE', 1200.00, '2026-11-07 09:00:00.000000'),
 (604, 305, 505, 21, 1, 'Synthetic electrical-loss review.', 'REJECT', 0.00, '2026-11-08 11:00:00.000000');

-- These are METADATA records only, NOT public files or real uploaded content.
INSERT INTO claim_documents
 (document_id, claim_id, uploaded_by_user_id, storage_key, original_filename,
  detected_mime_type, file_size_bytes, sha256_hash, uploaded_at) VALUES
 (801, 302, 11, 'demo/claims/302/opaque-7f43b9b0', 'fictional-window-photo.jpg',
  'image/jpeg', 12345, SHA2('fictional-document-A', 256), '2026-11-01 10:03:00.000000'),
 (802, 303, 12, 'demo/claims/303/opaque-2e8a109c', 'fictional-incident-report.pdf',
  'application/pdf', 45678, SHA2('fictional-document-B', 256), '2026-11-01 10:34:00.000000');

-- Status history is intentionally inserted as evidence rather than auto-generated
-- by triggers: PHP must write each status change and its history atomically.
INSERT INTO claim_status_history
 (status_history_id, claim_id, old_status_id, new_status_id,
  changed_by_user_id, changed_at, change_reason) VALUES
 (7001, 301, NULL, 1, 11, '2026-11-03 10:00:00.000000', 'Fictional customer submission'),
 (7002, 302, NULL, 1, 11, '2026-11-01 10:00:00.000000', 'Fictional customer submission'),
 (7003, 302, 1, 2, 31, '2026-11-02 09:00:00.000000', 'Manager assigned Jordan'),
 (7004, 303, NULL, 1, 12, '2026-11-01 10:30:00.000000', 'Fictional customer submission'),
 (7005, 303, 1, 2, 31, '2026-11-02 09:20:00.000000', 'Manager assigned Jordan'),
 (7006, 303, 2, 3, 21, '2026-11-04 11:00:00.000000', 'First recommendation'),
 (7007, 303, 3, 2, 31, '2026-11-05 09:00:00.000000', 'Manager reopened review by reassignment before final decision'),
 (7008, 303, 2, 3, 22, '2026-11-06 10:00:00.000000', 'Fresh recommendation after reassignment'),
 (7009, 304, NULL, 1, 12, '2026-11-01 11:00:00.000000', 'Fictional customer submission'),
 (7010, 304, 1, 2, 31, '2026-11-02 09:45:00.000000', 'Manager assigned Casey'),
 (7011, 304, 2, 3, 22, '2026-11-07 09:00:00.000000', 'Assessment complete'),
 (7012, 304, 3, 4, 31, '2026-11-08 15:00:00.000000', 'Manager approved final decision'),
 (7013, 305, NULL, 1, 11, '2026-11-03 12:00:00.000000', 'Fictional customer submission'),
 (7014, 305, 1, 2, 31, '2026-11-04 09:00:00.000000', 'Manager assigned Jordan'),
 (7015, 305, 2, 3, 21, '2026-11-08 11:00:00.000000', 'Assessment complete'),
 (7016, 305, 3, 5, 31, '2026-11-09 16:00:00.000000', 'Manager rejected final decision');

COMMIT;
