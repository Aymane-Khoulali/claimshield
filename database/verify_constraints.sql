-- ClaimShield | Phase 2A | MySQL 8.4 constraint verification
-- RUN ONLY in the isolated database named claimshield_phase2a_test.
-- Requires schema.sql + seeds.sql already loaded and CREATE ROUTINE privilege.
-- Every attempted business-row mutation below is inside a transaction ROLLED BACK.
-- The script creates/drops only its own helper procedure and a TEMPORARY result table.
-- A test is PASS only when the precise expected MySQL error is observed.

SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci;
SET time_zone = '+00:00';

DROP PROCEDURE IF EXISTS cs_phase2a_verify_constraints;
DELIMITER $$
CREATE PROCEDURE cs_phase2a_verify_constraints()
SQL SECURITY INVOKER
BEGIN
    DECLARE v_error INT DEFAULT 0;
    DECLARE v_rows INT DEFAULT 0;
    DECLARE v_count INT DEFAULT 0;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    -- Prevent accidental use against a real/shared application database.
    IF DATABASE() IS NULL OR DATABASE() <> 'claimshield_phase2a_test' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT =
            'Verification requires the disposable database claimshield_phase2a_test';
    END IF;

    DROP TEMPORARY TABLE IF EXISTS cs_phase2a_verify_results;
    CREATE TEMPORARY TABLE cs_phase2a_verify_results (
        test_id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        test_name VARCHAR(120) NOT NULL,
        expected_errno INT NULL,
        observed_errno INT NULL,
        outcome VARCHAR(4) NOT NULL,
        detail VARCHAR(255) NOT NULL
    ) ENGINE=MEMORY;

    START TRANSACTION;

    -- 1: A valid customer cannot claim against someone else's valid policy.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1452 SET v_error = 1452;
        INSERT INTO claims
            (claim_number, policy_id, customer_id, status_id, incident_date,
             submitted_at, claim_type, description, claimed_amount, currency_code)
        VALUES ('TEST-BAD-OWNER', 201, 102, 1, '2026-11-01',
                '2026-11-11 12:00:00.000000', 'Test', 'Should be rejected', 10, 'USD');
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('claim must match policy owner', 1452, v_error,
            IF(v_error=1452, 'PASS', 'FAIL'), 'Composite claim(policy_id,customer_id) FK');

    -- 2: Reject references to nonexistent parent records.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1452 SET v_error = 1452;
        INSERT INTO policies
            (customer_id, policy_number, policy_type, policy_status,
             effective_date, expiry_date, coverage_limit, deductible, currency_code)
        VALUES (999999, 'TEST-ORPHAN-POLICY', 'Home', 'active',
                '2026-01-01', '2027-01-01', 50, 0, 'USD');
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('policy customer foreign key', 1452, v_error,
            IF(v_error=1452, 'PASS', 'FAIL'), 'Nonexistent customer rejected');

    -- 3: Unique login email; no plaintext password ever needed for the test.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1062 SET v_error = 1062;
        INSERT INTO users (email, password_hash, account_status)
        VALUES ('alice.customer@example.invalid', 'not-used-for-login', 'pending');
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('unique user email', 1062, v_error,
            IF(v_error=1062, 'PASS', 'FAIL'), 'Duplicate fictional email rejected');

    -- 4: Multiple historic user_roles rows are fine, but only one active role.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1062 SET v_error = 1062;
        INSERT INTO user_roles (user_id, role_id, assigned_by_user_id, assigned_at)
        VALUES (11, 2, 41, '2026-11-11 12:00:00.000000');
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('one active role per user', 1062, v_error,
            IF(v_error=1062, 'PASS', 'FAIL'), 'Generated active_user_id UNIQUE');

    -- 5: Multiple historic assignments are fine, but only one active adjuster.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1062 SET v_error = 1062;
        INSERT INTO claim_assignments
            (claim_id, adjuster_user_id, assigned_by_user_id, assigned_at)
        VALUES (302, 22, 31, '2026-11-11 12:00:00.000000');
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('one active adjuster per claim', 1062, v_error,
            IF(v_error=1062, 'PASS', 'FAIL'), 'Generated active_claim_id UNIQUE');

    -- 6: Versions must remain unique per claim, even after reassignment.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1062 SET v_error = 1062;
        INSERT INTO claim_assessments
            (claim_id, assignment_id, assessor_user_id, assessment_version,
             findings, recommended_decision, recommended_amount)
        VALUES (303, 503, 22, 2, 'Duplicate version', 'REJECT', 0.00);
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('unique assessment version', 1062, v_error,
            IF(v_error=1062, 'PASS', 'FAIL'), 'UNIQUE(claim_id, assessment_version)');

    -- 7: An assessment cannot cite an assignment from another claim.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1452 SET v_error = 1452;
        INSERT INTO claim_assessments
            (claim_id, assignment_id, assessor_user_id, assessment_version,
             findings, recommended_decision, recommended_amount)
        VALUES (302, 503, 22, 1, 'Wrong claim assignment', 'APPROVE', 1.00);
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('assessment claim-assignment integrity', 1452, v_error,
            IF(v_error=1452, 'PASS', 'FAIL'), 'Composite assessment-to-assignment FK');

    -- 8: Additional database guard: assessor must equal the assigned adjuster.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1452 SET v_error = 1452;
        INSERT INTO claim_assessments
            (claim_id, assignment_id, assessor_user_id, assessment_version,
             findings, recommended_decision, recommended_amount)
        VALUES (303, 503, 21, 3, 'Wrong assessor', 'APPROVE', 1.00);
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('assessment assessor matches assignment', 1452, v_error,
            IF(v_error=1452, 'PASS', 'FAIL'), 'Composite FK includes adjuster_user_id');

    -- 9: Invalid timing cannot be stored in historical user roles.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 3819 SET v_error = 3819;
        INSERT INTO user_roles
            (user_id, role_id, assigned_by_user_id, assigned_at, revoked_at)
        VALUES (11, 1, 41, '2026-11-11 12:00:00.000000', '2026-11-10 12:00:00.000000');
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('role history date CHECK', 3819, v_error,
            IF(v_error=3819, 'PASS', 'FAIL'), 'revoked_at must not precede assigned_at');

    -- 10: An unsupported assessment decision must be rejected.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 3819 SET v_error = 3819;
        INSERT INTO claim_assessments
            (claim_id, assignment_id, assessor_user_id, assessment_version,
             findings, recommended_decision, recommended_amount)
        VALUES (303, 503, 22, 3, 'Unsupported decision', 'MORE_INFO', 0.00);
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('supported recommendation CHECK', 3819, v_error,
            IF(v_error=3819, 'PASS', 'FAIL'), 'Only APPROVE/REJECT supported in V1');

    -- 11: Never reuse a protected document storage key.
    SET v_error = 0;
    BEGIN
        DECLARE CONTINUE HANDLER FOR 1062 SET v_error = 1062;
        INSERT INTO claim_documents
            (claim_id, uploaded_by_user_id, storage_key, original_filename,
             detected_mime_type, file_size_bytes, sha256_hash, uploaded_at)
        VALUES (301, 11, 'demo/claims/302/opaque-7f43b9b0', 'bad-duplicate.txt',
                'text/plain', 12, SHA2('bad-duplicate', 256), '2026-11-11 12:00:00.000000');
    END;
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('unique document storage key', 1062, v_error,
            IF(v_error=1062, 'PASS', 'FAIL'), 'Duplicate opaque storage_key rejected');

    -- 12: Valid revoked historical roles may coexist with an active role.
    INSERT INTO user_roles
        (user_id, role_id, assigned_by_user_id, assigned_at, revoked_at)
    VALUES (11, 1, 41, '2026-09-01 09:00:00.000000', '2026-09-02 09:00:00.000000');
    SET v_rows = ROW_COUNT();
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('historic revoked role allowed', NULL, NULL,
            IF(v_rows=1, 'PASS', 'FAIL'), 'Revoke history need not be overwritten');

    -- 13: Valid ended assignment may coexist with current assignment.
    INSERT INTO claim_assignments
        (claim_id, adjuster_user_id, assigned_by_user_id, assigned_at, unassigned_at)
    VALUES (302, 22, 31, '2026-11-01 08:00:00.000000', '2026-11-01 09:00:00.000000');
    SET v_rows = ROW_COUNT();
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('historic ended assignment allowed', NULL, NULL,
            IF(v_rows=1, 'PASS', 'FAIL'), 'Previous assignments remain addressable');

    -- 14: A later assessment version on the correct assignment is accepted.
    INSERT INTO claim_assessments
        (claim_id, assignment_id, assessor_user_id, assessment_version,
         findings, recommended_decision, recommended_amount)
    VALUES (303, 503, 22, 3, 'Synthetic future version test', 'REJECT', 0.00);
    SET v_rows = ROW_COUNT();
    INSERT INTO cs_phase2a_verify_results (test_name, expected_errno, observed_errno, outcome, detail)
    VALUES ('valid next assessment version allowed', NULL, NULL,
            IF(v_rows=1, 'PASS', 'FAIL'), 'Version 3 would insert, then is rolled back');

    -- No business-row mutations from the verification script survive this point.
    ROLLBACK;

    -- Read-only fixture integrity checks after rollback.
    SELECT COUNT(*) INTO v_count
    FROM claim_assessments a
    LEFT JOIN claim_assignments ca
      ON ca.assignment_id=a.assignment_id
     AND ca.claim_id=a.claim_id
     AND ca.adjuster_user_id=a.assessor_user_id
    WHERE ca.assignment_id IS NULL;
    INSERT INTO cs_phase2a_verify_results (test_name, outcome, detail)
    VALUES ('seed assessments reference correct assignment', IF(v_count=0, 'PASS', 'FAIL'),
            'No orphan / wrong-assessor assessments in seeds');

    SELECT COUNT(*) INTO v_count
    FROM claims c
    JOIN policies p ON p.policy_id=c.policy_id
    WHERE p.customer_id<>c.customer_id;
    INSERT INTO cs_phase2a_verify_results (test_name, outcome, detail)
    VALUES ('seed claim-policy owners match', IF(v_count=0, 'PASS', 'FAIL'),
            'Every seeded claim belongs to the policy customer');

    SELECT COUNT(*) INTO v_count
    FROM (SELECT user_id FROM user_roles WHERE revoked_at IS NULL
          GROUP BY user_id HAVING COUNT(*)>1) duplicate_roles;
    INSERT INTO cs_phase2a_verify_results (test_name, outcome, detail)
    VALUES ('seed active user roles unique', IF(v_count=0, 'PASS', 'FAIL'),
            'At most one active application role per user');

    SELECT COUNT(*) INTO v_count
    FROM (SELECT claim_id FROM claim_assignments WHERE unassigned_at IS NULL
          GROUP BY claim_id HAVING COUNT(*)>1) duplicate_assignments;
    INSERT INTO cs_phase2a_verify_results (test_name, outcome, detail)
    VALUES ('seed active claim assignments unique', IF(v_count=0, 'PASS', 'FAIL'),
            'At most one active adjuster per claim');

    SELECT COUNT(*) INTO v_count
    FROM claim_assessments
    WHERE claim_id=303 AND assessment_version IN (1,2);
    INSERT INTO cs_phase2a_verify_results (test_name, outcome, detail)
    VALUES ('two historic assessment versions preserved', IF(v_count=2, 'PASS', 'FAIL'),
            'Claim 303 retains v1 and v2 from different assignments');

    SELECT COUNT(*) INTO v_count
    FROM claims c
    LEFT JOIN claim_status_history h
      ON h.status_history_id = (
        SELECT sh.status_history_id
        FROM claim_status_history sh WHERE sh.claim_id=c.claim_id
        ORDER BY sh.changed_at DESC, sh.status_history_id DESC LIMIT 1
      )
    WHERE h.status_history_id IS NULL OR h.new_status_id<>c.status_id;
    INSERT INTO cs_phase2a_verify_results (test_name, outcome, detail)
    VALUES ('latest status history matches each claim', IF(v_count=0, 'PASS', 'FAIL'),
            'Final recorded status equals current claim status');

    SELECT COUNT(*) INTO v_count
    FROM claim_statuses
    WHERE (status_code IN ('APPROVED','REJECTED') AND is_terminal=1)
       OR (status_code IN ('SUBMITTED','UNDER_REVIEW','RECOMMENDED') AND is_terminal=0);
    INSERT INTO cs_phase2a_verify_results (test_name, outcome, detail)
    VALUES ('five claim statuses and terminal flags', IF(v_count=5, 'PASS', 'FAIL'),
            'Approved/rejected terminal only');
END$$
DELIMITER ;

CALL cs_phase2a_verify_constraints();
SELECT test_id, test_name, expected_errno, observed_errno, outcome, detail
FROM cs_phase2a_verify_results ORDER BY test_id;
SELECT COUNT(*) AS total_tests,
       SUM(outcome='PASS') AS passed,
       SUM(outcome='FAIL') AS failed
FROM cs_phase2a_verify_results;

DROP PROCEDURE cs_phase2a_verify_constraints;
DROP TEMPORARY TABLE cs_phase2a_verify_results;
