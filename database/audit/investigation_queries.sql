-- ClaimShield | Phase 2B | Investigation and monitoring queries | MySQL 8.4
-- OWNER: Heba (Issue #4). Read-only: these queries never modify data.
-- Tables: audit_logs (business audit history) and security_events (security decisions and attempts).
-- All timestamps are stored in UTC. @local_offset_hours converts them for working-hours checks.
-- Run as an investigator/DBA account with SELECT on audit_logs and security_events
-- (the application account cannot read these tables; it only has v_security_dashboard).
--
-- Execute everything:  mysql -u <investigator> -p <database> < database/audit/investigation_queries.sql
-- Or copy one query at a time after setting the parameters below.

-- ---------------------------------------------------------------------------
-- Parameters
-- ---------------------------------------------------------------------------
SET @now                      = UTC_TIMESTAMP(6);
SET @lookback_hours           = 24;     -- general look-back window
SET @bruteforce_minutes       = 10;     -- Q01
SET @bruteforce_threshold     = 5;
SET @spray_minutes            = 60;     -- Q02
SET @spray_accounts           = 3;
SET @success_after_minutes    = 15;     -- Q03
SET @success_after_failures   = 3;
SET @denial_threshold         = 3;      -- Q05
SET @scan_threshold           = 10;     -- Q08
SET @overassessment_ratio     = 1.5;    -- Q12b
SET @volume_ratio             = 3;      -- Q13
SET @volume_minimum           = 10;
SET @local_offset_hours       = 1;      -- Morocco (UTC+1)
SET @work_start_hour          = 8;      -- Q15, local time
SET @work_end_hour            = 18;
-- Q16 timeline: set the user and/or IP to investigate
SET @investigate_user_id      = NULL;
SET @investigate_ip           = NULL;
SET @investigate_from         = @now - INTERVAL 7 DAY;
SET @investigate_to           = @now;

-- ===========================================================================
-- A. Authentication
-- ===========================================================================

SELECT 'Q01 Brute force: repeated login failures on one account' AS section;
SELECT COALESCE(CAST(user_id AS CHAR), CONCAT('unknown:', LEFT(attempted_identifier_hash, 12))) AS account,
       COUNT(*)                         AS failures,
       COUNT(DISTINCT source_ip)        AS source_ips,
       MIN(occurred_at)                 AS first_failure_utc,
       MAX(occurred_at)                 AS last_failure_utc
  FROM security_events
 WHERE event_type = 'LOGIN_FAILURE'
   AND occurred_at >= @now - INTERVAL @bruteforce_minutes MINUTE
 GROUP BY user_id, attempted_identifier_hash
HAVING failures >= @bruteforce_threshold
 ORDER BY failures DESC;

SELECT 'Q02 Password spraying: one IP failing on many accounts' AS section;
SELECT source_ip,
       COUNT(DISTINCT COALESCE(CAST(user_id AS CHAR), attempted_identifier_hash)) AS accounts_targeted,
       COUNT(*)          AS failures,
       MIN(occurred_at)  AS first_failure_utc,
       MAX(occurred_at)  AS last_failure_utc
  FROM security_events
 WHERE event_type = 'LOGIN_FAILURE'
   AND occurred_at >= @now - INTERVAL @spray_minutes MINUTE
 GROUP BY source_ip
HAVING accounts_targeted >= @spray_accounts
 ORDER BY accounts_targeted DESC;

SELECT 'Q03 Successful login right after several failures (possible compromise)' AS section;
SELECT s.event_id, s.occurred_at AS success_utc, s.user_id, s.user_role_code, s.source_ip,
       (SELECT COUNT(*) FROM security_events f
         WHERE f.event_type = 'LOGIN_FAILURE'
           AND (f.user_id = s.user_id OR f.attempted_identifier_hash = s.attempted_identifier_hash)
           AND f.occurred_at BETWEEN s.occurred_at - INTERVAL @success_after_minutes MINUTE AND s.occurred_at
       ) AS failures_before,
       (SELECT COUNT(DISTINCT f.source_ip) FROM security_events f
         WHERE f.event_type = 'LOGIN_FAILURE'
           AND (f.user_id = s.user_id OR f.attempted_identifier_hash = s.attempted_identifier_hash)
           AND f.occurred_at BETWEEN s.occurred_at - INTERVAL @success_after_minutes MINUTE AND s.occurred_at
       ) AS failure_ips
  FROM security_events s
 WHERE s.event_type = 'LOGIN_SUCCESS'
   AND s.occurred_at >= @now - INTERVAL @lookback_hours HOUR
HAVING failures_before >= @success_after_failures
 ORDER BY s.occurred_at DESC;

SELECT 'Q04 Locked or blocked accounts' AS section;
SELECT occurred_at, event_type, user_id, LEFT(attempted_identifier_hash, 12) AS identifier, source_ip, reason_code
  FROM security_events
 WHERE event_type IN ('ACCOUNT_LOCKED', 'LOGIN_BLOCKED')
   AND occurred_at >= @now - INTERVAL @lookback_hours HOUR
 ORDER BY occurred_at DESC;

-- ===========================================================================
-- B. Authorization
-- ===========================================================================

SELECT 'Q05 Repeated access denials by one user (privilege probing)' AS section;
SELECT user_id, user_role_code,
       COUNT(*)                                      AS denials,
       GROUP_CONCAT(DISTINCT event_type)             AS event_types,
       GROUP_CONCAT(DISTINCT resource_type)          AS resource_types,
       GROUP_CONCAT(DISTINCT reason_code)            AS reasons,
       MIN(occurred_at) AS first_utc, MAX(occurred_at) AS last_utc
  FROM security_events
 WHERE outcome = 'DENIED' AND user_id IS NOT NULL
   AND occurred_at >= @now - INTERVAL @lookback_hours HOUR
 GROUP BY user_id, user_role_code
HAVING denials >= @denial_threshold
 ORDER BY denials DESC;

SELECT 'Q06 Administrators attempting to reach business data' AS section;
SELECT occurred_at, user_id, event_type, severity, resource_type, resource_id, reason_code, request_path, source_ip
  FROM security_events
 WHERE user_role_code = 'ADMIN'
   AND resource_type IN ('claim', 'policy', 'customer', 'document', 'assessment', 'assignment')
 ORDER BY occurred_at DESC;

SELECT 'Q07 Adjusters attempting claims not assigned to them' AS section;
SELECT occurred_at, user_id, resource_type, resource_id, reason_code, request_path, source_ip
  FROM security_events
 WHERE user_role_code = 'ADJUSTER'
   AND event_type = 'ACCESS_DENIED'
   AND resource_type IN ('claim', 'document', 'assessment')
 ORDER BY occurred_at DESC;

SELECT 'Q08 Unauthenticated scanning of protected pages' AS section;
SELECT source_ip, COUNT(*) AS attempts, COUNT(DISTINCT request_path) AS distinct_paths,
       MIN(occurred_at) AS first_utc, MAX(occurred_at) AS last_utc
  FROM security_events
 WHERE event_type = 'UNAUTHENTICATED_ACCESS'
   AND occurred_at >= @now - INTERVAL 1 HOUR
 GROUP BY source_ip
HAVING attempts >= @scan_threshold
 ORDER BY attempts DESC;

-- ===========================================================================
-- C. Account administration
-- ===========================================================================

SELECT 'Q09 Role changes (who changed which role for whom)' AS section;
SELECT s.occurred_at, s.event_type, s.severity,
       a.actor_user_id                                          AS changed_by,
       a.actor_role_code                                        AS changed_by_role,
       s.target_user_id,
       JSON_UNQUOTE(JSON_EXTRACT(s.details, '$.role_code'))     AS role_code,
       a.context_status, a.db_account
  FROM security_events s
  LEFT JOIN audit_logs a ON a.audit_id = s.related_audit_id
 WHERE s.event_type IN ('ROLE_ASSIGNED', 'ROLE_REVOKED')
 ORDER BY s.occurred_at DESC;

SELECT 'Q10 Possible privilege escalation' AS section;
SELECT s.occurred_at, s.event_type, s.severity, a.actor_user_id AS changed_by, a.actor_role_code,
       s.target_user_id, JSON_UNQUOTE(JSON_EXTRACT(s.details, '$.role_code')) AS role_code,
       a.context_status,
       CONCAT_WS('; ',
         IF(s.severity = 'CRITICAL', 'administrator role or self-assignment', NULL),
         IF(a.actor_user_id = s.target_user_id, 'actor changed own role', NULL),
         IF(a.context_status <> 'TRUSTED', 'outside application context', NULL),
         IF(a.actor_role_code IS NULL OR a.actor_role_code <> 'ADMIN',
            'actor is not an administrator', NULL)) AS reasons
  FROM security_events s
  JOIN audit_logs a ON a.audit_id = s.related_audit_id
 WHERE s.event_type = 'ROLE_ASSIGNED'
   AND (s.severity = 'CRITICAL'
        OR a.actor_user_id = s.target_user_id
        OR a.context_status <> 'TRUSTED'
        OR a.actor_role_code IS NULL OR a.actor_role_code <> 'ADMIN')
 ORDER BY s.occurred_at DESC;

SELECT 'Q11 Account status and password changes' AS section;
SELECT s.occurred_at, s.event_type, s.target_user_id, a.actor_user_id AS changed_by, a.actor_role_code,
       JSON_UNQUOTE(JSON_EXTRACT(s.details, '$.old_status')) AS old_status,
       JSON_UNQUOTE(JSON_EXTRACT(s.details, '$.new_status')) AS new_status,
       a.context_status,
       IF(s.event_type = 'PASSWORD_CHANGED' AND (a.actor_user_id IS NULL OR a.actor_user_id <> s.target_user_id),
          'password changed by someone else', NULL) AS flag
  FROM security_events s
  JOIN audit_logs a ON a.audit_id = s.related_audit_id
 WHERE s.event_type IN ('ACCOUNT_STATUS_CHANGED', 'PASSWORD_CHANGED')
 ORDER BY s.occurred_at DESC;

-- ===========================================================================
-- D. Claims and data integrity
-- ===========================================================================

SELECT 'Q12a Claimed amount changed after submission' AS section;
SELECT occurred_at, claim_id, actor_user_id, actor_role_code, context_status,
       JSON_EXTRACT(old_values, '$.claimed_amount') AS old_amount,
       JSON_EXTRACT(new_values, '$.claimed_amount') AS new_amount
  FROM audit_logs
 WHERE table_name = 'claims' AND operation = 'UPDATE'
   AND JSON_CONTAINS(changed_fields, '"claimed_amount"')
 ORDER BY occurred_at DESC;

SELECT 'Q12b Assessments recommending far more than the claimed amount' AS section;
SELECT occurred_at, claim_id, actor_user_id AS assessor, actor_role_code,
       JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.recommended_decision'))                      AS decision,
       CAST(JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.claim_claimed_amount')) AS DECIMAL(13,2)) AS claimed_amount,
       CAST(JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.recommended_amount'))   AS DECIMAL(13,2)) AS recommended_amount
  FROM audit_logs
 WHERE table_name = 'claim_assessments' AND operation IN ('INSERT', 'UPDATE')
   AND JSON_EXTRACT(new_values, '$.recommended_amount') IS NOT NULL
   AND CAST(JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.recommended_amount')) AS DECIMAL(13,2))
       > @overassessment_ratio * CAST(JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.claim_claimed_amount')) AS DECIMAL(13,2))
 ORDER BY occurred_at DESC;

SELECT 'Q12c Claim decisions (APPROVED/REJECTED) not made by a manager' AS section;
SELECT occurred_at, claim_id, actor_user_id, actor_role_code, context_status, db_account,
       JSON_UNQUOTE(JSON_EXTRACT(old_values, '$.status_code')) AS old_status,
       JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.status_code')) AS new_status
  FROM audit_logs
 WHERE table_name = 'claims' AND JSON_CONTAINS(changed_fields, '"status_id"')
   AND JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.status_code')) IN ('APPROVED', 'REJECTED')
   AND (actor_role_code IS NULL OR actor_role_code <> 'MANAGER')
 ORDER BY occurred_at DESC;

SELECT 'Q12d Modified assessments and hard deletions' AS section;
SELECT s.occurred_at, s.event_type, s.resource_type, s.resource_id,
       a.table_name, a.actor_user_id, a.actor_role_code, a.context_status, a.db_account,
       a.changed_fields
  FROM security_events s
  JOIN audit_logs a ON a.audit_id = s.related_audit_id
 WHERE s.event_type IN ('ASSESSMENT_MODIFIED', 'RECORD_HARD_DELETED')
 ORDER BY s.occurred_at DESC;

SELECT 'Q13 Unusual volume of claim changes by one user (today vs daily average)' AS section;
WITH daily AS (
    SELECT actor_user_id, DATE(occurred_at) AS d, COUNT(*) AS changes
      FROM audit_logs
     WHERE table_name IN ('claims', 'claim_assessments', 'claim_assignments', 'claim_documents')
       AND actor_user_id IS NOT NULL
     GROUP BY actor_user_id, DATE(occurred_at)
)
SELECT t.actor_user_id, t.changes AS today,
       ROUND(AVG(h.changes), 1) AS usual_daily_average
  FROM daily t
  LEFT JOIN daily h ON h.actor_user_id = t.actor_user_id AND h.d < t.d
 WHERE t.d = DATE(@now)
 GROUP BY t.actor_user_id, t.changes
HAVING today >= @volume_minimum
   AND (usual_daily_average IS NULL OR today > @volume_ratio * usual_daily_average)
 ORDER BY today DESC;

SELECT 'Q14 Data changes made outside the application context' AS section;
SELECT occurred_at, context_status, db_account, claimed_actor_user_id, event_type, table_name, record_id, claim_id
  FROM audit_logs
 WHERE context_status <> 'TRUSTED'
   AND occurred_at >= @now - INTERVAL @lookback_hours HOUR
 ORDER BY occurred_at DESC;

SELECT 'Q15 High-severity events outside working hours (local time)' AS section;
SELECT occurred_at + INTERVAL @local_offset_hours HOUR AS local_time,
       event_type, severity, user_id, user_role_code, target_user_id, resource_type, resource_id, source_ip
  FROM security_events
 WHERE severity IN ('HIGH', 'CRITICAL')
   AND (HOUR(occurred_at + INTERVAL @local_offset_hours HOUR) NOT BETWEEN @work_start_hour AND @work_end_hour - 1
        OR DAYOFWEEK(occurred_at + INTERVAL @local_offset_hours HOUR) IN (1, 7))
 ORDER BY occurred_at DESC;

-- ===========================================================================
-- E. Incident timeline (both tables, one ordered list)
-- ===========================================================================

SELECT 'Q16 Timeline for @investigate_user_id / @investigate_ip' AS section;
SELECT occurred_at, 'security_events' AS source_table, event_id AS row_id, event_type,
       severity, outcome, user_id AS actor_user_id, resource_type AS object_type,
       resource_id AS object_id, source_ip, request_id
  FROM security_events
 WHERE occurred_at BETWEEN @investigate_from AND @investigate_to
   AND ((@investigate_user_id IS NOT NULL AND (user_id = @investigate_user_id OR target_user_id = @investigate_user_id))
     OR (@investigate_ip IS NOT NULL AND source_ip = @investigate_ip))
UNION ALL
SELECT occurred_at, 'audit_logs', audit_id, event_type,
       NULL, NULL, actor_user_id, table_name,
       record_id, source_ip, request_id
  FROM audit_logs
 WHERE occurred_at BETWEEN @investigate_from AND @investigate_to
   AND ((@investigate_user_id IS NOT NULL AND actor_user_id = @investigate_user_id)
     OR (@investigate_ip IS NOT NULL AND source_ip = @investigate_ip))
 ORDER BY occurred_at, source_table, row_id;
