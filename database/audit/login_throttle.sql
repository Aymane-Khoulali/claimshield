-- Apply to the selected ClaimShield database after audit_schema.sql.
-- The application account can reserve attempts through the procedure only.
CREATE TABLE IF NOT EXISTS login_rate_limits (
    bucket BINARY(32) PRIMARY KEY,
    window_started DATETIME(6) NOT NULL,
    attempts INT UNSIGNED NOT NULL,
    INDEX idx_rate_limit_window (window_started)
) ENGINE=InnoDB;

DROP PROCEDURE IF EXISTS sp_reserve_login_attempt;
DELIMITER $$
CREATE DEFINER = 'claimshield_audit_owner'@'localhost' PROCEDURE sp_reserve_login_attempt(
    IN p_identifier VARCHAR(254),
    IN p_ip VARCHAR(45)
)
SQL SECURITY DEFINER
BEGIN
    DECLARE v_ip_bucket BINARY(32);
    DECLARE v_identity_bucket BINARY(32);
    DECLARE v_ip_count INT;
    DECLARE v_identity_count INT;
    DECLARE v_now DATETIME(6) DEFAULT UTC_TIMESTAMP(6);
    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;
    SET v_ip_bucket = UNHEX(SHA2(CONCAT('ip:', COALESCE(p_ip, 'unknown')), 256));
    SET v_identity_bucket = UNHEX(SHA2(CONCAT('identity:', COALESCE(p_ip, 'unknown'), ':', LOWER(TRIM(p_identifier))), 256));
    -- Consistent lock order and one atomic reservation across concurrent requests.
    START TRANSACTION;
    INSERT INTO login_rate_limits (bucket, window_started, attempts)
      VALUES (v_ip_bucket, v_now, 1)
      ON DUPLICATE KEY UPDATE
        attempts = IF(window_started <= v_now - INTERVAL 10 MINUTE, 1, LEAST(attempts + 1, 31)),
        window_started = IF(window_started <= v_now - INTERVAL 10 MINUTE, v_now, window_started);
    INSERT INTO login_rate_limits (bucket, window_started, attempts)
      VALUES (v_identity_bucket, v_now, 1)
      ON DUPLICATE KEY UPDATE
        attempts = IF(window_started <= v_now - INTERVAL 10 MINUTE, 1, LEAST(attempts + 1, 6)),
        window_started = IF(window_started <= v_now - INTERVAL 10 MINUTE, v_now, window_started);
    SELECT attempts INTO v_ip_count FROM login_rate_limits WHERE bucket = v_ip_bucket;
    SELECT attempts INTO v_identity_count FROM login_rate_limits WHERE bucket = v_identity_bucket;
    COMMIT;
    SELECT (v_ip_count <= 30 AND v_identity_count <= 5) AS allowed;
END$$
DELIMITER ;
GRANT SELECT, INSERT, UPDATE ON login_rate_limits TO 'claimshield_audit_owner'@'localhost';
GRANT EXECUTE ON PROCEDURE sp_reserve_login_attempt TO 'claimshield_app'@'localhost';
GRANT EXECUTE ON PROCEDURE sp_reserve_login_attempt TO 'claimshield_audit_owner'@'localhost';
