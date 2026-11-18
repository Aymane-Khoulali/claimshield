-- ClaimShield | Phase 2A | Core schema | MySQL 8.4 / InnoDB
-- DESIGN: v2.0 ERD unchanged in approved v2.1 (2026-11-09); decisions reconciled in docs/database/v2.1-reconciliation.md.
-- Approved exception: optional empty permissions catalogue retained; v2.1 defers its use in V1.
-- VALIDATION: Asaad executed this schema and fictional seeds on MySQL 8.4.13 (2026-11-18).
-- RESULT: 21 constraint checks passed, 0 failed; see evidence/phase2a/mysql84-verification.log.
-- SCOPE: Database constraints validated; application integration and final ERD sign-off pending.
-- SAFETY: connect to an EMPTY, DISPOSABLE ClaimShield test database first.
-- Intentionally does NOT CREATE/DROP DATABASE, DROP TABLE, or define Heba's log tables.
-- Execute with: mysql --default-character-set=utf8mb4 -u <user> -p claimshield_phase2a_test < database/schema.sql

SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci;
SET time_zone = '+00:00';

-- 1. Application identities (not MySQL account/role definitions)
CREATE TABLE users (
    user_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    account_status VARCHAR(20) NOT NULL DEFAULT 'pending',
    email_verified_at DATETIME(6) NULL,
    last_login_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_users_email (email),
    CONSTRAINT chk_users_account_status
        CHECK (account_status IN ('pending', 'active', 'locked', 'disabled'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE roles (
    role_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    role_code VARCHAR(40) NOT NULL,
    role_name VARCHAR(80) NOT NULL,
    description VARCHAR(255) NULL,
    is_system_role BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (role_id),
    UNIQUE KEY uq_roles_code (role_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE user_roles (
    user_role_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    role_id BIGINT UNSIGNED NOT NULL,
    assigned_by_user_id BIGINT UNSIGNED NULL,
    assigned_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    active_user_id BIGINT UNSIGNED GENERATED ALWAYS AS
        (CASE WHEN revoked_at IS NULL THEN user_id ELSE NULL END) STORED,
    PRIMARY KEY (user_role_id),
    UNIQUE KEY uq_user_roles_one_active (active_user_id),
    KEY idx_user_roles_user_revoked (user_id, revoked_at),
    KEY idx_user_roles_role (role_id),
    KEY idx_user_roles_assigner (assigned_by_user_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles (role_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_user_roles_assigner FOREIGN KEY (assigned_by_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_user_roles_interval CHECK (revoked_at IS NULL OR revoked_at >= assigned_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Optional permission catalogue retained under follow-up Aymane approval; v2.1 defers dynamic permissions beyond V1.
-- PHP still MUST enforce the authorization matrix and row-level resource checks.
CREATE TABLE permissions (
    permission_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    permission_code VARCHAR(80) NOT NULL,
    description VARCHAR(255) NOT NULL,
    PRIMARY KEY (permission_id),
    UNIQUE KEY uq_permissions_code (permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE role_permissions (
    role_id BIGINT UNSIGNED NOT NULL,
    permission_id BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    KEY idx_role_permissions_permission (permission_id),
    CONSTRAINT fk_role_permissions_role FOREIGN KEY (role_id) REFERENCES roles (role_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_role_permissions_permission FOREIGN KEY (permission_id) REFERENCES permissions (permission_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 2. Insurance ownership
CREATE TABLE customers (
    customer_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NULL,
    customer_number VARCHAR(30) NOT NULL,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    phone VARCHAR(30) NULL,
    email_contact VARCHAR(254) NULL,
    address_line_1 VARCHAR(150) NULL,
    address_line_2 VARCHAR(150) NULL,
    city VARCHAR(100) NULL,
    postal_code VARCHAR(20) NULL,
    country_code CHAR(2) NULL,
    date_of_birth DATE NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (customer_id),
    UNIQUE KEY uq_customers_portal_user (user_id),
    UNIQUE KEY uq_customers_number (customer_number),
    CONSTRAINT fk_customers_portal_user FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE policies (
    policy_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    customer_id BIGINT UNSIGNED NOT NULL,
    policy_number VARCHAR(40) NOT NULL,
    policy_type VARCHAR(60) NOT NULL,
    policy_status VARCHAR(20) NOT NULL,
    effective_date DATE NOT NULL,
    expiry_date DATE NOT NULL,
    coverage_limit DECIMAL(13,2) NOT NULL,
    deductible DECIMAL(13,2) NOT NULL,
    currency_code CHAR(3) NOT NULL,
    premium_amount DECIMAL(13,2) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (policy_id),
    UNIQUE KEY uq_policies_number (policy_number),
    UNIQUE KEY uq_policies_id_customer (policy_id, customer_id),
    KEY idx_policies_customer_status (customer_id, policy_status),
    CONSTRAINT fk_policies_customer FOREIGN KEY (customer_id) REFERENCES customers (customer_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_policies_status CHECK (policy_status IN ('draft', 'active', 'suspended', 'expired', 'cancelled')),
    CONSTRAINT chk_policies_dates CHECK (expiry_date >= effective_date),
    CONSTRAINT chk_policies_amounts CHECK (
        coverage_limit >= 0 AND deductible >= 0 AND
        (premium_amount IS NULL OR premium_amount >= 0)
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 3. Claim workflow
CREATE TABLE claim_statuses (
    status_id SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    status_code VARCHAR(30) NOT NULL,
    label VARCHAR(60) NOT NULL,
    is_terminal BOOLEAN NOT NULL DEFAULT FALSE,
    display_order SMALLINT UNSIGNED NOT NULL,
    PRIMARY KEY (status_id),
    UNIQUE KEY uq_claim_statuses_code (status_code),
    KEY idx_claim_statuses_display_order (display_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE claims (
    claim_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    claim_number VARCHAR(40) NOT NULL,
    policy_id BIGINT UNSIGNED NOT NULL,
    customer_id BIGINT UNSIGNED NOT NULL,
    status_id SMALLINT UNSIGNED NOT NULL,
    incident_date DATE NOT NULL,
    submitted_at DATETIME(6) NOT NULL,
    claim_type VARCHAR(60) NOT NULL,
    description TEXT NOT NULL,
    claimed_amount DECIMAL(13,2) NOT NULL,
    currency_code CHAR(3) NOT NULL,
    row_version INT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (claim_id),
    UNIQUE KEY uq_claims_number (claim_number),
    KEY idx_claims_policy_customer (policy_id, customer_id),
    KEY idx_claims_customer_submitted (customer_id, submitted_at),
    KEY idx_claims_status_submitted (status_id, submitted_at),
    CONSTRAINT fk_claims_policy_owner FOREIGN KEY (policy_id, customer_id)
        REFERENCES policies (policy_id, customer_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_claims_customer FOREIGN KEY (customer_id)
        REFERENCES customers (customer_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_claims_status FOREIGN KEY (status_id)
        REFERENCES claim_statuses (status_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_claims_claimed_amount CHECK (claimed_amount >= 0),
    CONSTRAINT chk_claims_row_version CHECK (row_version >= 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE claim_assignments (
    assignment_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    claim_id BIGINT UNSIGNED NOT NULL,
    adjuster_user_id BIGINT UNSIGNED NOT NULL,
    assigned_by_user_id BIGINT UNSIGNED NOT NULL,
    assigned_at DATETIME(6) NOT NULL,
    unassigned_at DATETIME(6) NULL,
    assignment_note VARCHAR(500) NULL,
    active_claim_id BIGINT UNSIGNED GENERATED ALWAYS AS
        (CASE WHEN unassigned_at IS NULL THEN claim_id ELSE NULL END) STORED,
    PRIMARY KEY (assignment_id),
    UNIQUE KEY uq_assignments_one_active (active_claim_id),
    UNIQUE KEY uq_assignments_id_claim (assignment_id, claim_id),
    -- Extra FK support: assessor must equal the user listed on the assignment.
    UNIQUE KEY uq_assignments_id_claim_adjuster (assignment_id, claim_id, adjuster_user_id),
    KEY idx_assignments_claim (claim_id),
    KEY idx_assignments_adjuster_active (adjuster_user_id, unassigned_at),
    KEY idx_assignments_manager (assigned_by_user_id),
    CONSTRAINT fk_assignments_claim FOREIGN KEY (claim_id) REFERENCES claims (claim_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_assignments_adjuster FOREIGN KEY (adjuster_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_assignments_assigner FOREIGN KEY (assigned_by_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_assignments_interval CHECK (unassigned_at IS NULL OR unassigned_at >= assigned_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE claim_assessments (
    assessment_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    claim_id BIGINT UNSIGNED NOT NULL,
    assignment_id BIGINT UNSIGNED NOT NULL,
    assessor_user_id BIGINT UNSIGNED NOT NULL,
    assessment_version INT UNSIGNED NOT NULL,
    findings TEXT NOT NULL,
    recommended_decision VARCHAR(20) NOT NULL,
    recommended_amount DECIMAL(13,2) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (assessment_id),
    UNIQUE KEY uq_assessments_claim_version (claim_id, assessment_version),
    KEY idx_assessments_assignment_claim_assessor (assignment_id, claim_id, assessor_user_id),
    KEY idx_assessments_assessor (assessor_user_id),
    CONSTRAINT fk_assessments_claim FOREIGN KEY (claim_id) REFERENCES claims (claim_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_assessments_assignment_claim_assessor FOREIGN KEY
        (assignment_id, claim_id, assessor_user_id)
        REFERENCES claim_assignments (assignment_id, claim_id, adjuster_user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_assessments_assessor FOREIGN KEY (assessor_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_assessments_version CHECK (assessment_version >= 1),
    CONSTRAINT chk_assessments_recommendation CHECK (recommended_decision IN ('APPROVE', 'REJECT')),
    CONSTRAINT chk_assessments_amount CHECK (recommended_amount IS NULL OR recommended_amount >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE claim_documents (
    document_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    claim_id BIGINT UNSIGNED NOT NULL,
    uploaded_by_user_id BIGINT UNSIGNED NOT NULL,
    storage_key VARCHAR(255) NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    detected_mime_type VARCHAR(100) NOT NULL,
    file_size_bytes BIGINT UNSIGNED NOT NULL,
    sha256_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    uploaded_at DATETIME(6) NOT NULL,
    deleted_at DATETIME(6) NULL,
    PRIMARY KEY (document_id),
    UNIQUE KEY uq_documents_storage_key (storage_key),
    KEY idx_documents_claim_uploaded (claim_id, uploaded_at),
    KEY idx_documents_uploader (uploaded_by_user_id),
    CONSTRAINT fk_documents_claim FOREIGN KEY (claim_id) REFERENCES claims (claim_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_documents_uploader FOREIGN KEY (uploaded_by_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_documents_size CHECK (file_size_bytes > 0),
    CONSTRAINT chk_documents_dates CHECK (deleted_at IS NULL OR deleted_at >= uploaded_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE claim_status_history (
    status_history_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    claim_id BIGINT UNSIGNED NOT NULL,
    old_status_id SMALLINT UNSIGNED NULL,
    new_status_id SMALLINT UNSIGNED NOT NULL,
    changed_by_user_id BIGINT UNSIGNED NULL,
    changed_at DATETIME(6) NOT NULL,
    change_reason VARCHAR(500) NULL,
    PRIMARY KEY (status_history_id),
    KEY idx_status_history_claim_time (claim_id, changed_at, status_history_id),
    KEY idx_status_history_old (old_status_id),
    KEY idx_status_history_new (new_status_id),
    KEY idx_status_history_actor (changed_by_user_id),
    CONSTRAINT fk_status_history_claim FOREIGN KEY (claim_id) REFERENCES claims (claim_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_status_history_old FOREIGN KEY (old_status_id) REFERENCES claim_statuses (status_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_status_history_new FOREIGN KEY (new_status_id) REFERENCES claim_statuses (status_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_status_history_actor FOREIGN KEY (changed_by_user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- NO audit_logs / security_events here: Heba owns their physical schema and triggers.
-- PHP must implement the RBAC/ownership, policy-eligibility, active-role/adjuster,
-- workflow-transition, transaction, concurrency, and history-write boundaries.
