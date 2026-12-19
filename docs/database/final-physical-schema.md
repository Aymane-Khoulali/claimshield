# ClaimShield — Final physical entity-relationship model

**Version 3.0 · 19 December 2026** | MySQL 8.4.13 / InnoDB

This reference supersedes the November design-review diagrams. The model below was reconciled against live MySQL INFORMATION_SCHEMA metadata from the fresh scoped jury database and the merged SQL implementation (main commit `1a75c85`). It contains all **16 base tables and 26 foreign-key constraints**. The diagrams repeat reference entities for readability; complete columns and exact composite constraint mappings follow.

[Editable final ERD (draw.io)](diagrams/claimshield-erd-final.drawio)

Cardinality: `||` exactly one; `o|` zero or one; `o{` zero or many. PK = primary key, FK = foreign-key participant, UK = unique column. The foreign-key register is authoritative for composite relationships.

## 1. ER diagrams

### Insurance core

```mermaid
erDiagram
    users {
        bigint user_id PK
        varchar email UK
        varchar password_hash
    }
    customers {
        bigint customer_id PK
        bigint user_id FK,UK
        varchar customer_number UK
    }
    policies {
        bigint policy_id PK
        bigint customer_id FK
        varchar policy_number UK
    }
    claims {
        bigint claim_id PK
        varchar claim_number UK
        bigint policy_id FK
        bigint customer_id FK
        smallint status_id FK
    }
    claim_statuses {
        smallint status_id PK
        varchar status_code UK
        varchar label
    }
    customers ||--o{ claims : "customer_id"
    policies ||--o{ claims : "policy_id + customer_id"
    claim_statuses ||--o{ claims : "status_id"
    users |o--o| customers : "user_id"
    customers ||--o{ policies : "customer_id"
```

### Claim workflow

```mermaid
erDiagram
    users {
        bigint user_id PK
        varchar email UK
        varchar password_hash
    }
    claims {
        bigint claim_id PK
        varchar claim_number UK
        bigint policy_id FK
        bigint customer_id FK
        smallint status_id FK
    }
    claim_statuses {
        smallint status_id PK
        varchar status_code UK
        varchar label
    }
    claim_assignments {
        bigint assignment_id PK
        bigint claim_id FK
        bigint adjuster_user_id FK
        bigint assigned_by_user_id FK
        bigint active_claim_id UK
    }
    claim_assessments {
        bigint assessment_id PK
        bigint claim_id FK
        bigint assignment_id FK
        bigint assessor_user_id FK
    }
    claim_documents {
        bigint document_id PK
        bigint claim_id FK
        bigint uploaded_by_user_id FK
        varchar storage_key UK
    }
    claim_status_history {
        bigint status_history_id PK
        bigint claim_id FK
        smallint old_status_id FK
        smallint new_status_id FK
        bigint changed_by_user_id FK
    }
    users ||--o{ claim_assessments : "assessor_user_id"
    claim_assignments ||--o{ claim_assessments : "assignment_id + claim_id + assessor_user_id"
    claims ||--o{ claim_assessments : "claim_id"
    users ||--o{ claim_assignments : "adjuster_user_id"
    users ||--o{ claim_assignments : "assigned_by_user_id"
    claims ||--o{ claim_assignments : "claim_id"
    claims ||--o{ claim_documents : "claim_id"
    users ||--o{ claim_documents : "uploaded_by_user_id"
    users |o--o{ claim_status_history : "changed_by_user_id"
    claims ||--o{ claim_status_history : "claim_id"
    claim_statuses ||--o{ claim_status_history : "new_status_id"
    claim_statuses |o--o{ claim_status_history : "old_status_id"
```

### Identity and RBAC

```mermaid
erDiagram
    users {
        bigint user_id PK
        varchar email UK
        varchar password_hash
    }
    roles {
        bigint role_id PK
        varchar role_code UK
        varchar role_name
    }
    user_roles {
        bigint user_role_id PK
        bigint user_id FK
        bigint role_id FK
        bigint assigned_by_user_id FK
        bigint active_user_id UK
    }
    permissions {
        bigint permission_id PK
        varchar permission_code UK
        varchar description
    }
    role_permissions {
        bigint role_id PK,FK
        bigint permission_id PK,FK
    }
    permissions ||--o| role_permissions : "permission_id"
    roles ||--o| role_permissions : "role_id"
    users |o--o{ user_roles : "assigned_by_user_id"
    roles ||--o{ user_roles : "role_id"
    users ||--o{ user_roles : "user_id"
```

### Audit and authentication monitoring

```mermaid
erDiagram
    users {
        bigint user_id PK
        varchar email UK
        varchar password_hash
    }
    audit_logs {
        bigint audit_id PK
        bigint actor_user_id FK
        datetime occurred_at
    }
    security_events {
        bigint event_id PK
        bigint user_id FK
        bigint target_user_id FK
        bigint related_audit_id FK
    }
    login_rate_limits {
        binary bucket PK
        datetime window_started
        int attempts
    }
    users |o--o{ audit_logs : "actor_user_id"
    audit_logs |o--o{ security_events : "related_audit_id"
    users |o--o{ security_events : "target_user_id"
    users |o--o{ security_events : "user_id"
```

The rate-limit table is intentionally standalone: its binary bucket represents a hashed identifier/IP combination or IP-wide bucket, rather than a foreign key to an individual user. The nullable audit actor and related audit reference preserve evidence when no authenticated actor or corresponding change exists. Audit resource IDs are contextual references, not foreign keys to business rows; this preserves evidence of deleted or unknown objects.

## 2. Table inventory

| Table | Purpose |
|---|---|
| `audit_logs` | Database-triggered change history and contextual attribution with redacted values. |
| `claim_assessments` | Versioned recommendations bound to the correct claim, assignment and adjuster. |
| `claim_assignments` | Historical adjuster assignments; generated unique active_claim_id. |
| `claim_documents` | Metadata and hashes for private encrypted evidence files; bytes are outside MySQL. |
| `claim_status_history` | Historical status transitions and actor information. |
| `claim_statuses` | Fixed workflow status catalogue and terminal flag. |
| `claims` | Insurance claims associated with their policy and customer; row_version supports concurrency checks. |
| `customers` | Customer identity and contact data; optional unique portal identity. |
| `login_rate_limits` | Atomic attempt reservation buckets and windows; no direct runtime table access. |
| `permissions` | Reserved permission catalogue retained in the physical schema; not the runtime authorization engine. |
| `policies` | Customer-owned insurance policies, dates, limits and deductibles. |
| `role_permissions` | Reserved role/permission junction; composite primary key. |
| `roles` | Four application roles and their descriptions. |
| `security_events` | Authentication, access, administrative and integrity events; optional audit linkage. |
| `user_roles` | Historical role assignments; unique generated active_user_id limits active roles. |
| `users` | Individual portal identities and password hashes. |

## 3. Exact foreign-key register

| Child table | Constraint | Child columns | Parent table | Referenced columns |
|---|---|---|---|---|
| `audit_logs` | `fk_audit_actor` | `actor_user_id` | `users` | `user_id` |
| `claim_assessments` | `fk_assessments_assessor` | `assessor_user_id` | `users` | `user_id` |
| `claim_assessments` | `fk_assessments_assignment_claim_assessor` | `assignment_id,claim_id,assessor_user_id` | `claim_assignments` | `assignment_id,claim_id,adjuster_user_id` |
| `claim_assessments` | `fk_assessments_claim` | `claim_id` | `claims` | `claim_id` |
| `claim_assignments` | `fk_assignments_adjuster` | `adjuster_user_id` | `users` | `user_id` |
| `claim_assignments` | `fk_assignments_assigner` | `assigned_by_user_id` | `users` | `user_id` |
| `claim_assignments` | `fk_assignments_claim` | `claim_id` | `claims` | `claim_id` |
| `claim_documents` | `fk_documents_claim` | `claim_id` | `claims` | `claim_id` |
| `claim_documents` | `fk_documents_uploader` | `uploaded_by_user_id` | `users` | `user_id` |
| `claim_status_history` | `fk_status_history_actor` | `changed_by_user_id` | `users` | `user_id` |
| `claim_status_history` | `fk_status_history_claim` | `claim_id` | `claims` | `claim_id` |
| `claim_status_history` | `fk_status_history_new` | `new_status_id` | `claim_statuses` | `status_id` |
| `claim_status_history` | `fk_status_history_old` | `old_status_id` | `claim_statuses` | `status_id` |
| `claims` | `fk_claims_customer` | `customer_id` | `customers` | `customer_id` |
| `claims` | `fk_claims_policy_owner` | `policy_id,customer_id` | `policies` | `policy_id,customer_id` |
| `claims` | `fk_claims_status` | `status_id` | `claim_statuses` | `status_id` |
| `customers` | `fk_customers_portal_user` | `user_id` | `users` | `user_id` |
| `policies` | `fk_policies_customer` | `customer_id` | `customers` | `customer_id` |
| `role_permissions` | `fk_role_permissions_permission` | `permission_id` | `permissions` | `permission_id` |
| `role_permissions` | `fk_role_permissions_role` | `role_id` | `roles` | `role_id` |
| `security_events` | `fk_sec_related_audit` | `related_audit_id` | `audit_logs` | `audit_id` |
| `security_events` | `fk_sec_target` | `target_user_id` | `users` | `user_id` |
| `security_events` | `fk_sec_user` | `user_id` | `users` | `user_id` |
| `user_roles` | `fk_user_roles_assigner` | `assigned_by_user_id` | `users` | `user_id` |
| `user_roles` | `fk_user_roles_role` | `role_id` | `roles` | `role_id` |
| `user_roles` | `fk_user_roles_user` | `user_id` | `users` | `user_id` |

## 4. Physical data dictionary

The deployed column definitions are listed below. For complete defaults, generated expressions, composite unique keys, checks, indexes and referential actions, the executable SQL remains authoritative: `database/schema.sql`, `database/audit/audit_schema.sql` and `database/audit/login_throttle.sql`.


### `audit_logs`

Database-triggered change history and contextual attribution with redacted values.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `audit_id` | `bigint unsigned` | PK | NO | auto_increment |
| `occurred_at` | `datetime(6)` | — | NO | — |
| `event_type` | `varchar(50)` | — | NO | — |
| `operation` | `enum('INSERT','UPDATE','DELETE')` | — | NO | — |
| `table_name` | `varchar(64)` | — | NO | — |
| `record_id` | `bigint unsigned` | — | YES | — |
| `claim_id` | `bigint unsigned` | — | YES | — |
| `actor_user_id` | `bigint unsigned` | FK | YES | — |
| `actor_role_code` | `varchar(40)` | — | YES | — |
| `claimed_actor_user_id` | `bigint unsigned` | — | YES | — |
| `context_status` | `enum('TRUSTED','MISSING','INVALID','UNTRUSTED')` | — | NO | — |
| `db_account` | `varchar(288)` | — | NO | — |
| `connection_id` | `bigint unsigned` | — | NO | — |
| `request_id` | `varchar(64)` | — | YES | — |
| `source_ip` | `varchar(45)` | — | YES | — |
| `changed_fields` | `json` | — | YES | — |
| `redacted_fields` | `json` | — | YES | — |
| `old_values` | `json` | — | YES | — |
| `new_values` | `json` | — | YES | — |

### `claim_assessments`

Versioned recommendations bound to the correct claim, assignment and adjuster.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `assessment_id` | `bigint unsigned` | PK | NO | auto_increment |
| `claim_id` | `bigint unsigned` | FK | NO | — |
| `assignment_id` | `bigint unsigned` | FK | NO | — |
| `assessor_user_id` | `bigint unsigned` | FK | NO | — |
| `assessment_version` | `int unsigned` | — | NO | — |
| `findings` | `text` | — | NO | — |
| `recommended_decision` | `varchar(20)` | — | NO | — |
| `recommended_amount` | `decimal(13,2)` | — | YES | — |
| `created_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED |

### `claim_assignments`

Historical adjuster assignments; generated unique active_claim_id.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `assignment_id` | `bigint unsigned` | PK | NO | auto_increment |
| `claim_id` | `bigint unsigned` | FK | NO | — |
| `adjuster_user_id` | `bigint unsigned` | FK | NO | — |
| `assigned_by_user_id` | `bigint unsigned` | FK | NO | — |
| `assigned_at` | `datetime(6)` | — | NO | — |
| `unassigned_at` | `datetime(6)` | — | YES | — |
| `assignment_note` | `varchar(500)` | — | YES | — |
| `active_claim_id` | `bigint unsigned` | UK | YES | STORED GENERATED |

### `claim_documents`

Metadata and hashes for private encrypted evidence files; bytes are outside MySQL.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `document_id` | `bigint unsigned` | PK | NO | auto_increment |
| `claim_id` | `bigint unsigned` | FK | NO | — |
| `uploaded_by_user_id` | `bigint unsigned` | FK | NO | — |
| `storage_key` | `varchar(255)` | UK | NO | — |
| `original_filename` | `varchar(255)` | — | NO | — |
| `detected_mime_type` | `varchar(100)` | — | NO | — |
| `file_size_bytes` | `bigint unsigned` | — | NO | — |
| `sha256_hash` | `char(64)` | — | NO | — |
| `uploaded_at` | `datetime(6)` | — | NO | — |
| `deleted_at` | `datetime(6)` | — | YES | — |

### `claim_status_history`

Historical status transitions and actor information.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `status_history_id` | `bigint unsigned` | PK | NO | auto_increment |
| `claim_id` | `bigint unsigned` | FK | NO | — |
| `old_status_id` | `smallint unsigned` | FK | YES | — |
| `new_status_id` | `smallint unsigned` | FK | NO | — |
| `changed_by_user_id` | `bigint unsigned` | FK | YES | — |
| `changed_at` | `datetime(6)` | — | NO | — |
| `change_reason` | `varchar(500)` | — | YES | — |

### `claim_statuses`

Fixed workflow status catalogue and terminal flag.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `status_id` | `smallint unsigned` | PK | NO | auto_increment |
| `status_code` | `varchar(30)` | UK | NO | — |
| `label` | `varchar(60)` | — | NO | — |
| `is_terminal` | `tinyint(1)` | — | NO | — |
| `display_order` | `smallint unsigned` | — | NO | — |

### `claims`

Insurance claims associated with their policy and customer; row_version supports concurrency checks.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `claim_id` | `bigint unsigned` | PK | NO | auto_increment |
| `claim_number` | `varchar(40)` | UK | NO | — |
| `policy_id` | `bigint unsigned` | FK | NO | — |
| `customer_id` | `bigint unsigned` | FK | NO | — |
| `status_id` | `smallint unsigned` | FK | NO | — |
| `incident_date` | `date` | — | NO | — |
| `submitted_at` | `datetime(6)` | — | NO | — |
| `claim_type` | `varchar(60)` | — | NO | — |
| `description` | `text` | — | NO | — |
| `claimed_amount` | `decimal(13,2)` | — | NO | — |
| `currency_code` | `char(3)` | — | NO | — |
| `row_version` | `int unsigned` | — | NO | — |
| `created_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED |
| `updated_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED on update CURRENT_TIMESTAMP(6) |

### `customers`

Customer identity and contact data; optional unique portal identity.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `customer_id` | `bigint unsigned` | PK | NO | auto_increment |
| `user_id` | `bigint unsigned` | UK, FK | YES | — |
| `customer_number` | `varchar(30)` | UK | NO | — |
| `first_name` | `varchar(100)` | — | NO | — |
| `last_name` | `varchar(100)` | — | NO | — |
| `phone` | `varchar(30)` | — | YES | — |
| `email_contact` | `varchar(254)` | — | YES | — |
| `address_line_1` | `varchar(150)` | — | YES | — |
| `address_line_2` | `varchar(150)` | — | YES | — |
| `city` | `varchar(100)` | — | YES | — |
| `postal_code` | `varchar(20)` | — | YES | — |
| `country_code` | `char(2)` | — | YES | — |
| `date_of_birth` | `date` | — | YES | — |
| `created_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED |
| `updated_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED on update CURRENT_TIMESTAMP(6) |

### `login_rate_limits`

Atomic attempt reservation buckets and windows; no direct runtime table access.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `bucket` | `binary(32)` | PK | NO | — |
| `window_started` | `datetime(6)` | — | NO | — |
| `attempts` | `int unsigned` | — | NO | — |

### `permissions`

Reserved permission catalogue retained in the physical schema; not the runtime authorization engine.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `permission_id` | `bigint unsigned` | PK | NO | auto_increment |
| `permission_code` | `varchar(80)` | UK | NO | — |
| `description` | `varchar(255)` | — | NO | — |

### `policies`

Customer-owned insurance policies, dates, limits and deductibles.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `policy_id` | `bigint unsigned` | PK | NO | auto_increment |
| `customer_id` | `bigint unsigned` | FK | NO | — |
| `policy_number` | `varchar(40)` | UK | NO | — |
| `policy_type` | `varchar(60)` | — | NO | — |
| `policy_status` | `varchar(20)` | — | NO | — |
| `effective_date` | `date` | — | NO | — |
| `expiry_date` | `date` | — | NO | — |
| `coverage_limit` | `decimal(13,2)` | — | NO | — |
| `deductible` | `decimal(13,2)` | — | NO | — |
| `currency_code` | `char(3)` | — | NO | — |
| `premium_amount` | `decimal(13,2)` | — | YES | — |
| `created_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED |
| `updated_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED on update CURRENT_TIMESTAMP(6) |

### `role_permissions`

Reserved role/permission junction; composite primary key.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `role_id` | `bigint unsigned` | PK, FK | NO | — |
| `permission_id` | `bigint unsigned` | PK, FK | NO | — |

### `roles`

Four application roles and their descriptions.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `role_id` | `bigint unsigned` | PK | NO | auto_increment |
| `role_code` | `varchar(40)` | UK | NO | — |
| `role_name` | `varchar(80)` | — | NO | — |
| `description` | `varchar(255)` | — | YES | — |
| `is_system_role` | `tinyint(1)` | — | NO | — |

### `security_events`

Authentication, access, administrative and integrity events; optional audit linkage.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `event_id` | `bigint unsigned` | PK | NO | auto_increment |
| `occurred_at` | `datetime(6)` | — | NO | — |
| `source` | `enum('APPLICATION','DATABASE')` | — | NO | — |
| `event_type` | `varchar(50)` | — | NO | — |
| `category` | `enum('AUTHENTICATION','AUTHORIZATION','DATA_ACCESS','ACCOUNT_ADMIN','DATA_INTEGRITY')` | — | NO | — |
| `severity` | `enum('INFO','WARNING','HIGH','CRITICAL')` | — | NO | — |
| `outcome` | `enum('SUCCESS','FAILURE','DENIED','BLOCKED','DETECTED')` | — | NO | — |
| `user_id` | `bigint unsigned` | FK | YES | — |
| `user_role_code` | `varchar(40)` | — | YES | — |
| `target_user_id` | `bigint unsigned` | FK | YES | — |
| `attempted_identifier_hash` | `char(64)` | — | YES | — |
| `resource_type` | `varchar(30)` | — | YES | — |
| `resource_id` | `bigint unsigned` | — | YES | — |
| `reason_code` | `varchar(50)` | — | YES | — |
| `http_status` | `smallint unsigned` | — | YES | — |
| `request_method` | `varchar(10)` | — | YES | — |
| `request_path` | `varchar(255)` | — | YES | — |
| `source_ip` | `varchar(45)` | — | YES | — |
| `user_agent` | `varchar(255)` | — | YES | — |
| `request_id` | `varchar(64)` | — | YES | — |
| `db_account` | `varchar(288)` | — | NO | — |
| `related_audit_id` | `bigint unsigned` | FK | YES | — |
| `details` | `json` | — | YES | — |

### `user_roles`

Historical role assignments; unique generated active_user_id limits active roles.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `user_role_id` | `bigint unsigned` | PK | NO | auto_increment |
| `user_id` | `bigint unsigned` | FK | NO | — |
| `role_id` | `bigint unsigned` | FK | NO | — |
| `assigned_by_user_id` | `bigint unsigned` | FK | YES | — |
| `assigned_at` | `datetime(6)` | — | NO | — |
| `revoked_at` | `datetime(6)` | — | YES | — |
| `active_user_id` | `bigint unsigned` | UK | YES | STORED GENERATED |

### `users`

Individual portal identities and password hashes.

| Column | SQL type | Key | Nullable | Extra |
|---|---|---|---|---|
| `user_id` | `bigint unsigned` | PK | NO | auto_increment |
| `email` | `varchar(254)` | UK | NO | — |
| `password_hash` | `varchar(255)` | — | NO | — |
| `account_status` | `varchar(20)` | — | NO | — |
| `email_verified_at` | `datetime(6)` | — | YES | — |
| `last_login_at` | `datetime(6)` | — | YES | — |
| `created_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED |
| `updated_at` | `datetime(6)` | — | NO | DEFAULT_GENERATED on update CURRENT_TIMESTAMP(6) |

## 5. Implementation decisions

- Composite policy-owner foreign key prevents claims referencing another customer’s policy.
- Nullable generated unique keys permit historical assignments while enforcing at most one active role and one active adjuster. Login requires exactly one active application role.
- Composite assessment foreign key binds an assessment to its claim and assigned adjuster.
- PHP role and resource checks enforce ownership, current assignment, permitted transitions and terminal states. The retained permission catalogue does not grant dynamic rights.
- Separate database accounts enforce database privileges independently from application roles.
- Audit tables, login throttling and monitoring view are installed by the audit SQL; the view is not a base table.
- Document bytes remain in private storage with AES-256-GCM authenticated encryption; MySQL contains metadata and integrity hashes.

See [security classification](data-classification.md), [final assessment](../final-security-assessment.md), [current workflow](../workflow-implementation.md) and [reproduction guide](../reproduce-security-demo.md).
