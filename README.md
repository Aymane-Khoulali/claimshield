<p align="center">
  <img src="docs/media/claimshield-thumbnail.png" alt="ClaimShield — Secure Insurance Claims Management and Database Security Engineering" width="100%">
</p>

# ClaimShield

**Secure insurance claims management · Database security engineering**

ClaimShield is a PHP/MySQL application that follows insurance claims from submission and evidence upload through adjuster assessment and manager approval. It was developed as a database security project at the Université Internationale de Rabat (UIR), with security controls implemented and evaluated at both the application and database layers.

The project combines a working role-based web interface with a reproducible security lab: controlled SQL injection, native MySQL privilege enforcement, authenticated document encryption, security-event monitoring, incident investigation and encrypted backup restoration.

[Security assessment](docs/final-security-assessment.md) · [Database design](docs/database/final-physical-schema.md) · [Demo setup](docs/reproduce-security-demo.md) · [Verification evidence](evidence/final/verification-summary.md)

## Highlights

| | Implementation |
|---|---|
| **4 application roles** | Customer, adjuster, manager and administrator; resource-level authorization enforced on the server |
| **16 relational tables** | 151 columns and 26 foreign-key constraints in the final implemented schema |
| **End-to-end claims workflow** | Policy eligibility, evidence, assignments, versioned assessments and final decisions with status history |
| **Database security** | Scoped SQL accounts and column grants, native prepared statements, trigger-backed audit records |
| **Sensitive data protection** | Salted password hashes, AES-256-GCM evidence encryption, encrypted backups and verified database TLS |
| **296 live tests** | 773 assertions, complete HTTP workflow verification and controlled security exercises |

## Application workspaces

| Role | Authorized operations |
|---|---|
| Customer | View own policies and claims, submit a claim, upload and download own evidence, track decisions |
| Adjuster | View currently assigned claims and evidence, record versioned assessments and recommendations |
| Manager | Review claims, assign and reassign adjusters, approve or reject recommended claims |
| Administrator | Manage staff identities, roles and account status; inspect sanitized security events; no access to claims |

The interface includes distinct role-specific navigation, recent claims and status summaries scoped to the latest 25 accessible records. The administrator has a visual security monitor with severity summaries, date/category/event filters, pagination and expandable event details. The original JSON monitoring endpoint is retained.

**Claim lifecycle**

`SUBMITTED` → `UNDER_REVIEW` → `RECOMMENDED` → `APPROVED` or `REJECTED`

Reassignment closes the previous assignment and requires a fresh assessment from the current adjuster. Transactions, row-version checks and relational constraints protect workflow consistency.

## Architecture

```mermaid
flowchart LR
    B["Browser / role workspaces"] --> C["PHP route controllers"]
    C --> A["Authentication, RBAC, CSRF"]
    A --> S["Business services"]
    S --> R["PDO repositories"]
    R -->|Scoped account / TLS| D[("MySQL 8.4")]
    S --> E["Private AES-GCM evidence storage"]
    D --> L["Trigger-backed audit records"]
    S --> L
    A --> M["Audited monitoring service"]
    M -->|Read-only monitor / TLS| V["Sanitized security view"]
    V --- D
```

**Stack:** PHP 8.5 (verified runtime) · MySQL 8.4 / InnoDB · PDO · HTML/CSS · Composer · PHPUnit · Python and Bash · GitHub Actions

The application uses native PDO prepared statements and a dedicated monitoring connection. Application roles establish user-level authorization; database grants independently limit what the service identities can access. The public document root is isolated from configuration, evidence files and backups.

## Security engineering

| Security area | Implemented control and evidence |
|---|---|
| Authentication | Password hashing, generic failures, database-backed login throttling, session rotation, active-role/account revalidation |
| Authorization | Server-side role and object checks, separation of duties, restrictive MySQL grants and direct-URL denial tests |
| SQL injection | Isolated before/after experiment: vulnerable lookup returned two synthetic rows; bound query returned zero; legitimate lookup returned one |
| Confidentiality | Authenticated AES-256-GCM encryption for new documents, private key custody, evidence integrity verification, TLS for both database connections |
| Integrity | Foreign keys, generated active-assignment/role uniqueness constraints, transactional changes and status history |
| Audit and monitoring | Database triggers, application security events, trusted actor context, sanitized monitor view and fail-closed audited access |
| Incident response | Controlled suspicious-login and authorization scenario, detection of an out-of-context privileged change, restoration and account containment |
| Recovery | Encrypted logical backup and document archive, isolated simulated data loss, logical audit comparison and restored application retrieval |
| Hardening | Scoped privileges, locked audit definer, private runtime permissions, TLS enforcement experiment and configuration assessment |

The vulnerable SQL example is confined to an isolated CLI lab with fictional records; it is not exposed as an application route.

## Verification

| Executed check | Result |
|---|---:|
| [Live PHPUnit suite](evidence/final/ui-redesign-phpunit.txt) | **296 tests / 773 assertions** |
| [Scoped HTTP workflow](evidence/final/ui-redesign-workflow.txt) | **35 checks passed** |
| [HTTP security audit](evidence/final/http-audit.txt) | **15 checks passed** |
| Database constraints / SQL audit regression | **21 / 67 checks passed** |
| [Role navigation and monitoring](evidence/final/ui-redesign-navigation.txt) | All four roles passed |
| [Native privileges and SQL injection](evidence/final/controlled-sql-injection-and-native-roles.txt) | Before/after verified |
| [Backup restoration](evidence/final/recovery.txt) | 52 audit rows logically identical; one registered file restored |
| [Incident investigation](evidence/final/incident-timeline.txt) | Detection and containment verified |

Results were obtained in disposable lab databases using fictional data. Suites overlap and are not additive. GitHub Actions runs PHP foundation and PHPUnit checks; live MySQL integration requires the separately provisioned verification environment.

## Run locally

**Prerequisites:** PHP 8.5 (PDO MySQL, OpenSSL, mbstring, fileinfo), Composer, MySQL 8.4, Python 3, Bash and OpenSSL.

```bash
composer install --no-interaction
```

Follow the [reproduction guide](docs/reproduce-security-demo.md) to supply a private MySQL administrator option file, TLS CA, a new database name ending in `_test`, and locally generated service credentials through environment variables.

```bash
bash scripts/setup-demo-db.sh
DEMO_CONFIG="$PWD/storage/demo/$TEST_DB/demo.env" PORT=8099 bash scripts/run-demo.sh
```

Open **http://127.0.0.1:8099**. Setup creates a private configuration and a fresh fictional demo password; it does not reset existing account credentials or overwrite an existing database. No operational passwords or encryption keys belong in the repository.

The [reproduction guide](docs/reproduce-security-demo.md#test-and-investigation-commands) documents the separate live test database, native-role experiment, HTTP smoke tests, investigation and recovery procedures. Recovery and controlled vulnerability exercises are intended only for authorized disposable local environments.

## Repository structure

```text
public/         Web entry point and interface assets
src/            Controllers, services, repositories, security and audit
database/       Relational schema, fixtures, audit routines and grants
scripts/        Demo provisioning, validation, security lab and recovery
tests/          PHPUnit unit and integration tests
docs/           Architecture, final ERD and security engineering documentation
evidence/       Sanitized execution evidence from synthetic labs
```

## Technical documentation

- [Physical schema, data dictionary and ERD](docs/database/final-physical-schema.md)
- [Editable final ERD (.drawio)](docs/database/diagrams/claimshield-erd-final.drawio)
- [Data classification and CIA objectives](docs/database/data-classification.md)
- [Access-control matrix](docs/access-control-test-matrix.md)
- [Claims workflow implementation](docs/workflow-implementation.md)
- [Audit implementation](docs/audit-implementation.md)
- [Final security assessment](docs/final-security-assessment.md)
- [Assessment phase traceability](docs/final-deliverable-audit.md)

## Scope and limitations

ClaimShield is an academic security-engineering lab, not a production insurance service or a security certification. The browser runs on loopback HTTP; remote deployment requires HTTPS and verified certificates, operational secret management, external tamper-resistant audit storage, patch management and malware scanning. Selected evidence files and backup archives are encrypted at rest; ordinary relational tables are not individually encrypted. The controlled experiments are confined to synthetic local datasets.

## Team

**Université Internationale de Rabat — Computer Engineering, Big Data & Artificial Intelligence**

Database Security · Academic year 2026–2027

| Team member |
|---|
| [Aymane Khoulali](https://github.com/Aymane-Khoulali) |
| Ghizlane Chahid |
| Asaad Amrani |
| Hiba Dahmane |

**Supervisor:** Professor Othmane Cherqi.
