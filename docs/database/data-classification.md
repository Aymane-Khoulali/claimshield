# ClaimShield — Sensitive Data Classification, CIA & Threat Model (Revised)

**Version:** 3.0 · 19 December 2026
**Status:** Final lab classification and threat analysis; not deployment certification
**Boundary:** PHP/MySQL 8.4 academic lab; **fictional test data only**. No real insurance payments or production customer records.

## 1. Data-classification policy

| Level | Meaning | Baseline handling |
|---|---|---|
| **Public** | Specifically approved for publication | Review accuracy, remove metadata/secrets |
| **Internal** | Operational/technical information with limited authorized circulation | Authentication, change control, backups |
| **Confidential** | Personal, claim, policy, business or event data whose exposure could cause privacy/fraud harm | Role + resource access rules, TLS, restricted backups/logs, retention |
| **Restricted** | Password hashes, credentials, keys, sensitive claim evidence, security exports or bulk backups | Minimize collection, strongest access separation, encryption and controlled logging/retention |

Classification follows the **sensitivity of real-world equivalents**, even though lab records are synthetic. Labels do not grant rights: customer ownership/active adjuster assignment still determine authorization.

## 2. Classified inventory

| Data field / source | Level | Principal risk | Essential V1 treatment | Advanced / optional |
|---|---|---|---|---|
| `users.email`, login identity | Confidential | Enumeration / phishing | UQ normalized email, no disclosure, TLS, rate-limited login | Verified-email workflow |
| `users.password_hash` | **Restricted** | Offline cracking after DB theft | `password_hash` (Argon2id where supported or suitable bcrypt), `password_verify`, no plaintext or log copies | Password-reset workflow with single-use hashed token if added |
| PHP session cookie / runtime secret | **Restricted** | Session/account theft | HTTPS, Secure/HttpOnly/SameSite, server-side session invalidation and rotation; never put token into audit logs | Centralized session store |
| `customers` names, contact info, optional DOB/address | Confidential | Identity theft, privacy exposure | Minimize fields; verify account-to-customer link; encrypted backup | Field encryption after a threat/use-case review |
| `policies` numbers, limits, dates, deductibles | Confidential | Fraud, profiling, financial exposure | Owner/scope check, FK integrity, no unrestricted admin access | Additional rate/coverage tables deferred |
| `claims` incident, free text, amount, status | Confidential | Personal/financial disclosure, fraud | Ownership/active assignment; server-side access; validation, transactions and status history | Free-text redaction tooling |
| `claim_assignments` / `claim_assessments` | Confidential | Inaccurate decisions, insider disclosure | Preserve historical rows; manager assignment / adjuster-only assessment; concurrency checks | Additional analytics |
| Claim evidence bytes in protected storage | **Restricted by default** | Identity, medical or financial evidence exposure; malware | Store outside web root; authorized download; type/size/content validation; no execution; opaque key; AES-256-GCM authenticated encryption | Malware scanning |
| `claim_documents` storage key, file metadata, SHA-256 | Confidential | Path guessing, document tracking, metadata abuse | Random key, controlled access, filename output encoding, integrity hash | Automated retention and quarantine workflow |
| `roles`, `user_roles` | Confidential | Role privilege escalation | Only admin changes roles; one active role enforced; audit changes | `permissions` / `role_permissions` data-driven RBAC (deferred beyond V1) |
| `claim_status_history` | Confidential | Repudiation or decision tampering | Append-oriented history, actor/time attribution, restricted UPDATE/DELETE | External immutable mirror |
| `audit_logs` / `security_events`  | Confidential to Restricted (depending on context) | Leakage of IPs, identities, incident details; tampering | Necessary event recording for sign-ins, access denials and decisions; allowlisted safe metadata, authorized monitoring only | External log forwarding, alerting/dashboards |
| Database application credential / encryption key | **Restricted** | Broad or total compromise | Never Git-commit; protected environment configuration; runtime least privilege | Secret vault and rotation automation |
| SQL backup and recovery copies | **Restricted** | Bulk data extraction, destructive restoration | Encryption/access restrictions, isolated restoration test, integrity evidence | Offsite/multi-region backup is out of V1 scope |

No plain passwords, reset tokens, API tokens, session IDs, full document content or unnecessary PII in security logs. Do not call an upload virus-scanned unless a real scanner was run.

## 3. Data ownership and stewardship

Data ownership below refers to organizational accountability for information, not automatic SQL or application permissions. ClaimShield uses synthetic data; these responsibilities describe the modeled insurance company rather than appointments at a real organization. A customer is the data subject and may access only their own records.

| Critical asset | Accountable data owner (organizational role) | Operational custodian | Authorized access / decisions |
|---|---|---|---|
| Customer identities and contact information | Customer services / policy operations | Database administrator | Customer owns portal scope; business access restricted by claim/policy workflow |
| Policies and coverage | Policy operations | Database administrator | Customer views own policies; business service validates eligibility |
| Claims, assignment and assessment history | Claims operations manager | Claims operations and database administrator | Customer owns submission scope; assigned adjuster recommends; manager makes final decision |
| Claim evidence and evidence metadata | Claims operations manager | Protected storage and database administrator | Owner, current adjuster or manager only; customer adds evidence before terminal decision |
| Account identities, roles and password hashes | Identity and access administrator | Application authentication service and DBA | Administrator manages account status and role; passwords never displayed |
| Audit and security events | Security operations | Locked audit definer, monitoring service and authorized investigator | Administrator sees sanitized dashboard; investigator may examine raw audit evidence; runtime cannot rewrite logs |
| Encryption keys and database credentials | Security operations / infrastructure administrator | Restricted secret storage operator | Provisioning and recovery only; separate from source and backup archive |
| Encrypted backups and recovery evidence | Business continuity owner | Authorized backup/recovery operator | Restricted restoration in isolated targets; verify integrity before use |

The threat model covers external unauthenticated actors, authenticated users exceeding their own role, compromised application credentials, privileged insiders and accidental operator error. Organizational ownership does not override the tested application access matrix.

## 4. V1 security controls versus optional hardening

| Security area | **Essential to implement/test in V1** | **Advanced optional (not a blocker for review)** |
|---|---|---|
| Authentication | Secure password hashing/verification; protected session cookies; basic login rate limits; login failure events | MFA; self-service password reset |
| Application access | Server-side role + customer ownership + current adjuster assignment checks on every request | Granular, editable permissions catalogue / delegated administration (deferred beyond V1) |
| Database authorization | Dedicated restricted MySQL runtime account; separate administrative account; `SHOW GRANTS` and negative privilege tests | Fine-grained views/stored procedures where justified |
| Query safety | PDO parameter binding; allowlist non-bindable identifiers; generic errors; no untrusted SQL string concatenation | Static/security scans in CI |
| Data integrity | PK, FK, UQ, CHECK, composite claim-policy/customer FK, generated UQ active-role and active-assignment constraints, versioned claim decisions | Trigger-based immutability or encrypted selected fields |
| Claim documents | Authorization, non-public storage, random key, size/type/content checks, no executable uploads | Antivirus / quarantine automation, object storage |
| Logging | **Capture important authentication, denied access, role change and claim events** with a schema agreed with Heba | Centralized SIEM, external tamper-evident forwarding, advanced alerts |
| Recovery | Restricted/encrypted backup; **actual restore verification**; basic recovery runbook | Automated multi-site DR / failover |
| Tests | Positive and negative role/access tests, SQL-injection defense, constraint tests, terminal transition tests, controlled incident exercise | Load/performance tests, fuzzing, third-party assessment |

> **Pending coordination is not an exemption:** FR-08/09 and SR-08/09 still require functional logging. Only the logging **table structure and ownership of events** remain to be finalized with Heba.

### App roles and DB privileges are two distinct boundaries

- **Customer:** own linked profile, policies, claims and permitted documents only; can submit eligible claims but cannot edit/withdraw a submitted claim.
- **Adjuster:** view currently assigned claims, inspect authorized evidence, record assessment/recommendation and append a corrected assessment version before final decision; never overwrite prior assessment versions or approve/reject.
- **Manager:** view/manage all company claims regardless of adjuster assignment, assign/reassign, finalize approval/rejection after valid assessment; cannot administer users/roles.
- **Administrator:** manage accounts/active roles and review approved security-monitoring information; **cannot automatically read claim details or finalize a claim**.
- **MySQL runtime account:** independently least-privileged; application `ADMIN` does *not* mean MySQL root/DBA.

## 5. CIA analysis

| Objective | Specific threats | V1 controls | Evidence/tests required |
|---|---|---|---|
| **Confidentiality** — only authorized people can view personal, policy, claim, evidence and log data | IDOR/BOLA; compromised password/session; SQL injection; over-privileged DB connection; exposed file/backup; verbose errors | RBAC **plus** per-record checks, PDO prepared statements, secure sessions, TLS, non-public uploads, encrypted/restricted backups, no implicit administrator claim access | Customer A cannot read B; adjuster cannot read unassigned claim; admin cannot view claim detail; negative grants and upload tests |
| **Integrity** — claim statuses, recommendations, role/assignment history and evidence are accurate/attributable | Concurrent assignment; double decision; cross-customer claim creation; role stacking; unauthorized status rewrite; insider log edits | Composite FK for claim/policy, generated UQ active role and assignment, append-only history pattern, transactions/row_version, terminal status guard, least privilege | Duplicate UQ/invalid FK/CHECK blocked; two-active-row attempts blocked; decision race test; APPROVED/REJECTED cannot transition |
| **Availability** — service and records can be recovered for authorized use | DB failure, oversize uploads, brute-force traffic, ransomware/destructive writes, broken backup | Upload and request limits, login rate limits, separate DB roles, backup/recovery runbook, isolated restore and integrity verification | Restore worked with synthetic records; counts/FKs/hashes verified; runtime DB account cannot drop/alter schema |

**Operational targets:** The assignment does not define RPO, RTO, recovery schedules or a retention period. Agree reasonable lab values with the team before demonstrating backup/restore; never claim a value is approved without evidence.

## 6. Threat model (STRIDE)

### Assets and trust boundaries

Assets: customer identities, policies, claims, private evidence, assignment/assessment/decision history, password hashes, role assignments, security logs, DB credentials, backups. Boundaries: untrusted browser → `public/` PHP; controllers/services → repositories; PHP runtime → MySQL using restricted PDO credential; application → private file storage; admin/backup operator → protected infrastructure. Only `public/` is directly web-exposed.

| Threat | Attack path / impact | Relevant V1 mitigation | Test |
|---|---|---|---|
| **Spoofing** | Guessed/reused credentials or stolen session | Password hash, rate limiting, HttpOnly/SameSite cookies, rotate session ID after login, logout invalidation, login events | Failed login/invalid session; authorized session success |
| **Tampering (claim ownership)** | User submits another customer's `policy_id`/`customer_id` | App authorization; FK `claims(policy_id,customer_id)` → `policies(policy_id,customer_id)` | Cross-customer submission denied and rejected by FK |
| **Tampering (assignment)** | Race creates multiple active adjusters | Generated `active_claim_id` UNIQUE; manager-only transaction/lock | Two active assignments rejected; previous history retained |
| **Elevation (role stacking)** | User obtains two active roles or changes role via request | Generated `active_user_id` UNIQUE; admin-only role replacement; session refresh | Two active roles rejected; forbidden role change denied |
| **Repudiation / evidence loss** | Manager denies approval or operator removes events | Transactional status history; agreed logging taxonomy; restricted log writes | Actor, time, status change and correlation observable; log permissions tested |
| **Information disclosure** | IDOR, unassigned adjuster access, admin overreach, SQL injection | Role + ownership/assignment, prepared statements, restricted DB credential, safe errors | Customer A/B, adjuster/no assignment, admin/no claims, injection negative tests |
| **Denial of service** | Oversized upload, login spray, DB unavailable | Request/file size limits, rate limits, restore procedure, monitoring | Oversized file refused; restore completed and integrity verified |
| **Malicious file upload** | Disguised executable or path traversal | Server MIME/content validation, random storage key, non-public read-only delivery, output escaping | Malicious/unsupported sample rejected or isolated |
| **Decision replay/race** | Adjuster/manager repeats action after final decision | Strict v1 state machine + transaction/row_version; APPROVED/REJECTED terminal | Repeat approval/reject, reassignment and upload to terminal claim denied |
| **Backup or log exfiltration** | Bulk data leak by account with broad privilege | Restricted/encrypted backup; avoid secrets in logs; separate privileged accounts | Runtime account cannot read backup or use administrative grants |

### Highest-priority security tests

| Priority | Test scenario | Expected behavior |
|---|---|---|
| P0 | Customer accesses another customer's policy/claim/document | Deny without data disclosure or mutation; security event |
| P0 | Adjuster reads/writes unassigned claim | Deny; unchanged data; security event |
| P0 | Administrator attempts to approve/reject a claim | Deny; unchanged claim; security event |
| P0 | Manager tries to reopen or re-decide APPROVED/REJECTED | Deny; status unchanged; security event if malicious/unauthorized |
| P0 | Two simultaneous active `user_roles` for one user | Unique constraint rejects second |
| P0 | Two simultaneous active `claim_assignments` for one claim | Unique constraint rejects second |
| P0 | Claim `customer_id` not matching policy owner | Composite FK rejects insert |
| P0 | Non-adjuster, unassigned adjuster or wrong-assignment assessment | Server denies; FK catches mismatched assignment/claim |
| P1 | Inject quote/payload into login, search or description | Parameterized query treats input as data |
| P1 | Customer attempts role change | Deny; event captured |
| P1 | Denied MySQL `ALTER`, `DROP`, `GRANT` from runtime credentials | DB privilege error; no change |
| P1 | Excluded/oversized/malicious document | Reject or safely quarantine; no public execution |
| P1 | SQL backup restore in authorized isolated lab | Recover synthetic records; integrity and row counts verified |
| P1 | Simulated incident investigation | Events correlate by time, outcome, actor/anonymous identifier and request ID |

Tests must run **only** against the team's authorized isolated lab using synthetic identities and evidence. Document reproducible test steps/results only after implementation and actual execution.

## 7. Implemented security auditing and monitoring

The approved implementation uses two separate stores: `audit_logs` for database changes and `security_events` for authentication, authorization, sensitive data access, administrative and integrity events. Both support request identifiers; timestamps are UTC. Unknown authentication attempts have no attributed user and use a hashed attempted identifier rather than a raw submitted email. Trigger-based changes outside trusted application context are classified and surfaced as security events. The locked definer owns privileged writing routines, the business account can execute the required routines, and the monitoring account can read only the sanitized dashboard view. The investigator uses a separate restricted identity.

The final audit schema, exact field definitions, foreign keys and standalone login rate-limit table are documented in the [final physical ERD](final-physical-schema.md). See [audit implementation](../audit-implementation.md), [final assessment](../final-security-assessment.md) and [incident evidence](../../evidence/final/incident-timeline.txt).

## 8. Residual risks and operational decisions

- Database-resident audit evidence remains within the administrative trust boundary; external append-only forwarding is recommended for production.
- Database TLS is enforced in the demo; disabled server-name verification is permitted only for loopback lab use with the autogenerated certificate. Browser HTTPS, secure cookies and verified server identity are deployment requirements.
- Selected evidence files and backup archives are encrypted at rest. Relational tables are not individually encrypted. Legacy evidence requires verified offline migration before production use.
- File validation is not equivalent to malware scanning. Private storage and encryption keys require controlled access, separate recovery copies and rotation planning.
- Retention, privacy policy, recovery objectives and scheduled patch maintenance require organization-specific approval; no unsupported production compliance or recovery SLA is asserted.

The final isolated lab results are recorded in [verification summary](../../evidence/final/verification-summary.md). All records and exercises are fictional.
