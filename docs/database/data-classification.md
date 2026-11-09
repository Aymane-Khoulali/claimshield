# ClaimShield — Sensitive Data Classification, CIA & Threat Model (Revised)

**Version:** 2.0 · 8 November 2026  
**Status:** Security analysis for database-design review, not deployment certification  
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
| Claim evidence bytes in protected storage | **Restricted by default** | Identity, medical or financial evidence exposure; malware | Store outside web root; authorized download; type/size/content validation; no execution; opaque key | Malware scanning / per-file at-rest encryption if available |
| `claim_documents` storage key, file metadata, SHA-256 | Confidential | Path guessing, document tracking, metadata abuse | Random key, controlled access, filename output encoding, integrity hash | Automated retention and quarantine workflow |
| `roles`, `user_roles` | Confidential | Role privilege escalation | Only admin changes roles; one active role enforced; audit changes | `permissions` / `role_permissions` data-driven RBAC (deferred beyond V1) |
| `claim_status_history` | Confidential | Repudiation or decision tampering | Append-oriented history, actor/time attribution, restricted UPDATE/DELETE | External immutable mirror |
| `audit_logs` / `security_events` **pending Heba** | Confidential to Restricted (depending on context) | Leakage of IPs, identities, incident details; tampering | Necessary event recording for sign-ins, access denials and decisions; allowlisted safe metadata, authorized monitoring only | External log forwarding, alerting/dashboards |
| Database application credential / encryption key | **Restricted** | Broad or total compromise | Never Git-commit; protected environment configuration; runtime least privilege | Secret vault and rotation automation |
| SQL backup and recovery copies | **Restricted** | Bulk data extraction, destructive restoration | Encryption/access restrictions, isolated restoration test, integrity evidence | Offsite/multi-region backup is out of V1 scope |

No plain passwords, reset tokens, API tokens, session IDs, full document content or unnecessary PII in security logs. Do not call an upload virus-scanned unless a real scanner was run.

## 3. V1 security controls versus optional hardening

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

## 4. CIA analysis

| Objective | Specific threats | V1 controls | Evidence/tests required |
|---|---|---|---|
| **Confidentiality** — only authorized people can view personal, policy, claim, evidence and log data | IDOR/BOLA; compromised password/session; SQL injection; over-privileged DB connection; exposed file/backup; verbose errors | RBAC **plus** per-record checks, PDO prepared statements, secure sessions, TLS, non-public uploads, encrypted/restricted backups, no implicit administrator claim access | Customer A cannot read B; adjuster cannot read unassigned claim; admin cannot view claim detail; negative grants and upload tests |
| **Integrity** — claim statuses, recommendations, role/assignment history and evidence are accurate/attributable | Concurrent assignment; double decision; cross-customer claim creation; role stacking; unauthorized status rewrite; insider log edits | Composite FK for claim/policy, generated UQ active role and assignment, append-only history pattern, transactions/row_version, terminal status guard, least privilege | Duplicate UQ/invalid FK/CHECK blocked; two-active-row attempts blocked; decision race test; APPROVED/REJECTED cannot transition |
| **Availability** — service and records can be recovered for authorized use | DB failure, oversize uploads, brute-force traffic, ransomware/destructive writes, broken backup | Upload and request limits, login rate limits, separate DB roles, backup/recovery runbook, isolated restore and integrity verification | Restore worked with synthetic records; counts/FKs/hashes verified; runtime DB account cannot drop/alter schema |

**Operational targets:** The assignment does not define RPO, RTO, recovery schedules or a retention period. Agree reasonable lab values with the team before demonstrating backup/restore; never claim a value is approved without evidence.

## 5. Threat model (STRIDE)

### Assets and trust boundaries

Assets: customer identities, policies, claims, private evidence, assignment/assessment/decision history, password hashes, role assignments, security logs, DB credentials, backups. Boundaries: untrusted browser → `public/` PHP; controllers/services → repositories; PHP runtime → MySQL using restricted PDO credential; application → private file storage; admin/backup operator → protected infrastructure. Only `public/` is directly web-exposed.

| Threat | Attack path / impact | Relevant V1 mitigation | Test |
|---|---|---|---|
| **Spoofing** | Guessed/reused credentials or stolen session | Password hash, rate limiting, secure cookies, rotate session ID after login, logout invalidation, login events | Failed login/invalid session; authorized session success |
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

## 6. Logging collaboration with Heba (unresolved)

**Proposed split, subject to approval:** `audit_logs` records meaningful *business and administrator actions* (submission, assignment, recommendation, final decision, account/role modification, document access). `security_events` records *security controls* (login success/failure, access denied, session changes, anomalous privilege attempts). Both may include a safe request-level `correlation_id`; no shared live-DB joins are required for unknown unauthenticated actors.

Items to resolve with Heba **before** schema creation:

1. Which module owns each event; avoid duplicated recording and conflicting meanings.
2. Standard event codes, outcomes, time zone and safe target reference format.
3. Nullable `user_id` and minimal context for **failed logins with no matched user**.
4. Whether source IP / user agent are necessary, how long retained, and masking or keyed correlation policy.
5. Event access scope for administrators (security monitoring, not customer claims) and least-privileged SQL write/read grants.
6. Tamper resistance/retention policy, approved incident exercise and exact dashboard fields.
7. Transaction failure policy for critical events and evidence preservation.

Current `audit_logs` and `security_events` columns, PK names and relationships in the ERD are **illustrative placeholders only**; do not issue `CREATE TABLE` statements for them before Heba's review.

## 7. Residual risks and decisions to approve

A DBA or compromised MySQL root account can modify database-resident logs; only separate write-limited logging/evidence storage improves tamper evidence. Disk encryption does not stop a compromised app process using legitimate read credentials. File validation does not guarantee a file is benign. Retention, privacy obligations, RPO/RTO and exact policy eligibility need team/course approval.

- [ ] Aymane approves the fixed five-state workflow and terminal decisions.
- [ ] Aymane approves the one-active-role and one-active-adjuster design with history preserved.
- [ ] Team confirms optional fields and permissions catalogue scope.
- [ ] Team confirms non-public storage and upload limits.
- [ ] Heba and team finalize minimum audit/security event structures and access/retention rules.
- [ ] Only then implement and test MySQL schema, grants and backup/restore.

**No SQL schema was finalized or executed for this revision.**
