# Final deliverable traceability

Assessment brief: *Continuous Assessment Group Project — Secure Database System: Design, Implementation, Security Assessment and Hardening*, Database Security, UIR, 2026–2027.

| Phase | Implemented controls and evidence |
|---|---|
| 1. Design and security analysis | Final 16-table ERD, physical schema, column dictionary, data classification, CIA and threat model: `docs/database/`, `database/schema.sql`, assessment report. |
| 2. Database users and RBAC | Application role and resource matrix, distinct database identities, scoped grants, isolated CREATE USER/ROLE, GRANT, SHOW GRANTS, REVOKE and denied read: `docs/access-control-test-matrix.md`, `database/audit/workflow_app_grants.sql`, `evidence/final/controlled-sql-injection-and-native-roles.txt`. |
| 3. Authentication | Individual accounts, salted password hashes, session rotation/revalidation, CSRF, logout and persistent login throttling: `evidence/final/phpunit-live.txt`, `evidence/final/http-audit.txt`, `evidence/final/incident-timeline.txt`. |
| 4. Controlled vulnerability | CLI-only synthetic lookup with root cause, disclosure impact and identical-input verification; no vulnerable web route: `scripts/security-lab.php`, native role/injection evidence. |
| 5. Secure coding | PDO native parameterization, input validation, generic errors, scoped database account; same input returns zero records after mitigation and legitimate lookup returns one. |
| 6. Data protection | Password hashes, AES-256-GCM evidence files, separate secret custody, encrypted backups, TLS. Relational table encryption and browser HTTPS remain deployment recommendations. |
| 7. Audit and monitoring | Trigger-backed change logs, sanitized security view, strict audit-before-return for monitoring. HTML monitor at `/admin/security-monitor`; original JSON at `/admin/security-events`. |
| 8. Recovery | Encrypted logical backup and registered evidence archive, isolated loss and restoration, logical audit and byte-level comparison, restored application retrieval. |
| 9. Hardening | Before/after grants and TLS, login limiting, private file permissions, shared-server inspection. Global secure transport, unused-service review and package upgrade require administrator maintenance. |
| 10. Incident | Synthetic login attempts, unauthorized accesses, untrusted privileged modification, timeline, restoration and account containment. |

## Final interface regression

The final navy-and-gold version retains the same security controls and uses the existing role-scoped claim listing for dashboard summaries. Counts cover only the latest accessible page (up to 25). The monitoring page uses the same validated filters, separate read-only connection and strict audit recording as the original JSON API. No security claims rely on the appearance of a user interface.

Fresh isolated executions on the final source: 296 PHPUnit tests / 773 assertions; 35 scoped workflow checks; navigation, stylesheet and monitor authorization checks for all four roles. Results: `evidence/final/ui-redesign-phpunit.txt`, `ui-redesign-workflow.txt`, `ui-redesign-navigation.txt` in the same directory. Earlier native-role, HTTP audit, incident and recovery logs remain separately identified; the suites are not additive. All data are fictional and the jury schema was not changed by the verification.

## Deliverables

Working application and setup scripts; source and database scripts; academic security assessment report; demonstration and individual oral-defense preparation. The report includes the 22 requested items and appendices. The 10–15 minute presentation emphasizes operation and security proof, not slides; each member is responsible for understanding every component. The individual defense and actual team rehearsal remain group activities.
