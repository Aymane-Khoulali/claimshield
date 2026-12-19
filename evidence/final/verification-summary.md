# Final execution evidence — 19 December 2026

| Check | Result |
|---|---|
| Live PHPUnit suite | 296 tests, 773 assertions, 0 failures and 0 skipped |
| Full HTTP workflow | 35 checks passed |
| Fresh scoped-grant database HTTP workflow | 35 checks passed, including active role replacement and session invalidation |
| HTTP audit smoke | 15 checks passed |
| Native MySQL role and controlled injection test | Vulnerable lookup returned 2 rows, identical prepared lookup returned 0, legitimate lookup returned 1, revoked SELECT denied, mandatory TLS verified |
| Sensitive data protection | Authenticated encryption and tamper detection unit tests passed; restored PDF downloaded byte-for-byte |
| Recovery | 28 → 27 status history rows after simulated loss; restoration succeeded, 52 audit rows logically identical, 1 uploaded document restored |
| Incident | Three failed logins then success, five denied requests, privileged modification detected, amount restored, account disabled, session revoked and repeated login blocked |
| Scoped hardening | Before/after role grants and TLS; private files and actual MySQL baseline verified |

All test and jury databases are isolated and fictional. The original database was not modified. The fresh jury database uses scoped permissions and a private launch configuration. Full test results were collected before the write-only packaging steps.
