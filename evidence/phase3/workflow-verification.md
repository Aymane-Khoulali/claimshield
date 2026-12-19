# Application workflow verification — 19 December 2026

Baseline: integration branch at 9c3e012. PHP 8.5.12, PHPUnit 13.4.6 and MySQL 8.4.13.

| Check | Observed result |
|---|---|
| PHPUnit full regression with live MySQL and authentication fixtures | 288 passed, 0 failed, 0 skipped, 742 assertions |
| Composer foundation check | Passed |
| Fresh isolated database setup | Passed |
| End-to-end HTTP workflow | 31 checks passed |
| Existing HTTP audit smoke test | 15 passed, 0 failed |
| Encrypted logical database backup and restore | Passed; checksum, counts, table checksums, 67 logically identical audit rows and trigger/routine inventory |
| Restored application with scoped grants | Customer and administrator login, finalized claim and monitoring verified |
| End-to-end HTTP workflow on restored database | 31 checks passed, including all mutations under the documented scoped app grants |

## Application evidence

The test database was claimshield_final_validation_20261219_test. Claim 310 proceeded through submission, assignment, assessment, reassignment, fresh assessment and approval. Its final row version was 6, with 6 status-history rows and 13 trusted audit rows. The supporting PDF was uploaded and downloaded byte-for-byte. Cross-customer, unassigned-adjuster, former-adjuster, administrator claim access and manager account administration were denied. Administrator staff creation, role/status updates and security monitoring succeeded.

The audit HTTP smoke test verified the expected event sequence, forged CSRF rejection, access control and absence of raw login identifiers in audit metadata.

## Recovery evidence

The encrypted backup checksum verified before restore. The initial physical audit-table checksum differed because MySQL changed JSON decimal representations during logical import (for example, 125.50 versus 125.5). The revised verifier compared every audit column, JSON value and decimal number directly. All 67 audit rows matched.

The final restored database was claimshield_final_restore_ready_20261219_test. Reinstalled scoped grants restored access to the application and monitoring view. A second HTTP workflow completed claim 311 and verified role and resource restrictions. The database dump does not include private uploaded document files, which require a coordinated storage backup for a complete deployment recovery.

All modifications occurred in newly created disposable test databases. No original database changes, project commits or pushes were performed.
