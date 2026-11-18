CLAIMSHIELD PHASE 2A - VALIDATION PACKAGE (AS AAD)
================================================

WHAT IS INCLUDED
- database/schema.sql
- database/seeds.sql
- database/verify_constraints.sql
- docs/database/schema-implementation.md
- docs/database/v2.1-reconciliation.md
- scripts/run-phase2a-windows.ps1
- evidence/phase2a/static-review.txt
- evidence/phase2a/mysql84-verification.log (real Asaad local execution, 2026-11-18)

STATUS (UPDATED 2026-11-18)
Asaad's local MySQL 8.4.13 execution is documented in
  evidence/phase2a/mysql84-verification.log
The log reports: schema/seeds exit 0, 21 PASS / 0 FAIL, FINAL_RESULT PASS.
The approved v2.1 design reconciliation is documented; final review of all four
ERD tabs against the SQL source is still pending before merge.
The below steps are for a NEW disposable lab rerun, not instructions to
rerun on an existing populated database. Preserve the supplied log unchanged.

RUN ON WINDOWS (PowerShell; official MySQL 8.4, NOT XAMPP/MariaDB)

1) Install/start MySQL Server 8.4 and the MySQL command-line tools.
2) Open PowerShell and set a local login path (password is prompted securely):
   & 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql_config_editor.exe' set --login-path=claimshield-local --host=127.0.0.1 --port=3306 --user=root --password
   Note: this is for your LOCAL disposable lab only. The login-path file
   uses obfuscation, not strong encryption; restrict your Windows account.
3) Unzip to your own PC and open PowerShell IN THIS DIRECTORY.
4) Execute:
   powershell -ExecutionPolicy Bypass -File .\scripts\run-phase2a-windows.ps1
   If mysql.exe is not auto-detected:
   powershell -ExecutionPolicy Bypass -File .\scripts\run-phase2a-windows.ps1 -MySqlExe 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe'
5) Open evidence/phase2a/mysql84-verification.log and check:
   - The actual SERVER VERSION begins 8.4.
   - Exactly 21 test result rows are PASS.
   - Final summary is 21 tests, 21 passed, 0 failed.
   - FINAL_RESULT: PASS.

SAFETY
- The runner REFUSES to use or overwrite an existing test database.
- It ONLY creates `claimshield_phase2a_test` after confirming it does not exist.
- Tests use a rollback; production/shares are out of scope.
- DO NOT run the one-shot scripts on a real business database.

If the runner stops, send the generated evidence/phase2a/mysql84-verification.log
so the precise SQL/runtime error can be corrected.

TROUBLESHOOTING
- If you see MYSQL NOT FOUND, mysql.exe is not available at the standard path.
  Run these commands in PowerShell:
    Get-Command mysql.exe -ErrorAction SilentlyContinue
    Test-Path 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe'
  If both fail, install the official MySQL 8.4 server and command-line client.
- If MySQL is installed elsewhere, invoke the script using
    powershell -ExecutionPolicy Bypass -File .\scripts\run-phase2a-windows.ps1 -MySqlExe 'FULL_PATH_TO_MYSQL.EXE'
- Configure mysql_config_editor login-path as described above before re-running.
