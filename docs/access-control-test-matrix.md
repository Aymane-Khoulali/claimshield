# ClaimShield — Access Control Test Matrix

**Project:** Insurance Claims Management System  
**Owner:** Ghizlane Chahid — Security Testing & Access Control  
**Status:** Original access-control test design; implemented policy verified in the final workflow and security tests
**Related requirements:** FR-01–FR-09, SR-02–SR-05, SR-08–SR-09  
**Source documents:** `docs/system-requirements.md`, `docs/architecture.md`

## 1. Objective and boundaries

Verify that every protected operation authenticates its caller, checks the caller's application role, and enforces resource ownership or assignment **on the server**. A hidden button is not an authorization control. Application roles and MySQL accounts/roles are different security layers, and database privilege tests belong in the separate security testing plan.

The role permissions below are based on Aymane Khoulali's explicit confirmation on 7 November 2026. The permitted workflows are established; precise routes, schema fields, and status transitions remain implementation details. All records and identities used in testing must be fictional.

## 2. Approved role permission matrix

Legend: **Allow** = authorized within the stated scope; **Deny** = request rejected; **Conditional** = permitted only after ownership, assignment, or workflow checks.

| Operation | Customer | Claims Adjuster | Claims Manager | Administrator |
| --- | --- | --- | --- | --- |
| View own policies | Allow | Deny | Deny | Deny |
| View another customer's policies | Deny | Deny | Deny | Deny |
| Submit claim for own eligible policy | Conditional | Deny | Deny | Deny |
| Submit claim for another customer's policy | Deny | Deny | Deny | Deny |
| View own claims and statuses | Allow | Deny | Conditional* | Deny |
| Edit or withdraw a submitted claim | Deny | Deny | Deny | Deny |
| View an assigned claim | Deny, unless owner | Allow | Allow | Deny |
| View an unassigned claim | Deny, unless owner | Deny | Allow | Deny |
| Upload document to own claim | Conditional | Deny | Deny | Deny |
| Record or change claim assessment | Deny | Conditional, assigned only | Deny | Deny |
| Recommend claim decision | Deny | Conditional, assigned only | Deny | Deny |
| Assign claim to adjuster | Deny | Deny | Allow | Deny |
| Reassign claim to another adjuster | Deny | Deny | Allow | Deny |
| Approve or reject claim | Deny | Deny | Conditional, valid workflow | Deny |
| Manage user accounts | Deny | Deny | Deny | Allow |
| Assign application roles | Deny | Deny | Deny | Allow |
| View authorized security events | Deny | Deny | Deny | Allow |
| Modify security audit events | Deny | Deny | Deny | Deny |

*Confirmed policy: managers can access all claims in the simulated company regardless of adjuster or team assignment, assign or reassign adjusters, review assessments, and approve/reject claims. Administrators cannot access claims or supporting documents through their administrative role and cannot make business decisions. A separately assigned business role would require explicit role assignment and its own authorization checks; merely being an administrator grants no claim permissions. Customers cannot edit or withdraw submitted claims, but may upload supporting documents to their own claims when the workflow permits. Adjusters can work only on currently assigned claims and cannot make final decisions.*

## 3. Test data and identities

- `customer_a`: owns `policy_a` (eligible) and `claim_a`.
- `customer_b`: owns `policy_b` and `claim_b`; unrelated to customer A.
- `adjuster_a`: assigned to `claim_a` only.
- `adjuster_b`: not assigned to `claim_a`.
- `manager_a`: authorized claims manager.
- `admin_a`: authorized application administrator.
- `anonymous`: no authenticated session.
- `claim_pending`: a claim in a state eligible for managerial decision; `claim_final`: already decided.

Use stable synthetic fixture IDs, preserve a known initial state, and reset mutable fixtures between tests. The implemented routes are listed in [workflow implementation](workflow-implementation.md); observed HTTP results are retained in [final scoped workflow evidence](../evidence/final/http-workflow-scoped.txt) and [HTTP audit evidence](../evidence/final/http-audit.txt).

## 4. Authorization test scenarios

For **denied** cases, assert all of: no protected data in response, no database modification, and an appropriate security event without secrets. Use HTTP `401` for unauthenticated API requests and `403` for authenticated but forbidden API requests where applicable; HTML pages may redirect to login or display an access-denied page consistently. Never treat an HTML redirect alone as proof that the underlying operation was blocked.

| ID | Actor | Action / fixture | Expected result | Requirement |
| --- | --- | --- | --- | --- |
| AC-01 | Anonymous | Open protected claims dashboard | Deny; login required; no claim data exposed | FR-01 |
| AC-02 | `customer_a` | View `policy_a` | Allow; only own policy details returned | FR-03 |
| AC-03 | `customer_a` | Request `policy_b` by altering identifier | Deny; no other-customer information exposed | FR-03, SR-03 |
| AC-04 | `customer_a` | View `claim_a` and status | Allow | FR-03 |
| AC-05 | `customer_a` | Request `claim_b` by altering identifier | Deny; audit unauthorized access attempt | FR-03, SR-09 |
| AC-06 | `customer_a` | Submit claim for eligible `policy_a` | Allow; new claim linked to proper owner | FR-04 |
| AC-07 | `customer_a` | Submit claim against `policy_b` | Deny; no claim inserted | FR-03, FR-04 |
| AC-08 | `customer_a` | Upload attachment to `claim_a` | Allow if permitted by claim state and file rules | FR-03 |
| AC-09 | `customer_a` | Upload attachment to `claim_b` | Deny; no file or database attachment stored | FR-03, SR-03 |
| AC-10 | `adjuster_a` | View assigned `claim_a` | Allow | FR-05 |
| AC-11 | `adjuster_b` | View unassigned `claim_a` | Deny | FR-05, SR-03 |
| AC-12 | `adjuster_a` | Record assessment on `claim_a` | Allow if claim is assessable; assessment attributed to adjuster; corrections create a new version without overwriting history | FR-05 |
| AC-13 | `adjuster_b` | Modify assessment on `claim_a` | Deny; existing assessment unchanged | FR-05, SR-03 |
| AC-14 | `adjuster_a` | Approve or reject `claim_a` directly | Deny; decision status unchanged | FR-06 |
| AC-15 | `manager_a` | Assign pending claim to `adjuster_b` | Allow; assignment reflected in subsequent access checks | FR-05, FR-06 |
| AC-16 | `manager_a` | Approve or reject an eligible assessed claim | Allow; final status recorded and auditable | FR-06, FR-08 |
| AC-17 | `manager_a` | Alter a finalized claim through an invalid transition | Deny; no unauthorized workflow transition | FR-06, SR-03 |
| AC-18 | `customer_a` | Call manager's approval endpoint directly | Deny even if UI control is hidden; status unchanged | SR-03 |
| AC-19 | `adjuster_a` | Call account or role management endpoint | Deny; no account or role changes | FR-07, SR-03 |
| AC-20 | `admin_a` | Create a fictional user or assign an authorized application role | Allow; administrative event audited | FR-07–FR-09 |
| AC-21 | `customer_a` | Open security event dashboard directly | Deny; no events exposed | FR-09 |
| AC-22 | `admin_a` | View authorized security events | Allow; sensitive values redacted | FR-09, SR-08 |
| AC-23 | `admin_a` | Read or edit claims outside administration scope | Deny under proposed separation of duties | SR-03, SR-04 |
| AC-24 | Any non-audit service role | Modify or delete security event record via app | Deny; audit integrity maintained | SR-08 |
| AC-25 | `customer_a` | Replay a claim-changing request after logout | Deny; no modification | SR-02, SR-03 |
| AC-26 | Authenticated wrong role | Submit crafted direct request with another role's UI fields | Deny server-side; no state change | SR-03 |
| AC-27 | `customer_a` | Attempt to edit details of already submitted `claim_a` through direct request | Deny; submitted claim fields unchanged; access denial audited | FR-03, SR-03, SR-09 |
| AC-28 | `customer_a` | Attempt to withdraw already submitted `claim_a` | Deny; claim remains active and status unchanged | SR-03 |
| AC-29 | `manager_a` | View `claim_b` regardless of adjuster/team assignment | Allow; company-wide claim access, subject to valid authentication | FR-06 |
| AC-30 | `manager_a` | Reassign `claim_a` from `adjuster_a` to `adjuster_b` | Allow; old adjuster's access revoked immediately; new adjuster may assess | FR-05, SR-03 |
| AC-31 | `adjuster_a` | Access `claim_a` after manager reassigns it to `adjuster_b` | Deny; no claim details or assessment changes | FR-05, SR-03 |
| AC-32 | `admin_a` | Directly open customer `claim_a` details or supporting documents | Deny; no business data disclosed | SR-03, SR-04 |
| AC-33 | `admin_a` | Attempt to approve/reject `claim_a` without separately assigned business role | Deny; status unchanged | FR-06, SR-03 |

## 5. Execution and evidence checklist

For each implemented case, record: test ID; build/commit; fixture identities and record ownership; request or PHPUnit test name; expected outcome; actual HTTP/UI result; database before/after assertion; audit-event check; PASS/FAIL; and sanitized evidence path. Capture representative screenshots for (1) own-record success vs cross-customer denial, (2) assigned vs unassigned/reassigned adjuster access, (3) denied approval attempt by a customer/adjuster/administrator, (4) denied customer edit/withdraw attempt, (5) denied administrator claim/document access, (6) authorized manager decision, and (7) administrator-only security events. Prefer PHPUnit output and SQL verification alongside screenshots.

Do not capture real personal information, passwords, session cookies, database secrets, or exploit payloads outside the authorized lab evidence set.

## 6. Historical implementation questions (resolved or superseded)

1. Which claim states permit supporting-document uploads, assessments, reassignments, and decisions?
2. Which audit-event fields and application endpoints will be exposed, and which test fixture seeding strategy will be used?
3. The initial implementation permits one active application role per user. Simultaneous roles are deferred to a future extension.

**Next:** Review `docs/security-test-plan.md` and submit both planning documents in a PR. Implement tests after the application and schema are available.
