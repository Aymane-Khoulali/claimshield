# ClaimShield — System Requirements

## 1. Project Overview

ClaimShield is a secure insurance claims management system
developed using PHP and MySQL.

The project simulates an insurance company handling customer
policies, insurance claims, and sensitive personal information.

The primary objective is to design, implement, assess, and
harden a database-backed application.

## 2. Application Roles

### Customer
- View their own insurance policies.
- Submit claims against eligible policies.
- View their own claims and claim statuses.
- Upload supporting documents.

### Claims Adjuster
- View assigned claims.
- Review claim details and supporting documents.
- Record claim assessments.
- Recommend claim decisions.

### Claims Manager
- View and manage claims.
- Assign claims to adjusters.
- Review assessments.
- Approve or reject claims.

### Administrator
- Manage application user accounts.
- Assign application roles.
- View authorized security monitoring information.
- Manage selected administrative settings.

## 3. Core Functional Requirements

FR-01: Users must authenticate before accessing protected pages.

FR-02: The application must identify the authenticated user's role.

FR-03: Customers must only access their own authorized records.

FR-04: Customers must be able to submit insurance claims.

FR-05: Adjusters must be able to review assigned claims.

FR-06: Managers must be able to approve or reject claims.

FR-07: Administrators must be able to manage user accounts.

FR-08: The application must record important security activities.

FR-09: Authorized administrators must be able to review security events.

FR-10: The system must support tested database backup and recovery.

## 4. Security Requirements

SR-01: Passwords must be securely hashed.

SR-02: Authentication must use secure session management.

SR-03: Authorization must be enforced on the server.

SR-04: Database accounts must follow least privilege.

SR-05: MySQL users, roles, and privileges must be demonstrated.

SR-06: SQL queries must use prepared statements.

SR-07: Sensitive information must be classified and protected.

SR-08: Security-relevant actions must be auditable.

SR-09: Failed authentication and denied access must be recorded.

SR-10: Database backup and restoration must be verified.

SR-11: The database environment must undergo hardening assessment.

SR-12: Controlled vulnerability tests must run only in an
authorized and isolated lab environment.

SR-13: A simulated security incident must be investigated
using recorded evidence.

## 5. Main Business Workflow

1. An administrator creates or manages user accounts.
2. A customer accesses their insurance policy information.
3. The customer submits a claim for an eligible policy.
4. A manager assigns the claim to an adjuster.
5. The adjuster reviews the claim and records an assessment.
6. The manager approves or rejects the claim.
7. The customer views the updated claim status.
8. Important operations are recorded for security auditing.

## 6. Proposed Technology Stack

- Backend: PHP
- Database: MySQL 8.4
- Database access: PDO with prepared statements
- Frontend: HTML, CSS, Bootstrap
- Dependency management: Composer
- Automated testing: PHPUnit
- Version control: Git and GitHub
- Continuous integration: GitHub Actions

Additional tools are subject to course approval where required.

## 7. Development Principles

- Security by design
- Least privilege
- Defense in depth
- Separation of responsibilities
- Reproducible implementation
- Automated validation where practical
- Evidence-based security assessment
- Fictional test data only

## 8. Scope Limitations

ClaimShield is an academic security demonstration.

The initial version will not include:
- Real insurance payment processing
- Integration with external insurance providers
- Production customer information
- Real financial transactions
- Production deployment of intentionally vulnerable components

## 9. Project Deliverables

- Functional PHP/MySQL application
- ERD and relational database schema
- Database security scripts
- Authentication and authorization controls
- Controlled vulnerability analysis and remediation
- Sensitive-data protection demonstration
- Security auditing and monitoring
- Verified backup and recovery procedures
- Before-and-after hardening assessment
- Simulated incident investigation
- Final security assessment
- Technical documentation and setup instructions
- Recorded technical demonstration
- Final report and oral presentation

## 10. Status

Initial requirements proposal.

The architecture, database design, and implementation
details will be reviewed and refined collaboratively.

## 11. Approved Authorization Rules

The following decisions are approved for ClaimShield's initial
implementation and must be reflected in the application and tests.

### Customer
- View only their own profile, policies, and claims.
- Submit claims against their own eligible policies.
- Track the status of their submitted claims.
- Upload supporting documents to their own claims when permitted.
- Cannot edit or withdraw a submitted claim.
- Cannot access another customer's records.

### Claims Adjuster
- View only claims currently assigned to them.
- Review authorized supporting documents for assigned claims.
- Record assessments and recommend decisions.
- Cannot approve or reject claims.
- Cannot access unassigned claims.

### Claims Manager
- View all claims within the simulated insurance company.
- Assign and reassign claims to adjusters.
- Review claim assessments and recommendations.
- Approve or reject claims according to valid workflow rules.
- Cannot manage application user accounts or roles.

### Administrator
- Manage user accounts and application role assignments.
- Access authorized security monitoring information.
- Cannot automatically view customer claim details or documents.
- Cannot approve or reject claims solely through the administrator role.

### Enforcement Requirements
- Every protected request requires server-side authorization.
- Resource ownership and active assignment must be verified.
- Unauthorized actions must be denied without modifying data.
- Denied access attempts must generate appropriate security events.
- Application roles are separate from MySQL database privileges.
- The initial version assigns one active application role per user.
- Any future support for multiple simultaneous roles requires
  an explicit authorization policy and additional security tests.
