# ClaimShield — System Architecture

## 1. Overview

ClaimShield is a modular PHP/MySQL application designed
to demonstrate secure database engineering in an
insurance claims management environment.

The architecture separates presentation, business logic,
data access, and database security responsibilities.

## 2. Architecture Layers

### Presentation Layer
Location: public/ and src/Views/

Responsibilities:
- Display login and role-specific dashboards.
- Present policies, claims, and claim details.
- Collect and display validated user input.
- Display authorized security monitoring information.

Technologies: HTML, CSS, Bootstrap, PHP.

### Application Layer
Location: src/Controllers/, src/Services/, src/Middleware/

Responsibilities:
- Process application requests.
- Authenticate users and manage sessions.
- Enforce role-based and resource-level authorization.
- Validate business operations.
- Apply claim workflow rules.
- Record security-relevant application events.

### Data Access Layer
Location: src/Repositories/, src/Config/

Responsibilities:
- Manage PDO database connections.
- Execute parameterized SQL queries.
- Handle database transactions.
- Separate SQL operations from business logic.
- Use restricted database credentials.

### Database Layer
Location: database/

Technology: MySQL 8.4

Responsibilities:
- Store users, roles, customers, policies, and claims.
- Enforce primary keys, foreign keys, and constraints.
- Support database-level roles and privileges.
- Store audit and security event records.
- Support backup, restoration, and integrity testing.

## 3. Proposed Application Modules

- Authentication and session management
- User and role management
- Customer and policy management
- Claim submission and tracking
- Claim assignment and assessment
- Claim approval and rejection
- Security auditing and monitoring
- Security dashboard

## 4. Security Boundaries

### Authentication
Verify user identity using securely hashed passwords.

### Application Authorization
Enforce role permissions and record ownership on the
server for every protected operation.

### Database Authorization
Use dedicated MySQL accounts, SQL roles, and privileges
following the Principle of Least Privilege.

Application roles and database roles are distinct
security mechanisms and must be tested separately.

### Sensitive Data Protection
Classify sensitive fields and implement appropriate
protection measures.

Secrets must not be committed to version control.

### SQL Injection Protection
Use PDO prepared statements for database operations.

Controlled vulnerability demonstrations must remain
inside the authorized isolated lab environment.

### Auditing
Record significant authentication, authorization,
business, and administrative events.

Audit records must not expose passwords or secrets.

### Recovery
Implement database backup and restoration procedures.
Verify that recovered records retain their integrity.

## 5. Planned Project Structure

public/        Web-accessible entry points and assets
src/           PHP application code
database/      SQL schema and security scripts
tests/         Unit, integration, and security tests
docs/          Architecture and technical documentation
scripts/       Setup, backup, and recovery utilities
storage/       Local runtime data (not publicly exposed)
.github/       CI workflows and repository automation

Only public/ should be exposed as the application's
web document root.

## 6. Quality Assurance

- PHP syntax checks
- Unit and integration tests
- Authentication and authorization testing
- SQL privilege verification
- Controlled vulnerability and remediation tests
- Backup and recovery validation
- GitHub pull-request reviews
- Automated CI checks

## 7. Architecture Principles

- Defense in depth
- Least privilege
- Secure defaults
- Separation of concerns
- Server-side authorization
- Parameterized database operations
- Testable security controls
- Reproducible setup and evidence

## 8. Status

Initial architecture proposal.

Implementation decisions and diagrams will be updated
as database design and application development progress.

## 9. Authorization Enforcement Architecture

ClaimShield uses server-side authorization at two levels.

### Application-Level Authorization

The PHP application must verify:

1. The user has an authenticated session.
2. The user has the required application permission.
3. The requested resource belongs to the user or is
   accessible under their assigned responsibilities.
4. The requested operation is valid for the resource's
   current workflow state.

Role permissions alone are insufficient for operations
that depend on record ownership or adjuster assignment.

### Role Separation

- Customers access only their own insurance records.
- Adjusters access only currently assigned claims.
- Managers access all claims and make claim decisions.
- Administrators manage accounts and authorized security
  functions without automatic business-data privileges.

### Database-Level Authorization

MySQL users and roles provide a separate security boundary.

The PHP runtime account must use restricted database
privileges and must not connect as the MySQL root account.

Application role checks do not replace database-level
least-privilege controls.

### Authorization Failure Handling

Unauthorized operations must:

- Return an appropriate denial response, normally HTTP 403.
- Avoid revealing sensitive information.
- Leave protected records unchanged.
- Produce an appropriate security audit event.

Unauthenticated access to protected resources must be
handled separately from authenticated permission denial.

### Verification

Ghizlane's security tests will verify positive and negative
authorization scenarios, including cross-customer access,
unassigned adjuster access, administrator claim access,
and unauthorized claim modifications.
