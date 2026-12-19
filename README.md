# ClaimShield

### Secure Insurance Claims Management & Database Security Engineering

ClaimShield is a security-focused insurance claims management project designed to explore database protection, secure access control, and auditing in a real-world application environment.

Built with PHP and MySQL, the project focuses on implementing role-based access control, protecting sensitive insurance data, monitoring database activity, and evaluating security mechanisms through practical testing and recovery scenarios.

**Status:** Application and all ten database security phases verified in an isolated lab.

### Technology Stack

`PHP` · `MySQL` · `SQL` · `PDO` · `Bootstrap` · `PHPUnit` · `GitHub Actions`

### Project Goals

- Design and implement a secure relational database for insurance claims management.
- Enforce role-based access control and least-privilege database permissions.
- Protect sensitive customer and insurance information.
- Implement security auditing and suspicious activity monitoring.
- Evaluate SQL injection vulnerabilities and demonstrate secure query practices.
- Test database backup, restoration, and recovery procedures.
- Develop a security monitoring dashboard with automated testing.

---

[Application integration and demonstration](docs/workflow-implementation.md) · [Final database design and ERD](docs/database/final-physical-schema.md) · [Audit implementation](docs/audit-implementation.md) · [Security test plan](docs/security-test-plan.md)

The role-specific web workspaces include claim status summaries, account management and a visual security event monitor. The JSON monitoring API remains available separately.

[Final security assessment](docs/final-security-assessment.md) · [Reproducible security demonstration and setup](docs/reproduce-security-demo.md)
