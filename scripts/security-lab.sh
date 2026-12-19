#!/usr/bin/env bash
# Deliberately vulnerable SQL is exercised only by this local CLI with synthetic fixtures.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${ADMIN_CNF:?Private MySQL admin option file required}"
: "${LAB_DB:?New disposable database name ending in _test required}"
: "${DB_TLS_CA:?Local lab CA certificate required}"
[[ "$LAB_DB" =~ ^[a-zA-Z0-9_]+_test$ ]]
mysql_admin() { mysql --defaults-extra-file="$ADMIN_CNF" "$@"; }
id="$(openssl rand -hex 5)"
export LAB_DB LAB_USER="cs_lab_$id" LAB_PASSWORD="A!a1$(openssl rand -hex 24)" DB_TLS_CA
role="cs_role_$id"
# CREATE DATABASE fails rather than replacing existing data.
mysql_admin <<SQL
CREATE DATABASE \`$LAB_DB\`;
CREATE TABLE \`$LAB_DB\`.lookup_fixture (id INT PRIMARY KEY, email VARCHAR(100));
INSERT INTO \`$LAB_DB\`.lookup_fixture VALUES (1,'alice@example.invalid'),(2,'bob@example.invalid');
CREATE TABLE \`$LAB_DB\`.restricted_fixture (id INT PRIMARY KEY, label VARCHAR(40));
INSERT INTO \`$LAB_DB\`.restricted_fixture VALUES (1,'synthetic restricted record');
CREATE ROLE '$role';
CREATE USER '$LAB_USER'@'127.0.0.1' IDENTIFIED BY '$LAB_PASSWORD';
GRANT SELECT ON \`$LAB_DB\`.lookup_fixture TO '$role';
GRANT SELECT ON \`$LAB_DB\`.restricted_fixture TO '$role';
GRANT '$role' TO '$LAB_USER'@'127.0.0.1';
SET DEFAULT ROLE '$role' TO '$LAB_USER'@'127.0.0.1';
SQL
echo '=== Before hardening: native database role and effective permissions ==='
mysql_admin -N -B -e "SHOW GRANTS FOR '$LAB_USER'@'127.0.0.1' USING '$role';"
php "$ROOT/scripts/security-lab.php" before
mysql_admin <<SQL
REVOKE SELECT ON \`$LAB_DB\`.restricted_fixture FROM '$role';
ALTER USER '$LAB_USER'@'127.0.0.1' REQUIRE SSL;
SQL
echo '=== After hardening: scoped role and mandatory TLS ==='
mysql_admin -N -B -e "SHOW GRANTS FOR '$LAB_USER'@'127.0.0.1' USING '$role';"
php "$ROOT/scripts/security-lab.php" after
# The account is only a lab fixture; preserve the database for reproducibility.
mysql_admin -e "ALTER USER '$LAB_USER'@'127.0.0.1' ACCOUNT LOCK;"
echo 'Lab account locked after verification.'
