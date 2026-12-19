"""Compare restored audit rows without relying on MySQL's binary JSON representation."""
import json
import subprocess
import sys
from decimal import Decimal


def rows(option_file, database):
    command = ["mysql", f"--defaults-extra-file={option_file}", "-N", "-B", "--raw"]
    columns = (
        "audit_id, occurred_at, event_type, operation, table_name, record_id, claim_id, "
        "actor_user_id, actor_role_code, claimed_actor_user_id, context_status, db_account, "
        "connection_id, request_id, source_ip, changed_fields, redacted_fields, old_values, new_values"
    )
    output = subprocess.check_output(
        command + [database, "-e", f"SELECT JSON_ARRAY({columns}) FROM audit_logs ORDER BY audit_id"],
        text=True,
    )
    return [
        json.loads(line, parse_int=Decimal, parse_float=Decimal)
        for line in output.splitlines()
    ]


def equivalent(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            equivalent(a, b) for a, b in zip(left, right)
        )
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            equivalent(value, right[key]) for key, value in left.items()
        )
    return left == right


if __name__ == "__main__":
    options, source, restore = sys.argv[1:]
    original = rows(options, source)
    recovered = rows(options, restore)
    if not equivalent(original, recovered):
        sys.exit("Restored audit rows differ from source.")
    print(f"Audit logical comparison passed: {len(original)} identical rows.")
