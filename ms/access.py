"""Expected-versus-actual access tests, run against the real database.

ms_tester has no rights of its own (NOINHERIT); each test does SET ROLE to one
job role and runs one statement. PostgreSQL decides; we compare its decision
with the policy we intended. Every row of the result table is evidence.
"""
import csv
import os
from pathlib import Path

from . import audit, db

SERVICE = os.environ.get("MS_TESTER_SERVICE", "ms_tester")

# (role, description, sql, expected, check) - check: optional SQL returning 't' when the
# ALLOWED result is also correct (e.g. row-level security really filtered rows)
TESTS = [
    ("ms_consultant", "masked person view", "SELECT count(*) FROM v_person_masked", "ALLOW", None),
    ("ms_consultant", "real surnames", "SELECT last_name FROM per_personal LIMIT 1", "DENY", None),
    ("ms_consultant", "usernames", "SELECT username FROM per_communication LIMIT 1", "DENY", None),
    ("ms_payroll", "phone numbers", "SELECT phone_number_ct FROM per_communication LIMIT 1", "DENY", None),
    ("ms_consultant", "salaries", "SELECT amount FROM emp_compensation LIMIT 1", "DENY", None),
    ("ms_consultant", "bank details", "SELECT iban_ct FROM emp_payment_info LIMIT 1", "DENY", None),
    ("ms_payroll", "salary column (column privilege)", "SELECT sum(amount) FROM emp_compensation", "ALLOW", None),
    ("ms_payroll", "payroll summary, small cells suppressed",
     "SELECT count(*) FROM v_payroll_summary", "ALLOW",
          "SELECT coalesce(bool_and(total_pay IS NULL AND headcount IS NULL), true) FROM v_payroll_summary WHERE suppressed"),,
    ("ms_payroll", "surnames", "SELECT last_name FROM per_personal LIMIT 1", "DENY", None),
    ("ms_payroll", "job position column (not granted)", "SELECT position FROM emp_job LIMIT 1", "DENY", None),
    ("ms_owner_mu", "own company rows only (RLS)", "SELECT count(*) FROM emp_job", "ALLOW",
     "SELECT count(*) > 0 AND bool_and(company_code = 'MU01') FROM emp_job"),
    ("ms_owner_mu", "personal data of own company only (RLS)", "SELECT count(*) FROM per_personal", "ALLOW",
     "SELECT count(*) = 0 FROM per_personal p WHERE NOT EXISTS (SELECT 1 FROM emp_job j "
     "WHERE j.person_id = p.person_id AND j.company_code = 'MU01')"),
    ("ms_owner_gb", "UK owner sees no Mauritius rows (RLS)", "SELECT count(*) FROM emp_job", "ALLOW",
     "SELECT count(*) FILTER (WHERE company_code = 'MU01') = 0 FROM emp_job"),
    ("ms_owner_mu", "bank data is ciphertext only", "SELECT iban_ct FROM emp_payment_info LIMIT 1", "ALLOW",
     "SELECT bool_and(iban_ct LIKE 'v1.%') FROM emp_payment_info"),
    ("ms_owner_mu", "cannot change data", "UPDATE emp_compensation SET amount = amount WHERE false", "DENY", None),
    ("ms_auditor", "read audit log", "SELECT count(*) FROM audit_log", "ALLOW", None),
    ("ms_auditor", "personal data", "SELECT count(*) FROM per_personal", "DENY", None),
    ("ms_loader", "edit audit log", "UPDATE audit_log SET action = 'x' WHERE false", "DENY", None),
    ("ms_loader", "delete audit log", "DELETE FROM audit_log WHERE false", "DENY", None),
    ("ms_loader", "read loaded personal data", "SELECT count(*) FROM per_personal", "DENY", None),
    ("ms_reconciler", "change target data", "UPDATE emp_compensation SET amount = amount WHERE false", "DENY", None),
    ("ms_reconciler", "approve its own batch", "UPDATE mig_batch SET approved_by = 'me' WHERE false", "DENY", None),
]


def run(out_csv=None):
    results = []
    for role, desc, sql, expected, check in TESTS:
        script = f"SET ROLE {role};\n{sql};\n"
        try:
            db.psql(SERVICE, script)
            actual, detail = "ALLOW", ""
            if check:
                ok = db.scalar(SERVICE, f"SET ROLE {role};\n{check};\n")
                if ok != "t":
                    actual, detail = "ALLOW-WRONG-ROWS", f"check returned {ok}"
        except db.DBError as e:
            actual = "DENY" if e.sqlstate == "42501" else "ERROR"
            detail = e.sqlstate or str(e)[:80]
        results.append({"role": role, "test": desc, "expected": expected, "actual": actual,
                        "pass": "PASS" if actual == expected else "FAIL", "detail": detail})
    if out_csv:
        Path(out_csv).parent.mkdir(parents=True, exist_ok=True)
        with open(out_csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(results[0]))
            w.writeheader()
            w.writerows(results)
    passed = sum(r["pass"] == "PASS" for r in results)
    audit.log("access_test", None, {"passed": passed, "total": len(results)})
    return results
