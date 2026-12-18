"""Thin PostgreSQL access through psql.

No passwords or host names in code: every connection is a libpq *service name*
defined in ~/.pg_service.conf (host, port, database, user, sslmode=require)
with the password in ~/.pgpass (mode 600). scripts/setup_db.sh creates both.

Values are passed as psql variables and quoted by psql itself (:'name' for a
literal, :"name" for an identifier), never pasted into SQL strings.
"""
import csv
import io
import os
import re
import shutil
import subprocess


class DBError(RuntimeError):
    def __init__(self, message, sqlstate=None):
        super().__init__(message)
        self.sqlstate = sqlstate


def available():
    return shutil.which("psql") is not None


def psql(service, sql, variables=None, single_tx=False, csv_out=False):
    """Run SQL (sent on stdin so psql variables are interpolated). Returns stdout."""
    cmd = ["psql", f"service={service}", "-X", "-q", "-v", "ON_ERROR_STOP=1",
           "-v", "VERBOSITY=sqlstate"]
    if csv_out:
        cmd += ["--csv"]
    else:
        cmd += ["-A", "-t"]
    if single_tx:
        cmd.append("-1")
    for k, v in (variables or {}).items():
        cmd += ["-v", f"{k}={v}"]
    env = dict(os.environ, PGAPPNAME="migratesafe")
    p = subprocess.run(cmd, input=sql, text=True, capture_output=True, env=env)
    if p.returncode != 0:
        err = p.stderr.strip()
        m = re.search(r"ERROR:\s+([0-9A-Z]{5})", err)
        state = m.group(1) if m else None
        raise DBError(err, state)
    return p.stdout


def query(service, sql, variables=None):
    """Rows as a list of dicts."""
    out = psql(service, sql, variables, csv_out=True)
    return list(csv.DictReader(io.StringIO(out))) if out.strip() else []


def scalar(service, sql, variables=None):
    out = psql(service, sql, variables).strip()
    return out.splitlines()[-1] if out else None
