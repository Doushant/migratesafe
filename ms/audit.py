"""Hash-chained audit log.

Every pipeline action is appended to audit_log in PostgreSQL. A trigger
(sql/01_schema.sql) sets the actor and time itself and chains each row to the
previous one with SHA-256, and no application role may UPDATE or DELETE it.
`ms audit verify` recomputes the chain; any edited or removed row breaks it.

If the database is not reachable yet (e.g. during the first ETL runs, before
the database phase), events go to a local spool file and `ms audit flush`
sends them later, keeping the original time in details.spooled_at.
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from . import db

SERVICE = os.environ.get("MS_AUDIT_SERVICE", "ms_loader")


def spool_path():
    return Path(os.environ.get("MS_WORK", Path.home() / "migratesafe-work")) / "audit_spool.jsonl"


def log(action, batch_id=None, details=None, service=SERVICE):
    if os.environ.get("MS_AUDIT") == "off":
        return "off"
    details = dict(details or {})
    try:
        if not db.available():
            raise db.DBError("psql not installed")
        db.psql(service, "INSERT INTO audit_log(action, batch_id, details) "
                         "VALUES (:'action', NULLIF(:'batch', ''), CAST(:'details' AS jsonb));",
                {"action": action, "batch": batch_id or "", "details": json.dumps(details)})
        return "db"
    except db.DBError:
        p = spool_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        details["spooled_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with open(p, "a") as f:
            f.write(json.dumps({"action": action, "batch_id": batch_id, "details": details}) + "\n")
        return "spool"


def flush():
    p = spool_path()
    if not p.exists():
        return 0
    lines = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    for e in lines:
        db.psql(SERVICE, "INSERT INTO audit_log(action, batch_id, details) "
                         "VALUES (:'action', NULLIF(:'batch', ''), CAST(:'details' AS jsonb));",
                {"action": e["action"], "batch": e.get("batch_id") or "", "details": json.dumps(e["details"])})
    p.rename(p.with_suffix(".flushed"))
    return len(lines)


VERIFY_SQL = """
SELECT id, action, actor, to_char(ts, 'YYYY-MM-DD HH24:MI:SS') AS ts,
  row_hash = digest(prev_hash || convert_to(
      extract(epoch FROM ts)::text || '|' || actor || '|' || action || '|' ||
      COALESCE(batch_id, '') || '|' || COALESCE(details::text, ''), 'UTF8'), 'sha256') AS hash_ok,
  prev_hash = COALESCE(lag(row_hash) OVER (ORDER BY id), '\\x00'::bytea) AS link_ok
FROM audit_log ORDER BY id;
"""


def verify(service="ms_auditor"):
    rows = db.query(service, VERIFY_SQL)
    bad = [r for r in rows if r["hash_ok"] != "t" or r["link_ok"] != "t"]
    return rows, bad
