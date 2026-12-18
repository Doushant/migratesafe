"""Verified load into PostgreSQL.

1. verify the signed manifest (signature, Merkle root, file digests, counts)
   - any problem: the load is REFUSED and the refusal is audited
2. in ONE transaction: register the batch (mig_batch, mig_manifest) and
   bulk-load every table with \\copy; all or nothing
"""
import os
from pathlib import Path

from . import audit, db, keys
from .manifest import verify_manifest
from .mapping import TABLES, stored_columns

SERVICE = os.environ.get("MS_LOADER_SERVICE", "ms_loader")
COLUMN_TYPES = {"start_date": "date", "end_date": "date", "date_of_birth": "date",
                "amount": "numeric(12,2)"}


def load(batch_dir, replace=False):
    batch_dir = Path(batch_dir).resolve()
    ok, m, problems = verify_manifest(batch_dir, keys.verify_key())
    if not ok:
        audit.log("load_refused", m.get("batch_id"), {"problems": problems})
        return False, problems

    lines = []
    if replace:
        tables = ", ".join(spec["target"] for spec in TABLES.values())
        lines.append(f"TRUNCATE {tables};")
    lines.append(
        "INSERT INTO mig_batch(batch_id, engine, record_count, merkle_root, signing_key, signature, "
        "wrapped_dek, kek_id) VALUES (:'batch', :'engine', :'count', :'root', :'skey', :'sig', :'wdek', :'kid');")
    variables = {"batch": m["batch_id"], "engine": m["engine"], "count": m["record_count"],
                 "root": m["merkle_root"], "skey": m["signing_key"], "sig": m["signature"],
                 "wdek": m["wrapped_dek"], "kid": m["kek_id"]}
    for i, (it, t) in enumerate(m["tables"].items()):
        lines.append(
            f"INSERT INTO mig_manifest VALUES (:'batch', :'it{i}', :'tt{i}', :'r{i}', :'d{i}', :'a{i}', :'q{i}');")
        variables.update({f"it{i}": it, f"tt{i}": t["target"], f"r{i}": t["read"],
                          f"d{i}": t["duplicates_removed"], f"a{i}": t["accepted"], f"q{i}": t["quarantined"]})
        path = batch_dir / "load" / f"{t['target']}.csv"
        if "'" in str(path):
            raise ValueError("batch path must not contain a quote")
        cols = stored_columns(it)
        # COPY cannot write into a table protected by row-level security, so copy into a
        # typed staging table first and INSERT from it; the RLS policies stay in force.
        stg = f"stg_{t['target']}"
        typed = ", ".join(f"{c} {COLUMN_TYPES.get(c, 'text')}" for c in cols)
        lines.append(f"CREATE TEMP TABLE {stg} ({typed}) ON COMMIT DROP;")
        lines.append(f"\\copy {stg} FROM '{path}' WITH (FORMAT csv, HEADER true)")
        lines.append(f"INSERT INTO {t['target']} ({', '.join(cols)}) SELECT {', '.join(cols)} FROM {stg};")
    script = "\n".join(lines) + "\n"
    try:
        db.psql(SERVICE, script, variables, single_tx=True)
    except db.DBError as e:
        audit.log("load_failed", m["batch_id"], {"error": str(e)[:500]})
        return False, [f"database refused the load: {e}"]
    audit.log("load_complete", m["batch_id"], {"records": m["record_count"], "root": m["merkle_root"]})
    return True, []
