"""Reconciliation: prove the target equals the signed source batch.

For every row in the target tables:
  decrypt the encrypted columns (AES-GCM; a tampered ciphertext fails here)
  -> canonical form -> SHA-256, compared with
     (a) the hash stored in the row (catches an edited value), and
     (b) the source hash for the same record key in the signed hashes.csv
Then: missing = in source, not in target; extra = in target, not in source;
changed = in both with different hashes. The target Merkle root is rebuilt
and compared with the signed root. One changed byte is found AND located.
"""
import csv
import json
import os
import re
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import audit, db, keys
from .canonical import record_hash, record_key
from .manifest import read_hashes, verify_manifest
from .mapping import TABLES, logical_from_stored, stored_columns
from .merkle import merkle_root

SERVICE = os.environ.get("MS_RECON_SERVICE", "ms_reconciler")


BATCH_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _export(table, cols, dest, batch):
    # psql does not substitute variables inside \copy, so the batch id is checked
    # against a strict pattern before it is placed in the statement.
    if "'" in str(dest) or not BATCH_ID.match(batch):
        raise ValueError("unsafe path or batch id")
    return (f"\\copy (SELECT {', '.join(cols)} FROM {table} WHERE batch_id = '{batch}' "
            f"ORDER BY person_id, start_date) TO '{dest}' WITH (FORMAT csv, HEADER true)\n")


def reconcile(batch_dir, show=20):
    batch_dir = Path(batch_dir).resolve()
    ok, m, problems = verify_manifest(batch_dir, keys.verify_key())
    if not ok:
        audit.log("recon_refused", m.get("batch_id"), {"problems": problems}, service=SERVICE)
        raise SystemExit("Manifest does not verify: " + "; ".join(problems))
    batch = m["batch_id"]
    row = db.query(SERVICE, "SELECT wrapped_dek, kek_id, merkle_root FROM mig_batch WHERE batch_id = :'b';",
                   {"b": batch})
    if not row:
        raise SystemExit(f"Batch {batch} is not loaded.")
    if row[0]["merkle_root"] != m["merkle_root"]:
        raise SystemExit("Root registered in the database differs from the signed manifest.")
    prov = keys.provider()
    dek = prov.unwrap(row[0]["wrapped_dek"], row[0]["kek_id"])

    source = dict(read_hashes(batch_dir))
    target, stored_mismatch, undecryptable = {}, [], []
    with tempfile.TemporaryDirectory() as tmp:
        script, files = [], {}
        for it, spec in TABLES.items():
            if it not in m["tables"]:
                continue
            dest = Path(tmp) / f"{spec['target']}.csv"
            files[it] = dest
            script.append(_export(spec["target"], stored_columns(it)[:-1], dest, batch))
        db.psql(SERVICE, "".join(script))
        for it, dest in files.items():
            table = TABLES[it]["target"]
            key_field = TABLES[it].get("key_field")
            with open(dest, newline="", encoding="utf-8") as f:
                for r in csv.DictReader(f):
                    r = {k: (v if v != "" else None) for k, v in r.items()}
                    key = record_key(table, r["person_id"], r["start_date"],
                                     r.get(key_field) if key_field else None)
                    try:
                        logical = logical_from_stored(it, r, dek)
                    except (InvalidTag, ValueError):
                        undecryptable.append(key)
                        target[key] = "undecryptable"
                        continue
                    h = record_hash(table, logical)
                    target[key] = h
                    if h != r["rec_hash"]:
                        stored_mismatch.append(key)
    del dek

    missing = sorted(set(source) - set(target))
    extra = sorted(set(target) - set(source))
    changed = sorted(k for k in set(source) & set(target) if source[k] != target[k])
    target_root = merkle_root([target[k] for k in sorted(target) if target[k] != "undecryptable"]) \
        if not undecryptable else "0" * 64
    roots_match = target_root == m["merkle_root"]
    passed = roots_match and not (missing or extra or changed or stored_mismatch)

    report = {"batch_id": batch, "passed": passed, "source_count": len(source), "target_count": len(target),
              "missing": len(missing), "extra": len(extra), "changed": len(changed),
              "stored_hash_mismatch": len(stored_mismatch), "undecryptable": len(undecryptable),
              "signed_root": m["merkle_root"], "target_root": target_root, "roots_match": roots_match,
              "examples": {"missing": missing[:show], "extra": extra[:show], "changed": changed[:show],
                           "undecryptable": undecryptable[:show]}}
    (batch_dir / "recon_report.json").write_text(json.dumps(report, indent=2))
    db.psql(SERVICE,
            "INSERT INTO mig_recon(batch_id, source_count, target_count, missing, extra, changed, "
            "target_root, roots_match, report) VALUES (:'b', :'s', :'t', :'mi', :'ex', :'ch', :'tr', "
            ":'rm', CAST(:'rep' AS jsonb));\n"
            "UPDATE mig_batch SET status = CASE WHEN status = 'approved' AND :'st' = 'reconciled' "
            "THEN 'approved' ELSE :'st' END WHERE batch_id = :'b';",
            {"b": batch, "s": len(source), "t": len(target), "mi": len(missing), "ex": len(extra),
             "ch": len(changed), "tr": target_root, "rm": str(roots_match).lower(),
             "rep": json.dumps(report), "st": "reconciled" if passed else "failed"}, single_tx=True)
    audit.log("recon_pass" if passed else "recon_fail", batch,
              {k: report[k] for k in ("missing", "extra", "changed", "undecryptable", "roots_match")}, service=SERVICE)
    return report
