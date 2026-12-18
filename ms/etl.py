"""ETL orchestration shared by both engines.

    keys -> fresh DEK (wrapped by the KEK) -> engine transforms every table
    -> accepted rows to load/<table>.csv, rejected rows to quarantine/
    -> per-record hashes to hashes.csv -> Merkle root -> signed manifest
"""
import csv
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from . import audit, crypto, keys
from .canonical import sha256_file
from .manifest import write_manifest
from .mapping import TABLES, Context, stored_columns
from .merkle import merkle_root


def new_batch_id():
    return "B" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def run(engine, input_dir, out_root, batch_id=None, spark_master=None):
    batch_id = batch_id or new_batch_id()
    out = Path(out_root) / batch_id
    (out / "load").mkdir(parents=True, exist_ok=True)
    (out / "quarantine").mkdir(exist_ok=True)

    prov = keys.provider()
    pw = os.environ.get("MS_KEK_PASS") or (keys.passphrase() if prov.name == "local" else None)
    hmac_key = keys.load_hmac_key(prov, pw)
    dek = crypto.new_data_key()
    wrapped_dek, kek_id = prov.wrap(dek)
    ctx = Context(batch_id, dek, hmac_key)

    t0 = time.perf_counter()
    if engine == "pandas":
        from .engine_pandas import process
        stats, keyed_hashes = process(input_dir, out, ctx)
    elif engine == "spark":
        from .engine_spark import process
        stats, keyed_hashes = process(input_dir, out, ctx, master=spark_master)
    else:
        raise SystemExit("engine must be pandas or spark")
    seconds = time.perf_counter() - t0
    del dek, hmac_key, ctx
    if not stats:
        raise SystemExit(f"No infotype CSV files (PA0001.csv ...) found in {input_dir}")

    # hashes.csv: one line per accepted record, sorted by record key
    keyed_hashes.sort()
    hashes_path = out / "hashes.csv"
    with open(hashes_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["record_key", "rec_hash"])
        w.writerows(keyed_hashes)
    root = merkle_root([h for _, h in keyed_hashes])

    source_files = {}
    for it in TABLES:
        p = Path(str(input_dir).replace("file://", "")) / f"{it}.csv"
        if p.exists():
            source_files[f"{it}.csv"] = sha256_file(p)

    manifest = {
        "batch_id": batch_id,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": engine,
        "seconds": round(seconds, 2),
        "source_sha256": source_files,
        "tables": stats,
        "record_count": len(keyed_hashes),
        "merkle_root": root,
        "hashes_sha256": sha256_file(hashes_path),
        "load_files_sha256": {f"{s['target']}.csv": sha256_file(out / "load" / f"{s['target']}.csv")
                              for s in stats.values()},
        "wrapped_dek": wrapped_dek,
        "kek_id": kek_id,
        "key_provider": prov.name,
    }
    write_manifest(out / "manifest.json", manifest, keys.signing_key(pw))
    audit.log("etl_complete", batch_id, {"engine": engine, "records": len(keyed_hashes),
                                         "root": root, "seconds": round(seconds, 2)})
    return out, manifest


def write_table(out, infotype, accepted, rejected):
    """Write one table's accepted rows (load CSV) and rejected rows (quarantine)."""
    target = TABLES[infotype]["target"]
    cols = stored_columns(infotype)
    with open(out / "load" / f"{target}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for rec in accepted:
            w.writerow(["" if rec.get(c) is None else rec[c] for c in cols])
    with open(out / "quarantine" / f"{infotype}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(TABLES[infotype]["source"] + ["reason"])
        for row, reason in rejected:
            w.writerow([row.get(c, "") for c in TABLES[infotype]["source"]] + [reason])


def table_stats(infotype, read, duplicates, accepted, reasons):
    return {"target": TABLES[infotype]["target"], "read": read, "duplicates_removed": duplicates,
            "accepted": accepted, "quarantined": sum(reasons.values()), "reasons": reasons}


def summary(stats):
    return json.dumps({k: {x: v[x] for x in ("read", "duplicates_removed", "accepted", "quarantined")}
                       for k, v in stats.items()}, indent=2)
