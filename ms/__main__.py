"""MigrateSafe command line.   python -m ms <command> --help"""
import argparse
import json
import os
import resource
import sys
from pathlib import Path

WORK = Path(os.environ.get("MS_WORK", Path.home() / "migratesafe-work"))


def _p(obj):
    print(json.dumps(obj, indent=2))


def cmd_keys(a):
    from . import db, keys
    prov = keys.provider()
    if a.action == "init":
        kid, created = keys.init_keys(prov)
        print("Current KEK:", kid)
        print("Created:", ", ".join(created) or "nothing (keys already exist)")
        print("Key folder:", keys.key_dir())
    elif a.action == "show":
        print("Provider:", prov.name, "| current KEK:", prov.current_kid())
        print("Manifest key:", keys.crypto.public_key_fingerprint(keys.verify_key()))
    elif a.action == "rotate":
        pw = os.environ.get("MS_KEK_PASS") or (keys.passphrase() if prov.name == "local" else None)
        if prov.name == "local":
            new_kid = prov.create_version(pw)
        else:   # Azure: an administrator creates the new version in Cloud Shell first
            new_kid = prov.current_kid()
        old_kid, _ = keys.rewrap_hmac(prov, pw)
        if old_kid == new_kid:
            raise SystemExit("No new key version: in Cloud Shell run "
                             "'az keyvault key rotate --vault-name <vault> -n migratesafe-kek' first.")
        n = 0
        for b in db.query("ms_loader", "SELECT batch_id, wrapped_dek, kek_id FROM mig_batch;"):
            if b["kek_id"] == new_kid:
                continue
            try:
                dek = prov.unwrap(b["wrapped_dek"], b["kek_id"], pw)
            except (PermissionError, ValueError) as e:
                print(f"  skipped batch {b['batch_id']}: {e}")
                continue
            wrapped, kid = prov.wrap(dek)
            db.psql("ms_loader", "UPDATE mig_batch SET wrapped_dek = :'w', kek_id = :'k' WHERE batch_id = :'b';",
                    {"w": wrapped, "k": kid, "b": b["batch_id"]})
            n += 1
        from . import audit
        audit.log("key_rotated", None, {"old": old_kid, "new": new_kid, "batches_rewrapped": n})
        print(f"Rotated {old_kid} -> {new_kid}; re-wrapped the HMAC key and {n} batch data key(s).")
        print(f"Old version can now be revoked: python -m ms keys revoke --kid '{old_kid}'")
    elif a.action == "revoke":
        prov.revoke(a.kid)
        from . import audit
        audit.log("key_revoked", None, {"kid": a.kid})
        print("Revoked", a.kid)


def cmd_generate(a):
    from .generator import generate
    meta = generate(a.employees, a.out, seed=a.seed, dirty=a.dirty)
    _p({k: meta[k] for k in ("employees", "total_rows", "rows", "injected")})
    from . import audit
    audit.log("generate", None, {"employees": a.employees, "rows": meta["total_rows"], "seed": a.seed})


def cmd_etl(a):
    from . import etl
    out, m = etl.run(a.engine, a.input, a.out, batch_id=a.batch_id)
    peak_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    if a.json:
        print(json.dumps({"batch_dir": str(out), "seconds": m["seconds"], "records": m["record_count"],
                          "peak_mb": peak_mb}))
        return
    print(etl.summary(m["tables"]))
    print(f"Batch {m['batch_id']}: {m['record_count']} records, root {m['merkle_root'][:16]}..., "
          f"{m['seconds']} s with {a.engine}, peak {peak_mb} MB")
    print("Batch folder:", out)


def cmd_verify(a):
    from . import keys
    from .manifest import verify_manifest
    ok, m, problems = verify_manifest(a.batch_dir, keys.verify_key())
    print("MANIFEST OK - signature, root, counts and files verified" if ok else "MANIFEST REJECTED")
    for p in problems:
        print("  -", p)
    sys.exit(0 if ok else 1)


def cmd_load(a):
    from .loader import load
    ok, problems = load(a.batch_dir, replace=a.replace)
    print("LOADED" if ok else "LOAD REFUSED")
    for p in problems:
        print("  -", p)
    sys.exit(0 if ok else 1)


def cmd_reconcile(a):
    from .reconcile import reconcile
    r = reconcile(a.batch_dir)
    _p(r)
    print("RECONCILIATION PASSED" if r["passed"] else "RECONCILIATION FAILED - see examples above")
    sys.exit(0 if r["passed"] else 1)


def cmd_approve(a):
    from . import audit, db
    svc = os.environ.get("MS_OWNER_SERVICE", "ms_owner_mu")
    out = db.psql(svc, "UPDATE mig_batch SET status = 'approved', approved_by = current_user, approved_at = now() "
                       "WHERE batch_id = :'b' AND status = 'reconciled' RETURNING batch_id;", {"b": a.batch_id})
    if not out.strip():
        print("Not approved: the batch must exist and have passed reconciliation first.")
        sys.exit(1)
    os.environ["MS_AUDIT_SERVICE"] = svc
    audit.SERVICE = svc
    audit.log("batch_approved", a.batch_id, {}, service=svc)
    print("Batch", a.batch_id, "approved by", svc)


def cmd_access(a):
    from . import access
    res = access.run(a.out)
    width = max(len(r["test"]) for r in res)
    for r in res:
        print(f"{r['pass']:4s}  {r['role']:14s} {r['test']:<{width}}  expected {r['expected']:5s} got {r['actual']}")
    passed = sum(r["pass"] == "PASS" for r in res)
    print(f"\n{passed}/{len(res)} access tests passed")
    sys.exit(0 if passed == len(res) else 1)


def cmd_uat(a):
    from .uat import run
    _p(run(a.batch_dir, a.raw))


def cmd_audit(a):
    from . import audit
    if a.action == "flush":
        print("Sent", audit.flush(), "spooled events to the database")
        return
    rows, bad = audit.verify()
    for r in rows[-a.tail:]:
        print(f"{r['id']:>5} {r['ts']} {r['actor']:<14} {r['action']:<18} hash_ok={r['hash_ok']} link_ok={r['link_ok']}")
    print(f"\n{len(rows)} entries, {len(bad)} broken" + (f": first broken id {bad[0]['id']}" if bad else " - chain intact"))
    sys.exit(0 if not bad else 1)


def cmd_decrypt_demo(a):
    """Data owner view: decrypt own-company bank data; show that a moved ciphertext fails."""
    from cryptography.exceptions import InvalidTag
    from . import crypto, db, keys
    svc = os.environ.get("MS_OWNER_SERVICE", "ms_owner_mu")
    found = db.query(svc, "SELECT wrapped_dek, kek_id FROM mig_batch WHERE batch_id = :'b';", {"b": a.batch_id})
    if not found:
        raise SystemExit(f"Batch {a.batch_id} is not loaded.")
    b = found[0]
    dek = keys.provider().unwrap(b["wrapped_dek"], b["kek_id"])
    rows = db.query(svc, "SELECT p.person_id, p.start_date, p.iban_ct, j.company_code FROM emp_payment_info p "
                         "JOIN emp_job j ON j.person_id = p.person_id AND j.end_date IS NULL "
                         "WHERE p.batch_id = :'b' ORDER BY p.person_id LIMIT 3;", {"b": a.batch_id})
    for r in rows:
        try:
            iban = crypto.decrypt_field(dek, r["iban_ct"], crypto.field_aad("emp_payment_info", r["person_id"],
                                                                           r["start_date"], "iban"))
            print(f"{r['company_code']} {r['person_id']}  IBAN {iban[:4]} **** **** {iban[-4:]}  (decrypted, masked on screen)")
        except InvalidTag:
            print(f"{r['company_code']} {r['person_id']}  IBAN TAMPERED - authentication tag check failed")
    if len(rows) >= 2:
        try:
            crypto.decrypt_field(dek, rows[0]["iban_ct"], crypto.field_aad(
                "emp_payment_info", rows[1]["person_id"], rows[1]["start_date"], "iban"))
            print("UNEXPECTED: moved ciphertext decrypted")
        except InvalidTag:
            print("PASS: IBAN ciphertext moved to another employee is rejected (AES-GCM + AAD)")


def cmd_benchmark(a):
    from .benchmark import run
    out, _ = run([int(x) for x in a.tiers.split(",")], a.engines.split(","), WORK)
    print("Results:", out)


def cmd_status(a):
    from . import db
    for r in db.query("ms_auditor", "SELECT batch_id, engine, record_count, status, approved_by, "
                                    "left(merkle_root, 16) AS root FROM mig_batch ORDER BY loaded_at;"):
        print(r)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m ms", description="MigrateSafe pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keys", help="create / show / rotate / revoke keys")
    s.add_argument("action", choices=["init", "show", "rotate", "revoke"])
    s.add_argument("--kid")
    s.set_defaults(fn=cmd_keys)

    s = sub.add_parser("generate", help="synthetic SAP HCM extract")
    s.add_argument("--employees", type=int, default=1500)
    s.add_argument("--out", default=str(WORK / "raw" / "extract"))
    s.add_argument("--seed", type=int, default=42)
    s.add_argument("--dirty", type=float, default=0.002, help="share of rows given a known fault")
    s.set_defaults(fn=cmd_generate)

    s = sub.add_parser("etl", help="clean, map, pseudonymise, hash, encrypt, sign")
    s.add_argument("--engine", choices=["pandas", "spark"], default="spark")
    s.add_argument("--input", default=str(WORK / "raw" / "extract"), help="folder or hdfs:// URI")
    s.add_argument("--out", default=str(WORK / "batches"))
    s.add_argument("--batch-id")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_etl)

    for name, fn, extra in (("verify", cmd_verify, None), ("load", cmd_load, "--replace"),
                            ("reconcile", cmd_reconcile, None)):
        s = sub.add_parser(name)
        s.add_argument("batch_dir")
        if extra:
            s.add_argument(extra, action="store_true", help="empty the target tables first")
        s.set_defaults(fn=fn)

    s = sub.add_parser("approve", help="data owner approves a reconciled batch")
    s.add_argument("batch_id")
    s.set_defaults(fn=cmd_approve)

    s = sub.add_parser("access-test", help="expected-vs-actual role tests")
    s.add_argument("--out", default=str(WORK / "evidence" / "access_tests.csv"))
    s.set_defaults(fn=cmd_access)

    s = sub.add_parser("uat", help="masked UAT copy + linkage test")
    s.add_argument("batch_dir")
    s.add_argument("--raw", default=str(WORK / "raw" / "extract"))
    s.set_defaults(fn=cmd_uat)

    s = sub.add_parser("audit", help="verify the audit chain or flush the spool")
    s.add_argument("action", choices=["verify", "flush"])
    s.add_argument("--tail", type=int, default=15)
    s.set_defaults(fn=cmd_audit)

    s = sub.add_parser("decrypt-demo", help="data-owner decryption + AAD swap test")
    s.add_argument("batch_id")
    s.set_defaults(fn=cmd_decrypt_demo)

    s = sub.add_parser("benchmark", help="pandas vs Spark at several sizes")
    s.add_argument("--tiers", default="1000,10000,90000", help="employees per tier (~11 rows each)")
    s.add_argument("--engines", default="pandas,spark")
    s.set_defaults(fn=cmd_benchmark)

    s = sub.add_parser("status", help="list batches")
    s.set_defaults(fn=cmd_status)

    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
