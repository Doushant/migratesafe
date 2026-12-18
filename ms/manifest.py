"""Signed batch manifest.

The manifest seals a batch: per-table counts, the Merkle root over every
accepted record, SHA-256 of the hash list and of every load file, and the
wrapped data key. It is signed with Ed25519; the loader refuses to load a batch
whose manifest does not verify.
"""
import csv
import json
from pathlib import Path

from . import crypto
from .canonical import sha256_file
from .merkle import merkle_root


def _body(manifest):
    m = {k: v for k, v in manifest.items() if k not in ("signature", "signing_key", "signature_alg")}
    return json.dumps(m, sort_keys=True, separators=(",", ":")).encode("utf-8")


def write_manifest(path, manifest, signing_key):
    m = dict(manifest)
    m["signature_alg"] = "Ed25519"
    m["signing_key"] = crypto.public_key_fingerprint(signing_key.public_key())
    m["signature"] = crypto.sign(signing_key, _body(m))
    Path(path).write_text(json.dumps(m, indent=2))
    return m


def read_hashes(batch_dir):
    with open(Path(batch_dir) / "hashes.csv", newline="") as f:
        r = csv.reader(f)
        next(r)
        return [(k, h) for k, h in r]


def verify_manifest(batch_dir, verify_key):
    """Return (ok, manifest, problems). Checks signature, files, counts and root."""
    batch_dir = Path(batch_dir)
    m = json.loads((batch_dir / "manifest.json").read_text())
    problems = []
    if m.get("signing_key") != crypto.public_key_fingerprint(verify_key):
        problems.append("manifest signed by an unknown key")
    if not crypto.verify(verify_key, _body(m), m.get("signature", "")):
        problems.append("SIGNATURE INVALID - manifest altered or forged")
    if sha256_file(batch_dir / "hashes.csv") != m["hashes_sha256"]:
        problems.append("hashes.csv does not match the manifest")
    for name, digest in m["load_files_sha256"].items():
        p = batch_dir / "load" / name
        if not p.exists() or sha256_file(p) != digest:
            problems.append(f"load file {name} missing or changed")
    hashes = read_hashes(batch_dir)
    if len(hashes) != m["record_count"]:
        problems.append("record count does not match the manifest")
    if merkle_root([h for _, h in hashes]) != m["merkle_root"]:
        problems.append("Merkle root does not match the manifest")
    if sum(t["accepted"] for t in m["tables"].values()) != m["record_count"]:
        problems.append("table counts do not add up")
    return (not problems), m, problems
