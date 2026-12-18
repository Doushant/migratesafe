"""Canonical form and record hashing.

The same canonical form is computed on the SOURCE side (after mapping SAP fields
to the Employee Central target model) and on the TARGET side (after reading the
row back from PostgreSQL and decrypting the encrypted columns). Legitimate
transformations therefore never cause a mismatch, while any changed value does.

Rules
- every value is a string or None; empty strings become None
- keys sorted, compact separators, UTF-8, the table name included
"""
import hashlib
import json


def normalise(value):
    if value is None:
        return None
    value = str(value)
    return value if value != "" else None


def canonical_bytes(table, record):
    """Bytes that represent one logical record, independent of storage format."""
    body = {k: normalise(v) for k, v in record.items()}
    body["_table"] = table
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(table, record):
    """Hex SHA-256 of the canonical form."""
    return hashlib.sha256(canonical_bytes(table, record)).hexdigest()


def record_key(table, person_id, start_date, extra=None):
    """Stable identity of a record, used to sort leaves and to locate differences.

    `extra` is the third key part for tables where one person can hold several
    records starting on the same day (per_communication: one per comm_type).
    """
    key = f"{table}|{person_id}|{start_date}"
    return key if extra is None else f"{key}|{extra}"


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()
