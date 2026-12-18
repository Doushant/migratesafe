"""SAP HCM infotypes -> Employee Central-style target model.

This module is the single source of truth for the migration rules. The pandas
engine and the Spark engine both call `transform_row`, so both produce exactly
the same accepted records, rejections and hashes.

Per row:
  1. validate (mandatory fields, real dates, BEGDA <= ENDDA, IBAN checksum, codes)
  2. map to target fields (ISO dates, open-ended 9999-12-31 -> NULL, code maps)
  3. PERNR -> HMAC pseudonym (person_id)
  4. canonical SHA-256 over the *plaintext* target record (canonical.py)
  5. encrypt the sensitive columns with AES-256-GCM, AAD bound to the record

Table-level rules applied by the engines before transform_row:
  - trim every value, exact-duplicate removal
  - no overlapping validity periods per PERNR (the later row is quarantined)
"""
from datetime import date
from decimal import Decimal, InvalidOperation

from . import crypto
from .canonical import record_hash, record_key

OPEN_END = "99991231"

TABLES = {
    # infotype: source columns, target table, mapping, encrypted logical columns
    "PA0001": {
        "source": ["PERNR", "BEGDA", "ENDDA", "BUKRS", "ORGEH", "PLANS"],
        "target": "emp_job",
        "fields": ["company_code", "org_unit", "position"],
        "encrypted": [],
        "mandatory": ["BUKRS", "ORGEH", "PLANS"],
    },
    "PA0002": {
        "source": ["PERNR", "BEGDA", "ENDDA", "NACHN", "VORNA", "GBDAT", "GESCH", "NATIO"],
        "target": "per_personal",
        "fields": ["last_name", "first_name", "date_of_birth", "gender", "nationality"],
        "encrypted": [],
        "mandatory": ["NACHN", "VORNA", "GBDAT"],
    },
    "PA0006": {
        "source": ["PERNR", "BEGDA", "ENDDA", "ANSSA", "STRAS", "ORT01", "PSTLZ", "LAND1"],
        "target": "per_address",
        "fields": ["address_type", "street", "city", "postcode", "country"],
        "encrypted": [],
        "mandatory": ["STRAS", "ORT01", "LAND1"],
    },
    "PA0008": {
        "source": ["PERNR", "BEGDA", "ENDDA", "TRFGR", "BETRG", "WAERS"],
        "target": "emp_compensation",
        "fields": ["pay_grade", "amount", "currency"],
        "encrypted": [],
        "mandatory": ["TRFGR", "BETRG", "WAERS"],
    },
    "PA0009": {
        "source": ["PERNR", "BEGDA", "ENDDA", "BANKL", "BANKN", "IBAN"],
        "target": "emp_payment_info",
        "fields": ["bank_key", "account_number", "iban"],
        "encrypted": ["account_number", "iban"],
        "mandatory": ["BANKL", "BANKN", "IBAN"],
    },
    "PA0004": {   # challenge / disability: GDPR Art. 9 special category
        "source": ["PERNR", "BEGDA", "ENDDA", "SBGRU", "SBPRZ"],
        "target": "emp_disability",
        "fields": ["challenge_group", "degree_pct"],
        "encrypted": ["challenge_group", "degree_pct"],
        "mandatory": ["SBGRU", "SBPRZ"],
    },
}

GENDER = {"1": "M", "2": "F"}
IBAN_LENGTH = {"MU": 30, "GB": 22, "FR": 27, "DE": 22}
CURRENCIES = {"MUR", "GBP", "EUR"}
TARGET_TABLES = {spec["target"]: it for it, spec in TABLES.items()}


def logical_columns(infotype):
    """Plaintext target columns, in order (used for hashing and reconciliation)."""
    return ["person_id", "start_date", "end_date"] + TABLES[infotype]["fields"]


def stored_columns(infotype):
    """Columns as stored/loaded: encrypted logical columns become <name>_ct."""
    enc = set(TABLES[infotype]["encrypted"])
    return [c + "_ct" if c in enc else c for c in logical_columns(infotype)] + ["rec_hash", "batch_id"]


# ---------------------------------------------------------------- validation helpers
def sap_date(value):
    """'YYYYMMDD' -> date, or None if not a real date."""
    if value is None or len(value) != 8 or not value.isdigit():
        return None
    try:
        return date(int(value[:4]), int(value[4:6]), int(value[6:]))
    except ValueError:
        return None


def iban_valid(iban):
    """ISO 13616 / ISO 7064 mod-97 check plus country length."""
    if not iban or len(iban) < 15 or not iban[:2].isalpha() or not iban[2:4].isdigit():
        return False
    if IBAN_LENGTH.get(iban[:2]) not in (None, len(iban)):
        return False
    moved = iban[4:] + iban[:4]
    digits = "".join(str(int(ch, 36)) for ch in moved)
    return int(digits) % 97 == 1


def iban_check_digits(country, bban):
    """Check digits for a new IBAN (used by the generator)."""
    digits = "".join(str(int(ch, 36)) for ch in bban + country + "00")
    return f"{98 - int(digits) % 97:02d}"


def _money(value):
    try:
        d = Decimal(value)
    except (InvalidOperation, TypeError):
        return None
    if d <= 0:
        return None
    return f"{d.quantize(Decimal('0.01'))}"


# ---------------------------------------------------------------- per-row transform
def validate_and_map(infotype, row):
    """Return (target_dict, None) or (None, reason). `row` values are already trimmed."""
    spec = TABLES[infotype]
    pernr = row.get("PERNR") or ""
    if not (pernr.isdigit() and len(pernr) == 8):
        return None, "bad_pernr"
    begda, endda = row.get("BEGDA") or "", row.get("ENDDA") or ""
    b, e = sap_date(begda), sap_date(endda)
    if b is None or e is None:
        return None, "bad_date"
    if b > e:
        return None, "begda_after_endda"
    for col in spec["mandatory"]:
        if not row.get(col):
            return None, f"missing_{col}"

    out = {"start_date": b.isoformat(), "end_date": None if endda == OPEN_END else e.isoformat()}
    if infotype == "PA0001":
        out.update(company_code=row["BUKRS"].upper(), org_unit=row["ORGEH"], position=row["PLANS"])
    elif infotype == "PA0002":
        dob = sap_date(row["GBDAT"])
        if dob is None:
            return None, "bad_birth_date"
        out.update(last_name=row["NACHN"], first_name=row["VORNA"], date_of_birth=dob.isoformat(),
                   gender=GENDER.get(row.get("GESCH") or "", "U"),
                   nationality=(row.get("NATIO") or "").upper() or None)
    elif infotype == "PA0006":
        out.update(address_type=row.get("ANSSA") or "1", street=row["STRAS"], city=row["ORT01"],
                   postcode=(row.get("PSTLZ") or "").upper() or None, country=row["LAND1"].upper())
    elif infotype == "PA0008":
        amount = _money(row["BETRG"])
        if amount is None:
            return None, "bad_amount"
        cur = row["WAERS"].upper()
        if cur not in CURRENCIES:
            return None, "bad_currency"
        out.update(pay_grade=row["TRFGR"], amount=amount, currency=cur)
    elif infotype == "PA0009":
        iban = row["IBAN"].replace(" ", "").upper()
        if not iban_valid(iban):
            return None, "bad_iban"
        out.update(bank_key=row["BANKL"], account_number=row["BANKN"], iban=iban)
    elif infotype == "PA0004":
        if not row["SBPRZ"].isdigit() or not 0 < int(row["SBPRZ"]) <= 100:
            return None, "bad_degree"
        out.update(challenge_group=row["SBGRU"], degree_pct=str(int(row["SBPRZ"])))
    return out, None


class Context:
    """Everything transform_row needs; small and picklable for Spark workers."""

    def __init__(self, batch_id, dek, hmac_key):
        self.batch_id = batch_id
        self.dek = dek
        self.hmac_key = hmac_key


def transform_row(infotype, row, ctx, overlap=False):
    """One source row -> ('ok', stored_record_dict, key, hash) or ('bad', reason)."""
    if overlap:
        return ("bad", "overlapping_period")
    mapped, reason = validate_and_map(infotype, row)
    if reason:
        return ("bad", reason)
    spec = TABLES[infotype]
    table = spec["target"]
    person_id = crypto.pseudonym(ctx.hmac_key, row["PERNR"])
    logical = {"person_id": person_id, **mapped}
    h = record_hash(table, {c: logical.get(c) for c in logical_columns(infotype)})
    stored = {}
    for c in logical_columns(infotype):
        if c in spec["encrypted"]:
            aad = crypto.field_aad(table, person_id, logical["start_date"], c)
            stored[c + "_ct"] = crypto.encrypt_field(ctx.dek, logical.get(c), aad)
        else:
            stored[c] = logical.get(c)
    stored["rec_hash"] = h
    stored["batch_id"] = ctx.batch_id
    return ("ok", stored, record_key(table, person_id, logical["start_date"]), h)


def logical_from_stored(infotype, stored, dek):
    """Target side: decrypt the stored record back to its plaintext logical form."""
    spec = TABLES[infotype]
    table = spec["target"]
    out = {}
    for c in logical_columns(infotype):
        if c in spec["encrypted"]:
            aad = crypto.field_aad(table, stored["person_id"], stored["start_date"], c)
            out[c] = crypto.decrypt_field(dek, stored.get(c + "_ct"), aad)
        else:
            out[c] = stored.get(c)
    return out


def overlap_flags(rows):
    """rows: list of dicts for ONE table, already trimmed and de-duplicated.

    Returns a list of booleans aligned with `rows`: True when the row starts on
    or before the previous row (same PERNR) ends. Ordering = PERNR, BEGDA, ENDDA,
    then every other column, so the result is deterministic and identical to the
    Spark window in engine_spark.py.
    """
    if not rows:
        return []
    cols = list(rows[0].keys())
    order_cols = ["PERNR", "BEGDA", "ENDDA"] + [c for c in cols if c not in ("PERNR", "BEGDA", "ENDDA")]
    idx = sorted(range(len(rows)), key=lambda i: tuple(rows[i][c] or "" for c in order_cols))
    flags = [False] * len(rows)
    prev_pernr, prev_end = None, None
    for i in idx:
        r = rows[i]
        if r["PERNR"] == prev_pernr and prev_end is not None and (r["BEGDA"] or "") <= prev_end:
            flags[i] = True
        prev_pernr, prev_end = r["PERNR"], (r["ENDDA"] or "")
    return flags
