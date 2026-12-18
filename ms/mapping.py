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
  - no overlapping validity periods per PERNR (per PERNR + subtype for PA0105;
    the later row is quarantined)
  - PA0105 usernames are unique across employees, ignoring case (every row that
    shares a username with another employee is quarantined)

Rules from SAP HCM -> Employee Central migration practice (owner's own rules):
  - Name prefixes (van, van der, de, ten ...) that were typed into the surname
    are moved to their own field, as Employee Central keeps them separately
  - Phone numbers must carry the international country code (+230 ...); the
    phone subtype is client-specific (often a custom 9xxx subtype), so it is a
    setting: MS_PHONE_SUBTYPES, default 9002
  - Usernames (IT0105 subtype 0001) must identify exactly one employee
  - Pay amounts must lie in a plausible range (above 0, at most PAY_CEILING)
"""
import os
import re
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
        "source": ["PERNR", "BEGDA", "ENDDA", "NACHN", "VORNA", "GBDAT", "GESCH", "NATIO", "VORSW"],
        "target": "per_personal",
        "fields": ["last_name", "name_prefix", "first_name", "date_of_birth", "gender", "nationality"],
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
    "PA0105": {   # communication: subtype 0001 = system username, phone subtype per client
        "source": ["PERNR", "BEGDA", "ENDDA", "SUBTY", "USRID"],
        "target": "per_communication",
        "fields": ["comm_type", "username", "phone_number"],
        "encrypted": ["phone_number"],
        "mandatory": ["SUBTY", "USRID"],
        "period_key": ["PERNR", "SUBTY"],      # a username and a phone may share dates
        "key_field": "comm_type",              # third part of the record key
        "unique": {"SUBTY": "0001", "column": "USRID"},
    },
}

GENDER = {"1": "M", "2": "F"}
IBAN_LENGTH = {"MU": 30, "GB": 22, "FR": 27, "DE": 22}
CURRENCIES = {"MUR", "GBP", "EUR"}
TARGET_TABLES = {spec["target"]: it for it, spec in TABLES.items()}

USERNAME_SUBTYPE = "0001"
PHONE_SUBTYPES = {s.strip() for s in os.environ.get("MS_PHONE_SUBTYPES", "9002").split(",") if s.strip()}
PHONE_E164 = re.compile(r"^\+[1-9][0-9]{6,14}$")      # ITU-T E.164: + country code + number, max 15 digits
PAY_CEILING = Decimal("1000000.00")

# Surname prefixes, longest first so "van der Berg" is not read as "van" + "der Berg".
NAME_PREFIXES = sorted(["van der", "van den", "van de", "van", "von der", "von", "de la", "de",
                        "den", "der", "ten", "ter"], key=len, reverse=True)


def period_key(infotype):
    """Columns that identify one effective-dated series (overlaps are checked within it)."""
    return TABLES[infotype].get("period_key", ["PERNR"])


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
    if not d.is_finite():
        return None
    return d.quantize(Decimal("0.01"))


def split_name_prefix(surname):
    """'van der Berg' -> ('van der', 'Berg'); 'Berg' -> (None, 'Berg'). Case-insensitive."""
    low = surname.lower()
    for p in NAME_PREFIXES:
        if low.startswith(p + " ") and surname[len(p) + 1:].strip():
            return p, surname[len(p) + 1:].strip()
    return None, surname


def normalise_phone(value):
    """Remove spaces, dots, dashes and brackets; drop the '(0)' trunk digit written
    inside international numbers; '00' international prefix -> '+'.
    Returns the E.164 number, or None when the country code is missing."""
    n = re.sub(r"[\s.\-()]", "", value.replace("(0)", ""))
    if n.startswith("00"):
        n = "+" + n[2:]
    return n if PHONE_E164.match(n) else None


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
        prefix, surname = split_name_prefix(row["NACHN"])
        if row.get("VORSW"):                     # prefix already in its own SAP field: keep it
            prefix, surname = row["VORSW"].lower(), row["NACHN"]
        out.update(last_name=surname, name_prefix=prefix, first_name=row["VORNA"], date_of_birth=dob.isoformat(),
                   gender=GENDER.get(row.get("GESCH") or "", "U"),
                   nationality=(row.get("NATIO") or "").upper() or None)
    elif infotype == "PA0006":
        out.update(address_type=row.get("ANSSA") or "1", street=row["STRAS"], city=row["ORT01"],
                   postcode=(row.get("PSTLZ") or "").upper() or None, country=row["LAND1"].upper())
    elif infotype == "PA0008":
        amount = _money(row["BETRG"])
        if amount is None:
            return None, "bad_amount"
        if not Decimal("0") < amount <= PAY_CEILING:
            return None, "amount_out_of_range"
        amount = f"{amount}"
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
    elif infotype == "PA0105":
        sub = row["SUBTY"]
        if sub == USERNAME_SUBTYPE:
            out.update(comm_type="username", username=row["USRID"], phone_number=None)
        elif sub in PHONE_SUBTYPES:
            phone = normalise_phone(row["USRID"])
            if phone is None:
                return None, "phone_no_country_code"
            out.update(comm_type="phone", username=None, phone_number=phone)
        else:
            return None, "unmapped_subtype"
    return out, None


class Context:
    """Everything transform_row needs; small and picklable for Spark workers."""

    def __init__(self, batch_id, dek, hmac_key):
        self.batch_id = batch_id
        self.dek = dek
        self.hmac_key = hmac_key


def transform_row(infotype, row, ctx, overlap=False, shared_username=False):
    """One source row -> ('ok', stored_record_dict, key, hash) or ('bad', reason)."""
    if overlap:
        return ("bad", "overlapping_period")
    if shared_username:
        return ("bad", "duplicate_username")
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
    extra = logical.get(spec["key_field"]) if "key_field" in spec else None
    return ("ok", stored, record_key(table, person_id, logical["start_date"], extra), h)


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


def overlap_flags(rows, keys=("PERNR",)):
    """rows: list of dicts for ONE table, already trimmed and de-duplicated.

    Returns a list of booleans aligned with `rows`: True when the row starts on
    or before the previous row of the same series (same `keys`, e.g. PERNR) ends.
    Ordering = keys, BEGDA, ENDDA, then every other column, so the result is
    deterministic and identical to the Spark window in engine_spark.py.
    """
    if not rows:
        return []
    keys = list(keys)
    cols = list(rows[0].keys())
    lead = keys + ["BEGDA", "ENDDA"]
    order_cols = lead + [c for c in cols if c not in lead]
    idx = sorted(range(len(rows)), key=lambda i: tuple(rows[i][c] or "" for c in order_cols))
    flags = [False] * len(rows)
    prev_series, prev_end = None, None
    for i in idx:
        r = rows[i]
        series = tuple(r[k] for k in keys)
        if series == prev_series and prev_end is not None and (r["BEGDA"] or "") <= prev_end:
            flags[i] = True
        prev_series, prev_end = series, (r["ENDDA"] or "")
    return flags


def shared_value_flags(infotype, rows):
    """True for every row whose unique value (e.g. a username) is also used by
    another employee. Compared ignoring case; blank values are left to the
    mandatory-field check. Same result as the Spark window in engine_spark.py."""
    rule = TABLES[infotype].get("unique")
    if not rule or not rows:
        return [False] * len(rows)
    col, sub = rule["column"], rule["SUBTY"]
    owners = {}
    for r in rows:
        if r.get("SUBTY") == sub and r.get(col):
            owners.setdefault(r[col].lower(), set()).add(r["PERNR"])
    return [r.get("SUBTY") == sub and bool(r.get(col)) and len(owners[r[col].lower()]) > 1 for r in rows]
