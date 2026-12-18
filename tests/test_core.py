"""Unit tests: canonical form, Merkle proofs, crypto, mapping rules, manifest.

Run:  python -m pytest -q tests        (no database or Spark needed)
"""
import base64
import csv
import json
import os
import shutil
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from ms import canonical, crypto, merkle
from ms.mapping import (Context, iban_valid, logical_from_stored, normalise_phone, overlap_flags,
                        shared_value_flags, split_name_prefix, transform_row)


# ---------------------------------------------------------------- canonical form
def test_canonical_ignores_order_and_empty_vs_none():
    a = canonical.record_hash("t", {"x": "1", "y": ""})
    b = canonical.record_hash("t", {"y": None, "x": "1"})
    assert a == b


def test_canonical_detects_one_character_and_table():
    base = canonical.record_hash("t", {"amount": "1000.00"})
    assert base != canonical.record_hash("t", {"amount": "1000.01"})
    assert base != canonical.record_hash("u", {"amount": "1000.00"})


# ---------------------------------------------------------------- Merkle tree
@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13, 100])
def test_merkle_proofs_for_every_leaf(n):
    leaves = [canonical.record_hash("t", {"i": str(i)}) for i in range(n)]
    root = merkle.merkle_root(leaves)
    for i, h in enumerate(leaves):
        assert merkle.verify_proof(h, merkle.merkle_proof(leaves, i), root)
    other = canonical.record_hash("t", {"i": "x"})
    assert not merkle.verify_proof(other, merkle.merkle_proof(leaves, 0), root)


def test_merkle_root_changes_on_loss_tamper_and_reorder():
    leaves = [canonical.record_hash("t", {"i": str(i)}) for i in range(10)]
    root = merkle.merkle_root(leaves)
    assert merkle.merkle_root(leaves[:-1]) != root                       # loss
    tampered = list(leaves); tampered[3] = canonical.record_hash("t", {"i": "3x"})
    assert merkle.merkle_root(tampered) != root                          # change
    assert merkle.merkle_root(leaves[::-1]) != root                      # order matters


# ---------------------------------------------------------------- crypto
def test_aes_gcm_round_trip_tamper_and_swap():
    dek = crypto.new_data_key()
    aad = crypto.field_aad("emp_payment_info", "P1", "2020-01-01", "iban")
    ct = crypto.encrypt_field(dek, "GB29NWBK60161331926819", aad)
    assert crypto.decrypt_field(dek, ct, aad) == "GB29NWBK60161331926819"
    raw = bytearray(base64.urlsafe_b64decode(ct[3:]))
    raw[-1] ^= 0x01                                                     # flip one bit of the tag
    bad = "v1." + base64.urlsafe_b64encode(bytes(raw)).decode()
    with pytest.raises(InvalidTag):
        crypto.decrypt_field(dek, bad, aad)
    with pytest.raises(InvalidTag):                                     # moved to another person
        crypto.decrypt_field(dek, ct, crypto.field_aad("emp_payment_info", "P2", "2020-01-01", "iban"))
    with pytest.raises(InvalidTag):                                     # wrong key
        crypto.decrypt_field(crypto.new_data_key(), ct, aad)


def test_pseudonym_is_keyed_and_stable():
    k1, k2 = os.urandom(32), os.urandom(32)
    assert crypto.pseudonym(k1, "10000001") == crypto.pseudonym(k1, "10000001")
    assert crypto.pseudonym(k1, "10000001") != crypto.pseudonym(k2, "10000001")
    assert "10000001" not in crypto.pseudonym(k1, "10000001")


def test_signature_rejects_changed_data():
    k = crypto.generate_signing_key()
    sig = crypto.sign(k, b"root=abc")
    assert crypto.verify(k.public_key(), b"root=abc", sig)
    assert not crypto.verify(k.public_key(), b"root=abd", sig)


# ---------------------------------------------------------------- mapping rules
def test_iban_check():
    assert iban_valid("GB29NWBK60161331926819")
    assert not iban_valid("GB29NWBK60161331926818")


def test_transform_maps_encrypts_and_round_trips():
    ctx = Context("B", crypto.new_data_key(), os.urandom(32))
    row = {"PERNR": "10000001", "BEGDA": "20200101", "ENDDA": "99991231",
           "BANKL": "1234", "BANKN": "1234567890", "IBAN": "GB29 NWBK 6016 1331 9268 19"}
    status, stored, key, h = transform_row("PA0009", row, ctx)
    assert status == "ok" and stored["end_date"] is None
    assert stored["iban_ct"].startswith("v1.") and "GB29" not in json.dumps(stored)
    logical = logical_from_stored("PA0009", stored, ctx.dek)
    assert logical["iban"] == "GB29NWBK60161331926819"
    assert canonical.record_hash("emp_payment_info", logical) == h


@pytest.mark.parametrize("change,reason", [
    ({"BEGDA": "20201301"}, "bad_date"),
    ({"BEGDA": "20250101", "ENDDA": "20240101"}, "begda_after_endda"),
    ({"IBAN": "GB29NWBK60161331926818"}, "bad_iban"),
    ({"BANKN": ""}, "missing_BANKN"),
    ({"PERNR": "123"}, "bad_pernr"),
])
def test_validation_rejects(change, reason):
    ctx = Context("B", crypto.new_data_key(), os.urandom(32))
    row = {"PERNR": "10000001", "BEGDA": "20200101", "ENDDA": "99991231",
           "BANKL": "1234", "BANKN": "1234567890", "IBAN": "GB29NWBK60161331926819", **change}
    assert transform_row("PA0009", row, ctx) == ("bad", reason)


def test_overlap_flags_only_the_later_row():
    rows = [{"PERNR": "1", "BEGDA": "20200101", "ENDDA": "20201231", "X": "a"},
            {"PERNR": "1", "BEGDA": "20210101", "ENDDA": "99991231", "X": "b"},
            {"PERNR": "1", "BEGDA": "20200601", "ENDDA": "20201231", "X": "c"},   # inside the first
            {"PERNR": "2", "BEGDA": "20200101", "ENDDA": "99991231", "X": "d"}]
    assert overlap_flags(rows) == [False, False, True, False]


# ---------------------------------------------------------------- own migration rules
@pytest.mark.parametrize("surname,expected", [
    ("van der Berg", ("van der", "Berg")),          # longest prefix wins
    ("van Dijk", ("van", "Dijk")),
    ("De Vries", ("de", "Vries")),                   # case-insensitive, stored lower-case
    ("ten Bosch", ("ten", "Bosch")),
    ("Vandenberg", (None, "Vandenberg")),            # no space: part of the name, left alone
    ("Devi", (None, "Devi")),
    ("van", (None, "van")),                          # nothing after the prefix: left alone
])
def test_name_prefix_is_split_from_the_surname(surname, expected):
    assert split_name_prefix(surname) == expected


def test_name_prefix_rule_end_to_end():
    ctx = Context("B", crypto.new_data_key(), os.urandom(32))
    base = {"PERNR": "10000001", "BEGDA": "20200101", "ENDDA": "99991231", "VORNA": "Emma",
            "GBDAT": "19900101", "GESCH": "2", "NATIO": "NL", "VORSW": ""}
    ok, rec, _, _ = transform_row("PA0002", {**base, "NACHN": "van der Berg"}, ctx)
    assert (rec["name_prefix"], rec["last_name"]) == ("van der", "Berg")
    ok, rec, _, _ = transform_row("PA0002", {**base, "NACHN": "Berg", "VORSW": "VAN DER"}, ctx)
    assert (rec["name_prefix"], rec["last_name"]) == ("van der", "Berg")     # already in SAP's own field


@pytest.mark.parametrize("raw,expected", [
    ("+230 5251 3344", "+23052513344"),
    ("00230 5251 3344", "+23052513344"),            # 00 international prefix is accepted
    ("+44 (0)7700-900123", "+447700900123"),         # the (0) trunk digit is dropped
    ("+44 7700 900123", "+447700900123"),
    ("5251 3344", None),                             # Mauritian number without +230
    ("07700 900123", None),                          # UK national format
    ("+0 1234567", None),                            # country codes never start with 0
])
def test_phone_needs_country_code(raw, expected):
    assert normalise_phone(raw) == expected


def test_phone_and_username_rows_map_and_unknown_subtype_is_refused():
    ctx = Context("B", crypto.new_data_key(), os.urandom(32))
    row = {"PERNR": "10000001", "BEGDA": "20200101", "ENDDA": "99991231"}
    ok, rec, key, _ = transform_row("PA0105", {**row, "SUBTY": "0001", "USRID": "evandijk7"}, ctx)
    assert rec["comm_type"] == "username" and rec["username"] == "evandijk7" and key.endswith("|username")
    ok, rec, key, _ = transform_row("PA0105", {**row, "SUBTY": "9002", "USRID": "+230 5251 3344"}, ctx)
    assert rec["phone_number_ct"].startswith("v1.") and key.endswith("|phone")
    assert logical_from_stored("PA0105", rec, ctx.dek)["phone_number"] == "+23052513344"
    assert transform_row("PA0105", {**row, "SUBTY": "9002", "USRID": "5251 3344"}, ctx) == \
        ("bad", "phone_no_country_code")
    assert transform_row("PA0105", {**row, "SUBTY": "0010", "USRID": "a@b.mu"}, ctx) == ("bad", "unmapped_subtype")


def test_username_shared_by_two_employees_flags_both_ignoring_case():
    rows = [{"PERNR": "1", "SUBTY": "0001", "USRID": "jsmith"},
            {"PERNR": "2", "SUBTY": "0001", "USRID": "JSmith"},      # another employee, same name
            {"PERNR": "3", "SUBTY": "0001", "USRID": "akhan"},
            {"PERNR": "3", "SUBTY": "0001", "USRID": "akhan"},       # same employee twice: allowed here
            {"PERNR": "4", "SUBTY": "9002", "USRID": "jsmith"}]      # other subtype: not a username
    assert shared_value_flags("PA0105", rows) == [True, True, False, False, False]


def test_username_and_phone_on_the_same_day_are_not_an_overlap():
    rows = [{"PERNR": "1", "SUBTY": "0001", "BEGDA": "20200101", "ENDDA": "99991231", "USRID": "a"},
            {"PERNR": "1", "SUBTY": "9002", "BEGDA": "20200101", "ENDDA": "99991231", "USRID": "+2305"}]
    assert overlap_flags(rows, ["PERNR", "SUBTY"]) == [False, False]
    assert overlap_flags(rows) == [False, True]                      # why the series key matters


@pytest.mark.parametrize("amount,reason", [("0.00", "amount_out_of_range"),
                                           ("-10.00", "amount_out_of_range"),
                                           ("2500000.00", "amount_out_of_range"),
                                           ("12x", "bad_amount")])
def test_pay_amount_must_be_plausible(amount, reason):
    ctx = Context("B", crypto.new_data_key(), os.urandom(32))
    row = {"PERNR": "10000001", "BEGDA": "20200101", "ENDDA": "99991231",
           "TRFGR": "G1", "BETRG": amount, "WAERS": "MUR"}
    assert transform_row("PA0008", row, ctx) == ("bad", reason)


# ---------------------------------------------------------------- end-to-end (pandas)
@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("MS_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("MS_WORK", str(tmp_path / "work"))
    monkeypatch.setenv("MS_KEK_PASS", "unit-test-passphrase")
    monkeypatch.setenv("MS_AUDIT", "off")
    monkeypatch.setenv("MS_KEY_PROVIDER", "local")
    from ms import keys
    keys.init_keys()
    return tmp_path


def test_etl_catches_every_injected_fault_and_manifest_detects_tampering(env):
    from ms import etl, keys
    from ms.generator import generate
    from ms.manifest import verify_manifest
    meta = generate(300, env / "raw", seed=1, dirty=0.01)
    out, m = etl.run("pandas", env / "raw", env / "batches", batch_id="T1")
    inj, t = meta["injected"], m["tables"]
    assert t["PA0001"]["duplicates_removed"] == inj["duplicate"]["PA0001"]
    assert t["PA0006"]["duplicates_removed"] == inj["duplicate"]["PA0006"]
    assert t["PA0009"]["reasons"] == {"bad_iban": inj["bad_iban"]}
    assert t["PA0002"]["reasons"] == {"missing_NACHN": inj["missing_NACHN"]}
    assert t["PA0008"]["reasons"] == {"overlapping_period": inj["overlapping_period"],
                                      "amount_out_of_range": inj["amount_out_of_range"]}
    assert t["PA0105"]["reasons"] == {"phone_no_country_code": inj["phone_no_country_code"],
                                      "duplicate_username": inj["duplicate_username"]}
    assert t["PA0006"]["quarantined"] == 0                    # whitespace is cleaned, not rejected
    with open(out / "load" / "per_personal.csv", newline="") as f:
        prefixes = sum(1 for r in csv.DictReader(f) if r["name_prefix"])
    fixes = meta["corrections"]
    assert prefixes == fixes["name_prefix_in_surname"] + fixes["name_prefix_in_VORSW"]
    ok, _, problems = verify_manifest(out, keys.verify_key())
    assert ok, problems

    # one changed byte in a load file -> rejected
    f = out / "load" / "emp_compensation.csv"
    text = f.read_text()
    f.write_text(text.replace(".00,", ".01,", 1))
    ok, _, problems = verify_manifest(out, keys.verify_key())
    assert not ok and any("emp_compensation" in p for p in problems)
    f.write_text(text)

    # forged manifest -> signature fails
    mp = out / "manifest.json"
    mj = json.loads(mp.read_text()); mj["record_count"] += 1
    mp.write_text(json.dumps(mj))
    ok, _, problems = verify_manifest(out, keys.verify_key())
    assert not ok and any("SIGNATURE" in p for p in problems)
