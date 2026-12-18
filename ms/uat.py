"""Masked UAT copy and a linkage (re-identification) test.

Pseudonymising the employee number is NOT anonymisation: date of birth, gender
and postcode together often still single a person out (Sweeney 2002). This
module measures that risk instead of assuming it away, at three levels:

  L0 pseudonymised extract  PERNR -> HMAC pseudonym, names removed;
                            full date of birth, gender, full postcode
  L1 simple masking         birth YEAR, gender, postcode district
  L2 k-anonymous release    5-year birth band, gender, district; any group of
                            fewer than K people is generalised further (decade,
                            country) and, if still smaller than K, withheld

Attacker model: the attacker knows name, date of birth, gender and postcode of
a sample of employees (e.g. from social media) and links them to released
records through these quasi-identifiers. A person is re-identified when the
attacker's knowledge matches exactly ONE released record.

The released UAT file (L2) gets new one-off pseudonyms from a key that is
discarded, fake names, salary bands of 5,000 and no bank data.
"""
import csv
import hashlib
import hmac
import json
import os
import random
from collections import Counter
from pathlib import Path

from . import audit
from .generator import FIRST, LAST

K = int(os.environ.get("MS_UAT_K", "5"))


def _read(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def district(pc, country):
    if not pc:
        return None
    return pc.split(" ")[0] if country == "GB" else pc[:3] + "**"


def band5(year):
    y = int(year)
    return f"{y - y % 5}-{y - y % 5 + 4}"


def decade(year):
    y = int(year)
    return f"{y - y % 10}s"


def _k_stats(keys_per_record):
    sizes = Counter(keys_per_record)
    total = len(keys_per_record)
    return {"min_k": min(sizes.values()) if sizes else 0,
            "records_in_groups_smaller_than_5_pct":
                round(100 * sum(1 for k in keys_per_record if sizes[k] < 5) / max(total, 1), 2),
            "groups": len(sizes)}


def run(batch_dir, raw_dir, sample_rate=0.05, seed=7):
    batch_dir, raw_dir = Path(batch_dir), Path(raw_dir)
    rng = random.Random(seed)
    personal = [r for r in _read(batch_dir / "load" / "per_personal.csv") if not r["end_date"]]
    address = {r["person_id"]: r for r in _read(batch_dir / "load" / "per_address.csv") if not r["end_date"]}
    pay = {r["person_id"]: r for r in _read(batch_dir / "load" / "emp_compensation.csv") if not r["end_date"]}

    people = []
    for p in personal:
        a = address.get(p["person_id"])
        if a:
            people.append({"id": p["person_id"], "dob": p["date_of_birth"], "g": p["gender"],
                           "pc": a["postcode"], "cc": a["country"]})

    # ---- the three release levels
    L0 = [(r["dob"], r["g"], r["pc"]) for r in people]
    L1 = [(r["dob"][:4], r["g"], district(r["pc"], r["cc"])) for r in people]
    fine = [("a", band5(r["dob"][:4]), r["g"], district(r["pc"], r["cc"])) for r in people]
    fine_k = Counter(fine)
    coarse = [("b", decade(r["dob"][:4]), r["g"], r["cc"]) for r in people]
    L2_try = [f if fine_k[f] >= K else c for f, c in zip(fine, coarse)]
    l2_k = Counter(L2_try)
    released = [i for i, t in enumerate(L2_try) if l2_k[t] >= K]
    L2 = [L2_try[i] for i in released]
    withheld = len(people) - len(released)

    # ---- write the released UAT file (L2 only); the pseudonym key is never stored
    uat_key = os.urandom(32)
    out = batch_dir / "uat"
    out.mkdir(exist_ok=True)
    with open(out / "uat_person.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["uat_id", "first_name", "last_name", "birth_band", "gender", "area", "salary_band", "currency"])
        for i in released:
            r, t = people[i], L2_try[i]
            uid = "U" + hmac.new(uat_key, r["id"].encode(), hashlib.sha256).hexdigest()[:16]
            fake = random.Random(uid)
            p = pay.get(r["id"])
            band = ""
            if p:
                lo = int(float(p["amount"]) // 5000 * 5000)
                band = f"{lo}-{lo + 4999}"
            w.writerow([uid, fake.choice(FIRST), fake.choice(LAST), t[1], t[2], t[3], band,
                        p["currency"] if p else ""])
    del uat_key

    # ---- attacker: a sample of real employees from the source system
    src_p = {r["PERNR"]: r for r in _read(raw_dir / "PA0002.csv")
             if r["ENDDA"].strip() == "99991231" and r["NACHN"].strip()}
    src_a = {r["PERNR"]: r for r in _read(raw_dir / "PA0006.csv") if r["ENDDA"].strip() == "99991231"}
    pool = sorted(set(src_p) & set(src_a))
    sample = rng.sample(pool, max(1, int(len(pool) * sample_rate)))
    gmap = {"1": "M", "2": "F"}
    idx0, idx1, idx2 = Counter(L0), Counter(L1), Counter(L2)
    hits = [0, 0, 0]
    for pernr in sample:
        p, a = src_p[pernr], src_a[pernr]
        dob = p["GBDAT"].strip()
        dob_iso = f"{dob[:4]}-{dob[4:6]}-{dob[6:]}"
        g = gmap.get(p["GESCH"].strip(), "U")
        pc, cc = a["PSTLZ"].strip().upper(), a["LAND1"].strip().upper()
        hits[0] += idx0[(dob_iso, g, pc)] == 1
        hits[1] += idx1[(dob[:4], g, district(pc, cc))] == 1
        matches = idx2[("a", band5(dob[:4]), g, district(pc, cc))] + idx2[("b", decade(dob[:4]), g, cc)]
        hits[2] += matches == 1

    def level(name, qis, keys_, h, extra=None):
        d = {"quasi_identifiers": qis, "records_released": len(keys_), "reidentified": h,
             "reidentification_rate_pct": round(100 * h / len(sample), 2), **_k_stats(keys_)}
        d.update(extra or {})
        return d

    report = {
        "batch_id": batch_dir.name, "attacker_sample": len(sample), "k_target": K,
        "L0_pseudonymised": level("L0", ["date_of_birth", "gender", "postcode"], L0, hits[0]),
        "L1_simple_masking": level("L1", ["birth_year", "gender", "district"], L1, hits[1]),
        "L2_k_anonymous_uat": level("L2", ["birth_band", "gender", "district or country"], L2, hits[2],
                                    {"records_withheld": withheld}),
    }
    (out / "linkage_report.json").write_text(json.dumps(report, indent=2))
    audit.log("uat_export", batch_dir.name, {lvl: report[lvl]["reidentification_rate_pct"]
                                             for lvl in ("L0_pseudonymised", "L1_simple_masking", "L2_k_anonymous_uat")})
    return report
