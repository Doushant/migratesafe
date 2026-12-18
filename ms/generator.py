"""Synthetic SAP HCM infotype generator (no real people, fixed seed).

Writes one CSV per infotype in SAP field names and formats (YYYYMMDD dates,
open-ended 99991231), plus `_injected.json` listing every data fault that was
deliberately injected. The ETL must catch exactly these faults; the tests check
that it does.

About 7 rows per employee: --employees 1500 ~ 10k rows, 15000 ~ 100k,
150000 ~ 1M rows.
"""
import csv
import json
import random
from datetime import date, timedelta
from pathlib import Path

from .mapping import OPEN_END, TABLES, iban_check_digits

FIRST = ["Aarav", "Amelia", "Anaya", "Arjun", "Ava", "Chloe", "Daniel", "Devika", "Elena", "Emma",
         "Ethan", "Fatima", "Grace", "Hannah", "Isaac", "Ishaan", "Jade", "Kavya", "Liam", "Lucas",
         "Maya", "Mia", "Noah", "Nadia", "Oliver", "Priya", "Rahul", "Riya", "Sofia", "Tariq",
         "Vikram", "Yasmin", "Zara", "Kevin", "Nathalie", "Jean", "Marie", "Sanjay", "Aisha", "Leo"]
LAST = ["Appadoo", "Bhugun", "Brown", "Chen", "Dookun", "Dupont", "Evans", "Gopee", "Hassan",
        "Jones", "Khan", "Lam", "Leclerc", "Martin", "Moreau", "Naidoo", "Patel", "Ramdin",
        "Ramgoolam", "Seegoolam", "Singh", "Smith", "Taylor", "Thomas", "Wilson", "Wong", "Ally",
        "Beeharry", "Bernard", "Clarke", "Durand", "Hurry", "Jugnauth", "Lebon", "Mohit", "Nunkoo",
        "Petit", "Roberts", "Sookun", "Walker"]
STREETS = ["Royal Road", "Main Street", "Church Lane", "Rue Desforges", "Avenue des Palmes",
           "Station Road", "High Street", "Coastal Road", "Rue Victoria", "Park Avenue"]
COMPANIES = [  # code, currency, country, cities, weight
    ("MU01", "MUR", "MU", ["Port Louis", "Ebene", "Curepipe", "Quatre Bornes", "Rose Hill"], 0.5),
    ("GB01", "GBP", "GB", ["London", "Manchester", "Leeds", "Bristol", "Hendon"], 0.3),
    ("FR01", "EUR", "FR", ["Paris", "Lyon", "Marseille", "Lille", "Nantes"], 0.2),
]
GRADES = {f"G{i}": (18000 + 9000 * i, 26000 + 12000 * i) for i in range(1, 10)}
ORG_UNITS = [f"{50000000 + i}" for i in range(1, 41)]
POSITIONS = [f"{60000000 + i}" for i in range(1, 121)]


def d(x):
    return x.strftime("%Y%m%d")


GB_OUTWARD = {"London": ["NW4", "N1", "E14"], "Manchester": ["M1", "M14", "M20"], "Leeds": ["LS1", "LS6", "LS11"],
              "Bristol": ["BS1", "BS8", "BS16"], "Hendon": ["NW4", "NW7", "HA8"]}


def _postcode(rng, country, city, city_index):
    """Postcodes cluster by city/district, as real ones do (matters for the linkage test)."""
    if country == "GB":
        L = "ABDEFGHJLNPQRSTUWXYZ"
        return f"{rng.choice(GB_OUTWARD[city])} {rng.randint(1, 9)}{rng.choice(L)}{rng.choice(L)}"
    district = 110 + 40 * city_index + 10 * rng.randint(0, 2)
    return f"{district}{rng.randint(0, 99):02d}"


def _iban(rng, country):
    if country == "GB":
        bban = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(4)) + \
               "".join(str(rng.randint(0, 9)) for _ in range(14))
    elif country == "FR":
        bban = "".join(str(rng.randint(0, 9)) for _ in range(23))
    else:  # MU: 4 letters + 19 digits + currency
        bban = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(4)) + \
               "".join(str(rng.randint(0, 9)) for _ in range(19)) + "MUR"
    return country + iban_check_digits(country, bban) + bban


def _periods(rng, start, n):
    """n consecutive validity periods from `start`, the last one open-ended."""
    today = date(2026, 12, 1)
    span = (today - start).days
    if n > 1 and span > 30 * n:
        cuts = sorted(rng.sample(range(10, span - 10), n - 1))
    else:
        cuts, n = [], 1
    out, begin = [], start
    for c in cuts:
        end = start + timedelta(days=c)
        out.append((begin, end))
        begin = end + timedelta(days=1)
    out.append((begin, None))
    return out


def generate(employees, out_dir, seed=42, dirty=0.002):
    rng = random.Random(seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = {it: [] for it in TABLES}

    for i in range(employees):
        pernr = f"{10000000 + i:08d}"
        code, cur, country, cities, _ = rng.choices(COMPANIES, weights=[c[4] for c in COMPANIES])[0]
        hire = date(2005, 1, 1) + timedelta(days=rng.randint(0, 7300))
        dob = date(1960, 1, 1) + timedelta(days=rng.randint(0, 15700))
        first, last = rng.choice(FIRST), rng.choice(LAST)
        gender = rng.choice("12")

        def end(e):
            return OPEN_END if e is None else d(e)

        for b, e in _periods(rng, hire, rng.randint(1, 4)):
            rows["PA0001"].append([pernr, d(b), end(e), code, rng.choice(ORG_UNITS), rng.choice(POSITIONS)])
        for k, (b, e) in enumerate(_periods(rng, hire, rng.randint(1, 2))):
            ln = last if k == 0 else rng.choice(LAST)          # e.g. a name change
            rows["PA0002"].append([pernr, d(b), end(e), ln, first, d(dob), gender, country])
        for b, e in _periods(rng, hire, rng.randint(1, 3)):
            ci = rng.randrange(len(cities))
            rows["PA0006"].append([pernr, d(b), end(e), "1", f"{rng.randint(1, 250)} {rng.choice(STREETS)}",
                                   cities[ci], _postcode(rng, country, cities[ci], ci), country])
        grade = rng.choice(list(GRADES))
        low, high = GRADES[grade]
        pay = rng.randint(low, high)
        for b, e in _periods(rng, hire, rng.randint(2, 5)):
            rows["PA0008"].append([pernr, d(b), end(e), grade, f"{pay:.2f}", cur])
            pay = int(pay * rng.uniform(1.01, 1.08))
        for b, e in _periods(rng, hire, rng.randint(1, 2)):
            rows["PA0009"].append([pernr, d(b), end(e), f"{rng.randint(1000, 9999)}",
                                   f"{rng.randint(10**9, 10**10 - 1)}", _iban(rng, country)])
        if rng.random() < 0.05:
            rows["PA0004"].append([pernr, d(hire), OPEN_END, f"{rng.randint(1, 5):02d}",
                                   str(rng.choice([10, 20, 30, 50, 70, 100]))])

    injected = _inject_faults(rng, rows, dirty)

    counts = {}
    for it, spec in TABLES.items():
        path = out / f"{it}.csv"
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(spec["source"])
            w.writerows(rows[it])
        counts[it] = len(rows[it])
    meta = {"employees": employees, "seed": seed, "dirty": dirty, "rows": counts,
            "total_rows": sum(counts.values()), "injected": injected}
    (out / "_injected.json").write_text(json.dumps(meta, indent=2))
    return meta


def _inject_faults(rng, rows, rate):
    """Inject known faults into distinct rows; return how many of each per table."""
    inj = {"duplicate": {}, "bad_iban": 0, "missing_NACHN": 0, "overlapping_period": 0, "whitespace": 0}
    if rate <= 0:
        return inj

    def pick(table, k, used):
        cand = [i for i in range(len(rows[table])) if i not in used]
        chosen = rng.sample(cand, min(k, len(cand)))
        used.update(chosen)
        return chosen

    n = lambda t: max(1, int(len(rows[t]) * rate))
    used = {t: set() for t in rows}

    for i in pick("PA0009", n("PA0009"), used["PA0009"]):         # single-digit change
        r = rows["PA0009"][i]
        iban = r[5]
        pos = rng.randrange(4, len(iban))
        while not iban[pos].isdigit():
            pos = rng.randrange(4, len(iban))
        r[5] = iban[:pos] + str((int(iban[pos]) + rng.randint(1, 9)) % 10) + iban[pos + 1:]
        inj["bad_iban"] += 1
    for i in pick("PA0002", n("PA0002"), used["PA0002"]):         # missing surname
        rows["PA0002"][i][3] = ""
        inj["missing_NACHN"] += 1
    for i in pick("PA0006", n("PA0006"), used["PA0006"]):         # stray whitespace (must be accepted)
        rows["PA0006"][i][4] = "  " + rows["PA0006"][i][4] + " "
        inj["whitespace"] += 1
    # overlapping period: a second pay record starting inside an existing one
    cand = [i for i, r in enumerate(rows["PA0008"]) if i not in used["PA0008"]
            and (r[2] == OPEN_END or (date(int(r[2][:4]), int(r[2][4:6]), int(r[2][6:])) -
                                      date(int(r[1][:4]), int(r[1][4:6]), int(r[1][6:]))).days >= 3)]
    for i in rng.sample(cand, min(n("PA0008"), len(cand))):
        used["PA0008"].add(i)
        r = rows["PA0008"][i]
        b = date(int(r[1][:4]), int(r[1][4:6]), int(r[1][6:])) + timedelta(days=1)
        rows["PA0008"].append([r[0], d(b), r[2], r[3], f"{float(r[4]) * 1.5:.2f}", r[5]])
        inj["overlapping_period"] += 1
    for t in ("PA0001", "PA0006"):                                # exact duplicates
        k = n(t)
        for i in pick(t, k, used[t]):
            rows[t].append(list(rows[t][i]))
        inj["duplicate"][t] = k
    return inj
