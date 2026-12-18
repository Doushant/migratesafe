"""Single-machine engine (pandas). Baseline for the Spark comparison."""
from collections import Counter
from pathlib import Path

import pandas as pd

from .etl import table_stats, write_table
from .mapping import TABLES, overlap_flags, period_key, shared_value_flags, transform_row


def process(input_dir, out, ctx):
    stats, keyed = {}, []
    for it, spec in TABLES.items():
        path = Path(str(input_dir).replace("file://", "")) / f"{it}.csv"
        if not path.exists():
            continue
        df = pd.read_csv(path, dtype=str, keep_default_na=False)
        read = len(df)
        df = df.apply(lambda s: s.str.strip(" "))   # spaces only, same as Spark trim()
        df = df.drop_duplicates()
        duplicates = read - len(df)
        rows = df.to_dict("records")
        flags = overlap_flags(rows, period_key(it))
        shared = shared_value_flags(it, rows)
        accepted, rejected, reasons = [], [], Counter()
        for row, ov, sh in zip(rows, flags, shared):
            res = transform_row(it, row, ctx, overlap=ov, shared_username=sh)
            if res[0] == "ok":
                accepted.append(res[1])
                keyed.append((res[2], res[3]))
            else:
                rejected.append((row, res[1]))
                reasons[res[1]] += 1
        write_table(out, it, accepted, rejected)
        stats[it] = table_stats(it, read, duplicates, len(accepted), dict(reasons))
    return stats, keyed
