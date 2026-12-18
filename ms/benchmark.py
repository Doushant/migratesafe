"""Scale test: the same ETL with pandas and with Spark at increasing sizes.

Each run happens in a separate process so memory is measured per run.
Reported: rows, seconds, rows/second and the Python process's peak memory
(for Spark the JVM's memory is extra and set by MS_SPARK_DRIVER_MEM).
Results go to benchmark.csv (and benchmark.png if matplotlib is installed).
"""
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

from .generator import generate


def run(tiers, engines, work, raw_hdfs=False):
    work = Path(work)
    results = []
    for n in tiers:
        raw = work / "bench" / f"raw_{n}"
        if not (raw / "_injected.json").exists():
            meta = generate(n, raw)
        else:
            meta = json.loads((raw / "_injected.json").read_text())
        for engine in engines:
            cmd = [sys.executable, "-m", "ms", "etl", "--engine", engine, "--input", str(raw),
                   "--out", str(work / "bench" / "batches"), "--batch-id", f"BENCH_{engine}_{n}", "--json"]
            env = dict(os.environ, MS_AUDIT="off")
            p = subprocess.run(cmd, capture_output=True, text=True, env=env,
                               cwd=str(Path(__file__).resolve().parent.parent))
            if p.returncode != 0:
                results.append({"employees": n, "rows": meta["total_rows"], "engine": engine,
                                "seconds": "", "rows_per_sec": "", "python_peak_mb": "",
                                "status": "FAILED: " + p.stderr.strip().splitlines()[-1][:120]})
                continue
            r = json.loads(p.stdout.strip().splitlines()[-1])
            results.append({"employees": n, "rows": meta["total_rows"], "engine": engine,
                            "seconds": r["seconds"], "rows_per_sec": int(meta["total_rows"] / max(r["seconds"], 1e-9)),
                            "python_peak_mb": r["peak_mb"], "status": "ok"})
            print(f"{engine:6s} {meta['total_rows']:>9,} rows  {r['seconds']:>8.1f} s  peak {r['peak_mb']} MB", flush=True)
    out = work / "bench" / "benchmark.csv"
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0]))
        w.writeheader()
        w.writerows(results)
    _chart(results, work / "bench" / "benchmark.png")
    return out, results


def _chart(results, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    fig, ax = plt.subplots(figsize=(7, 4))
    for engine in sorted({r["engine"] for r in results}):
        pts = [(r["rows"], r["seconds"]) for r in results if r["engine"] == engine and r["status"] == "ok"]
        if pts:
            ax.plot([p[0] for p in pts], [p[1] for p in pts], marker="o", label=engine)
    ax.set_xscale("log")
    ax.set_xlabel("rows in the extract (log scale)")
    ax.set_ylabel("ETL time (seconds)")
    ax.set_title("MigrateSafe ETL: pandas vs Spark (local[2])")
    ax.legend()
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
