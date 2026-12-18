"""Spark engine (PySpark, local mode on one VM).

Same rules as the pandas engine; the per-row work is the same Python function
(mapping.transform_row) run inside mapPartitions, so outputs are identical.

What Spark adds:
  - reads the raw zone from HDFS (hdfs://localhost:9000/...) or local files
  - dropDuplicates + a window function (lag over PERNR) for the overlap rule
  - a second window (distinct employees per lower-cased username) for the
    unique-username rule, so the check runs across the whole extract
  - the transform runs in parallel over partitions (local[2] = two cores)
  - writes the curated zone as Parquet (to HDFS when MS_CURATED_URI is set)

Settings (environment):
  MS_SPARK_MASTER      default local[2]
  MS_SPARK_DRIVER_MEM  default 2g
  MS_CURATED_URI       e.g. hdfs://localhost:9000/migratesafe/curated
"""
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

from .etl import table_stats
from .mapping import TABLES, period_key, stored_columns, transform_row

REPO_ROOT = str(Path(__file__).resolve().parent.parent)


def _session(master, batch_id):
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    os.environ["PYTHONPATH"] = REPO_ROOT + os.pathsep + os.environ.get("PYTHONPATH", "")
    from pyspark.sql import SparkSession
    return (SparkSession.builder
            .master(master or os.environ.get("MS_SPARK_MASTER", "local[2]"))
            .appName(f"MigrateSafe-{batch_id}")
            .config("spark.driver.memory", os.environ.get("MS_SPARK_DRIVER_MEM", "2g"))
            .config("spark.sql.shuffle.partitions", "8")
            .config("spark.executorEnv.PYTHONPATH", os.environ["PYTHONPATH"])
            .config("spark.ui.showConsoleProgress", "false")
            .getOrCreate())


def _uri(path):
    s = str(path).rstrip("/")
    return s if "://" in s else "file://" + str(Path(s).resolve())


def _write_single_csv(df, dest, header):
    """Spark writes part files; join them into one CSV with a single header."""
    parts = dest.parent / f".{dest.stem}_parts"
    (df.write.mode("overwrite")
       .option("header", False).option("quote", '"').option("escape", '"')
       .csv(_uri(parts)))
    with open(dest, "w", encoding="utf-8", newline="") as out:
        out.write(",".join(header) + "\n")
        for part in sorted(parts.glob("part-*")):
            with open(part, encoding="utf-8") as f:
                shutil.copyfileobj(f, out)
    shutil.rmtree(parts)


def process(input_dir, out, ctx, master=None):
    from pyspark import StorageLevel
    from pyspark.sql import Window
    from pyspark.sql import functions as F
    from pyspark.sql.types import StringType, StructField, StructType
    from pyspark.sql.utils import AnalysisException

    spark = _session(master, ctx.batch_id)
    spark.sparkContext.setLogLevel("WARN")
    bctx = spark.sparkContext.broadcast(ctx)
    base = _uri(input_dir)
    curated = os.environ.get("MS_CURATED_URI") or _uri(Path(out) / "curated")
    stats, keyed = {}, []

    for it, spec in TABLES.items():
        cols = spec["source"]
        stored = stored_columns(it)
        target = spec["target"]
        schema_in = StructType([StructField(c, StringType()) for c in cols])
        try:
            raw = spark.read.csv(f"{base}/{it}.csv", header=True, schema=schema_in)
        except AnalysisException:
            continue                                     # infotype not present in this extract

        # trim; missing values become '' exactly as in the pandas engine
        df = raw.select([F.coalesce(F.trim(F.col(c)), F.lit("")).alias(c) for c in cols])
        read = df.count()
        dedup = df.dropDuplicates().persist(StorageLevel.MEMORY_AND_DISK)
        duplicates = read - dedup.count()

        series = period_key(it)
        lead = series + ["BEGDA", "ENDDA"]
        order = lead + [c for c in cols if c not in lead]
        w = Window.partitionBy(*series).orderBy(*[F.col(c) for c in order])
        flagged = (dedup.withColumn("_prev_end", F.lag("ENDDA").over(w))
                        .withColumn("_overlap", F.coalesce(F.col("BEGDA") <= F.col("_prev_end"), F.lit(False))))
        rule = spec.get("unique")
        if rule:   # how many different employees use this value (same subtype, case ignored)
            wu = Window.partitionBy(F.col("SUBTY"), F.lower(F.col(rule["column"])))
            flagged = flagged.withColumn(
                "_shared",
                (F.col("SUBTY") == rule["SUBTY"]) & (F.col(rule["column"]) != "") &
                (F.size(F.collect_set("PERNR").over(wu)) > 1))
        else:
            flagged = flagged.withColumn("_shared", F.lit(False))

        def run_partition(rows, it=it, stored=stored, cols=cols):
            c = bctx.value
            for r in rows:
                d = r.asDict()
                ov = bool(d.pop("_overlap"))
                sh = bool(d.pop("_shared"))
                d.pop("_prev_end", None)
                res = transform_row(it, d, c, overlap=ov, shared_username=sh)
                if res[0] == "ok":
                    rec = res[1]
                    yield ("ok", None, res[2]) + tuple(rec.get(k) for k in stored) + (None,) * len(cols)
                else:
                    yield ("bad", res[1], None) + (None,) * len(stored) + tuple(d.get(k) for k in cols)

        schema_out = StructType(
            [StructField(n, StringType()) for n in ["_status", "_reason", "_key"]] +
            [StructField(n, StringType()) for n in stored] +
            [StructField("src_" + n, StringType()) for n in cols])
        result = spark.createDataFrame(flagged.rdd.mapPartitions(run_partition), schema_out) \
                      .persist(StorageLevel.MEMORY_AND_DISK)

        ok = result.filter(F.col("_status") == "ok")
        bad = result.filter(F.col("_status") == "bad")
        reasons = Counter({r["_reason"]: r["count"] for r in bad.groupBy("_reason").count().collect()})
        accepted = ok.count()
        keyed.extend((r["_key"], r["rec_hash"]) for r in ok.select("_key", "rec_hash").toLocalIterator())

        _write_single_csv(ok.select(*stored), Path(out) / "load" / f"{target}.csv", stored)
        _write_single_csv(bad.select(*[F.col("src_" + c).alias(c) for c in cols], F.col("_reason")),
                          Path(out) / "quarantine" / f"{it}.csv", cols + ["reason"])
        ok.select(*stored).write.mode("overwrite").parquet(f"{curated}/{ctx.batch_id}/{target}")

        stats[it] = table_stats(it, read, duplicates, accepted, dict(reasons))
        result.unpersist()
        dedup.unpersist()

    spark.stop()
    return stats, keyed
