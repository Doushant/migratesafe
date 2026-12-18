#!/usr/bin/env bash
# run_profile.sh - MapReduce row count over the HDFS raw zone, compared with the Spark manifest.
#   bash mapreduce/run_profile.sh <name-in-hdfs> <batch_dir>
set -euo pipefail
cd "$(dirname "$0")"
NAME="${1:?raw extract name in HDFS}"; BATCH="${2:?batch folder with manifest.json}"
OUT="/migratesafe/profile/$NAME"
hdfs dfs -rm -r -f -skipTrash "$OUT" >/dev/null 2>&1 || true
chmod +x profile_mapper.py profile_reducer.py
hadoop jar "$HADOOP_HOME"/share/hadoop/tools/lib/hadoop-streaming-*.jar \
  -files profile_mapper.py,profile_reducer.py \
  -input "/migratesafe/raw/$NAME" -output "$OUT" \
  -mapper profile_mapper.py -reducer profile_reducer.py
hdfs dfs -cat "$OUT/part-*" | sort > /tmp/mr_counts.txt
python3 - "$BATCH/manifest.json" /tmp/mr_counts.txt <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))["tables"]
mr = dict(l.split("\t") for l in open(sys.argv[2]).read().split("\n") if l)
ok = True
print(f"{'infotype':9s} {'MapReduce':>10s} {'Spark read':>11s}")
for it, t in m.items():
    same = int(mr.get(it, -1)) == t["read"]
    ok &= same
    print(f"{it:9s} {mr.get(it, '-'):>10s} {t['read']:>11d}  {'PASS' if same else 'FAIL'}")
print("MapReduce and Spark agree on every input count" if ok else "MISMATCH")
sys.exit(0 if ok else 1)
PY
