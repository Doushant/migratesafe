#!/usr/bin/env bash
# hdfs_ingest.sh - copy a raw extract into the HDFS raw zone and prove it arrived intact.
#   bash scripts/hdfs_ingest.sh <local_extract_folder> <name>
# Result: hdfs://localhost:9000/migratesafe/raw/<name>/PA00xx.csv, owner-only (700)
set -euo pipefail
SRC="${1:?local extract folder}"
NAME="${2:?name for this extract, e.g. extract_1m}"
DEST="/migratesafe/raw/$NAME"

hdfs dfs -mkdir -p /migratesafe/raw /migratesafe/curated
hdfs dfs -chmod 700 /migratesafe
hdfs dfs -rm -r -f -skipTrash "$DEST" >/dev/null 2>&1 || true
hdfs dfs -mkdir -p "$DEST"
hdfs dfs -put "$SRC"/PA*.csv "$DEST"/

echo "==> Verify every file: SHA-256 locally vs SHA-256 of the bytes read back from HDFS"
fail=0
for f in "$SRC"/PA*.csv; do
  b=$(basename "$f")
  local_sum=$(sha256sum "$f" | cut -d' ' -f1)
  hdfs_sum=$(hdfs dfs -cat "$DEST/$b" | sha256sum | cut -d' ' -f1)
  if [ "$local_sum" = "$hdfs_sum" ]; then echo "PASS  $b  $local_sum"; else echo "FAIL  $b"; fail=1; fi
done
hdfs dfs -ls "$DEST"
hdfs dfs -du -h "$DEST"
echo
echo "Spark input URI: hdfs://localhost:9000$DEST"
exit $fail
