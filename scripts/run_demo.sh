#!/usr/bin/env bash
# run_demo.sh - the whole pipeline end to end (use it for the demonstration video).
#   bash scripts/run_demo.sh [employees]        default 10000 (~110k rows)
# Needs: keys created (python -m ms keys init), database set up (scripts/setup_db.sh),
#        Hadoop running (start-dfs.sh) for the HDFS step; MS_KEK_PASS may be exported.
set -euo pipefail
cd "$(dirname "$0")/.."
source .venv/bin/activate
N="${1:-10000}"
W="${MS_WORK:-$HOME/migratesafe-work}"
BATCH="DEMO_$(date -u +%Y%m%dT%H%M%SZ)"
[ -n "${MS_KEK_PASS:-}" ] || { read -r -s -p "Key passphrase: " MS_KEK_PASS; echo; export MS_KEK_PASS; }

say() { printf '\n\033[1m=== %s\033[0m\n' "$*"; }

say "1. Generate a synthetic SAP HCM extract ($N employees, seed 42, known faults injected)"
python -m ms generate --employees "$N" --out "$W/raw/$BATCH"

if [ -n "${MS_BLOB_ACCOUNT:-}" ]; then
  say "2. Azure: upload to private Blob (managed identity), verify, then into the HDFS raw zone"
  bash scripts/blob_ingest.sh "$W/raw/$BATCH" "$BATCH"
else
  say "2. Ingest into the HDFS raw zone and verify the bytes"
  bash scripts/hdfs_ingest.sh "$W/raw/$BATCH" "$BATCH"
fi

say "3. Spark ETL: clean, map SAP->EC, pseudonymise, hash, encrypt, Merkle root, sign"
MS_CURATED_URI="hdfs://localhost:9000/migratesafe/curated" \
  python -m ms etl --engine spark --input "hdfs://localhost:9000/migratesafe/raw/$BATCH" --batch-id "$BATCH"
B="$W/batches/$BATCH"

say "4. Verify the signed manifest, then load (refused if anything changed)"
python -m ms verify "$B"
python -m ms load --replace "$B"

say "5. Reconcile: decrypt, re-hash and compare every record with the signed source"
python -m ms reconcile "$B" | tail -6

say "6. Access control: roles, column privileges, row-level security, masked views"
python -m ms access-test

say "7. Data owner approves; decrypts own company's bank data; moved ciphertext rejected"
python -m ms approve "$BATCH"
python -m ms decrypt-demo "$BATCH"

say "8. Masked UAT copy + linkage attack"
python -m ms uat "$B" --raw "$W/raw/$BATCH" | python -c "import json,sys; r=json.load(sys.stdin); [print(f'{k:22s} re-identified {r[k][\"reidentification_rate_pct\"]:6.2f}%   min k = {r[k][\"min_k\"]}') for k in r if k.startswith('L')]"

say "9. Audit log: hash chain verified by the auditor"
python -m ms audit verify --tail 12
