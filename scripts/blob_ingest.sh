#!/usr/bin/env bash
# blob_ingest.sh - AZURE VM only: raw extract -> private Blob container -> back to the VM -> HDFS.
# Authenticates with the VM's managed identity (no keys, no passwords).
#   bash scripts/blob_ingest.sh <local_extract_folder> <name>
set -euo pipefail
SRC="${1:?local extract folder}"
NAME="${2:?name}"
: "${MS_BLOB_ACCOUNT:?set MS_BLOB_ACCOUNT (see azure_setup.sh output)}"

az login --identity --allow-no-subscriptions -o none
echo "==> Upload to https://$MS_BLOB_ACCOUNT.blob.core.windows.net/raw/$NAME/ (Entra ID auth)"
az storage blob upload-batch --account-name "$MS_BLOB_ACCOUNT" --auth-mode login \
  -d raw --destination-path "$NAME" -s "$SRC" --pattern 'PA*.csv' --overwrite -o none
az storage blob list --account-name "$MS_BLOB_ACCOUNT" --auth-mode login -c raw --prefix "$NAME/" \
  --query "[].{name:name, bytes:properties.contentLength}" -o table

echo "==> Download again and compare SHA-256 (proves the cloud copy is intact)"
DL=$(mktemp -d)
az storage blob download-batch --account-name "$MS_BLOB_ACCOUNT" --auth-mode login \
  -s raw --pattern "$NAME/PA*.csv" -d "$DL" -o none
fail=0
for f in "$SRC"/PA*.csv; do
  b=$(basename "$f")
  if cmp -s "$f" "$DL/$NAME/$b"; then echo "PASS  $b  $(sha256sum "$f" | cut -c1-16)..."; else echo "FAIL  $b"; fail=1; fi
done
[ $fail -eq 0 ] || exit 1

echo "==> Into HDFS from the downloaded Blob copy"
bash "$(dirname "$0")/hdfs_ingest.sh" "$DL/$NAME" "$NAME"
