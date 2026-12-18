#!/usr/bin/env bash
# setup_vm.sh - Python environment for MigrateSafe (local VM or Azure VM).
# Java 11 or 17 must already be installed (setup_hadoop.sh does this).
# Run from the repository root:   bash scripts/setup_vm.sh            (local VM)
#                                 bash scripts/setup_vm.sh --azure    (adds the Azure SDKs)
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> System packages"
sudo apt-get update -qq
sudo apt-get install -y python3-venv python3-pip git openssl postgresql-client

command -v java >/dev/null || { echo "Java missing: run scripts/setup_hadoop.sh first"; exit 1; }
java -version 2>&1 | head -1

echo "==> Virtual environment in .venv"
python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip -q
./.venv/bin/python -m pip install -q -r requirements.txt
if [ "${1:-}" = "--azure" ]; then
  ./.venv/bin/python -m pip install -q -r requirements-azure.txt
  command -v az >/dev/null || curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash
fi
./.venv/bin/python -c "import pyspark, cryptography, pandas; print('pyspark', pyspark.__version__, '| cryptography', cryptography.__version__, '| pandas', pandas.__version__)"

mkdir -p "$HOME/migratesafe-work"
chmod 700 "$HOME/migratesafe-work"
echo
echo "Done. Activate with:  source .venv/bin/activate"
