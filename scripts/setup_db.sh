#!/usr/bin/env bash
# setup_db.sh - PostgreSQL for MigrateSafe on this VM (local VirtualBox VM or Azure VM).
#
#  - installs PostgreSQL, keeps it on localhost only, forces TLS for TCP logins
#  - creates the database, the schema (sql/01) and the access model (sql/02)
#  - gives each LOGIN role a random password, stored ONLY in ~/.pgpass (mode 600)
#  - writes ~/.pg_service.conf so code connects by service name, e.g. "service=ms_loader"
#
# Run from the repository root as your normal user:   bash scripts/setup_db.sh
# Rerunning is safe; add --reset to drop and recreate the database (deletes all loaded data).
set -euo pipefail
cd "$(dirname "$0")/.."

DB="${MS_DB:-migratesafe}"
PG_HOST="${MS_PG_HOST:-127.0.0.1}"
PG_PORT="${MS_PG_PORT:-5432}"
PSQL_ADMIN="${PSQL_ADMIN:-sudo -u postgres psql}"     # how to reach postgres as the superuser
LOGIN_ROLES=(ms_loader ms_reconciler ms_auditor ms_owner_mu ms_tester)

step() { printf '\n==> %s\n' "$*"; }
admin() { $PSQL_ADMIN -X -q -v ON_ERROR_STOP=1 "$@"; }

if [ "${SKIP_INSTALL:-0}" != "1" ]; then
  step "1/5 Install PostgreSQL"
  sudo apt-get update -qq
  sudo apt-get install -y postgresql postgresql-contrib
  sudo systemctl enable --now postgresql

  step "2/5 TLS only for TCP logins, localhost only"
  HBA=$(admin -At -c "SHOW hba_file;")
  sudo cp -n "$HBA" "$HBA.orig" || true
  sudo sed -i -E 's/^host(\s+all\s+all\s+(127\.0\.0\.1\/32|::1\/128))/hostssl\1/' "$HBA"
  echo "listen_addresses: $(admin -At -c 'SHOW listen_addresses;')   ssl: $(admin -At -c 'SHOW ssl;')"
  sudo systemctl reload postgresql
fi

step "3/5 Database and schema"
if [ "${1:-}" = "--reset" ]; then
  read -r -p "Drop database $DB and ALL loaded data? Type yes: " ok
  [ "$ok" = "yes" ] && admin -d postgres -c "DROP DATABASE IF EXISTS $DB;"
fi
if [ "$(admin -d postgres -At -c "SELECT 1 FROM pg_database WHERE datname = '$DB';")" != "1" ]; then
  admin -d postgres -c "CREATE DATABASE $DB;"
fi
admin -d "$DB" < sql/01_schema.sql
admin -d "$DB" < sql/02_security.sql

step "4/5 Passwords for the login roles (kept only in ~/.pgpass)"
touch "$HOME/.pgpass"; chmod 600 "$HOME/.pgpass"
for r in "${LOGIN_ROLES[@]}"; do
  pw=$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)
  admin -d "$DB" -v r="$r" -v pw="$pw" <<'SQL'
ALTER ROLE :"r" PASSWORD :'pw';
SQL
  grep -v "^$PG_HOST:$PG_PORT:$DB:$r:" "$HOME/.pgpass" > "$HOME/.pgpass.tmp" || true
  printf '%s:%s:%s:%s:%s\n' "$PG_HOST" "$PG_PORT" "$DB" "$r" "$pw" >> "$HOME/.pgpass.tmp"
  mv "$HOME/.pgpass.tmp" "$HOME/.pgpass"; chmod 600 "$HOME/.pgpass"
done

step "5/5 Connection services in ~/.pg_service.conf"
{
  for r in "${LOGIN_ROLES[@]}"; do
    printf '[%s]\nhost=%s\nport=%s\ndbname=%s\nuser=%s\nsslmode=%s\n\n' \
      "$r" "$PG_HOST" "$PG_PORT" "$DB" "$r" "${MS_PG_SSLMODE:-require}"
  done
} > "$HOME/.pg_service.conf"
chmod 600 "$HOME/.pg_service.conf"

for r in "${LOGIN_ROLES[@]}"; do
  printf '%-14s ' "$r"
  psql "service=$r" -X -At -c "SELECT 'connected, TLS=' || ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid();"
done
echo
echo "Done. Passwords are in ~/.pgpass (600), never in the code. Test: psql service=ms_auditor"
