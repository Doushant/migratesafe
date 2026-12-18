# MigrateSafe

A secure, verifiable migration pipeline for HR data: a synthetic SAP HCM extract is cleaned,
mapped to an Employee Central-style model, pseudonymised, encrypted and loaded into PostgreSQL,
and the migration is **proven** complete and unchanged with per-record hashes, a Merkle root
and an Ed25519-signed manifest.

CST4067 Cloud and Big Data Technologies coursework, Middlesex University (M01081595).
Built and tested on a local VirtualBox Ubuntu VM, then deployed to an Azure VM.

## Pipeline

```
generate (SAP infotypes, seed 42, known faults)
  -> raw zone: HDFS (local VM) or private Blob -> HDFS (Azure)
  -> Spark ETL: trim, de-duplicate, overlap check (window lag), unique usernames (window),
       validate (dates, IBAN mod-97, phone country code, pay range), split surname prefixes,
       map SAP -> EC, PERNR -> HMAC pseudonym, SHA-256 per record, AES-256-GCM per field (AAD)
  -> curated zone (Parquet) + load files + quarantine + hashes.csv
  -> Merkle root -> Ed25519-signed manifest (data key wrapped by an RSA-3072 KEK: file or Key Vault)
  -> verified load (refused if the manifest does not verify)
  -> reconciliation (decrypt, re-hash, missing / extra / changed, root match) -> owner approval
  -> access model in PostgreSQL: roles, column privileges, row-level security, masked views
  -> masked UAT copy + linkage attack (re-identification rate, k-anonymity)
  -> hash-chained, append-only audit log
```

## Quick start (on the VM)

```bash
bash scripts/setup_hadoop.sh            # Java 11 + Hadoop 3.3.6 (single node)
bash scripts/setup_vm.sh                # .venv with PySpark, cryptography, pandas
bash scripts/setup_db.sh                # PostgreSQL, TLS-only, schema, roles, ~/.pgpass
source .venv/bin/activate
python -m ms keys init                  # KEK, HMAC key, signing key (passphrase protected)
python -m pytest -q tests               # unit tests + Spark/pandas parity
bash scripts/run_demo.sh 10000          # end to end, ~110k rows
```

Every command: `python -m ms --help`.

| Command | Does |
| --- | --- |
| `generate --employees N` | synthetic extract (~13 rows per employee) with injected faults |
| `etl --engine spark\|pandas --input DIR_or_hdfs://` | transform, hash, encrypt, sign |
| `verify BATCH_DIR` | check signature, root, file digests, counts |
| `load [--replace] BATCH_DIR` | verified, all-or-nothing load |
| `reconcile BATCH_DIR` | prove target == source; locates every difference |
| `approve BATCH_ID` | data owner signs off a reconciled batch |
| `access-test` | 20 expected-vs-actual role tests |
| `uat BATCH_DIR` | masked UAT copy + linkage test |
| `decrypt-demo BATCH_ID` | owner decrypts own company's bank data; moved ciphertext fails |
| `keys init\|show\|rotate\|revoke` | envelope keys, rotation, revocation |
| `audit verify\|flush` | check the hash chain / send spooled events |
| `benchmark --tiers 1000,10000,90000` | pandas vs Spark scale test |
| `mapreduce/run_profile.sh NAME BATCH_DIR` | Hadoop Streaming row count, cross-checked with the Spark manifest |

## Migration rules from practice

Rules added from SAP HCM -> Employee Central project experience (`ms/mapping.py`):

| Rule | Infotype | Outcome |
|---|---|---|
| Surname prefix (van, van der, de, ten ...) typed into NACHN moves to its own field | PA0002 | corrected, `name_prefix` |
| Phone numbers must carry the country code (E.164); `00` becomes `+`, `(0)` is dropped | PA0105, phone subtype | `phone_no_country_code` |
| A username (subtype 0001) identifies exactly one employee, case ignored | PA0105 | `duplicate_username` (all rows sharing it) |
| Subtypes without a mapping are refused, not guessed | PA0105 | `unmapped_subtype` |
| Pay must be above 0 and at most 1,000,000 | PA0008 | `amount_out_of_range` |

The phone subtype differs between clients (often a custom 9xxx subtype), so it is a setting:
`MS_PHONE_SUBTYPES` (default `9002`, comma-separated). The database repeats the username rule as a
unique index on current usernames.

## Configuration (environment)

`MS_KEY_PROVIDER` local|azure · `MS_KEY_DIR` (default ~/migratesafe-keys) · `MS_KEK_PASS` ·
`MS_WORK` (default ~/migratesafe-work) · `MS_KEYVAULT_URL`, `MS_KEYVAULT_KEY` (Azure) ·
`MS_SPARK_MASTER` (local[2]) · `MS_SPARK_DRIVER_MEM` (2g) · `MS_CURATED_URI` (hdfs://...) ·
`MS_PHONE_SUBTYPES` (9002).
Database connections use libpq service names from `~/.pg_service.conf`; passwords live only in
`~/.pgpass` (mode 600). Nothing secret is in this repository.

## Acknowledgements

Course material: CST4067 labs (Weeks 2-12). Libraries: Apache Spark/PySpark, Apache Hadoop,
PostgreSQL, pyca/cryptography, pandas. Merkle construction follows RFC 6962; signatures RFC 8032;
AES-GCM NIST SP 800-38D; HMAC RFC 2104. GenAI (Claude) was used under the module's AMBER category;
see the GenAI log in the report.
