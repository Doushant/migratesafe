"""MigrateSafe - secure, verifiable HR-data migration pipeline (CST4067).

Package layout
--------------
canonical  canonical form + per-record SHA-256
merkle     Merkle root and inclusion proofs (RFC 6962 style domain separation)
crypto     AES-256-GCM field encryption, HMAC pseudonyms, Ed25519 signatures
keys       key-encryption-key providers (local RSA-3072 file or Azure Key Vault)
mapping    SAP HCM infotype -> Employee Central mapping, validation, transform
generator  synthetic SAP HCM data generator (seeded, with injected data faults)
engine_*   the same transform run with pandas or with Spark
manifest   signed batch manifest
db         thin psql wrapper (connection by pg_service names, no passwords in code)
loader     verified load into PostgreSQL
reconcile  source-vs-target proof (missing / extra / changed, Merkle root match)
uat        masked UAT copy + linkage (re-identification) test
audit      hash-chained audit log (PostgreSQL, with a local spool when offline)
"""
__version__ = "1.0.0"
