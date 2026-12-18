-- MigrateSafe target database: Employee Central-style effective-dated tables,
-- migration-control tables and a hash-chained, append-only audit log.
-- Run as the postgres superuser:
--   sudo -u postgres psql -d migratesafe -v ON_ERROR_STOP=1 < sql/01_schema.sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------- migration control
CREATE TABLE IF NOT EXISTS mig_batch (
  batch_id      text PRIMARY KEY,
  loaded_at     timestamptz NOT NULL DEFAULT now(),
  engine        text NOT NULL,
  record_count  integer NOT NULL,
  merkle_root   text NOT NULL CHECK (merkle_root ~ '^[0-9a-f]{64}$'),
  signing_key   text NOT NULL,
  signature     text NOT NULL,
  wrapped_dek   text NOT NULL,          -- data key, wrapped by the KEK (never the plain key)
  kek_id        text NOT NULL,
  status        text NOT NULL DEFAULT 'loaded'
                CHECK (status IN ('loaded', 'reconciled', 'failed', 'approved')),
  approved_by   text,
  approved_at   timestamptz
);

CREATE TABLE IF NOT EXISTS mig_manifest (
  batch_id            text REFERENCES mig_batch,
  infotype            text,
  target_table        text NOT NULL,
  rows_read           integer NOT NULL,
  duplicates_removed  integer NOT NULL,
  accepted            integer NOT NULL,
  quarantined         integer NOT NULL,
  PRIMARY KEY (batch_id, infotype)
);

CREATE TABLE IF NOT EXISTS mig_recon (
  batch_id      text REFERENCES mig_batch,
  checked_at    timestamptz NOT NULL DEFAULT now(),
  checked_by    text NOT NULL DEFAULT session_user,
  source_count  integer NOT NULL,
  target_count  integer NOT NULL,
  missing       integer NOT NULL,
  extra         integer NOT NULL,
  changed       integer NOT NULL,
  target_root   text NOT NULL,
  roots_match   boolean NOT NULL,
  report        jsonb,
  PRIMARY KEY (batch_id, checked_at)
);

-- ---------------------------------------------------------------- target (EC-style)
CREATE TABLE IF NOT EXISTS emp_job (
  person_id     text NOT NULL,                 -- HMAC pseudonym, never the SAP PERNR
  start_date    date NOT NULL,
  end_date      date CHECK (end_date IS NULL OR end_date >= start_date),
  company_code  text NOT NULL,
  org_unit      text NOT NULL,
  position      text NOT NULL,
  rec_hash      text NOT NULL CHECK (rec_hash ~ '^[0-9a-f]{64}$'),
  batch_id      text NOT NULL REFERENCES mig_batch,
  PRIMARY KEY (person_id, start_date)
);
CREATE INDEX IF NOT EXISTS emp_job_company ON emp_job (company_code);

CREATE TABLE IF NOT EXISTS per_personal (
  person_id     text NOT NULL,
  start_date    date NOT NULL,
  end_date      date CHECK (end_date IS NULL OR end_date >= start_date),
  last_name     text NOT NULL,
  name_prefix   text,                          -- van, van der, de ... (kept apart from the surname)
  first_name    text NOT NULL,
  date_of_birth date NOT NULL,
  gender        char(1) NOT NULL CHECK (gender IN ('M', 'F', 'U')),
  nationality   char(2),
  rec_hash      text NOT NULL CHECK (rec_hash ~ '^[0-9a-f]{64}$'),
  batch_id      text NOT NULL REFERENCES mig_batch,
  PRIMARY KEY (person_id, start_date)
);

CREATE TABLE IF NOT EXISTS per_address (
  person_id     text NOT NULL,
  start_date    date NOT NULL,
  end_date      date CHECK (end_date IS NULL OR end_date >= start_date),
  address_type  text NOT NULL,
  street        text NOT NULL,
  city          text NOT NULL,
  postcode      text,
  country       char(2) NOT NULL,
  rec_hash      text NOT NULL CHECK (rec_hash ~ '^[0-9a-f]{64}$'),
  batch_id      text NOT NULL REFERENCES mig_batch,
  PRIMARY KEY (person_id, start_date)
);

CREATE TABLE IF NOT EXISTS emp_compensation (
  person_id     text NOT NULL,
  start_date    date NOT NULL,
  end_date      date CHECK (end_date IS NULL OR end_date >= start_date),
  pay_grade     text NOT NULL,
  amount        numeric(12,2) NOT NULL CHECK (amount > 0),
  currency      char(3) NOT NULL,
  rec_hash      text NOT NULL CHECK (rec_hash ~ '^[0-9a-f]{64}$'),
  batch_id      text NOT NULL REFERENCES mig_batch,
  PRIMARY KEY (person_id, start_date)
);

CREATE TABLE IF NOT EXISTS emp_payment_info (          -- bank details: ciphertext only
  person_id          text NOT NULL,
  start_date         date NOT NULL,
  end_date           date CHECK (end_date IS NULL OR end_date >= start_date),
  bank_key           text NOT NULL,
  account_number_ct  text NOT NULL CHECK (account_number_ct LIKE 'v1.%'),
  iban_ct            text NOT NULL CHECK (iban_ct LIKE 'v1.%'),
  rec_hash           text NOT NULL CHECK (rec_hash ~ '^[0-9a-f]{64}$'),
  batch_id           text NOT NULL REFERENCES mig_batch,
  PRIMARY KEY (person_id, start_date)
);

CREATE TABLE IF NOT EXISTS emp_disability (            -- GDPR Art. 9 special category: ciphertext only
  person_id            text NOT NULL,
  start_date           date NOT NULL,
  end_date             date CHECK (end_date IS NULL OR end_date >= start_date),
  challenge_group_ct   text NOT NULL CHECK (challenge_group_ct LIKE 'v1.%'),
  degree_pct_ct        text NOT NULL CHECK (degree_pct_ct LIKE 'v1.%'),
  rec_hash             text NOT NULL CHECK (rec_hash ~ '^[0-9a-f]{64}$'),
  batch_id             text NOT NULL REFERENCES mig_batch,
  PRIMARY KEY (person_id, start_date)
);

ALTER TABLE per_personal ADD COLUMN IF NOT EXISTS name_prefix text;   -- databases created before the rule

CREATE TABLE IF NOT EXISTS per_communication (         -- SAP IT0105: username and phone
  person_id        text NOT NULL,
  start_date       date NOT NULL,
  end_date         date CHECK (end_date IS NULL OR end_date >= start_date),
  comm_type        text NOT NULL CHECK (comm_type IN ('username', 'phone')),
  username         text,
  phone_number_ct  text CHECK (phone_number_ct IS NULL OR phone_number_ct LIKE 'v1.%'),
  rec_hash         text NOT NULL CHECK (rec_hash ~ '^[0-9a-f]{64}$'),
  batch_id         text NOT NULL REFERENCES mig_batch,
  PRIMARY KEY (person_id, start_date, comm_type),
  CHECK ((comm_type = 'username') = (username IS NOT NULL)),
  CHECK ((comm_type = 'phone') = (phone_number_ct IS NOT NULL))
);
-- second line of defence for the unique-username rule: one current holder per username
CREATE UNIQUE INDEX IF NOT EXISTS per_communication_username
  ON per_communication (lower(username)) WHERE comm_type = 'username' AND end_date IS NULL;

-- which company codes each data-owner role may see (used by row-level security)
CREATE TABLE IF NOT EXISTS ms_owner_scope (
  role_name     text NOT NULL,
  company_code  text NOT NULL,
  PRIMARY KEY (role_name, company_code)
);

-- ---------------------------------------------------------------- audit log
CREATE TABLE IF NOT EXISTS audit_log (
  id        bigserial PRIMARY KEY,
  ts        timestamptz NOT NULL DEFAULT now(),
  actor     text NOT NULL DEFAULT session_user,
  action    text NOT NULL,
  batch_id  text,
  details   jsonb,
  prev_hash bytea,
  row_hash  bytea
);

CREATE OR REPLACE FUNCTION audit_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE p bytea;
BEGIN
  PERFORM pg_advisory_xact_lock(4067);            -- one writer at a time keeps the chain linear
  NEW.actor := session_user;                      -- the caller cannot fake who acted
  NEW.ts    := now();                             -- or back-date the entry
  SELECT row_hash INTO p FROM audit_log ORDER BY id DESC LIMIT 1;
  NEW.prev_hash := COALESCE(p, '\x00'::bytea);
  NEW.row_hash  := digest(NEW.prev_hash || convert_to(
        extract(epoch FROM NEW.ts)::text || '|' || NEW.actor || '|' || NEW.action || '|' ||
        COALESCE(NEW.batch_id, '') || '|' || COALESCE(NEW.details::text, ''), 'UTF8'), 'sha256');
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_audit_chain ON audit_log;
CREATE TRIGGER trg_audit_chain BEFORE INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_chain();
