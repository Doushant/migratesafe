-- MigrateSafe access model: least privilege, enforced by PostgreSQL itself.
--   RBAC (roles + grants), column privileges, row-level security (RLS),
--   masked / aggregated views, and an append-only audit log.
-- Run as postgres AFTER 01_schema.sql (safe to run again):
--   sudo -u postgres psql -d migratesafe -v ON_ERROR_STOP=1 < sql/02_security.sql
-- Passwords for the LOGIN roles are set by scripts/setup_db.sh, never in this file.

DO $$
DECLARE r text;
BEGIN
  -- service accounts (LOGIN) and job roles (NOLOGIN)
  FOREACH r IN ARRAY ARRAY['ms_loader', 'ms_reconciler', 'ms_auditor', 'ms_owner_mu'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN', r);
    END IF;
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ms_tester') THEN
    CREATE ROLE ms_tester LOGIN NOINHERIT;   -- has no rights until it SETs a role
  END IF;
  FOREACH r IN ARRAY ARRAY['ms_consultant', 'ms_payroll', 'ms_data_owner', 'ms_owner_gb', 'ms_owner_fr'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN', r);
    END IF;
  END LOOP;
END $$;

GRANT ms_data_owner TO ms_owner_mu, ms_owner_gb, ms_owner_fr;
GRANT ms_consultant, ms_payroll, ms_auditor, ms_owner_mu, ms_owner_gb, ms_owner_fr,
      ms_loader, ms_reconciler TO ms_tester;

INSERT INTO ms_owner_scope VALUES ('ms_owner_mu', 'MU01'), ('ms_owner_gb', 'GB01'), ('ms_owner_fr', 'FR01')
ON CONFLICT DO NOTHING;

-- default deny: nobody gets anything implicitly
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ms_loader, ms_reconciler, ms_auditor, ms_consultant, ms_payroll, ms_data_owner;

-- ---------------------------------------------------------------- loader
GRANT INSERT, TRUNCATE ON emp_job, per_personal, per_address, emp_compensation,
      emp_payment_info, emp_disability, per_communication TO ms_loader;
GRANT SELECT, INSERT ON mig_batch, mig_manifest TO ms_loader;
GRANT UPDATE (wrapped_dek, kek_id) ON mig_batch TO ms_loader;        -- key rotation only
GRANT INSERT ON audit_log TO ms_loader;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO ms_loader, ms_reconciler, ms_data_owner;

-- ---------------------------------------------------------------- reconciler
GRANT SELECT ON emp_job, per_personal, per_address, emp_compensation,
      emp_payment_info, emp_disability, per_communication, mig_batch, mig_manifest TO ms_reconciler;
GRANT INSERT, SELECT ON mig_recon TO ms_reconciler;
GRANT UPDATE (status) ON mig_batch TO ms_reconciler;
GRANT INSERT ON audit_log TO ms_reconciler;

-- ---------------------------------------------------------------- auditor: the log only
GRANT SELECT ON audit_log, mig_batch, mig_manifest, mig_recon TO ms_auditor;

-- ---------------------------------------------------------------- payroll: column privileges
GRANT SELECT (person_id, start_date, end_date, pay_grade, amount, currency) ON emp_compensation TO ms_payroll;
GRANT SELECT (person_id, start_date, end_date, company_code, org_unit) ON emp_job TO ms_payroll;

-- ---------------------------------------------------------------- data owners: their company only (RLS)
GRANT SELECT ON emp_job, per_personal, per_address, emp_compensation,
      emp_payment_info, emp_disability, per_communication, ms_owner_scope, mig_batch, mig_recon TO ms_data_owner;
GRANT UPDATE (status, approved_by, approved_at) ON mig_batch TO ms_data_owner;
GRANT INSERT ON audit_log TO ms_data_owner;

-- ---------------------------------------------------------------- row-level security
ALTER TABLE emp_job          ENABLE ROW LEVEL SECURITY;
ALTER TABLE per_personal     ENABLE ROW LEVEL SECURITY;
ALTER TABLE per_address      ENABLE ROW LEVEL SECURITY;
ALTER TABLE emp_compensation ENABLE ROW LEVEL SECURITY;
ALTER TABLE emp_payment_info ENABLE ROW LEVEL SECURITY;
ALTER TABLE emp_disability   ENABLE ROW LEVEL SECURITY;
ALTER TABLE per_communication ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['emp_job', 'per_personal', 'per_address', 'emp_compensation',
                           'emp_payment_info', 'emp_disability', 'per_communication'] LOOP
    EXECUTE format('DROP POLICY IF EXISTS loader_all ON %I', t);
    EXECUTE format('CREATE POLICY loader_all ON %I FOR ALL TO ms_loader USING (true) WITH CHECK (true)', t);
    EXECUTE format('DROP POLICY IF EXISTS reconciler_read ON %I', t);
    EXECUTE format('CREATE POLICY reconciler_read ON %I FOR SELECT TO ms_reconciler USING (true)', t);
    EXECUTE format('DROP POLICY IF EXISTS owner_company ON %I', t);
    IF t = 'emp_job' THEN
      EXECUTE 'CREATE POLICY owner_company ON emp_job FOR SELECT TO ms_data_owner USING (
                 company_code IN (SELECT company_code FROM ms_owner_scope WHERE role_name = current_user))';
    ELSE
      EXECUTE format('CREATE POLICY owner_company ON %I FOR SELECT TO ms_data_owner USING (
                 EXISTS (SELECT 1 FROM emp_job j WHERE j.person_id = %I.person_id
                         AND j.company_code IN (SELECT company_code FROM ms_owner_scope
                                                WHERE role_name = current_user)))', t, t);
    END IF;
  END LOOP;
END $$;

DROP POLICY IF EXISTS payroll_read ON emp_compensation;
CREATE POLICY payroll_read ON emp_compensation FOR SELECT TO ms_payroll USING (true);
DROP POLICY IF EXISTS payroll_read ON emp_job;
CREATE POLICY payroll_read ON emp_job FOR SELECT TO ms_payroll USING (true);

-- ---------------------------------------------------------------- masked and aggregated views
-- Views run with their owner's rights and expose only the columns below.
CREATE OR REPLACE VIEW v_person_masked AS
  SELECT person_id,
         left(last_name, 1) || '***'               AS last_name_masked,
         left(first_name, 1) || '.'                AS first_initial,
         date_part('year', date_of_birth)::int     AS birth_year,
         gender, nationality
  FROM per_personal WHERE end_date IS NULL;

CREATE OR REPLACE VIEW v_job_current AS
  SELECT person_id, company_code, org_unit, position FROM emp_job WHERE end_date IS NULL;

-- payroll totals with small-cell suppression (Week 9 idea, enforced in the database)
CREATE OR REPLACE VIEW v_payroll_summary AS
  SELECT j.company_code, j.org_unit, c.currency,
         CASE WHEN count(*) >= 3 THEN count(*) END           AS headcount,
         CASE WHEN count(*) >= 3 THEN sum(c.amount) END      AS total_pay,
         count(*) < 3                                        AS suppressed
  FROM emp_job j
  JOIN emp_compensation c ON c.person_id = j.person_id AND c.end_date IS NULL
  WHERE j.end_date IS NULL
  GROUP BY j.company_code, j.org_unit, c.currency;

GRANT SELECT ON v_person_masked, v_job_current TO ms_consultant;
GRANT SELECT ON v_payroll_summary TO ms_payroll;

-- ---------------------------------------------------------------- audit log is append-only for everyone
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM PUBLIC, ms_loader, ms_reconciler, ms_auditor,
       ms_data_owner, ms_consultant, ms_payroll;
