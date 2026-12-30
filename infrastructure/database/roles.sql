-- Database logins of the Central Discovery Core (Day 25).
--
-- Who runs it:  a PostgreSQL superuser (for example "postgres"), connected to the Core's
--               database. Works in psql and in pgAdmin's Query Tool.
-- When:         after `alembic upgrade head`, and again after any later migration that adds
--               a table. Repeating it is safe.
-- What it does: creates the logins below if they are missing, makes dpdpa_owner the owner of
--               the Core's tables and functions, and grants each login only what it needs.
--               It reads and changes no rows. Everything happens in one transaction.
--
--   dpdpa_owner  owns the tables; used only to run migrations
--   dpdpa_app    the API: one tenant at a time, audit log add and read only
--   dpdpa_ops    the maintenance scheduler and the admin command line: one tenant at a time,
--                and may list the tenants
--
-- Passwords are not set here, so that none is ever saved in a file. A new login cannot
-- connect until a superuser gives it one (psql: \password dpdpa_owner; pgAdmin: Login/Group
-- Roles > the login > Properties > Definition).

BEGIN;

DO $$
DECLARE
    login text;
    item  record;
BEGIN
    IF to_regclass('public.alembic_version') IS NULL OR to_regclass('public.audit_log') IS NULL
    THEN
        RAISE EXCEPTION 'database % is not a Core database: nothing was changed',
            current_database();
    END IF;
    IF to_regprocedure('public.tenant_directory()') IS NULL THEN
        RAISE EXCEPTION 'run "alembic upgrade head" first: nothing was changed';
    END IF;

    FOREACH login IN ARRAY ARRAY['dpdpa_owner', 'dpdpa_app', 'dpdpa_ops'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = login) THEN
            EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE', login);
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname IN ('dpdpa_app', 'dpdpa_ops')
          AND (rolsuper OR rolbypassrls OR pg_has_role(oid, 'dpdpa_owner', 'MEMBER'))
    ) THEN
        RAISE EXCEPTION 'dpdpa_app and dpdpa_ops must not be superusers, bypass row-level '
            'security or be members of dpdpa_owner: nothing was changed';
    END IF;

    GRANT USAGE, CREATE ON SCHEMA public TO dpdpa_owner;

    -- Only the Core's own objects, never other objects somebody keeps in this schema.
    FOR item IN
        SELECT c.oid::regclass AS name FROM pg_class c
        WHERE c.relnamespace = 'public'::regnamespace AND c.relname IN (
            'agents', 'alembic_version', 'audit_log', 'data_assets', 'data_sources',
            'discovery_staging', 'fields', 'findings', 'scan_tasks', 'scans', 'tenants')
    LOOP
        EXECUTE format('ALTER TABLE %s OWNER TO dpdpa_owner', item.name);
        EXECUTE format('REVOKE ALL ON TABLE %s FROM PUBLIC, dpdpa_app, dpdpa_ops', item.name);
    END LOOP;
    ALTER FUNCTION public.agent_tenant(text) OWNER TO dpdpa_owner;
    ALTER FUNCTION public.tenant_directory() OWNER TO dpdpa_owner;
END
$$;

REVOKE ALL ON SCHEMA public FROM dpdpa_app, dpdpa_ops;
GRANT USAGE ON SCHEMA public TO dpdpa_app, dpdpa_ops;
REVOKE ALL ON FUNCTION public.agent_tenant(text), public.tenant_directory()
    FROM PUBLIC, dpdpa_app, dpdpa_ops;

GRANT SELECT ON public.alembic_version TO dpdpa_app, dpdpa_ops;

-- The audit log can be added to and read. Nobody but the owner can change or delete it.
GRANT SELECT, INSERT ON public.audit_log TO dpdpa_app, dpdpa_ops;

-- API
GRANT SELECT ON public.tenants TO dpdpa_app;
GRANT SELECT, UPDATE ON public.data_sources TO dpdpa_app;
GRANT SELECT, INSERT, UPDATE
    ON public.agents, public.scans, public.scan_tasks, public.data_assets,
       public.fields, public.findings
    TO dpdpa_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.discovery_staging TO dpdpa_app;
GRANT EXECUTE ON FUNCTION public.agent_tenant(text) TO dpdpa_app;

-- Maintenance scheduler and admin command line
GRANT SELECT, INSERT ON public.tenants TO dpdpa_ops;
GRANT SELECT, INSERT, UPDATE ON public.data_sources TO dpdpa_ops;
GRANT SELECT, UPDATE ON public.agents, public.scans, public.scan_tasks TO dpdpa_ops;
GRANT SELECT, DELETE ON public.discovery_staging TO dpdpa_ops;
GRANT EXECUTE ON FUNCTION public.tenant_directory() TO dpdpa_ops;

COMMIT;
