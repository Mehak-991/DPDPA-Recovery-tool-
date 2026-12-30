"""add row level security

Why a migration is required (Day 25): tenant isolation was enforced by the application's
query filters only. PostgreSQL now enforces it as well.

* Every tenant table gets row-level security and one policy, ``tenant_isolation``: a row is
  visible, and may be written, only when its tenant equals the transaction's
  ``app.tenant_id`` (backend/store/tenancy.py). ``fields`` and ``discovery_staging`` have no
  tenant column and follow the asset or task they belong to.
* Two functions answer what must be known before a tenant is: ``agent_tenant`` (the tenant
  of a client certificate) and ``tenant_directory`` (id and name of every tenant). They run
  with their owner's rights, return nothing else, and nobody may call them until granted.

The table owner is not subject to the policies. They take effect once the application
connects as a login that does not own the tables: run infrastructure/database/roles.sql
after this migration. No data changes, and no existing row becomes invalid.

Revision ID: a7d35c90e814
Revises: 4c1e7a90d2f6
Create Date: 2026-12-31 09:00:00+00:00

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a7d35c90e814"
down_revision: str | Sequence[str] | None = "4c1e7a90d2f6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# NULLIF: once set, a transaction-local setting reads as '' in later transactions.
_CURRENT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"
_POLICIES = {
    "tenants": f"id = {_CURRENT}",
    **dict.fromkeys(
        ("agents", "audit_log", "data_assets", "data_sources", "findings", "scan_tasks", "scans"),
        f"tenant_id = {_CURRENT}",
    ),
    "fields": (
        "EXISTS (SELECT 1 FROM public.data_assets a "  # noqa: S608 - constants only
        f"WHERE a.id = fields.asset_id AND a.tenant_id = {_CURRENT})"
    ),
    "discovery_staging": (
        "EXISTS (SELECT 1 FROM public.scan_tasks t "  # noqa: S608 - constants only
        f"WHERE t.id = discovery_staging.task_id AND t.tenant_id = {_CURRENT})"
    ),
}


def upgrade() -> None:
    """Upgrade schema."""
    for table, condition in _POLICIES.items():
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON public.{table} USING ({condition})")

    # search_path is fixed so that a caller cannot substitute its own objects.
    op.execute(
        """
        CREATE FUNCTION public.agent_tenant(fingerprint text) RETURNS uuid
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $$ SELECT tenant_id FROM public.agents WHERE cert_fingerprint_sha256 = fingerprint $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION public.tenant_directory() RETURNS TABLE (id uuid, name text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $$ SELECT t.id, t.name::text FROM public.tenants t $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION public.agent_tenant(text) FROM PUBLIC")
    op.execute("REVOKE ALL ON FUNCTION public.tenant_directory() FROM PUBLIC")


def downgrade() -> None:
    """Downgrade schema. Removes the database's tenant isolation; no data changes."""
    op.execute("DROP FUNCTION public.tenant_directory()")
    op.execute("DROP FUNCTION public.agent_tenant(text)")
    for table in reversed(_POLICIES):
        op.execute(f"DROP POLICY tenant_isolation ON public.{table}")
        op.execute(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY")
