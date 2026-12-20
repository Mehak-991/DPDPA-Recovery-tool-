"""add task leases and agent health

Why a migration is required: task leases (Day 14) must be shared by every Core process
and enforced by the database, so ``scan_tasks`` gains ``lease_expires_at`` with CHECKs
tying a lease to agent ownership (a lease exists exactly while the task is ``claimed``
or ``running``, and always ends after the claim). A partial index serves the recovery
scan for expired leases. ``agents`` gains a stored ``health_status`` and
``health_changed_at`` so health transitions can be detected and audited once.

Data backfill: tasks already ``claimed``/``running`` when this runs receive a fresh
default lease (300 seconds from migration time, never earlier than their claim) so the
new CHECK holds and existing owners are not recovered instantly. Existing agents start
as ``unreachable`` until their next check-in or heartbeat, or the next health pass.

Downgrade drops only what this revision adds; no historical revision is modified.

Revision ID: 9b6be5e34db2
Revises: 82cfbcd04bad
Create Date: 2026-12-20 07:30:48.858981+00:00

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "9b6be5e34db2"
down_revision: str | Sequence[str] | None = "82cfbcd04bad"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OPEN = "status IN ('claimed', 'running')"


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "agents",
        sa.Column(
            "health_status", sa.String(length=32), server_default="unreachable", nullable=False
        ),
    )
    op.create_check_constraint(
        op.f("ck_agents_agent_health"),
        "agents",
        "health_status IN ('active', 'inactive', 'unreachable')",
    )
    op.add_column(
        "agents", sa.Column("health_changed_at", sa.DateTime(timezone=True), nullable=True)
    )

    op.add_column(
        "scan_tasks", sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.execute(
        "UPDATE scan_tasks "
        "SET lease_expires_at = GREATEST(now(), claimed_at) + interval '300 seconds' "
        "WHERE status IN ('claimed', 'running')"
    )
    op.create_check_constraint(
        op.f("ck_scan_tasks_lease_matches_ownership"),
        "scan_tasks",
        f"({_OPEN}) = (lease_expires_at IS NOT NULL)",
    )
    op.create_check_constraint(
        op.f("ck_scan_tasks_lease_after_claim"),
        "scan_tasks",
        "lease_expires_at IS NULL OR lease_expires_at > claimed_at",
    )
    op.create_index(
        "ix_scan_tasks_open_lease_expires_at",
        "scan_tasks",
        ["lease_expires_at"],
        unique=False,
        postgresql_where=sa.text(_OPEN),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        "ix_scan_tasks_open_lease_expires_at",
        table_name="scan_tasks",
        postgresql_where=sa.text(_OPEN),
    )
    op.drop_constraint(op.f("ck_scan_tasks_lease_after_claim"), "scan_tasks", type_="check")
    op.drop_constraint(op.f("ck_scan_tasks_lease_matches_ownership"), "scan_tasks", type_="check")
    op.drop_column("scan_tasks", "lease_expires_at")
    op.drop_constraint(op.f("ck_agents_agent_health"), "agents", type_="check")
    op.drop_column("agents", "health_changed_at")
    op.drop_column("agents", "health_status")
