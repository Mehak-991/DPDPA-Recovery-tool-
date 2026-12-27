"""add asset inventory

Why a migration is required (Day 20, asset inventory pilot): discovered assets must be
kept across scans, and a result must be accepted completely or not at all.

* ``data_assets`` gains ``last_seen_at``, ``last_scan_id``, ``missing_since`` and
  ``source_modified_at``.
* ``scan_tasks`` gains ``result_asset_count`` and ``result_truncated`` (set together, and
  only on a completed task).
* ``discovery_staging`` holds the uploaded batches of a running task until the agent
  confirms the complete list.

Everything is additive and nullable: no backfill, and existing rows stay valid.

Downgrade drops only what this revision adds. ``data_assets`` rows are kept, but their
last-seen, missing and source-modified information is lost, so back up first.

Revision ID: 4c1e7a90d2f6
Revises: 9b6be5e34db2
Create Date: 2026-12-27 09:00:00+00:00

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "4c1e7a90d2f6"
down_revision: str | Sequence[str] | None = "9b6be5e34db2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "data_assets", sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("data_assets", sa.Column("last_scan_id", sa.Uuid(), nullable=True))
    op.add_column(
        "data_assets", sa.Column("missing_since", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "data_assets", sa.Column("source_modified_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_foreign_key(
        op.f("fk_data_assets_last_scan_id_scans"),
        "data_assets",
        "scans",
        ["last_scan_id"],
        ["id"],
        ondelete="SET NULL",
    )

    op.add_column("scan_tasks", sa.Column("result_asset_count", sa.Integer(), nullable=True))
    op.add_column("scan_tasks", sa.Column("result_truncated", sa.Boolean(), nullable=True))
    op.create_check_constraint(
        op.f("ck_scan_tasks_result_complete"),
        "scan_tasks",
        "(result_asset_count IS NULL) = (result_truncated IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_scan_tasks_result_of_completed_task"),
        "scan_tasks",
        "result_asset_count IS NULL OR (status = 'completed' AND result_asset_count >= 0)",
    )

    op.create_table(
        "discovery_staging",
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("attempt", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("path", sa.String(length=160), nullable=False),
        sa.Column(
            "asset_type",
            sa.Enum(
                "table",
                "view",
                "collection",
                "file",
                "object",
                "other",
                name="staged_asset_type",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("source_modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("attempt >= 1", name=op.f("ck_discovery_staging_attempt_positive")),
        sa.CheckConstraint(
            "size_bytes IS NULL OR size_bytes >= 0",
            name=op.f("ck_discovery_staging_size_bytes_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["scan_tasks.id"],
            name=op.f("fk_discovery_staging_task_id_scan_tasks"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("task_id", "attempt", "path", name=op.f("pk_discovery_staging")),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("discovery_staging")
    op.drop_constraint(op.f("ck_scan_tasks_result_of_completed_task"), "scan_tasks", type_="check")
    op.drop_constraint(op.f("ck_scan_tasks_result_complete"), "scan_tasks", type_="check")
    op.drop_column("scan_tasks", "result_truncated")
    op.drop_column("scan_tasks", "result_asset_count")
    op.drop_constraint(op.f("fk_data_assets_last_scan_id_scans"), "data_assets", type_="foreignkey")
    op.drop_column("data_assets", "source_modified_at")
    op.drop_column("data_assets", "missing_since")
    op.drop_column("data_assets", "last_scan_id")
    op.drop_column("data_assets", "last_seen_at")
