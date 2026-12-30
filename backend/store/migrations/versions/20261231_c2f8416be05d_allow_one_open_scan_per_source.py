"""allow one open scan per source

Why a migration is required (Day 25): two scans of one source at the same time would double
the load on the client's database and could overwrite each other's inventory. Only the
database can refuse the second one reliably when two requests arrive together.

The unique index covers pending and running scans only; finished scans are not limited. If a
source already has several open scans the index cannot be created and nothing is changed:
cancel the extra scans, then run the migration again.

Revision ID: c2f8416be05d
Revises: a7d35c90e814
Create Date: 2026-12-31 09:30:00+00:00

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c2f8416be05d"
down_revision: str | Sequence[str] | None = "a7d35c90e814"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_index(
        "uq_scans_source_id_open",
        "scans",
        ["source_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('pending', 'running')"),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("uq_scans_source_id_open", table_name="scans")
