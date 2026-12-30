"""Alembic environment: loads DATABASE_URL from application settings and the full model
metadata (for autogenerate)."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

import backend.store.models  # noqa: F401  (registers every model on Base.metadata)
from backend.common.config import get_settings
from backend.store.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_url() -> str:
    # An explicit URL (e.g. set programmatically by the integration tests) wins;
    # otherwise use the table owner's login, or DATABASE_URL where one login does it all.
    settings = get_settings()
    url = (
        config.attributes.get("database_url")
        or settings.migration_database_url
        or settings.database_url
    )
    if not url:
        raise RuntimeError("DATABASE_URL is not set. Copy .env.example to .env and configure it.")
    return str(url)


def run_migrations_offline() -> None:
    """Emit SQL to stdout without connecting (alembic upgrade head --sql)."""
    context.configure(
        url=get_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = create_engine(
        get_url(),
        poolclass=pool.NullPool,
        connect_args={"connect_timeout": get_settings().db_connect_timeout},
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
