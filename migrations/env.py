from __future__ import annotations

from logging.config import fileConfig

from alembic import context

from app.db import DATABASE_CONNECT_TIMEOUT_SECONDS, DATABASE_URL


config = context.config
sqlalchemy_url = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
config.set_main_option("sqlalchemy.url", sqlalchemy_url.replace("%", "%%"))
if config.config_file_name:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = None


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    from sqlalchemy import create_engine, pool

    connectable = create_engine(
        config.get_main_option("sqlalchemy.url"),
        connect_args={"connect_timeout": DATABASE_CONNECT_TIMEOUT_SECONDS},
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            # Wait before Alembic reads the current head. A concurrently starting
            # API or standby must discover the peer's committed migration.
            connection.exec_driver_sql("SELECT pg_advisory_xact_lock(134783315, 8)")
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
