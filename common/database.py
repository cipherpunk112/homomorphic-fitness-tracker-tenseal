from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from common.runtime import hosted_on_vercel


def open_database(url: str):
    if url.startswith(("postgres://", "postgresql://")):
        url = "postgresql+psycopg://" + url.split("://", 1)[1]

    # Each Vercel instance can open connections. A managed pooled URL can
    # impose a shared limit across instances.
    if url.startswith("postgresql+psycopg://"):
        return create_engine(
            url, poolclass=NullPool, connect_args={"prepare_threshold": None, "connect_timeout": 10}
        )
    if hosted_on_vercel():
        raise ValueError("Set a PostgreSQL database URL on Vercel")
    engine = create_engine(url, poolclass=NullPool)
    if engine.dialect.name != "sqlite" or not engine.url.database or engine.url.database == ":memory:":
        raise ValueError("Set a PostgreSQL URL or a file-backed SQLite URL")

    @event.listens_for(engine, "connect")
    def enforce_foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys = ON")

    return engine


def upsert(connection, table):
    if connection.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    return insert(table)


def initialize_tables(engine, metadata):
    try:
        metadata.create_all(engine)
    except DBAPIError:
        # Concurrent cold starts can both try the initial CREATE. Only treat
        # the error as recoverable if the complete schema now exists.
        inspector = inspect(engine)
        if not all(inspector.has_table(table.name) for table in metadata.tables.values()):
            raise
