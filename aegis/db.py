from sqlalchemy import inspect, text
from sqlmodel import SQLModel, Session, create_engine, select
from aegis.config import settings
from aegis.security import hash_api_key

_url = settings.database_url
engine = create_engine(_url, pool_pre_ping=True, connect_args={"check_same_thread": False} if _url.startswith("sqlite") else {})


def init_db() -> None:
    from aegis import models  # noqa: F401
    if settings.auto_migrate_dev:
        SQLModel.metadata.create_all(engine)
    # Keep local development databases usable after additive schema changes.
    # Production deployments should still run a real migration tool.
    if not settings.auto_migrate_dev:
        if settings.api_key:
            with Session(engine) as session:
                from aegis.models import User
                user = session.exec(select(User).where(User.owner_id == "local")).first()
                if user is None:
                    session.add(User(id="local", owner_id="local", api_key_hash=hash_api_key(settings.api_key)))
                    session.commit()
        return
    inspector = inspect(engine)
    migrations = {
        "target": [("owner_id", "VARCHAR NOT NULL DEFAULT 'local'")],
        "user": [
            ("owner_id", "VARCHAR"),
            ("api_key_hash", "VARCHAR"),
            ("role", "VARCHAR NOT NULL DEFAULT 'member'"),
            ("active", "BOOLEAN NOT NULL DEFAULT TRUE"),
            ("created_at", "TIMESTAMP"),
        ],
        "scan": [
            ("started_at", "TIMESTAMP"),
            ("lease_expires_at", "TIMESTAMP"),
            ("worker_id", "VARCHAR"),
            ("cancel_requested", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ],
        "finding": [
            ("category", "VARCHAR NOT NULL DEFAULT 'unknown'"),
            ("endpoint", "VARCHAR NOT NULL DEFAULT ''"),
            ("severity_rationale", "VARCHAR"),
            ("remediation", "VARCHAR"),
        ],
    }
    if settings.auto_migrate_dev:
        with engine.begin() as connection:
            for table, columns in migrations.items():
                existing = {column["name"] for column in inspector.get_columns(table)}
                for name, definition in columns:
                    if name not in existing:
                        connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {definition}"))
    if settings.api_key:
        with Session(engine) as session:
            from aegis.models import User
            user = session.exec(select(User).where(User.owner_id == "local")).first()
            if user is None:
                session.add(User(id="local", owner_id="local", api_key_hash=hash_api_key(settings.api_key)))
                session.commit()


def session_scope():
    with Session(engine) as session:
        yield session
