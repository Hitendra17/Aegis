from sqlmodel import SQLModel, Session, create_engine
from aegis.config import settings

_url = settings.database_url
engine = create_engine(_url, pool_pre_ping=True, connect_args={"check_same_thread": False} if _url.startswith("sqlite") else {})


def init_db() -> None:
    from aegis import models  # noqa: F401
    SQLModel.metadata.create_all(engine)


def session_scope():
    with Session(engine) as session:
        yield session
