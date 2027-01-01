"""Process-wide sync engines for short blocking API work."""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

_engines: dict[str, Engine] = {}
_factories: dict[str, sessionmaker[Session]] = {}


def sync_session_factory(database_url: str) -> sessionmaker[Session]:
    factory = _factories.get(database_url)
    if factory is None:
        engine = create_engine(database_url, pool_pre_ping=True)
        factory = sessionmaker(bind=engine, expire_on_commit=False)
        _engines[database_url] = engine
        _factories[database_url] = factory
    return factory


def reset_sync_engines() -> None:
    for engine in _engines.values():
        engine.dispose()
    _engines.clear()
    _factories.clear()
