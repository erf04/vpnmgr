"""Async SQLite database engine, session factory, and initialization."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from vpnmgr.core.config import settings
from vpnmgr.core.models import Base

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine(db_url: str | None = None) -> AsyncEngine:
    global _engine
    if _engine is None:
        url = db_url or settings.database_url
        if url.startswith("sqlite") and ":memory:" not in url:
            path_part = url.split("///", 1)[-1]
            Path(path_part).parent.mkdir(parents=True, exist_ok=True)
        _engine = create_async_engine(url, echo=False, future=True)
    return _engine


def get_session_factory(db_url: str | None = None) -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        engine = get_engine(db_url)
        _session_factory = async_sessionmaker(engine, expire_on_commit=False)
    return _session_factory


def reset_engine() -> None:
    """Reset cached engine/sessionmaker (useful in tests)."""
    global _engine, _session_factory
    _engine = None
    _session_factory = None


async def init_db(db_url: str | None = None) -> None:
    engine = get_engine(db_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


@asynccontextmanager
async def get_session(db_url: str | None = None) -> AsyncIterator[AsyncSession]:
    factory = get_session_factory(db_url)
    async with factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency for database sessions."""
    async with get_session() as session:
        yield session
