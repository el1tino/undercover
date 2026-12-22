"""Shared fixtures for API route tests.

Requires the `api` extra (fastapi, sqlalchemy). The `client` fixture
defers all fastapi/sqlalchemy imports to when it actually runs (rather
than importing them at module level here) and calls
`pytest.importorskip` inside the fixture body -- doing that at
conftest *module* level instead escapes as a hard collection error
rather than a clean per-test skip, since this file is loaded as an
initial conftest before pytest's skip machinery is fully set up. The
test modules that use this fixture each call `pytest.importorskip("fastapi")` at
their own module level, which is the supported way to skip a whole
test file.
"""

import pytest


@pytest.fixture()
def client(monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("sqlalchemy")

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from undercover.api import database
    from undercover.api.server import app

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    # Swap the module-level engine rather than only overriding get_db: the
    # app's lifespan calls init_db() on it, which would otherwise create
    # ./undercover.db in whatever directory the tests run from.
    monkeypatch.setattr(database, "_engine", engine)
    monkeypatch.setattr(
        database,
        "_session_factory",
        sessionmaker(bind=engine, autoflush=False, autocommit=False),
    )

    with TestClient(app) as test_client:
        yield test_client
    engine.dispose()
