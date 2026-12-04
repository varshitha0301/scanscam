import pytest

from app import create_app


@pytest.fixture
def app():
    return create_app({
        "TESTING": True,
        "DATABASE_URL": "sqlite:///:memory:",
        "SECRET_KEY": "test-only",
    })


@pytest.fixture
def client(app):
    return app.test_client()
