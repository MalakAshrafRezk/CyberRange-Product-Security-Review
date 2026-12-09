import os, sqlite3, sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import app as flask_app, setup  # noqa: E402

PASSWORDS = {"admin": "AdminPass!2026", "maya": "MayaPass!2026",
             "omar": "OmarPass!2026", "sara": "SaraPass!2026"}
OLD_SECRET = "cyberrange-dev-secret-change-me"


@pytest.fixture
def app(tmp_path):
    """Fresh, isolated database and upload folder for every test."""
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    flask_app.config.update(TESTING=True,
                            DATABASE=str(tmp_path / "test.sqlite"),
                            UPLOAD_FOLDER=str(uploads))
    with flask_app.app_context():
        setup()
    return flask_app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def login(app):
    """login('maya') -> a test client already logged in as that demo user."""
    def _login(username):
        c = app.test_client()
        r = c.post("/login", data={"identity": username, "password": PASSWORDS[username]})
        assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
        return c
    return _login


@pytest.fixture
def sql(app):
    """Run a query directly on the test database (for checking what really got stored)."""
    def _sql(query, params=(), commit=False):
        conn = sqlite3.connect(app.config["DATABASE"])
        try:
            rows = conn.execute(query, params).fetchall()
            if commit:
                conn.commit()
            return rows
        finally:
            conn.close()
    return _sql
