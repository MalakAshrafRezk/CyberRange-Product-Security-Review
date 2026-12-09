import pytest

from app import app, db, setup


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "test.db"))
    with app.app_context():
        setup()
    client = app.test_client()
    with client.session_transaction() as s:
        s["user_id"] = 2  # maya, NullPointers
    return client


def submit_with_status(client, status):
    with app.app_context():
        db().execute("UPDATE competitions SET status=? WHERE id=1", (status,))
        db().commit()
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    with app.app_context():
        return db().execute("SELECT COUNT(*) FROM solves").fetchone()[0]


def test_open_competition_accepts_flag(client):
    assert submit_with_status(client, "open") == 1


def test_closed_competition_rejects_flag(client):
    assert submit_with_status(client, "closed") == 0
