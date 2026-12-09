import sqlite3
import pytest
from app import app

@pytest.fixture()
def env(tmp_path):
    uploads = tmp_path / "uploads"; uploads.mkdir()
    app.config.update(TESTING=True, DATABASE=str(tmp_path / "t.sqlite"), UPLOAD_FOLDER=str(uploads))
    app.test_client().get("/login")

def login(user, pw):
    c = app.test_client()
    c.post("/login", data={"identity": user, "password": pw})
    return c

def maya(): return login("maya", "MayaPass!2026")

def teams_of(user_id):
    con = sqlite3.connect(app.config["DATABASE"])
    rows = con.execute("SELECT team_id FROM members WHERE user_id=?", (user_id,)).fetchall()
    con.close()
    return [r[0] for r in rows]

def test_F17_cannot_join_second_team(env):
    maya().post("/team/join", data={"team_id": 2, "invite_code": "PACKET-2026"})
    assert teams_of(2) == [1]

def test_F17_db_enforces_single_team(env):
    con = sqlite3.connect(app.config["DATABASE"])
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("INSERT INTO members(team_id,user_id) VALUES(2,2)")
    con.close()

def test_F17_new_user_can_join_one_team(env):
    c = app.test_client()
    c.post("/register", data={"username": "newbie", "email": "n@x.io", "password": "Newbie!2026"})
    c.post("/team/join", data={"team_id": 1, "invite_code": "NULL-2026"})
    con = sqlite3.connect(app.config["DATABASE"])
    uid = con.execute("SELECT id FROM users WHERE username='newbie'").fetchone()[0]
    con.close()
    assert teams_of(uid) == [1]
