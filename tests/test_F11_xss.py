import pytest
from app import app

XSS = "<script>alert(1)</script>"

@pytest.fixture()
def env(tmp_path):
    uploads = tmp_path / "uploads"; uploads.mkdir()
    app.config.update(TESTING=True, DATABASE=str(tmp_path / "t.sqlite"), UPLOAD_FOLDER=str(uploads))
    app.test_client().get("/login")

def login(user, pw):
    c = app.test_client()
    c.post("/login", data={"identity": user, "password": pw})
    return c

def maya():  return login("maya", "MayaPass!2026")
def sara():  return login("sara", "SaraPass!2026")

def new_challenge(c, desc):
    return c.post("/manage/new", content_type="multipart/form-data", data={
        "title": "T", "category": "Web", "description": desc,
        "points": "10", "flag": "f", "hint": "h"})

def test_F11_challenge_description_escaped(env):
    new_challenge(sara(), XSS)
    m = maya()
    for url in ("/competition/1", "/challenge/5"):
        body = m.get(url).data
        assert XSS.encode() not in body
        assert b"&lt;script&gt;" in body

def test_F11_announcement_escaped(env):
    sara().post("/manage/announcement", data={"title": "t", "body": XSS})
    assert XSS.encode() not in maya().get("/dashboard").data

def test_F11_search_reflection_escaped(env):
    assert XSS.encode() not in maya().get("/search", query_string={"q": XSS}).data
