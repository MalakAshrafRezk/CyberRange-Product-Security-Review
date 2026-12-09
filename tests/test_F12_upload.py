import io, sqlite3
import pytest
from app import app

@pytest.fixture()
def env(tmp_path):
    uploads = tmp_path / "uploads"; uploads.mkdir()
    (tmp_path / "secret.txt").write_text("TOP-SECRET-OUTSIDE-UPLOADS")
    app.config.update(TESTING=True, DATABASE=str(tmp_path / "t.sqlite"), UPLOAD_FOLDER=str(uploads))
    app.test_client().get("/login")
    return {"tmp": tmp_path, "uploads": uploads}

def login(user, pw):
    c = app.test_client()
    c.post("/login", data={"identity": user, "password": pw})
    return c

def admin(): return login("admin", "AdminPass!2026")
def maya():  return login("maya", "MayaPass!2026")

def new_challenge(c, filename, content=b"x"):
    return c.post("/manage/new", content_type="multipart/form-data", data={
        "title": "T", "category": "Web", "description": "d", "points": "10",
        "flag": "f", "hint": "h", "file": (io.BytesIO(content), filename)})

def test_F12_upload_traversal_filename_contained(env):
    new_challenge(admin(), "../evil.txt")
    assert not (env["tmp"] / "evil.txt").exists()

def test_F12_dangerous_extension_rejected(env):
    new_challenge(admin(), "shell.py")
    assert not any(p.suffix == ".py" for p in env["uploads"].iterdir())

def test_F12_download_traversal_blocked(env):
    r = maya().get("/challenge-file/%2e%2e/secret.txt")
    assert b"TOP-SECRET" not in r.data
    assert r.status_code in (400, 403, 404)

def test_F12_legit_upload_and_download_work(env):
    new_challenge(admin(), "bundle.txt", b"hello-evidence")
    con = sqlite3.connect(app.config["DATABASE"])
    name = con.execute("SELECT file_name FROM challenges WHERE file_name IS NOT NULL").fetchone()[0]
    con.close()
    r = maya().get(f"/challenge-file/{name}")
    assert r.status_code == 200 and r.data == b"hello-evidence"
