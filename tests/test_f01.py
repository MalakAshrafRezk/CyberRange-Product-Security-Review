from app import app
from werkzeug.security import generate_password_hash

def test_sqli_login_blocked(tmp_path):
    app.config.update(TESTING=True, SECRET_KEY="t", DATABASE=str(tmp_path / "t.db"))
    c = app.test_client()
    h = generate_password_hash("attacker123")
    payload = "' UNION SELECT 1,'x','y','%s','admin' --" % h
    c.post("/login", data={"identity": payload, "password": "attacker123"})
    assert c.get("/api/me").status_code == 302