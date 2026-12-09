from app import app


def test_profile_cannot_change_role(tmp_path):
    app.config.update(TESTING=True, SECRET_KEY="t", DATABASE=str(tmp_path / "t.db"))
    c = app.test_client()
    c.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    assert c.get("/api/me").json["role"] == "player"

    c.post("/profile", data={"email": "maya@cyberrange.local", "role": "admin"})

    assert c.get("/api/me").json["role"] == "player"
    assert c.get("/manage").status_code == 403