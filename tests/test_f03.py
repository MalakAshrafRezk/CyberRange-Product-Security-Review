from app import app


def _login_maya(tmp_path):
    app.config.update(TESTING=True, SECRET_KEY="super-secret-test-key",
                      DATABASE=str(tmp_path / "t.db"))
    c = app.test_client()
    c.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    return c


def test_search_does_not_evaluate_template_expressions(tmp_path):
    c = _login_maya(tmp_path)
    html = c.get("/search", query_string={"q": "{{7*7}}"}).get_data(as_text=True)
    assert "value='49'" not in html      # expression must not be evaluated
    assert "{{7*7}}" in html             # shown as plain text


def test_search_does_not_leak_secret_key(tmp_path):
    c = _login_maya(tmp_path)
    html = c.get("/search", query_string={"q": "{{config.SECRET_KEY}}"}).get_data(as_text=True)
    assert "super-secret-test-key" not in html
    