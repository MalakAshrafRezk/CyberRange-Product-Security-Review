"""F-07: IDOR / BOLA on /api/team/<id>/activity."""


def _omar_solves_cookie_crumbs(login):
    omar = login("omar")
    omar.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    return omar


def test_other_team_cannot_read_activity(login):
    _omar_solves_cookie_crumbs(login)
    r = login("maya").get("/api/team/2/activity")  # maya is in team 1, omar in team 2
    assert r.status_code == 403
    assert "flag{cookie_crumbs}" not in r.get_data(as_text=True)


def test_own_team_can_read_activity(login):
    omar = _omar_solves_cookie_crumbs(login)
    r = omar.get("/api/team/2/activity")
    assert r.status_code == 200 and r.get_json()[0]["username"] == "omar"


def test_admin_can_read_any_team_activity(login):
    _omar_solves_cookie_crumbs(login)
    assert login("admin").get("/api/team/2/activity").status_code == 200
