"""F-10: the same correct flag must score only once per team."""


def _score(sql, team_id):
    return sql("SELECT COALESCE(SUM(points_awarded),0) FROM solves WHERE team_id=?", (team_id,))[0][0]


def test_resubmitting_same_flag_does_not_add_points(login, sql):
    maya = login("maya")
    for _ in range(3):
        maya.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    assert _score(sql, 1) == 100
    assert sql("SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1")[0][0] == 1


def test_teammate_resubmission_does_not_add_points(login, sql):
    login("omar").post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    login("omar").post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    assert _score(sql, 2) == 100


def test_different_challenges_still_score_separately(login, sql):
    maya = login("maya")
    maya.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    maya.post("/submit/2", data={"flag": "flag{metadata_matters}"})
    assert _score(sql, 1) == 250


def test_wrong_flag_scores_nothing(login, sql):
    login("maya").post("/submit/1", data={"flag": "flag{nope}"})
    assert _score(sql, 1) == 0
