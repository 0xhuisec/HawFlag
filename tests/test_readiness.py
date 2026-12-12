"""开打前配置体检 readiness.check。"""
from hawflag.readiness import check


def _llm(pid, key=True):
    return {"id": pid, "kind": "llm", "api_key_set": key}


def _agent(pid):
    return {"id": pid, "kind": "agent"}


def test_no_usable_model():
    r = check([_llm("a", key=False)], {"solver": "a"}, {})
    assert {"level": "error", "code": "no_usable_model"} in r


def test_agent_counts_as_usable():
    r = check([_agent("cc")], {"solver": "cc", "pool": ["x"]}, {"reinforce": True})
    assert not any(w["code"] in ("no_usable_model", "solver_not_usable") for w in r)


def test_solver_not_usable_but_others_exist():
    r = check([_llm("a", key=False), _llm("b")], {"solver": "a", "pool": ["b"]}, {"reinforce": True})
    codes = [w["code"] for w in r]
    assert "solver_not_usable" in codes and "no_usable_model" not in codes
    assert "profiles_missing_key" in codes


def test_profiles_missing_key_count():
    r = check([_llm("a"), _llm("b", key=False), _llm("c", key=False)],
              {"solver": "a", "pool": ["b"]}, {"reinforce": True})
    mk = [w for w in r if w["code"] == "profiles_missing_key"]
    assert mk and mk[0]["n"] == 2


def test_reinforce_off_suppresses_empty_pool():
    r = check([_llm("a")], {"solver": "a", "pool": []}, {"reinforce": False})
    codes = [w["code"] for w in r]
    assert "reinforce_off" in codes and "empty_pool" not in codes


def test_empty_pool_when_reinforce_on():
    r = check([_llm("a")], {"solver": "a", "pool": []}, {"reinforce": True})
    assert any(w["code"] == "empty_pool" for w in r)


def test_low_max_steps():
    r = check([_llm("a")], {"solver": "a", "pool": ["x"]}, {"reinforce": True, "max_steps": 20})
    lm = [w for w in r if w["code"] == "low_max_steps"]
    assert lm and lm[0]["n"] == 20


def test_healthy_config_has_no_warnings():
    r = check([_llm("a"), _agent("cc")], {"solver": "a", "pool": ["cc"]},
              {"reinforce": True, "max_steps": 80})
    assert r == []
