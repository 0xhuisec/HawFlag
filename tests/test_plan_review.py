"""增援分方向（planner）与审查角色（reviewer）：全部用假客户端，不调真实模型。"""
import asyncio
import json
import os
import tempfile
import time

import ctfswarm.engine as engine_mod
from ctfswarm import webconfig
from ctfswarm.agents import planner, reviewer
from ctfswarm.agents.base import AgentResult
from ctfswarm.config import (Config, LLMEndpoint, ModelProfile, Models, Routing, RuntimeConfig,
                             SwarmConfig)
from ctfswarm.engine import Swarm, _accepts_kw
from ctfswarm.llm import LLMResult
from ctfswarm.models import Challenge, Status
from ctfswarm.paths import BUILTIN_SKILLS_DIR


class FakeAux:
    """冒充 PooledLLMClient：按顺序返回预设回复（或抛出异常），并像池一样计量。"""
    def __init__(self, replies, cost=0.01):
        self.replies = list(replies)
        self.calls = []
        self.session_prompt = self.session_completion = 0
        self.session_cost = 0.0
        self.main_model = "cheap"
        self._cost = cost

    async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
        self.calls.append(messages)
        r = self.replies.pop(0) if self.replies else "{}"
        if isinstance(r, BaseException):
            raise r
        if callable(r):
            r = await r()
        self.session_prompt += 100
        self.session_completion += 20
        self.session_cost += self._cost
        return LLMResult(content=r, prompt_tokens=100, completion_tokens=20, model="cheap", cost_usd=self._cost)


def _cfg(**sw):
    tmp = tempfile.mkdtemp()
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(concurrency=1, **sw),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


async def _triage(cs, client, bb_, **k):
    for c in cs:
        if c.status == Status.PENDING:
            await bb_.update_challenge(c.id, status=Status.TRIAGED, difficulty="easy", priority=10)


PLAN_JSON = '```json\n{"direction": "先看 /admin 的 SQL 注入", "avoid": ["爆破登录", "XSS"], "subgoal": "拿到管理员密码哈希"}\n```'


# ================= planner =================
async def test_planner_parses_json_and_formats():
    c = FakeAux([PLAN_JSON])
    ch = Challenge(id=1, name="web1", category="web", description="login page")
    plan = await planner.propose_direction(c, ch, digests=["试过爆破"], findings=[],
                                           live_directions=[{"agent": "solver-1", "model": "m", "direction": "XSS"}],
                                           rejected_flags=["flag{no}"])
    assert plan == {"direction": "先看 /admin 的 SQL 注入", "avoid": ["爆破登录", "XSS"], "subgoal": "拿到管理员密码哈希"}
    prompt = c.calls[0][1]["content"]
    assert "XSS" in prompt and "flag{no}" in prompt and "试过爆破" in prompt
    text = planner.format_plan(plan)
    assert text.startswith("先看 /admin") and "拿到管理员密码哈希" in text and "爆破登录" in text


async def test_planner_falls_back_silently():
    ch = Challenge(id=1, name="c")
    assert (await planner.propose_direction(FakeAux(["不是 JSON"]), ch))["direction"] == ""
    assert (await planner.propose_direction(FakeAux([RuntimeError("boom")]), ch))["direction"] == ""
    assert (await planner.propose_direction(FakeAux(['{"direction": 123, "avoid": "x"}']), ch)) == \
        {"direction": "", "avoid": ["x"], "subgoal": ""}

    async def slow():
        await asyncio.sleep(5)
        return PLAN_JSON
    t0 = time.time()
    plan = await planner.propose_direction(FakeAux([slow]), ch, timeout=0.05)
    assert plan["direction"] == "" and time.time() - t0 < 2
    assert planner.format_plan(plan) == ""


# ================= reviewer =================
async def test_reviewer_parses_and_rejects_bad_verdicts():
    ch = Challenge(id=1, name="c")
    ok = await reviewer.review(FakeAux(['{"verdict": "change_direction", "advice": "看看 GOT", "reason": "一直在爆破"}']),
                               ch, {"agent": "solver-1", "model": "m", "steps": 15, "elapsed": 600},
                               ["[tool_call] run_shell ls"], [], [], "爆破")
    assert ok == {"verdict": "change_direction", "advice": "看看 GOT", "reason": "一直在爆破"}
    assert await reviewer.review(FakeAux(['{"verdict": "maybe"}']), ch) is None
    assert await reviewer.review(FakeAux(["oops"]), ch) is None
    assert await reviewer.review(FakeAux([RuntimeError("down")]), ch) is None


# ================= 路由 =================
def test_aux_endpoint_fallback():
    a, b, c = (ModelProfile(i, i, LLMEndpoint("u", "k", i)) for i in ("a", "b", "c"))
    m = Models(profiles=[a, b, c], routing=Routing(solver="a", triage="b", planner="c"))
    assert m.aux_endpoint("planner").model == "c"
    assert m.aux_endpoint("reviewer").model == "b"          # 空 → triage
    m.routing.triage = ""
    assert m.aux_endpoint("reviewer").model == "a"          # 再空 → solver
    m.routing.reviewer = "gone"
    assert m.aux_endpoint("reviewer").model == "a"          # 不存在的 id 同样回退


def test_accepts_kw():
    def f1(a, direction=""): ...
    def f2(a, **k): ...
    def f3(a): ...
    assert _accepts_kw(f1, "direction") and _accepts_kw(f2, "direction") and not _accepts_kw(f3, "direction")


# ================= 引擎：重试 / 增援时分方向 =================
async def test_retry_gets_planned_direction(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")
    seen = []

    async def fake_solve(ch, cfg, bb_, client, *a, direction="", **k):
        seen.append(direction)
        if len(seen) == 1:
            return AgentResult("max_steps", 5, "", digest="试过 XSS，不行")
        return AgentResult("solved", 3, "flag{ok}")

    aux = FakeAux([PLAN_JSON])
    monkeypatch.setattr(engine_mod, "triage_all", _triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    roles = []
    sw._aux_client = lambda role: (roles.append(role), aux)[1]
    await asyncio.wait_for(sw.run(), timeout=15)

    assert seen[0] == "" and seen[1].startswith("先看 /admin 的 SQL 注入")   # 第一次领题不规划，重试才规划
    assert roles == ["planner"] and "试过 XSS" in aux.calls[0][1]["content"]
    atts = await bb.attempts_for(cid)
    assert atts[0].direction.startswith("先看 /admin") and atts[1].direction == ""
    evs = [e for e in await bb.recent_events(challenge_id=cid, limit=50) if e.type == "direction"]
    assert len(evs) == 1 and "SQL 注入" in evs[0].content
    summ = await bb.aux_cost_summary()
    assert summ["plan"]["calls"] == 1 and abs(summ["plan"]["cost_usd"] - 0.01) < 1e-9
    assert abs(await bb.total_cost() - 0.01) < 1e-9


async def test_planner_failure_does_not_block(bb, monkeypatch):
    await bb.add_challenge("c", category="web")
    seen = []

    async def fake_solve(ch, cfg, bb_, client, *a, **k):
        seen.append(k.get("direction", ""))
        return AgentResult("max_steps", 5, "") if len(seen) == 1 else AgentResult("solved", 3, "flag{x}")

    monkeypatch.setattr(engine_mod, "triage_all", _triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    sw._aux_client = lambda role: FakeAux([RuntimeError("模型挂了")])
    await asyncio.wait_for(sw.run(), timeout=15)
    assert seen == ["", ""]
    assert (await bb.list_challenges())[0].status == Status.SOLVED


async def test_directions_disabled_and_old_solver_signature(bb, monkeypatch):
    await bb.add_challenge("c", category="web")
    calls = []

    async def old_solve(ch, cfg, bb_, client, registry, skills, name, platform=None, should_stop=None,
                        on_help=None, attempt_id=0, on_tool=None, notify=None, sandbox=None):
        calls.append(1)
        return AgentResult("max_steps", 5, "") if len(calls) == 1 else AgentResult("solved", 3, "flag{x}")

    monkeypatch.setattr(engine_mod, "triage_all", _triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", old_solve)
    # 开着分方向，但 solver 还不认 direction 参数：不能传过去
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    sw._aux_client = lambda role: FakeAux([PLAN_JSON])
    await asyncio.wait_for(sw.run(), timeout=15)
    assert len(calls) == 2

    # 关掉分方向：不调规划模型
    cid2 = await bb.add_challenge("d", category="web")
    calls.clear()
    sw2 = Swarm(_cfg(reinforce_directions=False), bb, Models.single(LLMEndpoint("x", "k", "m")))
    used = []
    sw2._aux_client = lambda role: used.append(role)
    await asyncio.wait_for(sw2.run(), timeout=15)
    assert used == [] and (await bb.get_challenge(cid2)).status == Status.SOLVED


# ================= 引擎：审查 =================
async def _live_session(bb, sw, steps=20, age=1000.0, runner=""):
    cid = await bb.add_challenge("pwn1", category="pwn")
    await bb.update_challenge(cid, status=Status.RUNNING)
    aid = await bb.start_attempt(cid, "solver-1", "m", "pwn", runner=runner, direction="爆破 canary")
    await bb.add_event("solver-1", "think", "再试一次爆破", cid)
    await bb.add_event("solver-1", "tool_result", "run_shell -> 失败", cid)
    await bb.add_event("solver-2", "think", "别人的思考", cid)
    sw.workers["solver-1"] = {"name": "solver-1", "state": "working", "challenge_id": cid, "attempt_id": aid,
                              "model": "m", "started": time.time() - age, "progress": {"steps": steps},
                              "runner": runner}
    return cid, aid


async def test_review_sends_hint_and_respects_interval(bb):
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    cid, aid = await _live_session(bb, sw)
    aux = FakeAux(['{"verdict": "change_direction", "advice": "去看格式化字符串漏洞", "reason": "一直在爆破"}',
                   '{"verdict": "on_track", "advice": "", "reason": "有进展"}'])
    sw._aux_client = lambda role: aux
    await sw._review_round()
    assert len(aux.calls) == 1
    prompt = aux.calls[0][1]["content"]
    assert "再试一次爆破" in prompt and "别人的思考" not in prompt and "爆破 canary" in prompt
    hints = await bb.hints_after(cid)
    assert len(hints) == 1 and hints[0].source == "reviewer" and "格式化字符串" in hints[0].content
    evs = [e for e in await bb.recent_events(challenge_id=cid) if e.type == "review"]
    assert len(evs) == 1 and "建议换方向" in evs[0].content and "solver-1" in evs[0].content
    assert (await bb.aux_cost_summary())["review"]["calls"] == 1

    await sw._review_round()                     # 间隔没到：不重复审查
    assert len(aux.calls) == 1
    sw._reviewed[aid] -= 3600                    # 间隔到了：再审一次；on_track 不发提示
    await sw._review_round()
    assert len(aux.calls) == 2 and len(await bb.hints_after(cid)) == 1


async def test_review_stop_verdict_is_only_advice(bb):
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    cid, _ = await _live_session(bb, sw)
    sw._aux_client = lambda role: FakeAux(['{"verdict": "stop", "advice": "canary 爆破不可能", "reason": "64 位"}'])
    await sw._review_round()
    hints = await bb.hints_after(cid)
    assert len(hints) == 1 and "give_up" in hints[0].content and hints[0].source == "reviewer"
    assert sw.workers["solver-1"]["state"] == "working"       # 不强行终止


async def test_review_skips_when_not_due_or_disabled(bb):
    for kwargs, sess in [({"reviewer_enabled": False}, {}),
                         ({}, {"steps": 3}),                 # 步数不够
                         ({}, {"age": 60}),                  # 开打时间不够
                         ({}, {"runner": "codex"})]:         # 外部 agent
        sw = Swarm(_cfg(**kwargs), bb, Models.single(LLMEndpoint("x", "k", "m")))
        await _live_session(bb, sw, **sess)
        aux = FakeAux(['{"verdict": "stop", "advice": "x", "reason": "y"}'])
        sw._aux_client = lambda role: aux
        await sw._review_round()
        assert aux.calls == [], (kwargs, sess)


async def test_review_failure_is_silent(bb):
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    cid, aid = await _live_session(bb, sw)
    sw._aux_client = lambda role: FakeAux(["这不是 JSON"])
    await sw._review_round()
    assert await bb.hints_after(cid) == [] and aid in sw._reviewed


async def test_review_loop_stops_cleanly(bb):
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    sw.REVIEW_POLL = 1
    t = asyncio.create_task(sw._review_loop())
    await asyncio.sleep(0.1)
    sw.stop()
    await asyncio.wait_for(t, timeout=3)


# ================= 网页配置 =================
async def test_webconfig_strategy_and_routing_fields(bb):
    pub = await webconfig.get_public_config(bb)
    sw = pub["swarm"]
    assert sw["reinforce_directions"] is True and sw["reviewer_enabled"] is True
    assert sw["review_after_minutes"] == 8 and sw["review_interval_minutes"] == 6 and sw["review_min_steps"] == 12

    await webconfig.update_config(bb, {"swarm": {"reinforce_directions": False, "reviewer_enabled": "false",
                                                 "review_after_minutes": "3", "review_interval_minutes": 0,
                                                 "review_min_steps": -5}})
    cfg = await webconfig.build_config(bb, "/tmp/w", "/tmp/db", "")
    assert cfg.swarm.reinforce_directions is False and cfg.swarm.reviewer_enabled is False
    assert cfg.swarm.review_after_minutes == 3 and cfg.swarm.review_interval_minutes == 1.0
    assert cfg.swarm.review_min_steps == 0
    dflt = await webconfig.build_config(bb.__class__(os.path.join(tempfile.mkdtemp(), "x.db")), "/tmp/w", "/tmp/db", "")
    assert dflt.swarm.reinforce_directions and dflt.swarm.reviewer_enabled and dflt.swarm.review_min_steps == 12

    profiles = [{"id": "big", "model": "gpt-big"}, {"id": "small", "model": "gpt-small"}]
    await webconfig.update_models(bb, {"profiles": profiles,
                                       "routing": {"solver": "big", "planner": "small", "reviewer": 5}})
    m = await webconfig.build_models(bb)
    assert m.routing.planner == "small" and m.routing.reviewer == ""
    assert m.aux_endpoint("planner").model == "gpt-small" and m.aux_endpoint("reviewer").model == "gpt-big"
    pub = (await webconfig.get_public_models(bb))["routing"]
    assert pub["planner"] == "small" and pub["reviewer"] == ""
    # 旧页面提交路由时没带这两个字段：沿用已存的
    await webconfig.update_models(bb, {"profiles": profiles, "routing": {"solver": "big"}})
    assert (await webconfig.build_models(bb)).routing.planner == "small"
    assert json.loads(await bb.get_setting("routing"))["planner"] == "small"


# ================= 关键信息（findings）接口 =================
def test_findings_api_roundtrip(data_dir):
    from fastapi.testclient import TestClient
    from ctfswarm.server import TOKEN_HEADER, create_app
    from ctfswarm.auth import required_role
    app = create_app(data_dir=data_dir, require_login=False)
    with TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token}) as c:
        cid = c.post("/api/challenges", json={"name": "p"}).json()["id"]
        r = c.post(f"/api/challenges/{cid}/findings", json={"kind": "offset", "key": "ret", "value": "72"}).json()
        assert r["ok"] and r["created"]
        r2 = c.post(f"/api/challenges/{cid}/findings", json={"kind": "offset", "key": "ret", "value": "80",
                                                             "confidence": "likely"}).json()
        assert r2["id"] == r["id"] and not r2["created"]                   # 同种类同名字：更新
        rows = c.get(f"/api/challenges/{cid}/findings").json()
        assert [(f["kind"], f["key"], f["value"], f["confidence"]) for f in rows] == [("offset", "ret", "80", "likely")]
        assert c.post(f"/api/challenges/{cid}/findings", json={"kind": "nope", "key": "a", "value": "b"}).status_code == 400
        assert c.post(f"/api/challenges/{cid}/findings", json={"kind": "key", "key": "", "value": "b"}).status_code == 400
        assert c.post("/api/challenges/999/findings", json={"kind": "key", "key": "a", "value": "b"}).status_code == 404
        ev = c.get("/api/events/recent", params={"challenge_id": cid}).json()
        assert any(e["type"] == "finding" and "ret = 80" in e["content"] for e in ev)
        assert c.delete(f"/api/findings/{r['id']}").json()["ok"]
        assert c.delete(f"/api/findings/{r['id']}").status_code == 404
        assert c.get(f"/api/challenges/{cid}/findings").json() == []
    assert required_role("POST", f"/api/challenges/1/findings") == "operator"
    assert required_role("DELETE", "/api/findings/1") == "operator"
    assert required_role("GET", "/api/challenges/1/findings") == "viewer"
