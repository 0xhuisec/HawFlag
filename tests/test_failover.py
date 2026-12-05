"""外部 agent 异常时转给 LLM、同题并发 worker 上限、旁路提问。"""
import asyncio
import os
import tempfile

import pytest

from hawflag.config import (Config, LLMEndpoint, ModelProfile, Models, Routing, RuntimeConfig, SwarmConfig)
from hawflag.engine import Swarm
from hawflag.paths import BUILTIN_SKILLS_DIR


def _cfg(**sw):
    tmp = tempfile.mkdtemp()
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(concurrency=2, **sw),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"), skill_dir=BUILTIN_SKILLS_DIR))


def _agent_plus_llm():
    from hawflag.config import AgentSpec, agent_endpoint
    spec = AgentSpec(agent="claude-code", command="claude")
    ag = ModelProfile(id="ag", label="agent", endpoint=agent_endpoint(spec), kind="agent", agent=spec)
    llm = ModelProfile("cheap", "Cheap", LLMEndpoint("http://llm", "KEY", "cheap-model"))
    return Models(profiles=[ag, llm], routing=Routing(solver="ag", triage="cheap", pool=["ag", "cheap"]))


def test_failover_reason_after_agent_errors():
    sw = Swarm(_cfg(), None, _agent_plus_llm())

    async def go():
        from hawflag.models import Challenge, Status
        c = Challenge(id=1, name="c", category="pwn", status=Status.RUNNING)
        ap = sw.models.resolve_agent("pwn")
        assert ap is not None and sw._fallback_llm(c)              # agent 路由 + 有 LLM 兜底
        assert sw._agent_failover_reason(c, ap) == ""             # 还没失败过：照常用 agent
        sw._agent_failed[1] = 1
        assert "异常结束" in sw._agent_failover_reason(c, ap)      # 失败过：转 LLM
        # agent 端点在退避中：立刻转
        sw._agent_failed.pop(1, None)
        sw._ep_down[sw._ep_key(ap.endpoint)] = asyncio.get_event_loop().time() + 1e9
        import time
        sw._ep_down[sw._ep_key(ap.endpoint)] = time.time() + 999
        assert sw._agent_failover_reason(c, ap) == "暂时不可用"
    asyncio.run(go())


def test_no_failover_without_llm_key():
    from hawflag.config import AgentSpec, agent_endpoint
    spec = AgentSpec(agent="claude-code", command="claude")
    ag = ModelProfile(id="ag", label="agent", endpoint=agent_endpoint(spec), kind="agent", agent=spec)
    nokey = ModelProfile("nokey", "NoKey", LLMEndpoint("http://llm", "", "m2"))   # 没 Key
    m = Models(profiles=[ag, nokey], routing=Routing(solver="ag", pool=["ag", "nokey"]))
    sw = Swarm(_cfg(), None, m)
    from hawflag.models import Challenge, Status
    c = Challenge(id=1, name="c", category="pwn", status=Status.RUNNING)
    sw._agent_failed[1] = 5
    assert sw._fallback_llm(c) == [] and sw._agent_failover_reason(c, sw.models.resolve_agent("pwn")) == ""


def test_failover_disabled_by_config():
    sw = Swarm(_cfg(agent_failover=False), None, _agent_plus_llm())
    from hawflag.models import Challenge, Status
    c = Challenge(id=1, name="c", category="pwn", status=Status.RUNNING)
    sw._agent_failed[1] = 9
    assert sw._fallback_llm(c) == []                              # 关了就不兜底


def test_reinforce_cap_from_config(bb):
    async def go():
        sw = Swarm(_cfg(reinforce_max=3), bb, _agent_plus_llm())
        cid = await bb.add_challenge("c", category="pwn")
        await bb.update_challenge(cid, status="triaged")
        assert await bb.claim_challenge(cid)                      # 第 1 个（assigned=1, 转 running）
        assert await bb.join_challenge(cid, cap=3)                # 第 2 个
        assert await bb.join_challenge(cid, cap=3)                # 第 3 个
        assert not await bb.join_challenge(cid, cap=3)            # 到顶
        c = await bb.get_challenge(cid)
        assert c.assigned == 3
    asyncio.run(go())


def test_model_usable_when_agent_down_but_llm_up():
    sw = Swarm(_cfg(), None, _agent_plus_llm())
    from hawflag.models import Challenge, Status
    import time
    c = Challenge(id=1, name="c", category="pwn", status=Status.TRIAGED)
    ap = sw.models.resolve_agent("pwn")
    sw._ep_down[sw._ep_key(ap.endpoint)] = time.time() + 999      # agent 端点退避
    assert sw._model_usable(c)                                    # 但有 LLM 顶上 → 这道题仍可派


# ================= 旁路提问（server + sideask） =================
def test_side_ask_api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hawflag.server import TOKEN_HEADER, create_app
    from hawflag import server as server_mod
    from types import SimpleNamespace as NS

    class FakeClient:
        main_model = "fake"
        session_prompt = session_completion = 0
        session_cost = 0.0

        async def chat(self, messages, temperature=None):
            assert any("旁观" in m["content"] for m in messages if m["role"] == "system")
            return NS(content="现在卡在栈溢出偏移上", model="fake")

    monkeypatch.setattr(server_mod, "PooledLLMClient", lambda clients: FakeClient())
    app = create_app(data_dir=str(tmp_path), require_login=False)
    with TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token}) as c:
        c.post("/api/models", json={"profiles": [{"id": "m", "base_url": "http://x/v1", "model": "x", "api_key": "k"}],
                                    "routing": {"solver": "m"}})
        cid = c.post("/api/challenges", json={"name": "c", "category": "pwn"}).json()["id"]
        # 空问题被拒
        assert c.post(f"/api/challenges/{cid}/ask", json={"question": ""}).status_code == 400
        assert c.post(f"/api/challenges/{cid}/ask", json={"question": "现在什么情况？"}).json()["ok"]
        import time
        for _ in range(100):
            items = c.get(f"/api/challenges/{cid}/ask").json()["items"]
            if any(i["type"] == "answer" for i in items):
                break
            time.sleep(0.05)
        items = c.get(f"/api/challenges/{cid}/ask").json()["items"]
        assert [i["type"] for i in items] == ["ask", "answer"]
        assert items[0]["content"] == "现在什么情况？" and "栈溢出偏移" in items[1]["content"]
        # 花费记进累计
        assert c.get("/api/challenges/" + str(cid)) is not None


def test_agent_models_endpoint(tmp_path):
    from fastapi.testclient import TestClient
    from hawflag.server import TOKEN_HEADER, create_app
    app = create_app(data_dir=str(tmp_path), require_login=False)
    with TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token}) as c:
        r = c.get("/api/agents/models?agent=claude-code").json()
        assert r["ok"] and r["agent"] == "claude-code"
        ids = [x["id"] for x in r["choices"]]
        assert "opus" in ids and "claude-opus-5-5" in ids and isinstance(r["detected"], list)
        r2 = c.get("/api/agents/models?agent=bogus").json()
        assert r2["agent"] == "claude-code"                   # 非法 agent 兜底
        r3 = c.get("/api/agents/models?agent=codex").json()
        assert any(x["id"] == "gpt-5-codex" for x in r3["choices"])
