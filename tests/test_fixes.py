from ctfswarm.paths import BUILTIN_SKILLS_DIR
"""回归：三角测量容错 / 增援止损 / 常驻 worker / 放弃后换模型 / 上下文超长恢复 / Retry-After。"""
import asyncio
import os
import tempfile

import ctfswarm.engine as engine_mod
from ctfswarm.agents.base import AgentResult, _trim_history, run_agent_loop
from ctfswarm.agents.coordinator import _normalize_verdict, triage_all
from ctfswarm.config import (Config, LLMEndpoint, ModelProfile, Models, Routing,
                             RuntimeConfig, SwarmConfig)
from ctfswarm.engine import Swarm
from ctfswarm.llm import ContextLengthError, LLMResult, _retry_after
from ctfswarm.models import Status
from ctfswarm.tools.core import build_core_tools
from ctfswarm.tools.registry import ToolContext, ToolRegistry


def _cfg(concurrency=2):
    tmp = tempfile.mkdtemp()
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(concurrency=concurrency, max_steps=10),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


async def _fake_triage(challenges, client, bb_):
    for c in challenges:
        if c.status == Status.PENDING:
            await bb_.update_challenge(c.id, status=Status.TRIAGED, difficulty="easy", priority=10)


def _two_models():
    return Models(profiles=[ModelProfile("a", "A", LLMEndpoint("x", "k", "model-a")),
                            ModelProfile("b", "B", LLMEndpoint("x", "k", "model-b"))],
                  routing=Routing(solver="a", pool=["a", "b"]))


# ---- 1. 三角测量容错 ----
def test_normalize_verdict_tolerates_bad_values():
    assert _normalize_verdict({"category": "Web", "difficulty": "Hard", "priority": "high"}) == ("web", "hard", 10)
    assert _normalize_verdict({"category": "forensics", "priority": 500})[0] == "unknown"
    assert _normalize_verdict({"priority": 500})[2] == 100 + 10
    assert _normalize_verdict({"priority": "42.0", "difficulty": "easy"})[2] == 42 + 40


async def test_triage_string_ids_and_keeps_user_category(bb):
    ida = await bb.add_challenge("a", category="pwn")
    idb = await bb.add_challenge("b")

    class C:
        async def chat(self, *a, **k):
            return LLMResult(content=f'```json\n[{{"id":"{ida}","category":"???","priority":"x"}},'
                                     f'{{"id":{idb},"category":"Crypto","difficulty":"EASY","priority":5}}]\n```')

    await triage_all(await bb.list_challenges(), C(), bb)
    ca, cb = await bb.get_challenge(ida), await bb.get_challenge(idb)
    assert ca.category == "pwn" and ca.status == Status.TRIAGED     # 未被冲成 unknown
    assert (cb.category, cb.difficulty, cb.priority) == ("crypto", "easy", 45)


# ---- 2. 增援止损：should_stop ----
async def test_agent_loop_honors_should_stop(bb):
    tmp = tempfile.mkdtemp()
    ch = await bb.get_challenge(await bb.add_challenge("c"))
    reg = ToolRegistry()
    for t in build_core_tools():
        reg.register(t)
    ctx = ToolContext(config=_cfg(), bb=bb, challenge=ch, workdir=tmp, agent_name="s")
    calls = {"n": 0}

    class Loop:
        async def chat(self, *a, **k):
            calls["n"] += 1
            return LLMResult(content="", tool_calls=[{"id": str(calls["n"]), "name": "list_files", "arguments": "{}"}])

    async def stop_after_two():
        return "solved_elsewhere" if calls["n"] >= 2 else None

    res = await run_agent_loop(Loop(), "s", "u", reg, ctx, max_steps=10, should_stop=stop_after_two)
    assert res.done_reason == "solved_elsewhere" and calls["n"] == 2


async def test_solved_elsewhere_does_not_count_as_failure(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")

    async def fake_solve(ch, cfg, bb_, *a, should_stop=None, **k):
        await bb_.update_challenge(ch.id, status=Status.SOLVED, flag="flag{x}")   # 模拟别的 worker 解出
        assert await should_stop() == "solved_elsewhere"
        return AgentResult("solved_elsewhere", 1, "")

    monkeypatch.setattr(engine_mod, "triage_all", _fake_triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(concurrency=1), bb, Models.single(LLMEndpoint("x", "k", "m")))
    await asyncio.wait_for(sw.run(), timeout=10)
    c = await bb.get_challenge(cid)
    assert c.status == Status.SOLVED and c.assigned == 0
    assert await bb.failed_attempts(cid) == 0          # 被别人解出不算失败


# ---- 3. 常驻 worker：运行中新加的题能被领到；停止后退出 ----
async def test_persistent_worker_picks_up_late_challenge(bb, monkeypatch):
    solved = asyncio.Event()

    async def fake_solve(ch, *a, **k):
        solved.set()
        return AgentResult("solved", 1, "flag{late}")

    monkeypatch.setattr(engine_mod, "triage_all", _fake_triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")), persistent=True)
    sw.IDLE_POLL = 0.05
    task = asyncio.create_task(sw.run())              # 开跑时一道题都没有
    await asyncio.sleep(0.3)
    assert not task.done()
    cid = await bb.add_challenge("late", category="web")
    await asyncio.wait_for(solved.wait(), timeout=5)
    sw.stop()
    await asyncio.wait_for(task, timeout=5)
    assert (await bb.get_challenge(cid)).status == Status.SOLVED


async def test_stale_running_is_reset(bb):
    cid = await bb.add_challenge("c")
    await bb.claim_challenge(cid)                     # 模拟上次进程崩溃残留
    assert await bb.reset_stale_running() == 1
    c = await bb.get_challenge(cid)
    assert c.status == Status.STUCK and c.assigned == 0


# ---- 4. 模型放弃后换池里的下一个模型重试 ----
async def test_giveup_retries_with_next_model(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")
    seen = []

    async def fake_solve(ch, cfg, bb_, client, *a, **k):
        seen.append(client.clients[0].ep.model)
        if len(seen) == 1:
            return AgentResult("giveup: 没思路", 3, "")
        return AgentResult("solved", 3, "flag{b}")

    monkeypatch.setattr(engine_mod, "triage_all", _fake_triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(concurrency=1), bb, _two_models())
    await asyncio.wait_for(sw.run(), timeout=10)
    assert seen == ["model-a", "model-b"]
    assert (await bb.get_challenge(cid)).status == Status.SOLVED


# ---- 5. 上下文超长：裁剪后重试，不判失败 ----
async def test_context_length_error_triggers_trim_and_retry(bb):
    tmp = tempfile.mkdtemp()
    ch = await bb.get_challenge(await bb.add_challenge("c"))
    reg = ToolRegistry()
    for t in build_core_tools():
        reg.register(t)
    ctx = ToolContext(config=_cfg(), bb=bb, challenge=ch, workdir=tmp, agent_name="s")
    state = {"n": 0}

    class Flaky:
        async def chat(self, messages, **k):
            state["n"] += 1
            if state["n"] == 1:
                raise ContextLengthError("maximum context length exceeded")
            return LLMResult(content="", tool_calls=[{"id": "1", "name": "submit_flag",
                                                      "arguments": '{"flag":"flag{ok}"}'}])

    res = await run_agent_loop(Flaky(), "s", "u", reg, ctx, max_steps=3)
    assert res.done_reason == "solved" and state["n"] == 2


def test_trim_history_can_shrink_tool_call_arguments():
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    for i in range(10):
        msgs.append({"role": "assistant", "content": "", "tool_calls": [{
            "id": str(i), "type": "function",
            "function": {"name": "write_file", "arguments": '{"content":"' + "A" * 5000 + '"}'}}]})
        msgs.append({"role": "tool", "tool_call_id": str(i), "name": "write_file", "content": "ok"})
    _trim_history(msgs, budget=12000, keep_recent=2, trim_args=True)
    total = sum(len(m.get("content") or "") + sum(len(tc["function"]["arguments"])
                for tc in m.get("tool_calls") or []) for m in msgs)
    assert total <= 12000 and len(msgs) == 22
    assert "A" * 5000 in msgs[-2]["tool_calls"][0]["function"]["arguments"]   # 最近的保留


def test_retry_after_parsing():
    class R:
        def __init__(self, h):
            self.headers = h

    class E(Exception):
        def __init__(self, h):
            self.response = R(h)

    assert _retry_after(E({"retry-after": "3"})) == 3.0
    assert _retry_after(E({"retry-after-ms": "1500"})) == 1.5
    assert _retry_after(E({"retry-after": "999"})) == 60.0
    assert _retry_after(E({})) is None
    assert _retry_after(Exception("x")) is None
