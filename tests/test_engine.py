"""引擎收敛性回归：确保"打不出的题"不会导致 run() 永不退出（曾经的 GIVEUP 不落库 bug）。"""
import asyncio
import os
import tempfile

import ctfswarm.engine as engine_mod
from ctfswarm.agents.base import AgentResult
from ctfswarm.config import Config, LLMEndpoint, Models, RuntimeConfig, SwarmConfig
from ctfswarm.engine import Swarm
from ctfswarm.models import Status
from ctfswarm.paths import BUILTIN_SKILLS_DIR


def _cfg():
    tmp = tempfile.mkdtemp()
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(concurrency=2),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


async def _fake_triage(challenges, client, bb_):
    for c in challenges:
        if c.status == Status.PENDING:
            await bb_.update_challenge(c.id, status=Status.TRIAGED, difficulty="easy", priority=10)


async def test_run_terminates_when_agent_gives_up(bb, monkeypatch):
    await bb.add_challenge("unsolvable", category="web")

    async def fake_solve(*a, **k):
        return AgentResult("giveup: 无从下手", 1, "")

    monkeypatch.setattr(engine_mod, "triage_all", _fake_triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    await asyncio.wait_for(sw.run(), timeout=15)      # bug 复现时这里会超时
    cs = await bb.list_challenges()
    assert all(c.status == Status.GIVEUP for c in cs)


async def test_run_terminates_after_max_attempts(bb, monkeypatch):
    await bb.add_challenge("flaky", category="web")

    async def fake_solve(*a, **k):
        return AgentResult("max_steps", 40, "")        # 每次都卡住，但不主动 giveup

    monkeypatch.setattr(engine_mod, "triage_all", _fake_triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    await asyncio.wait_for(sw.run(), timeout=15)
    cs = await bb.list_challenges()
    assert all(c.status == Status.GIVEUP for c in cs)  # MAX_ATTEMPTS 次后收敛
