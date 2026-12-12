"""多模型解题：增援 / 重试时按 worker 槽位在"主用+池"之间轮换，池里可含外部 agent 强模型。

锁住两条关键行为（之前的 bug）：
  1) flash 主攻 + 强模型(agent) 增援：worker_index 轮到池里的 agent。
  2) 主用本身是 agent 时，增援不再死用同一个 agent，而是轮到池里下一个模型。
"""
from hawflag.config import (AgentSpec, LLMEndpoint, ModelProfile, Models, Routing, agent_endpoint)


def _agent(pid="ag"):
    spec = AgentSpec(agent="claude-code", command="claude")
    return ModelProfile(id=pid, label=pid, endpoint=agent_endpoint(spec), kind="agent", agent=spec)


def _llm(pid, model=None, key="KEY"):
    return ModelProfile(pid, pid, LLMEndpoint(f"http://{pid}", key, model or pid))


def test_worker_profile_rotates_llm_primary_to_agent_reinforcement():
    """flash 主攻（worker 0），强模型 agent 增援（worker 1）。"""
    cheap, ag = _llm("cheap"), _agent("ag")
    m = Models(profiles=[cheap, ag], routing=Routing(solver="cheap", pool=["cheap", "ag"]))
    p0 = m.worker_profile("pwn", worker_index=0)
    p1 = m.worker_profile("pwn", worker_index=1)
    assert p0.id == "cheap" and not p0.is_agent        # 主攻是 flash
    assert p1.id == "ag" and p1.is_agent               # 增援轮到强模型 agent


def test_worker_profile_diversifies_agent_primary():
    """主用是 agent 时，增援 worker 轮到池里的另一个模型，而不是同一个 agent（修复的 bug）。"""
    ag, cheap = _agent("ag"), _llm("cheap")
    m = Models(profiles=[ag, cheap], routing=Routing(solver="ag", pool=["ag", "cheap"]))
    assert m.worker_profile("pwn", worker_index=0).id == "ag"      # 主攻 agent
    assert m.worker_profile("pwn", worker_index=1).id == "cheap"   # 增援换人


def test_worker_profile_wraps_around_team():
    a, b, c = _llm("a"), _llm("b"), _agent("c")
    m = Models(profiles=[a, b, c], routing=Routing(solver="a", pool=["a", "b", "c"]))
    got = [m.worker_profile("web", worker_index=i).id for i in range(4)]
    assert got == ["a", "b", "c", "a"]                 # 三人战队循环轮换


def test_worker_profile_falls_back_when_no_routing():
    cheap = _llm("cheap")
    m = Models(profiles=[cheap], routing=Routing())    # 没配 solver / pool
    assert m.worker_profile("misc", worker_index=0).id == "cheap"
    assert m.worker_profile("misc", worker_index=3).id == "cheap"  # 独苗：轮到哪都是它


def test_llm_failover_skips_agents_in_pool():
    """单个 worker 内部的故障转移只在 LLM 之间；池里的 agent 不参与（它只作为战队整槽轮换）。"""
    cheap, ag, backup = _llm("cheap"), _agent("ag"), _llm("backup")
    m = Models(profiles=[cheap, ag, backup],
               routing=Routing(solver="cheap", pool=["cheap", "ag", "backup"]))
    eps = m.llm_failover("cheap", "pwn")
    models = [e.model for e in eps]
    assert models == ["cheap", "backup"]               # agent 条目被跳过，保留另一个 LLM 作备用


def test_team_ids_dedup_and_existing_only():
    cheap, ag = _llm("cheap"), _agent("ag")
    m = Models(profiles=[cheap, ag],
               routing=Routing(solver="cheap", pool=["cheap", "ag", "ghost"]))  # ghost 不存在
    assert m._team_ids("pwn") == ["cheap", "ag"]       # 去重 + 丢掉不存在的
