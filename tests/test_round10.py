"""第十轮：审查发现的问题（逐条回归）——模型池 / 退避、钥匙串密钥、重复调用检测、补分类、平台连接改名。"""
import asyncio
import json
import os
import time
from types import SimpleNamespace as NS

import pytest

import ctfswarm.engine as engine_mod
from ctfswarm import webconfig
from ctfswarm.blackboard import Blackboard
from ctfswarm.engine import Swarm
from ctfswarm.llm import LLMResult, LLMUnavailableError, MalformedResponseError, PooledLLMClient
from ctfswarm.models import Status
from tests.test_hardening import Scripted, _call, _ctx, _registry
from tests.test_round4 import _swarm, _triaged
from tests.test_round8 import keyring_mode  # noqa: F401 - pytest fixture

POSIX = os.name == "posix"


class _Member:
    """模型池里的一个子客户端：按 errs 依次抛错，用完了就正常回复。"""
    def __init__(self, name, errs=()):
        self.ep, self.errs, self.calls = NS(model=name, vision=False), list(errs), 0

    async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
        self.calls += 1
        if self.errs:
            raise self.errs.pop(0)
        return LLMResult(content="ok", model=self.ep.model)


# ================= 1. 200 但不是聊天回复：按"不可用"退避，不计失败 =================
async def test_pool_of_malformed_replies_counts_as_unavailable():
    pool = PooledLLMClient([_Member("a", [MalformedResponseError("不是有效回复")])])
    with pytest.raises(LLMUnavailableError):
        await pool.chat([{"role": "user", "content": "x"}])
    mixed = PooledLLMClient([_Member("a", [LLMUnavailableError("HTTP 503")]),
                             _Member("b", [MalformedResponseError("不是有效回复")])])
    with pytest.raises(LLMUnavailableError):
        await mixed.chat([{"role": "user", "content": "x"}])
    bad_req = PooledLLMClient([_Member("a", [MalformedResponseError("x")]),
                               _Member("b", [RuntimeError("LLM 请求被拒绝(HTTP 400)")])])
    with pytest.raises(RuntimeError) as ei:                                 # 有一个是请求本身的问题：仍按普通错误
        await bad_req.chat([{"role": "user", "content": "x"}])
    assert not isinstance(ei.value, LLMUnavailableError)


async def test_malformed_relay_reply_backs_off_instead_of_giving_up(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")
    calls = []

    async def fake_solve(challenge, cfg, bb_, client, *a, **k):
        calls.append(time.time())
        pool = PooledLLMClient([_Member("m", [MalformedResponseError("模型返回的不是有效回复：{'error': ...}")])])
        await pool.chat([{"role": "user", "content": "x"}])

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = _swarm(bb, concurrency=2)
    task = asyncio.create_task(sw.run())
    for _ in range(100):
        await asyncio.sleep(0.05)
        if calls:
            break
    await asyncio.sleep(0.6)
    sw.stop()
    await asyncio.wait_for(task, 15)
    assert len(calls) == 1                                       # 以前：立刻重领，几秒内打满 3 次判放弃
    assert await bb.failed_attempts(cid) == 0
    assert (await bb.get_challenge(cid)).status != Status.GIVEUP
    assert (await bb.attempts_for(cid))[0].reason == "llm_unavailable"


# ================= 5. 和对话内容有关的 400 不让主用模型冷却 =================
async def test_request_specific_error_does_not_cool_down_the_shared_primary():
    primary, backup = _Member("primary", [RuntimeError("LLM 请求被拒绝(HTTP 400): content policy")]), _Member("backup")
    s1 = PooledLLMClient([primary, backup])
    assert (await s1.chat([{"role": "user", "content": "x"}])).model == "backup"
    assert not getattr(primary, "_cool_until", None)
    s2 = PooledLLMClient([primary, backup])                      # 别的会话共用同一个客户端
    assert (await s2.chat([{"role": "user", "content": "y"}])).model == "primary"
    # 真正的不可用仍然冷却
    primary.errs = [LLMUnavailableError("HTTP 503")]
    await s1.chat([{"role": "user", "content": "x"}])
    assert primary._cool_until and primary._cool_until > time.monotonic()


# ================= 2. 切回数据库存储不删别的工作区的钥匙串条目 =================
async def _copied_workspace(bb, path):
    """模拟旧版本"沿用配置"建的工作区：引用原样复制，指向原工作区的钥匙串条目。"""
    nb = Blackboard(str(path))
    for k, v in (await bb.all_settings()).items():
        await nb.set_setting(k, v)
    return nb


async def test_switching_back_to_db_keeps_entries_of_other_workspaces(bb, keyring_mode, tmp_path):  # noqa: F811
    await webconfig.update_models(bb, {"profiles": [{"id": "A", "base_url": "http://x/v1", "model": "x", "api_key": "sk-AAA"}]})
    nb = await _copied_workspace(bb, tmp_path / "copy1.db")
    assert await webconfig.migrate_secrets(nb, "db") == 1
    assert json.loads(await nb.get_setting("model_profiles"))[0]["api_key"] == "sk-AAA"     # 复制的工作区拿到明文
    assert (await webconfig.build_models(bb)).profiles[0].endpoint.api_key == "sk-AAA"       # 以前：原工作区的 Key 被删
    # 删掉 / 改掉复制工作区里的这一项也不删原工作区的条目
    nb2 = await _copied_workspace(bb, tmp_path / "copy2.db")
    await webconfig.update_models(nb2, {"profiles": [{"id": "B", "base_url": "http://x/v1", "model": "x", "api_key": "sk-B"}]})
    assert (await webconfig.build_models(bb)).profiles[0].endpoint.api_key == "sk-AAA"
    # 自己的条目照常清理
    assert await webconfig.migrate_secrets(bb, "db") == 1
    assert not any(k.startswith(webconfig._scope(bb)) for k in keyring_mode.store)
    await nb.close()
    await nb2.close()


# ================= 3. 钥匙串模式下两项互换名字，各自的密钥不串 =================
async def test_swapping_platform_names_keeps_each_token(bb, keyring_mode):  # noqa: F811
    await webconfig.update_platforms(bb, [{"id": "HITCON", "type": "ctfd", "base_url": "http://x", "token": "tok-X"},
                                          {"id": "ctfd-2", "type": "ctfd", "base_url": "http://y", "token": "tok-Y"}])
    await webconfig.update_platforms(bb, [{"id": "ctfd-2", "orig_id": "HITCON", "type": "ctfd", "base_url": "http://x"},
                                          {"id": "HITCON", "orig_id": "ctfd-2", "type": "ctfd", "base_url": "http://y"}])
    got = {k: (v["base_url"], v["token"]) for k, v in (await webconfig.build_platforms(bb)).items()}
    assert got == {"ctfd-2": ("http://x", "tok-X"), "HITCON": ("http://y", "tok-Y")}      # 以前：两个都是 tok-X


async def test_swapping_model_names_keeps_each_key(bb, keyring_mode):  # noqa: F811
    await webconfig.update_models(bb, {"profiles": [{"id": "A", "base_url": "http://a/v1", "model": "a", "api_key": "sk-AAA"},
                                                    {"id": "B", "base_url": "http://b/v1", "model": "b", "api_key": "sk-BBB"}]})
    await webconfig.update_models(bb, {"profiles": [
        {"id": "B", "orig_id": "A", "base_url": "http://a/v1", "model": "a", "api_key": ""},
        {"id": "A", "orig_id": "B", "base_url": "http://b/v1", "model": "b", "api_key": ""}]})
    keys = {p.id: p.endpoint.api_key for p in (await webconfig.build_models(bb)).profiles}
    assert keys == {"B": "sk-AAA", "A": "sk-BBB"}


async def test_swapping_notify_names_keeps_each_url(bb, keyring_mode):  # noqa: F811
    await webconfig.update_notify(bb, [{"id": "a", "type": "webhook", "url": "http://hook-a"},
                                       {"id": "b", "type": "webhook", "url": "http://hook-b"}])
    await webconfig.update_notify(bb, [{"id": "b", "orig_id": "a", "type": "webhook", "url": ""},
                                       {"id": "a", "orig_id": "b", "type": "webhook", "url": ""}])
    urls = {c["id"]: c["url"] for c in await webconfig.notify_channels(bb)}
    assert urls == {"b": "http://hook-a", "a": "http://hook-b"}


# ================= 4. 同样的调用、输出只差几个字节也算原地打转 =================
@pytest.mark.skipif(not POSIX, reason="需要 POSIX shell")
async def test_identical_calls_with_slightly_changing_output_are_caught(bb):
    from ctfswarm.agents.base import CALL_REPEAT_STOP, CALL_REPEAT_WARN, run_agent_loop
    ctx = await _ctx(bb)
    # 每次输出都多一个计数（像 Date 头 / nonce），主体一样
    cmd = {"command": "echo 403 Forbidden; echo x >> n.txt; wc -l < n.txt"}
    client = Scripted([_call("run_shell", cmd, str(i)) for i in range(20)])
    res = await run_agent_loop(client, "s", "u", _registry(), ctx, max_steps=20)
    assert res.done_reason == "loop" and res.steps == CALL_REPEAT_STOP          # 以前：跑满 max_steps，一句提醒都没有
    warned = [m for m in client.seen[CALL_REPEAT_WARN] if m["role"] == "tool"][-1]["content"]
    assert f"第 {CALL_REPEAT_WARN} 次" in warned


@pytest.mark.skipif(not POSIX, reason="需要 POSIX shell")
async def test_a_few_polls_are_not_cut_off(bb):
    from ctfswarm.agents.base import CALL_REPEAT_WARN, run_agent_loop
    ctx = await _ctx(bb)
    cmd = {"command": "echo x >> n.txt; wc -l < n.txt"}
    script = [_call("run_shell", cmd, str(i)) for i in range(CALL_REPEAT_WARN - 1)] + [_call("give_up", {"reason": "r"}, "99")]
    client = Scripted(script)
    res = await run_agent_loop(client, "s", "u", _registry(), ctx, max_steps=20)
    assert res.done_reason.startswith("giveup")
    assert not any("[swarm]" in (m.get("content") or "") for m in client.seen[-1] if m["role"] == "tool")


# ================= 6. 没分类就被领走的题，分类循环之后补上 =================
async def test_challenge_claimed_before_triage_is_triaged_later(bb, monkeypatch):
    cid = await bb.add_challenge("c", description="sqli login")
    sw = _swarm(bb)
    ok = {"v": False}

    class Triage:
        async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
            if not ok["v"]:
                raise LLMUnavailableError("HTTP 429")
            return LLMResult(content=json.dumps([{"id": cid, "category": "web", "difficulty": "hard", "priority": 50}]))

    monkeypatch.setattr(Swarm, "triage_client", property(lambda self: Triage()))
    await sw._triage_round()                                    # 分类模型限流：还在 pending
    assert (await bb.get_challenge(cid)).status == Status.PENDING
    c, mode = await sw._next_assignment()                       # 空闲 worker 先领走了
    assert c.id == cid and mode == "claim" and cid in sw._untriaged
    ok["v"] = True
    await sw._triage_round()
    c = await bb.get_challenge(cid)
    assert (c.category, c.difficulty, c.status) == ("web", "hard", Status.RUNNING)   # 以前：一直是 unknown
    assert cid not in sw._untriaged
    await sw._triage_round()                                    # 补上之后不再重复分类
    assert cid not in sw._untriaged


# ================= 7. 改名 + 新建一个叫旧名字的连接：已导入的题跟着改名走 =================
async def test_rename_plus_new_connection_under_the_old_name(bb):
    await webconfig.update_platforms(bb, [{"id": "ctfd", "type": "ctfd", "base_url": "http://old", "token": "t-old"}])
    a = await bb.add_challenge("a", platform="ctfd", ext_id="7", platform_conn="ctfd")
    await webconfig.update_platforms(bb, [{"id": "quals", "orig_id": "ctfd", "type": "ctfd", "base_url": "http://old"},
                                          {"id": "ctfd", "orig_id": "", "type": "ctfd", "base_url": "http://another"}])
    assert (await bb.get_challenge(a)).platform_conn == "quals"            # 以前：留在 ctfd，flag 交到另一个比赛
    conns = await webconfig.build_platforms(bb)
    assert conns["quals"]["token"] == "t-old" and conns["ctfd"]["token"] == ""   # 新连接不沿用别人的 Token
    # 原名字那一项原样留着、另加一个副本：不是改名，题不动
    await webconfig.update_platforms(bb, [{"id": "quals", "orig_id": "quals", "type": "ctfd", "base_url": "http://old"},
                                          {"id": "quals-copy", "orig_id": "quals", "type": "ctfd", "base_url": "http://old"}])
    assert (await bb.get_challenge(a)).platform_conn == "quals"
