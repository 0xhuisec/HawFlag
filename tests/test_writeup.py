"""题解（writeup）：按解题记录生成、多语言、编辑、导出、解出后自动生成、计入花费。"""
import asyncio
import os
import time

import pytest
from fastapi.testclient import TestClient

import ctfswarm.engine as engine_mod
from ctfswarm import writeup
from ctfswarm.agents.base import AgentResult
from ctfswarm.blackboard import Blackboard
from ctfswarm.config import WriteupConfig
from ctfswarm.llm import LLMResult
from ctfswarm.models import Status
from ctfswarm.server import TOKEN_HEADER, create_app
from tests.test_round4 import _swarm, _triaged


class FakeWriter:
    """假模型：记下收到的消息，按顺序返回预设内容（或抛出异常）。"""
    def __init__(self, *outputs):
        self.outputs, self.seen = list(outputs), []

    async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
        self.seen.append(messages)
        out = self.outputs.pop(0) if self.outputs else "# W\n\nok"
        if isinstance(out, Exception):
            raise out
        return LLMResult(content=out, prompt_tokens=1000, completion_tokens=200, model="fake-m", cost_usd=0.05)


async def _solved_with_log(bb, name="baby_rsa", agent="solver-1"):
    cid = await bb.add_challenge(name, category="crypto", description="e=3, small message")
    old = await bb.start_attempt(cid, "solver-2", "m0", "crypto")
    await bb.finish_attempt(old, "giveup_steps", 40, 10, 10, 0.1, False, "试过 Wiener 攻击，不适用")
    aid = await bb.start_attempt(cid, agent, "m1", "crypto")
    await bb.add_event(agent, "think", "e=3 且 m^3 < n，可以直接开三次方", cid)
    await bb.add_event(agent, "tool_call", "$ python3 solve.py", cid)
    await bb.add_event(agent, "tool_result", "run_shell -> [exit=0]\nflag{cube_root}", cid)
    await bb.add_event("solver-9", "tool_call", "$ echo other-agent-noise", cid)       # 别的 agent，不进日志
    await bb.add_event(agent, "flag", "flag{cube_root}", cid)
    await bb.finish_attempt(aid, "solved", 5, 100, 50, 0.2, True)
    await bb.release_challenge(cid, solved=True, flag="flag{cube_root}", solved_by="m1")
    await bb.add_hint(cid, "注意 e 很小", "human")
    return cid


# ================= 生成前检查与提示词 =================
async def test_prepare_requires_a_local_solve_log(bb):
    cid = await bb.add_challenge("x")
    ok, why, _ = await writeup.prepare(bb, cid, "zh")
    assert not ok and "解出后" in why
    await bb.release_challenge(cid, solved=True, flag="flag{t}", solved_by="队友")     # 队友解出：没有本地记录
    ok, why, _ = await writeup.prepare(bb, cid, "zh")
    assert not ok and "没有本地解题记录" in why
    assert await writeup.availability(bb, await bb.get_challenge(cid)) == (False, why)
    ok, why, _ = await writeup.prepare(bb, cid, "fr")
    assert not ok and why == "不支持的语言"


@pytest.mark.parametrize("lang", ["zh", "en", "ja", "ko"])
async def test_prompt_contains_the_solve_log_and_asks_for_the_language(bb, lang):
    cid = await _solved_with_log(bb)
    ok, why, msgs = await writeup.prepare(bb, cid, lang)
    assert ok, why
    user = msgs[-1]["content"]
    for frag in ("baby_rsa", "flag{cube_root}", "[命令] $ python3 solve.py", "[思路] e=3", "注意 e 很小", "Wiener"):
        assert frag in user, frag
    assert "other-agent-noise" not in user                       # 只取解出那次会话
    assert f"全文使用{writeup.LANGS[lang]}书写" in user


def test_long_logs_keep_the_start_and_the_end():
    from ctfswarm.models import Event
    evs = [Event(i, 1, "a", "tool_result", f"step-{i} " + "x" * 2000, 0) for i in range(60)]
    text = writeup._format_events(evs)
    assert len(text) <= writeup.MAX_LOG_CHARS + 200
    assert "step-0 " in text and "step-59 " in text and "中间省略" in text
    assert "省略" in writeup._format_events([Event(1, 1, "a", "tool_result", "y" * 5000, 0)])   # 单条输出保留头尾


def test_clean_output_unwraps_a_fenced_document():
    assert writeup.clean_output("```markdown\n# T\n\nbody\n```") == "# T\n\nbody"
    keep = "# T\n\n```python\nprint(1)\n```"
    assert writeup.clean_output(keep) == keep                    # 正文里的代码块不动


# ================= 生成 / 失败 / 并发 / 编辑 =================
async def test_generate_saves_content_cost_and_event(bb):
    cid = await _solved_with_log(bb)
    before = await bb.total_cost()
    res = await writeup.generate(bb, FakeWriter("```md\n# baby_rsa\n\nWriteup\n```"), cid, "ja", source="manual")
    assert res == {"ok": True}
    w = await bb.get_writeup(cid, "ja")
    assert w["status"] == "ready" and w["content"] == "# baby_rsa\n\nWriteup" and w["model"] == "fake-m"
    assert w["source"] == "manual" and w["prompt_tokens"] == 1000
    assert abs(await bb.total_cost() - before - 0.05) < 1e-9          # 题解花费计入整场花费
    assert (await bb.writeup_langs())[cid] == ["ja"] and await bb.writeup_langs_for(cid) == ["ja"]
    evs = await bb.recent_events(cid, 5)
    assert evs[0].agent == "writeup" and "日本語" in evs[0].content
    assert (await bb.timeline())["spend"][-1][1] >= 0.05


async def test_failures_are_recorded_and_can_be_retried(bb):
    cid = await _solved_with_log(bb)
    res = await writeup.generate(bb, FakeWriter(RuntimeError("rate limited")), cid, "zh")
    assert not res["ok"]
    w = await bb.get_writeup(cid, "zh")
    assert w["status"] == "failed" and "rate limited" in w["error"]
    res = await writeup.generate(bb, FakeWriter("   "), cid, "zh")              # 空内容也算失败
    assert not res["ok"] and "空内容" in (await bb.get_writeup(cid, "zh"))["error"]
    assert (await writeup.generate(bb, FakeWriter("# ok"), cid, "zh"))["ok"]


async def test_one_generation_at_a_time_and_no_edit_while_generating(bb):
    cid = await _solved_with_log(bb)
    assert await bb.writeup_begin(cid, "en", "manual")
    res = await writeup.generate(bb, FakeWriter(), cid, "en")
    assert not res["ok"] and "正在生成" in res["error"]
    assert not await bb.writeup_save(cid, "en", "# mine")
    assert await bb.writeup_begin(cid, "zh", "manual")              # 别的语言互不影响


async def test_stale_or_interrupted_generations_can_restart(tmp_path, monkeypatch):
    path = str(tmp_path / "w.db")
    bb = Blackboard(path)
    cid = await _solved_with_log(bb)
    assert await bb.writeup_begin(cid, "zh")
    monkeypatch.setattr(Blackboard, "WRITEUP_STALE", -1)            # 标成"生成中"太久：允许重新开始
    assert await bb.writeup_begin(cid, "zh")
    monkeypatch.undo()
    await bb.close()
    bb = Blackboard(path)                  # 只是再打开一次库（CLI 命令也会）：生成可能还在别的进程里跑，不动它
    assert (await bb.get_writeup(cid, "zh"))["status"] == "generating"
    assert not await bb.writeup_begin(cid, "zh")
    monkeypatch.setattr(Blackboard, "WRITEUP_STALE", -1)            # 很久没续约：进程已经没了，显示为中断
    w = await bb.get_writeup(cid, "zh")
    assert w["status"] == "failed" and w["error"] == "interrupted"
    assert await bb.writeup_begin(cid, "zh")
    monkeypatch.undo()
    await bb.close()


async def test_manual_edit_and_regeneration_keep_cost_cumulative(bb):
    cid = await _solved_with_log(bb)
    await writeup.generate(bb, FakeWriter("# v1"), cid, "ko")
    assert await bb.writeup_save(cid, "ko", "# v1 (edited)")
    w = await bb.get_writeup(cid, "ko")
    assert w["content"] == "# v1 (edited)" and w["source"] == "edited" and abs(w["cost_usd"] - 0.05) < 1e-9
    await writeup.generate(bb, FakeWriter("# v2"), cid, "ko")
    w = await bb.get_writeup(cid, "ko")
    assert w["content"] == "# v2" and abs(w["cost_usd"] - 0.10) < 1e-9


# ================= 导出 =================
def test_export_markdown_demotes_headings_but_not_code():
    rows = [{"challenge_id": 3, "name": "pwn me", "category": "pwn", "points": 300,
             "content": "# pwn me\n\n## Steps\n```sh\n# this is a shell comment\n```\n"},
            {"challenge_id": 7, "name": "web1", "category": "web", "points": 0, "content": "# web1\nbody"}]
    md = writeup.export_markdown(rows, "en", now=0)
    assert md.startswith("# Writeups\n") and "2 writeups" in md
    assert "1. [pwn me](#wu-3) — pwn · 300" in md and "2. [web1](#wu-7) — web" in md
    assert "\n## pwn me\n" in md and "\n### Steps\n" in md and "\n# this is a shell comment\n" in md
    assert '<a id="wu-7"></a>' in md
    assert writeup.export_markdown([], "ja", now=0).startswith("# Writeup 一覧")


# ================= 解出后自动生成 =================
async def _run_one_solve(bb, monkeypatch, langs, budget=0.0):
    cid = await bb.add_challenge("auto", category="crypto")

    async def fake_solve(ch, cfg, bb_, client, registry, skills, name, *a, **k):
        await bb_.add_event(name, "tool_call", "$ ./solve", ch.id)
        await bb_.add_event(name, "tool_result", "flag{auto}", ch.id)
        return AgentResult("solved", 3, "flag{auto}")

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = _swarm(bb, total_budget_usd=budget)
    sw.cfg.writeup = WriteupConfig(auto=True, langs=langs)
    writer = FakeWriter()
    sw._writeup_client = lambda eps: writer               # 不连真模型
    await asyncio.wait_for(sw.run(), 20)                  # 命令行一次性运行：会等题解写完再结束
    return cid, writer


async def test_engine_writes_writeups_after_a_solve(bb, monkeypatch):
    cid, writer = await _run_one_solve(bb, monkeypatch, ["zh", "ko"])
    assert (await bb.get_challenge(cid)).status == Status.SOLVED
    assert sorted(await bb.writeup_langs_for(cid)) == ["ko", "zh"]
    assert (await bb.get_writeup(cid, "zh"))["source"] == "auto" and len(writer.seen) == 2


async def test_engine_skips_automatic_writeups_over_the_total_budget(bb, monkeypatch):
    other = await bb.add_challenge("spent")
    aid = await bb.start_attempt(other, "s", "m", "web")
    await bb.finish_attempt(aid, "giveup_steps", 1, 0, 0, 5.0, False)     # 已经花到预算上限
    cid, writer = await _run_one_solve(bb, monkeypatch, ["zh"], budget=5.0)
    assert writer.seen == [] and await bb.writeup_langs_for(cid) == []


# ================= 接口 =================
def _app_client(data_dir):
    app = create_app(data_dir=data_dir, require_login=False)
    return app, TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token})


def test_api_generate_view_edit_download_export(data_dir, monkeypatch):
    import ctfswarm.server as server_mod
    writer = FakeWriter("# 题解\n\n解法：开三次方。")
    monkeypatch.setattr(server_mod, "PooledLLMClient", lambda clients: writer)
    app, c = _app_client(data_dir)
    with c:
        bb = app.state.bb
        c.post("/api/models", json={"profiles": [{"id": "m", "base_url": "http://127.0.0.1:9/v1", "model": "x"}]})
        pending = c.post("/api/challenges", json={"name": "todo"}).json()["id"]
        r = c.get(f"/api/challenges/{pending}/writeup?lang=ja").json()
        assert r["ok"] and not r["can_generate"] and r["writeup"] is None and set(r["langs"]) == {"zh", "en", "ja", "ko"}
        cid = c.portal.call(_solved_with_log, bb)
        assert c.get(f"/api/challenges/{cid}/writeup").json()["can_generate"]
        assert c.post(f"/api/challenges/{cid}/writeup", json={"lang": "xx"}).status_code == 400
        r = c.post(f"/api/challenges/{cid}/writeup", json={"lang": "zh"}).json()
        assert not r["ok"] and "API Key" in r["error"]                        # 题解模型没 Key：直接说清楚
        c.post("/api/models", json={"profiles": [{"id": "m", "base_url": "http://127.0.0.1:9/v1", "model": "x",
                                                  "api_key": "sk-test"}]})
        assert c.post(f"/api/challenges/{cid}/writeup", json={"lang": "zh"}).json() == {"ok": True, "status": "generating"}
        for _ in range(100):
            w = c.get(f"/api/challenges/{cid}/writeup?lang=zh").json()
            if w["writeup"]["status"] != "generating":
                break
            time.sleep(0.05)
        assert w["writeup"]["status"] == "ready" and "开三次方" in w["writeup"]["content"]
        assert w["meta"]["zh"]["size"] > 0
        assert c.get(f"/api/challenges/{cid}").json()["writeups"] == ["zh"]
        assert c.get("/api/flags").json()[0]["writeups"] == ["zh"]
        assert c.post(f"/api/challenges/{cid}/writeup/save", json={"lang": "en", "content": "# Mine"}).json()["ok"]
        assert c.post(f"/api/challenges/{cid}/writeup/save", json={"lang": "en", "content": 5}).status_code == 400
        too_long = "x" * (writeup.MAX_CONTENT_CHARS + 1)
        assert c.post(f"/api/challenges/{cid}/writeup/save", json={"lang": "en", "content": too_long}).status_code == 400
        d = c.get(f"/api/challenges/{cid}/writeup.md?lang=en")
        assert d.status_code == 200 and d.text == "# Mine\n" and "filename*=UTF-8''baby_rsa-en.md" in d.headers["content-disposition"]
        assert c.get(f"/api/challenges/{cid}/writeup.md?lang=ko").status_code == 404
        e = c.get("/api/export/writeups-zh.md")
        assert e.status_code == 200 and "开三次方" in e.text and e.headers["content-type"].startswith("text/markdown")
        assert c.get("/api/export/writeups.csv").status_code == 200
        assert c.get("/api/stats").json()["cost_usd"] >= 0.05                  # 题解花费进总花费


def test_viewers_cannot_generate_or_edit(data_dir):
    from tests.test_round4 import _login, _page_token
    app, admin = _app_client(data_dir)
    with admin:
        assert admin.post("/api/users", json={"username": "boss", "password": "admin-pass-1", "role": "admin"}).json()["ok"]
        admin.headers[TOKEN_HEADER] = _page_token(admin)
        assert admin.post("/api/users", json={"username": "vic", "password": "viewer-pass", "role": "viewer"}).json()["ok"]
        cid = admin.portal.call(_solved_with_log, app.state.bb)
        viewer = _login(app, "vic", "viewer-pass")
        assert viewer.get(f"/api/challenges/{cid}/writeup").status_code == 200          # 能看
        assert viewer.get(f"/api/challenges/{cid}/writeup.md").status_code == 404       # 还没有题解
        assert viewer.post(f"/api/challenges/{cid}/writeup", json={"lang": "zh"}).status_code == 403
        assert viewer.post(f"/api/challenges/{cid}/writeup/save", json={"lang": "zh", "content": "x"}).status_code == 403
