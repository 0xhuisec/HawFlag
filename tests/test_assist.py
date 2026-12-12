"""人工协助台（assists）：黑板生命周期 + request_help 的 wait / 回填 / 忽略 / 超时。"""
import asyncio
import os
import tempfile

from hawflag.config import Config, LLMEndpoint, RuntimeConfig, SwarmConfig
from hawflag.paths import BUILTIN_SKILLS_DIR
from hawflag.tools import core
from hawflag.tools.core import _request_help
from hawflag.tools.registry import ToolContext


def _cfg(tmp):
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(max_steps=10),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


async def _ctx(bb, category="web"):
    tmp = tempfile.mkdtemp()
    cid = await bb.add_challenge("c1", category=category)
    ch = await bb.get_challenge(cid)
    ctx = ToolContext(config=_cfg(tmp), bb=bb, challenge=ch, workdir=tmp, agent_name="s1")
    ctx.attempt_id = 7
    return ctx, cid


async def _wait_open_aid(bb, tries=200):
    """等后台 _request_help 把 assist 建出来，返回它的 id。"""
    for _ in range(tries):
        await asyncio.sleep(0.01)
        items = await bb.list_assists("open")
        if items:
            return items[0]["id"]
    return None


# ---------- 黑板层 ----------

async def test_assist_lifecycle(bb):
    cid = await bb.add_challenge("c1")
    aid = await bb.add_assist(cid, "s1", "cookie", "需要登录 cookie", attempt_id=3, waiting=True)
    assert aid > 0
    assert await bb.open_assist_count() == 1
    items = await bb.list_assists("open")
    assert len(items) == 1
    assert items[0]["kind"] == "cookie" and items[0]["waiting"] == 1
    assert items[0]["challenge"] == "c1"          # join 带出题名
    assert await bb.assist_status(aid) == "open"

    assert await bb.answer_assist(aid, "cookie=abc", "assist/dump.bin", "alice")
    assert await bb.assist_status(aid) == "answered"
    assert await bb.open_assist_count() == 0
    a = await bb.get_assist(aid)
    assert a["answer"] == "cookie=abc"
    assert a["answer_files"] == "assist/dump.bin"
    assert a["answered_by"] == "alice"
    # 已处理的不能再回填
    assert not await bb.answer_assist(aid, "x", "", "bob")


async def test_assist_dismiss(bb):
    cid = await bb.add_challenge("c1")
    aid = await bb.add_assist(cid, "s1", "info", "需要思路")
    assert await bb.dismiss_assist(aid, "alice")
    assert await bb.assist_status(aid) == "dismissed"
    assert not await bb.dismiss_assist(aid, "bob")     # 已处理
    assert await bb.open_assist_count() == 0


# ---------- 工具层：request_help ----------

async def test_request_help_nowait_opens_assist(bb):
    ctx, cid = await _ctx(bb)
    out = await _request_help(ctx, {"question": "卡住了", "kind": "info"})
    assert "继续" in out
    items = await bb.list_assists("open")
    assert len(items) == 1
    assert items[0]["kind"] == "info" and items[0]["waiting"] == 0
    evs = await bb.recent_events(challenge_id=cid, limit=20)
    assert any(e.type == "help" for e in evs)


async def test_request_help_wait_returns_answer(bb, monkeypatch):
    monkeypatch.setattr(core, "HELP_WAIT_POLL", 0.02)
    monkeypatch.setattr(core, "HELP_WAIT_TIMEOUT", 5.0)
    ctx, cid = await _ctx(bb)
    task = asyncio.create_task(
        _request_help(ctx, {"question": "要 cookie", "kind": "cookie", "wait": True}))
    aid = await _wait_open_aid(bb)
    assert aid is not None
    assert (await bb.list_assists("open"))[0]["waiting"] == 1       # 等待中
    await bb.answer_assist(aid, "cookie=xyz", "assist/a.bin\nassist/b.txt", "alice")
    out = await asyncio.wait_for(task, timeout=3)
    assert "人工协助已送达" in out
    assert "cookie=xyz" in out
    assert "assist/a.bin" in out and "assist/b.txt" in out


async def test_request_help_wait_dismissed(bb, monkeypatch):
    monkeypatch.setattr(core, "HELP_WAIT_POLL", 0.02)
    monkeypatch.setattr(core, "HELP_WAIT_TIMEOUT", 5.0)
    ctx, cid = await _ctx(bb)
    task = asyncio.create_task(
        _request_help(ctx, {"question": "要资源", "kind": "file", "wait": True}))
    aid = await _wait_open_aid(bb)
    assert aid is not None
    await bb.dismiss_assist(aid, "alice")
    out = await asyncio.wait_for(task, timeout=3)
    assert ("忽略" in out) or ("关闭" in out)


async def test_request_help_wait_timeout(bb, monkeypatch):
    monkeypatch.setattr(core, "HELP_WAIT_POLL", 0.02)
    monkeypatch.setattr(core, "HELP_WAIT_TIMEOUT", 0.08)
    ctx, cid = await _ctx(bb)
    out = await _request_help(ctx, {"question": "等不到", "wait": True})
    assert "超时" in out
    items = await bb.list_assists("open")       # 超时仍挂着，但不再标等待
    assert len(items) == 1 and items[0]["waiting"] == 0


# ---------- 接口层：回填带文件 + 自动重开（TestClient） ----------

def test_respond_with_file_reopens_giveup(data_dir):
    import asyncio
    from fastapi.testclient import TestClient
    from hawflag.models import Status
    from hawflag.server import TOKEN_HEADER, create_app

    app = create_app(data_dir, require_login=False)
    client = TestClient(app, base_url="http://127.0.0.1:8899",
                        headers={TOKEN_HEADER: app.state.api_token})
    bb = app.state.bb

    async def seed():
        cid = await bb.add_challenge("fw", category="misc")
        await bb.update_challenge(cid, status=Status.GIVEUP)       # 放弃的题
        aid = await bb.add_assist(cid, "solver-1", "file", "帮我下载 firmware.bin 放进来")
        return cid, aid
    cid, aid = asyncio.run(seed())

    r = client.post(f"/api/assists/{aid}/respond", data={"answer": "固件在这"},
                    files=[("files", ("firmware.bin", b"\x7fELFDATA", "application/octet-stream"))]).json()
    assert r["ok"] and r["files"] == 1 and r["reopened"] is True

    async def check():
        return await bb.get_assist(aid), await bb.get_challenge(cid), await bb.hints_after(cid, 0)
    a, c, hints = asyncio.run(check())
    assert a["status"] == "answered"
    assert "assist/firmware.bin" in a["answer_files"]
    assert c.status == Status.TRIAGED                               # giveup → 自动重开
    assert any("assist/firmware.bin" in h.content for h in hints)   # 提示里给了文件路径
    assert os.path.isfile(os.path.join(c.files_dir, "assist", "firmware.bin"))   # 文件真的落盘了


# ---------- 接口层：list / 错误分支 / dismiss（TestClient） ----------

def _client_bb(data_dir):
    from fastapi.testclient import TestClient
    from hawflag.server import TOKEN_HEADER, create_app
    app = create_app(data_dir, require_login=False)
    client = TestClient(app, base_url="http://127.0.0.1:8899",
                        headers={TOKEN_HEADER: app.state.api_token})
    return client, app.state.bb


def test_api_list_and_open_count(data_dir):
    import asyncio
    client, bb = _client_bb(data_dir)

    async def seed():
        c1 = await bb.add_challenge("a")
        c2 = await bb.add_challenge("b")
        a1 = await bb.add_assist(c1, "s1", "cookie", "need cookie", waiting=True)
        a2 = await bb.add_assist(c2, "s2", "info", "need info")
        await bb.answer_assist(a2, "here", "", "alice")          # 一条已回填
        return a1
    a1 = asyncio.run(seed())
    r = client.get("/api/assists?status=open").json()
    assert r["ok"] and r["open"] == 1 and len(r["items"]) == 1
    assert r["items"][0]["id"] == a1 and r["items"][0]["challenge"] == "a"
    allr = client.get("/api/assists?status=all").json()
    assert allr["open"] == 1 and len(allr["items"]) == 2          # all 含已回填


def test_api_respond_404_and_already_handled(data_dir):
    import asyncio
    client, bb = _client_bb(data_dir)
    assert client.post("/api/assists/999/respond", data={"answer": "x"}).status_code == 404

    async def seed():
        cid = await bb.add_challenge("a")
        return await bb.add_assist(cid, "s1", "info", "need")
    aid = asyncio.run(seed())
    assert client.post(f"/api/assists/{aid}/respond", data={"answer": "first"}).json()["ok"]
    r = client.post(f"/api/assists/{aid}/respond", data={"answer": "second"})     # 第二次被拒
    assert r.status_code == 400 and not r.json()["ok"]


def test_api_respond_rejects_empty(data_dir):
    import asyncio
    client, bb = _client_bb(data_dir)

    async def seed():
        cid = await bb.add_challenge("a")
        return await bb.add_assist(cid, "s1", "info", "need")
    aid = asyncio.run(seed())
    r = client.post(f"/api/assists/{aid}/respond", data={"answer": "   "})         # 空白、无文件
    assert r.status_code == 400 and not r.json()["ok"]
    assert asyncio.run(bb.assist_status(aid)) == "open"                            # 仍未处理


def test_api_dismiss(data_dir):
    import asyncio
    client, bb = _client_bb(data_dir)
    assert client.post("/api/assists/999/dismiss").status_code == 404

    async def seed():
        cid = await bb.add_challenge("a")
        return await bb.add_assist(cid, "s1", "info", "need")
    aid = asyncio.run(seed())
    assert client.post(f"/api/assists/{aid}/dismiss").json()["ok"]
    assert asyncio.run(bb.assist_status(aid)) == "dismissed"
    assert client.post(f"/api/assists/{aid}/dismiss").status_code == 400           # 已处理


def test_api_respond_text_running_delivers_live_no_reopen(data_dir):
    import asyncio
    from hawflag.models import Status
    client, bb = _client_bb(data_dir)

    async def seed():
        cid = await bb.add_challenge("a", category="web")
        await bb.update_challenge(cid, status=Status.RUNNING)
        aid = await bb.add_assist(cid, "s1", "cookie", "need cookie", waiting=True)
        return cid, aid
    cid, aid = asyncio.run(seed())
    r = client.post(f"/api/assists/{aid}/respond", data={"answer": "session=abc"}).json()
    assert r["ok"] and r["reopened"] is False and r["delivered_live"] is True

    async def check():
        return await bb.get_challenge(cid), await bb.hints_after(cid, 0)
    c, hints = asyncio.run(check())
    assert c.status == Status.RUNNING                                              # 在打的不重开
    assert any("session=abc" in h.content for h in hints)


def test_api_challenge_detail_includes_open_assists(data_dir):
    import asyncio
    client, bb = _client_bb(data_dir)

    async def seed():
        cid = await bb.add_challenge("a", category="web")
        await bb.add_assist(cid, "s1", "cookie", "need cookie", waiting=True)
        a2 = await bb.add_assist(cid, "s1", "info", "need2")
        await bb.answer_assist(a2, "done", "", "alice")        # 已回填的不进 open 列表
        return cid
    cid = asyncio.run(seed())
    d = client.get(f"/api/challenges/{cid}").json()
    assert "assists" in d and len(d["assists"]) == 1
    assert d["assists"][0]["kind"] == "cookie" and d["assists"][0]["status"] == "open"
