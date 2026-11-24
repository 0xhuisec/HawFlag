"""新功能测试：跨平台运行时 / 交互会话 / 看图 / 提示注入 / 阶段总结 / 尝试记录与预算 /
人工控制 / 模型战绩 / 推送 / 平台同步 / 对应的服务端接口。"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ctfswarm.paths import BUILTIN_SKILLS_DIR
from fastapi.testclient import TestClient

import ctfswarm.engine as engine_mod
import ctfswarm.platforms.sync as sync_mod
from ctfswarm import notify, sysenv
from ctfswarm.agents.base import AgentResult, run_agent_loop
from ctfswarm.agents.solver import summarize_attempt
from ctfswarm.config import Config, LLMEndpoint, Models, RuntimeConfig, SwarmConfig
from ctfswarm.engine import Swarm
from ctfswarm.llm import LLMClient, LLMResult, PooledLLMClient, strip_images
from ctfswarm.models import Status
from ctfswarm.platforms.base import PlatformChallenge, parse_hints
from ctfswarm.server import TOKEN_HEADER, create_app
from ctfswarm.tools.core import build_core_tools
from ctfswarm.tools.media import build_media_tools
from ctfswarm.tools.registry import ToolContext, ToolRegistry
from ctfswarm.tools.sessions import build_session_tools, close_all_sessions

PNG_1PX = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


def _cfg(tmp=None, **swarm):
    tmp = tmp or tempfile.mkdtemp()
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(**{"concurrency": 1, "max_steps": 10, "step_timeout": 20, **swarm}),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


def _registry():
    reg = ToolRegistry()
    for t in build_core_tools() + build_session_tools() + build_media_tools():
        reg.register(t)
    return reg


async def _ctx(bb, **kw):
    tmp = tempfile.mkdtemp()
    ch = await bb.get_challenge(await bb.add_challenge("c", category="misc"))
    return ToolContext(config=_cfg(tmp), bb=bb, challenge=ch, workdir=tmp, agent_name="s1", **kw)


class Scripted:
    """按脚本返回 LLMResult，并记录每次收到的 messages 快照。"""
    def __init__(self, script):
        self.script, self.seen = list(script), []

    async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
        self.seen.append(json.loads(json.dumps(messages)))
        return self.script.pop(0) if self.script else LLMResult(content="done")


def _call(name, args, i="1"):
    return LLMResult(content="", tool_calls=[{"id": i, "name": name, "arguments": json.dumps(args)}])


# ================= 跨平台 =================
def test_shell_detection_and_argv():
    sh = sysenv.detect_shell("auto")
    assert sh.kind in ("bash", "sh", "powershell", "cmd") and sh.exe
    assert sysenv.ShellSpec("bash", "/bin/bash").argv("echo hi") == ["/bin/bash", "-c", "echo hi"]
    ps = sysenv.ShellSpec("powershell", "pwsh").argv("dir")
    assert ps[0] == "pwsh" and "-Command" in ps and ps[-1].endswith("dir")
    # cmd.exe：整条命令原样交给 cmd /c（按列表传参时引号会被转义成 \"，cmd 不认）
    assert sysenv.ShellSpec("cmd", "cmd.exe").argv('"C:\\x\\a.exe" -v') == '"C:\\x\\a.exe" -v'
    assert "运行环境" in sysenv.describe_env(sh)


def test_safe_filename_and_paths():
    assert sysenv.safe_filename('a:b?c*"d"') == "a_b_c__d_"
    assert sysenv.safe_filename("CON") == "_CON"
    assert sysenv.safe_filename("  ...  ") == "file"
    base = tempfile.mkdtemp()
    assert sysenv.same_or_inside(os.path.join(base, "x", "y"), base)
    assert not sysenv.same_or_inside(os.path.dirname(base), base)


def test_decode_output_falls_back_to_locale(monkeypatch):
    assert sysenv.decode_output("中文".encode("utf-8")) == "中文"
    monkeypatch.setattr(sysenv.locale, "getpreferredencoding", lambda *_: "gbk")
    assert sysenv.decode_output("中文".encode("gbk")) == "中文"


@pytest.mark.skipif(sysenv.detect_shell().kind not in ("bash", "sh"), reason="需要 POSIX 语法 shell")
async def test_run_shell_strips_secrets_and_kills_on_timeout(bb, monkeypatch):
    monkeypatch.setenv("MY_API_KEY", "sk-should-not-leak")
    ctx = await _ctx(bb)
    reg = _registry()
    out = await reg.call("run_shell", ctx, {"command": 'echo "k=[$MY_API_KEY]"; echo flag{x_1}'})
    assert "k=[]" in out and "sk-should-not-leak" not in out
    assert "疑似 flag: flag{x_1}" in out
    out = await reg.call("run_shell", ctx, {"command": "sleep 30", "timeout": 1})
    assert out.startswith("[timeout]")


# ================= 交互会话 =================
async def test_tcp_session_roundtrip(bb):
    async def handle(r, w):
        try:
            w.write(b"menu> ")
            await w.drain()
            while True:
                line = await r.readline()
                if not line:
                    break
                w.write(b"you said " + line.strip() + (b" flag{tcp_ok}\n" if line.strip() == b"win" else b"\n") + b"menu> ")
                await w.drain()
        finally:
            w.close()        # Python 3.12 起 Server.wait_closed() 要等所有连接关闭，不关就会一直卡住

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    ctx = await _ctx(bb)
    reg = _registry()
    try:
        out = await reg.call("session_start", ctx, {"host": "127.0.0.1", "port": port, "until": "menu> "})
        assert "会话 s1 已建立" in out and "menu> " in out
        out = await reg.call("session_send", ctx, {"id": "s1", "data": "hello", "until": "menu> "})
        assert "you said hello" in out
        out = await reg.call("session_send", ctx, {"id": "s1", "data": "win", "until": "menu> "})
        assert "疑似 flag: flag{tcp_ok}" in out
        out = await reg.call("session_send", ctx, {"id": "s1", "data": "6869", "hex": True, "wait": 0.5})
        assert "(无新输出)" in out or "you said" not in out   # 无换行 → 服务端还在等
        assert "没有会话" in await reg.call("session_read", ctx, {"id": "nope"})
        assert "已关闭" in await reg.call("session_close", ctx, {"id": "s1"})
    finally:
        await close_all_sessions(ctx)
        srv.close()
        await srv.wait_closed()


async def test_process_session(bb):
    ctx = await _ctx(bb)
    reg = _registry()
    py = sys.executable.replace("\\", "/")
    with open(os.path.join(ctx.workdir, "echo.py"), "w") as f:
        f.write("import sys\nfor l in sys.stdin:\n    print('echo:' + l.strip(), flush=True)\n")
    try:
        out = await reg.call("session_start", ctx, {"command": f'"{py}" -u echo.py', "wait": 0.5})
        assert "会话 s1 已建立" in out, out
        out = await reg.call("session_send", ctx, {"id": "s1", "data": "abc", "until": "echo:abc", "wait": 10})
        assert "echo:abc" in out, out
    finally:
        await close_all_sessions(ctx)
    assert ctx.sessions == {}


# ================= 看图 =================
async def test_view_image_injected_once_then_removed(bb):
    ctx = await _ctx(bb)
    with open(os.path.join(ctx.workdir, "qr.png"), "wb") as f:
        f.write(PNG_1PX)
    reg = _registry()
    assert "未开启图片输入" in await reg.call("view_image", ctx, {"path": "qr.png"})
    ctx.vision = True
    client = Scripted([_call("view_image", {"path": "qr.png"}), _call("list_files", {}, "2"),
                       _call("give_up", {"reason": "x"}, "3")])
    await run_agent_loop(client, "s", "u", reg, ctx, max_steps=5)
    with_img = client.seen[1]
    assert any(isinstance(m["content"], list) and m["content"][1]["image_url"]["url"].startswith("data:image/png")
               for m in with_img)
    assert not any(isinstance(m["content"], list) for m in client.seen[2])   # 看过一次后移除


def test_strip_images_for_non_vision_models():
    msgs = [{"role": "user", "content": [{"type": "text", "text": "看图"},
                                         {"type": "image_url", "image_url": {"url": "data:x"}}]}]
    out = strip_images(msgs)
    assert isinstance(out[0]["content"], str) and "看图" in out[0]["content"]
    plain = [{"role": "user", "content": "hi"}]
    assert strip_images(plain) is plain


# ================= 提示注入 / 轨迹检索 / 阶段总结 =================
async def test_hints_injected_into_running_agent(bb):
    ctx = await _ctx(bb)
    await bb.add_hint(ctx.challenge.id, "看看 robots.txt", source="human")
    client = Scripted([_call("list_files", {}), _call("give_up", {"reason": "x"}, "2")])
    await run_agent_loop(client, "s", "u", _registry(), ctx, max_steps=5)
    first = client.seen[0]
    assert any(m["role"] == "user" and "[人工提示]" in m["content"] and "robots.txt" in m["content"] for m in first)
    await bb.add_hint(ctx.challenge.id, "第二条", source="platform")
    client2 = Scripted([_call("give_up", {"reason": "x"})])
    await run_agent_loop(client2, "s", "u", _registry(), ctx, max_steps=3)
    texts = [m["content"] for m in client2.seen[0] if m["role"] == "user"]
    assert any("第二条" in t and "平台官方" in t for t in texts) and not any("robots.txt" in t for t in texts)


async def test_search_traces_sees_other_workers(bb):
    ctx = await _ctx(bb)
    await bb.add_event("solver-2", "tool_call", "$ nmap -p- target", ctx.challenge.id)
    await bb.add_event("s1", "tool_call", "$ my own cmd", ctx.challenge.id)
    out = await _registry().call("search_traces", ctx, {})
    assert "nmap" in out and "my own cmd" not in out


async def test_summarize_attempt_produces_digest():
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
            {"role": "assistant", "content": "", "tool_calls": [{"id": "1", "type": "function",
             "function": {"name": "run_shell", "arguments": "{}"}}]}]
    client = Scripted([LLMResult(content="1. 发现了 X\n2. Y 不行\n3. 试 Z")])
    digest = await summarize_attempt(client, msgs, "max_steps")
    assert "发现了 X" in digest
    sent = client.seen[0]
    assert sent[-1]["role"] == "user" and "阶段总结" in sent[-1]["content"]
    assert not (sent[-2].get("tool_calls"))     # 去掉了缺少 tool 结果的悬空调用


# ================= 计量 / 预算 / 人工控制 =================
async def test_pooled_client_meters_cost():
    ep = LLMEndpoint("x", "k", "m1", price_in=2.0, price_out=10.0)
    c = LLMClient(ep)

    async def fake_chat(messages, **k):
        return LLMResult(content="ok", prompt_tokens=1000, completion_tokens=500, model="m1",
                         cost_usd=ep.cost(1000, 500))
    c.chat = fake_chat
    pool = PooledLLMClient([c])
    await pool.chat([{"role": "user", "content": "hi"}])
    assert pool.session_prompt == 1000 and abs(pool.session_cost - 0.007) < 1e-9 and pool.main_model == "m1"


async def test_attempt_recorded_and_budget_enforced(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")

    async def fake_solve(ch, cfg, bb_, client, *a, should_stop=None, **k):
        client.session_cost = 0.6
        return AgentResult("max_steps", 7, "", digest="试过 A，不行")

    async def triage(cs, client, bb_):
        for c in cs:
            await bb_.update_challenge(c.id, status=Status.TRIAGED)

    monkeypatch.setattr(engine_mod, "triage_all", triage)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(challenge_budget_usd=1.0), bb, Models.single(LLMEndpoint("x", "k", "m")))
    await asyncio.wait_for(sw.run(), timeout=10)
    c = await bb.get_challenge(cid)
    atts = await bb.attempts_for(cid)
    # 第 1 次花 0.6，第 2 次累计 1.2 ≥ 1.0 → 第 3 次开打前就因预算放弃
    assert c.status == Status.GIVEUP and len(atts) == 2
    assert abs(c.cost_usd - 1.2) < 1e-9 and atts[0].digest == "试过 A，不行" and atts[0].steps == 7


async def test_stop_check_reasons(bb):
    cid = await bb.add_challenge("c")
    sw = Swarm(_cfg(challenge_budget_usd=0.5), bb, Models.single(LLMEndpoint("x", "k", "m")))

    class C:
        session_cost = 0.0
    client = C()
    check = sw._stop_check(cid, client, started=1.0)
    assert await check() is None
    client.session_cost = 0.6
    assert await check() == "budget"
    client.session_cost = 0
    await bb.pause_challenge(cid)
    assert await check() == "paused"
    await bb.resume_challenge(cid)
    sw.abort(cid)
    assert await check() == "aborted"
    assert await sw._stop_check(cid, client, started=9e18)() is None   # 中止只影响之前开始的会话


async def test_manual_controls(bb):
    cid = await bb.add_challenge("c")
    assert await bb.pause_challenge(cid)
    assert not await bb.claim_challenge(cid)                # 暂停的不会被领取
    assert await bb.resume_challenge(cid)
    assert await bb.claim_challenge(cid)
    assert not await bb.reset_challenge(cid)                # 正在打 → 不能重置
    await bb.release_challenge(cid, solved=False, giveup=True)
    assert await bb.reset_challenge(cid)
    assert (await bb.get_challenge(cid)).status == Status.TRIAGED
    assert await bb.mark_solved(cid, "flag{m}", "manual")
    c = await bb.get_challenge(cid)
    assert (c.status, c.flag, c.solved_by) == (Status.SOLVED, "flag{m}", "manual")


async def test_model_stats(bb):
    cid = await bb.add_challenge("c", category="web")
    for model, solved, reason in (("a", True, "solved"), ("a", False, "giveup: x"), ("b", False, "stopped")):
        aid = await bb.start_attempt(cid, "s", model, "web")
        await bb.finish_attempt(aid, reason, 5, 100, 50, 0.01, solved)
    rows = await bb.model_stats()
    assert len(rows) == 1                                    # stopped 不计入
    r = rows[0]
    assert (r["model"], r["attempts"], r["solved"], r["giveups"]) == ("a", 2, 1, 1)
    assert r["solve_rate"] == 0.5 and abs(r["cost_per_solve"] - 0.02) < 1e-9


# ================= 推送 =================
class _Capture(BaseHTTPRequestHandler):
    hits: list = []
    reply = b'{"code":0,"errcode":0,"ok":true}'

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _Capture.hits.append((self.path, dict(self.headers), json.loads(body)))
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.reply)))
        self.end_headers()
        self.wfile.write(self.reply)


@pytest.fixture
def capture():
    _Capture.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Capture)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_feishu_dingtalk_webhook_signing(capture):
    ok, _ = notify.send_one({"type": "feishu", "url": capture + "/f", "secret": "s3"}, "t", "body")
    path, _h, body = _Capture.hits[-1]
    assert ok and body["msg_type"] == "text" and "body" in body["content"]["text"]
    exp = base64.b64encode(hmac.new(f"{body['timestamp']}\ns3".encode(), digestmod=hashlib.sha256).digest()).decode()
    assert body["sign"] == exp

    ok, _ = notify.send_one({"type": "dingtalk", "url": capture + "/d?access_token=x", "secret": "SEC1"}, "t", "b")
    path, _h, body = _Capture.hits[-1]
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
    assert ok and "sign" in q and "timestamp" in q and body["msgtype"] == "text"

    ok, _ = notify.send_one({"type": "webhook", "url": capture + "/w", "secret": "k"}, "t", "b", {"event": "solved"})
    path, headers, body = _Capture.hits[-1]
    raw = json.dumps(body, ensure_ascii=False).encode()
    assert ok and body["event"] == "solved"
    assert headers["X-Signature"] == "sha256=" + hmac.new(b"k", raw, hashlib.sha256).hexdigest()


async def test_notifier_filters_events_and_flag(capture):
    n = notify.Notifier([
        {"id": "a", "type": "slack", "url": capture + "/a", "events": ["solved"], "include_flag": False},
        {"id": "b", "type": "slack", "url": capture + "/b", "events": ["giveup"]},
        {"id": "c", "type": "slack", "url": capture + "/c", "enabled": False},
    ])
    await n.notify("solved", "解出", "web", flag="flag{secret}")
    assert [h[0] for h in _Capture.hits] == ["/a"] and "flag{secret}" not in _Capture.hits[0][2]["text"]


# ================= 平台同步 =================
def test_parse_hints_shapes():
    assert parse_hints(["a", {"content": "b"}, {"id": 3, "cost": 10}, "a", None]) == ["a", "b"]


async def test_sync_imports_marks_team_solved_and_pushes_hints(bb, monkeypatch):
    state = {"solved": False, "hints": []}

    class FakePlat:
        def list_challenges(self):
            return [PlatformChallenge("1", "alpha", "Web", solved=state["solved"]),
                    PlatformChallenge("2", "beta", "Crypto")]

        def get_challenge(self, ext_id):
            return PlatformChallenge(ext_id, "alpha" if ext_id == "1" else "beta",
                                     "Web" if ext_id == "1" else "Crypto", description="d",
                                     hints=list(state["hints"]) if ext_id == "2" else [])

        def download_files(self, ch, d):
            return []

    monkeypatch.setattr(sync_mod, "build_platform", lambda conn: FakePlat())
    conns = {"p": {"id": "p", "type": "ctfd", "base_url": "http://x"}}
    att = tempfile.mkdtemp()
    rep = await sync_mod.sync_once(bb, conns, att)
    assert [n for _, n in rep.added] == ["alpha", "beta"]
    cs = {c.name: c for c in await bb.list_challenges()}
    assert cs["beta"].category == "crypto"
    state.update(solved=True, hints=["试试共模攻击"])
    rep = await sync_mod.sync_once(bb, conns, att)
    assert rep.added == [] and [n for _, n in rep.team_solved] == ["alpha"]
    assert [h for *_, h in rep.hints] == ["试试共模攻击"]
    a = await bb.get_challenge(cs["alpha"].id)
    assert a.status == Status.SOLVED and a.solved_by == "team"
    assert [h.content for h in await bb.hints_after(cs["beta"].id)] == ["试试共模攻击"]
    rep = await sync_mod.sync_once(bb, conns, att)             # 再同步：不重复
    assert rep.hints == [] and rep.team_solved == []


# ================= 服务端接口 =================
@pytest.fixture
def client(data_dir):
    root = os.getcwd()
    app = create_app(data_dir=data_dir, require_login=False)
    return TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token})


def test_api_challenge_controls_and_detail(client):
    cid = client.post("/api/challenges", json={"name": "x"}).json()["id"]
    assert client.post(f"/api/challenges/{cid}/hint", json={"content": "看 cookie"}).json()["ok"]
    assert client.post(f"/api/challenges/{cid}/pause").json()["ok"]
    assert client.get("/api/challenges").json()[0]["status"] == "paused"
    assert client.post(f"/api/challenges/{cid}/resume").json()["ok"]
    assert not client.post(f"/api/challenges/{cid}/abort").json()["ok"]        # 没在运行
    assert client.post(f"/api/challenges/{cid}/solve", json={"flag": "flag{h}"}).json()["ok"]
    d = client.get(f"/api/challenges/{cid}").json()
    assert d["challenge"]["flag"] == "flag{h}" and d["hints"][0]["content"] == "看 cookie"
    assert client.get("/api/flags").json()[0]["solved_by"] == "manual"
    assert client.post(f"/api/challenges/{cid}/reset").json()["ok"]
    assert client.post(f"/api/challenges/{cid}/bogus").status_code == 404
    assert client.get("/api/challenges/999").status_code == 404
    assert client.get("/api/stats/models").json() == []


def test_api_notify_masked_and_config_fields(client):
    client.post("/api/notify", json={"channels": [
        {"id": "fs", "type": "feishu", "url": "https://open.feishu.cn/hook/SECRET123", "secret": "S", "events": ["solved", "help"]}]})
    pub = client.get("/api/notify").json()
    assert "SECRET123" not in json.dumps(pub)
    assert pub[0]["url_set"] and pub[0]["url_hint"] == "https://open.feishu.cn/…" and pub[0]["events"] == ["solved", "help"]
    client.post("/api/notify", json={"channels": [{"id": "fs", "type": "feishu", "url": "", "events": ["solved"]}]})
    assert client.get("/api/notify").json()[0]["url_set"]                       # 空=保留原值
    assert {t["id"] for t in client.get("/api/notify/types").json()["types"]} >= {"feishu", "dingtalk", "telegram"}

    client.post("/api/config", json={"swarm": {"challenge_budget_usd": 2.5, "shell": "auto"},
                                     "sync": {"enabled": True, "interval": 60}})
    c = client.get("/api/config").json()
    assert c["swarm"]["challenge_budget_usd"] == 2.5 and c["sync"]["enabled"] is True
    client.post("/api/models", json={"profiles": [{"id": "v", "base_url": "https://a/v1", "model": "m",
                                                   "price_in": 3, "price_out": 15, "vision": True}]})
    p = client.get("/api/models").json()["profiles"][0]
    assert (p["price_in"], p["price_out"], p["vision"]) == (3.0, 15.0, True)
    env = client.get("/api/env").json()
    assert env["os"] and env["shell"] and "auto" in env["shell_choices"]
