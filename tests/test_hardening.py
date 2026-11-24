"""第三轮修复的回归测试：立即中断与进程清理 / 失败次数持久化 / 推理模型参数 / 输出截断与坏参数 /
错误 flag 去重与限速 / 保留明确题型 / 附件下载上限 / 活动流断点续传。"""
import asyncio
import http.client
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

import pytest

from ctfswarm.paths import BUILTIN_SKILLS_DIR
from fastapi.testclient import TestClient

import ctfswarm.engine as engine_mod
from ctfswarm import sysenv
from ctfswarm.agents.base import run_agent_loop
from ctfswarm.agents.coordinator import triage_all
from ctfswarm.agents.base import AgentResult
from ctfswarm.config import Config, LLMEndpoint, Models, RuntimeConfig, SwarmConfig
from ctfswarm.engine import Swarm
from ctfswarm.llm import LLMClient, LLMResult
from ctfswarm.models import Status
from ctfswarm.platforms.base import Platform, PlatformChallenge, SubmitResult
from ctfswarm.server import TOKEN_HEADER, create_app, sse_frame
from ctfswarm.tools.core import build_core_tools, cleanup_processes, clip_middle, prune_processes
from ctfswarm.tools.media import build_media_tools
from ctfswarm.tools.registry import ToolContext, ToolRegistry
from ctfswarm.tools.sessions import build_session_tools

POSIX_SHELL = (not sysenv.IS_WINDOWS) and sysenv.detect_shell().kind in ("bash", "sh")
posix_only = pytest.mark.skipif(not POSIX_SHELL, reason="需要 POSIX 进程组与 shell 语法")


def _cfg(**swarm):
    tmp = tempfile.mkdtemp()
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
    ch = await bb.get_challenge(await bb.add_challenge("c", category="misc", **kw.pop("chal", {})))
    return ToolContext(config=_cfg(), bb=bb, challenge=ch, workdir=tmp, agent_name="s1", **kw)


class Scripted:
    def __init__(self, script):
        self.script, self.seen = list(script), []

    async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
        self.seen.append(json.loads(json.dumps(messages)))
        return self.script.pop(0) if self.script else LLMResult(content="done")


def _call(name, args, i="1", raw=None, finish="tool_calls"):
    return LLMResult(content="", finish_reason=finish,
                     tool_calls=[{"id": i, "name": name, "arguments": raw if raw is not None else json.dumps(args)}])


async def _triaged(cs, client, bb_, difficulty="easy"):
    for c in cs:
        if c.status == Status.PENDING:
            await bb_.update_challenge(c.id, status=Status.TRIAGED, difficulty=difficulty, priority=10)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


async def _wait_pid(path: str, timeout: float = 5.0) -> int:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with open(path) as f:
                txt = f.read().strip()
            if txt:
                return int(txt)
        except FileNotFoundError:
            pass
        await asyncio.sleep(0.05)
    raise AssertionError(f"{path} 没有出现")


async def _gone(pid: int, timeout: float = 5.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if not _alive(pid):
            return True
        await asyncio.sleep(0.05)
    return False


async def _wait_live(sw: Swarm, cid: int, n: int = 1, timeout: float = 5.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if len(sw._live.get(cid, {})) >= n:
            return
        await asyncio.sleep(0.02)
    raise AssertionError("会话没有启动")


# ================= 1. 立即中断与进程清理 =================
@posix_only
async def test_cancel_kills_running_command_and_children(bb):
    ctx = await _ctx(bb)
    task = asyncio.ensure_future(_registry().call(
        "run_shell", ctx, {"command": "sleep 30 & echo $! > child.pid; wait", "timeout": 60}))
    pid = await _wait_pid(os.path.join(ctx.workdir, "child.pid"))
    assert _alive(pid)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await _gone(pid), "被取消的命令的子进程还活着"


@posix_only
async def test_background_processes_cleaned_when_attempt_ends(bb):
    ctx = await _ctx(bb)
    reg = _registry()
    await reg.call("run_shell", ctx, {"command": "echo hi"})
    prune_processes(ctx)
    assert ctx.procs == []                       # 正常结束的命令不再跟踪
    out = await reg.call("run_shell", ctx, {"command": "sleep 30 > /dev/null 2>&1 & echo $! > bg.pid"})
    assert out.startswith("[exit=0]")
    pid = await _wait_pid(os.path.join(ctx.workdir, "bg.pid"))
    prune_processes(ctx)
    assert _alive(pid) and len(ctx.procs) == 1   # shell 已退出，但后台进程还在 → 继续跟踪
    await cleanup_processes(ctx)
    assert await _gone(pid) and ctx.procs == []


async def test_abort_interrupts_immediately_and_does_not_count(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")
    calls = []

    async def fake_solve(*a, **k):
        calls.append(time.time())
        if len(calls) == 1:
            await asyncio.sleep(30)               # 模拟一条很长的命令
        return AgentResult("solved", 2, "flag{ok}")

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    run = asyncio.ensure_future(sw.run())
    await _wait_live(sw, cid)
    t0 = time.time()
    sw.abort(cid)
    await asyncio.wait_for(run, timeout=5)
    assert time.time() - t0 < 3
    reasons = [a.reason for a in await bb.attempts_for(cid)]
    assert reasons == ["solved", "aborted"]       # 新→旧
    assert await bb.failed_attempts(cid) == 0
    assert (await bb.get_challenge(cid)).status == Status.SOLVED


async def test_stop_interrupts_immediately(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")

    async def fake_solve(*a, **k):
        await asyncio.sleep(30)
        return AgentResult("max_steps", 1, "")

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")), persistent=True)
    run = asyncio.ensure_future(sw.run())
    await _wait_live(sw, cid)
    sw.stop()
    await asyncio.wait_for(run, timeout=5)
    c = await bb.get_challenge(cid)
    assert [a.reason for a in await bb.attempts_for(cid)] == ["stopped"]
    assert c.status == Status.STUCK and c.assigned == 0


async def test_worker_cancellation_still_settles_attempt(bb, monkeypatch):
    """服务退出 / Ctrl+C：整个 run 被取消时，在跑的尝试仍要记账并释放题目。"""
    cid = await bb.add_challenge("c", category="web")

    async def fake_solve(*a, **k):
        await asyncio.sleep(30)

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m")))
    run = asyncio.ensure_future(sw.run())
    await _wait_live(sw, cid)
    run.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run
    c = await bb.get_challenge(cid)
    assert [a.reason for a in await bb.attempts_for(cid)] == ["stopped"]
    assert c.assigned == 0 and c.status == Status.STUCK


async def test_solve_interrupts_reinforcing_worker(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")

    async def triage_hard(cs, client, bb_):
        await _triaged(cs, client, bb_, difficulty="hard")

    order = []

    async def fake_solve(ch, cfg, bb_, client, registry, skills, name, **k):
        order.append(name)
        if len(order) == 1:
            # 第一个开打的 worker：等增援的 worker 进场后再"解出"
            await _wait_live(sw, ch.id, n=2)
            return AgentResult("solved", 3, "flag{first}")
        await asyncio.sleep(30)                   # 增援的 worker：一直在打，应该被立刻停下
        return AgentResult("max_steps", 1, "")

    monkeypatch.setattr(engine_mod, "triage_all", triage_hard)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = Swarm(_cfg(concurrency=2), bb, Models.single(LLMEndpoint("x", "k", "m")))
    sw.IDLE_POLL = 0.05
    t0 = time.time()
    await asyncio.wait_for(sw.run(), timeout=8)
    assert time.time() - t0 < 5
    assert sorted(a.reason for a in await bb.attempts_for(cid)) == ["solved", "solved_elsewhere"]


def test_lifespan_shutdown_stops_running_swarm(data_dir):
    root = os.getcwd()
    app = create_app(data_dir=data_dir, require_login=False)
    t0 = time.time()
    with TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token}) as c:
        c.post("/api/models", json={"profiles": [{"id": "m", "base_url": "http://127.0.0.1:9/v1",
                                                  "model": "x", "api_key": "sk-test"}]})
        assert c.post("/api/swarm/start").json()["ok"]
        assert c.get("/api/swarm/status").json()["running"]
    assert not app.state.mgr.running              # 服务退出时 swarm 已停下
    assert time.time() - t0 < 10


# ================= 2. 失败次数持久化 =================
async def test_failure_count_survives_new_swarm_and_resets(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")
    for _ in range(2):   # 之前（比如上次启动）已经失败过两次
        aid = await bb.start_attempt(cid, "old", "m", "web")
        await bb.finish_attempt(aid, "max_steps", 40, 0, 0, 0.0, False)
    aid = await bb.start_attempt(cid, "old", "m", "web")
    await bb.finish_attempt(aid, "aborted", 3, 0, 0, 0.0, False)      # 中断的不算
    assert await bb.failed_attempts(cid) == 2

    async def fake_solve(*a, **k):
        return AgentResult("max_steps", 40, "")

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    await asyncio.wait_for(Swarm(_cfg(), bb, Models.single(LLMEndpoint("x", "k", "m"))).run(), timeout=10)
    assert (await bb.get_challenge(cid)).status == Status.GIVEUP
    assert len(await bb.attempts_for(cid)) == 4                         # 只再打了 1 次
    assert await bb.reset_challenge(cid)
    assert await bb.failed_attempts(cid) == 0                           # 重置后重新计数


# ================= 3. 推理模型参数 =================
def test_reasoning_models_use_completion_tokens():
    def kw(model, style="auto"):
        return LLMClient(LLMEndpoint("http://x", "k", model, max_tokens=2048, param_style=style)).build_kwargs([])
    k = kw("o3")
    assert "max_tokens" not in k and "temperature" not in k and k["max_completion_tokens"] >= 16384
    assert "max_completion_tokens" in kw("openai/o4-mini") and "max_completion_tokens" in kw("gpt-5-mini")
    k = kw("gpt-4o")
    assert k["max_tokens"] == 2048 and "temperature" in k
    assert "temperature" in kw("gpt-5-chat-latest")
    assert "temperature" in kw("o3", "standard") and "max_completion_tokens" in kw("deepseek-chat", "reasoning")


class _HTTPError(Exception):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status_code = status


async def test_unsupported_param_errors_switch_params_and_retry():
    c = LLMClient(LLMEndpoint("http://x", "k", "proxy-model"))
    calls, errors = [], [
        _HTTPError("Unsupported parameter: 'max_tokens' is not supported with this model. "
                   "Use 'max_completion_tokens' instead."),
        _HTTPError("Unsupported value: 'temperature' does not support 0.2 with this model. "
                   "Only the default (1) value is supported."),
    ]

    async def create(**kw):
        calls.append(kw)
        if errors:
            raise errors.pop(0)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=None),
                                                        finish_reason="stop")],
                               usage=SimpleNamespace(prompt_tokens=3, completion_tokens=1))

    c._client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    res = await c.chat([{"role": "user", "content": "hi"}])
    assert res.content == "ok" and len(calls) == 3
    assert "max_tokens" in calls[0] and "max_completion_tokens" in calls[1] and "temperature" in calls[1]
    assert "temperature" not in calls[2]

    async def bad(**kw):
        calls.append(kw)
        raise _HTTPError("Invalid value for 'messages[0].role'")

    c._client.chat.completions.create = bad
    n = len(calls)
    with pytest.raises(RuntimeError):
        await c.chat([{"role": "user", "content": "hi"}])
    assert len(calls) == n + 1                    # 其它 400 不重试


# ================= 4. 输出截断保留 flag 提示 / 坏参数 =================
def test_clip_middle_keeps_head_and_tail():
    s = "H" * 100 + "M" * 1000 + "T" * 100
    out = clip_middle(s, 300)
    assert out.startswith("H" * 100) and out.endswith("T" * 100) and "中间省略" in out
    assert clip_middle("short", 300) == "short"


async def test_flag_hint_survives_long_output(bb):
    ctx = await _ctx(bb)
    py = sys.executable.replace("\\", "/")
    with open(os.path.join(ctx.workdir, "big.py"), "w") as f:
        f.write("print('A' * 30000)\nprint('flag{mid_1}')\nprint('B' * 30000)\nprint('THE_END')\n")
    client = Scripted([_call("run_shell", {"command": f'"{py}" big.py'}), _call("give_up", {"reason": "x"}, "2")])
    await run_agent_loop(client, "s", "u", _registry(), ctx, max_steps=3)
    tool_msg = [m for m in client.seen[1] if m["role"] == "tool"][0]["content"]
    assert "疑似 flag: flag{mid_1}" in tool_msg        # flag 在被省略的中段，提示仍在
    assert "THE_END" in tool_msg and "中间省略" in tool_msg
    assert len(tool_msg) <= ctx.config.runtime.shell_output_limit + 2000


async def test_truncated_or_non_object_args_get_clear_error(bb):
    ctx = await _ctx(bb)
    client = Scripted([
        _call("write_file", None, raw='{"path": "a.py", "content": "print(1', finish="length"),
        _call("write_file", None, i="2", raw="[1, 2]"),
        _call("give_up", {"reason": "x"}, "3"),
    ])
    await run_agent_loop(client, "s", "u", _registry(), ctx, max_steps=5)
    first = [m for m in client.seen[1] if m["role"] == "tool"][-1]["content"]
    second = [m for m in client.seen[2] if m["role"] == "tool"][-1]["content"]
    assert "不是合法的 JSON" in first and "截断" in first and "append=true" in first
    assert "必须是 JSON 对象" in second
    assert not os.path.exists(os.path.join(ctx.workdir, "a.py"))


async def test_write_file_append_and_exact_newlines(bb):
    ctx = await _ctx(bb)
    reg = _registry()
    await reg.call("write_file", ctx, {"path": "s.sh", "content": "echo a\n"})
    assert "追加" in await reg.call("write_file", ctx, {"path": "s.sh", "content": "echo b\n", "append": True})
    with open(os.path.join(ctx.workdir, "s.sh"), "rb") as f:
        assert f.read() == b"echo a\necho b\n"        # Windows 下也不会变成 \r\n
    assert "path 为空" in await reg.call("write_file", ctx, {"path": "", "content": "x"})
    assert "是目录" in await reg.call("write_file", ctx, {"path": ".", "content": "x"})
    assert "path 为空" in await reg.call("read_file", ctx, {"path": " "})


# ================= 5. 错误 flag 去重 / 限速 / 中断时仍落库 =================
class FakeSubmitPlatform:
    def __init__(self, correct="flag{good}", delay=0.0, interval=0.0):
        self.correct, self.delay, self.submit_interval = correct, delay, interval
        self.calls = []

    def submit(self, ext_id, flag):
        self.calls.append(flag)
        time.sleep(self.delay)
        return SubmitResult("correct" if flag == self.correct else "incorrect")


async def _plat_ctx(bb, plat):
    return await _ctx(bb, platform=plat, chal={"ext_id": "7", "platform": "ctfd", "platform_conn": "p"})


async def test_wrong_flag_not_resubmitted_and_solve_persisted(bb):
    plat = FakeSubmitPlatform()
    ctx = await _plat_ctx(bb, plat)
    reg = _registry()
    assert "判定【错误】" in await reg.call("submit_flag", ctx, {"flag": "flag{bad}"})
    out = await reg.call("submit_flag", ctx, {"flag": "flag{bad}"})
    assert out.startswith("[已判错]") and plat.calls == ["flag{bad}"]
    assert await bb.rejected_flags(ctx.challenge.id) == ["flag{bad}"]
    assert "正确" in await reg.call("submit_flag", ctx, {"flag": "flag{good}"})
    c = await bb.get_challenge(ctx.challenge.id)
    assert (c.status, c.flag, c.solved_by) == (Status.SOLVED, "flag{good}", "s1")   # 立即落库


async def test_submissions_are_rate_limited_per_platform(bb):
    plat = FakeSubmitPlatform(interval=0.3)
    ctx = await _plat_ctx(bb, plat)
    reg = _registry()
    t0 = time.monotonic()
    await reg.call("submit_flag", ctx, {"flag": "flag{a}"})
    await reg.call("submit_flag", ctx, {"flag": "flag{b}"})
    assert time.monotonic() - t0 >= 0.28 and plat.calls == ["flag{a}", "flag{b}"]


async def test_interrupted_submission_still_recorded(bb):
    plat = FakeSubmitPlatform(delay=0.5)
    ctx = await _plat_ctx(bb, plat)
    task = asyncio.ensure_future(_registry().call("submit_flag", ctx, {"flag": "flag{good}"}))
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await bb.submission_status(ctx.challenge.id, "flag{good}") == "correct"
    assert (await bb.get_challenge(ctx.challenge.id)).status == Status.SOLVED


async def test_solver_prompt_lists_rejected_flags(bb):
    from ctfswarm.agents.solver import solve_challenge
    from ctfswarm.skills.loader import SkillLoader
    cfg = _cfg()
    cid = await bb.add_challenge("c", category="web")
    await bb.record_submission(cid, "flag{nope}", "incorrect")
    client = Scripted([_call("give_up", {"reason": "x"})])
    await solve_challenge(await bb.get_challenge(cid), cfg, bb, client, _registry(),
                          SkillLoader(cfg.runtime.skill_dir), "s1")
    opening = client.seen[0][1]["content"]
    assert "已被平台判为错误" in opening and "flag{nope}" in opening


# ================= 6. 保留明确题型 =================
async def test_triage_keeps_explicit_category(bb):
    a = await bb.add_challenge("a", category="pwn")
    b = await bb.add_challenge("b")

    class C:
        async def chat(self, *args, **kw):
            return LLMResult(content=json.dumps([{"id": a, "category": "reverse", "difficulty": "hard"},
                                                 {"id": b, "category": "crypto", "difficulty": "easy"}]))

    await triage_all(await bb.list_challenges(), C(), bb)
    ca, cb = await bb.get_challenge(a), await bb.get_challenge(b)
    assert (ca.category, ca.difficulty) == ("pwn", "hard")      # 题型保留，难度仍由模型评估
    assert cb.category == "crypto"


# ================= 7. 附件下载 =================
def test_download_unique_names_safe_names_and_size_limit(mock_ctf, tmp_path):
    p = Platform(base_url=mock_ctf)
    ch = PlatformChallenge("1", "x", files=["/files/a/f.bin", "/files/b/f.bin?t=1", "/files/c/..%2F..%2Fevil"])
    saved = p.download_files(ch, str(tmp_path / "d"))
    assert sorted(os.path.basename(x) for x in saved) == [".._.._evil", "f.bin", "f_1.bin"]
    assert all(os.path.dirname(x) == str(tmp_path / "d") for x in saved)
    for x in saved:
        with open(x, "rb") as f:
            assert f.read() == b"BINDATA"
    p.max_download_bytes = 3
    assert p.download_files(ch, str(tmp_path / "e")) == []
    assert os.listdir(tmp_path / "e") == []                       # 不留半截的 .part 文件
    assert Platform(base_url="x", max_download_mb=1).max_download_bytes == 1024 * 1024
    assert Platform(base_url="x", submit_interval=0).submit_interval == 0


# ================= 8. 活动流断点续传 =================
async def test_sse_resumes_from_last_event_id(data_dir):
    root = os.getcwd()
    app = create_app(data_dir=data_dir, require_login=False)
    bb = app.state.bb
    for i in range(3):
        await bb.add_event("a", "note", f"e{i}")
    routes = {r.path: r.endpoint for r in app.routes if hasattr(r, "endpoint")}
    recent = await routes["/api/events/recent"](limit=2)
    assert [e["id"] for e in recent] == [2, 3]                      # 最近 N 条，升序

    resp = await routes["/api/events/stream"](request=SimpleNamespace(headers={"last-event-id": "1"}), after=0)
    it = resp.body_iterator
    chunks = [await it.__anext__() for _ in range(3)]
    await it.aclose()
    assert chunks[0].startswith("retry:")
    assert [c.split("\n")[0] for c in chunks[1:]] == ["id: 2", "id: 3"]
    assert resp.headers["cache-control"] == "no-cache"
    ev = (await bb.recent_events(limit=1))[0]
    assert sse_frame(ev).startswith(f"id: {ev.id}\ndata: ")


def test_sse_over_real_server_resumes_and_shuts_down(data_dir):
    """真实 uvicorn：带 Last-Event-ID 重连只收到之后的事件；客户端断开后服务能正常退出。"""
    import uvicorn
    root = os.getcwd()
    app = create_app(data_dir=data_dir, require_login=False)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    end = time.time() + 10
    while not server.started and time.time() < end:
        time.sleep(0.05)
    assert server.started

    def post(path, body):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", path, json.dumps(body),
                     {"Content-Type": "application/json", TOKEN_HEADER: app.state.api_token})
        data = json.loads(conn.getresponse().read())
        conn.close()
        return data

    try:
        cid = post("/api/challenges", {"name": "x"})["id"]
        for i in range(3):
            post(f"/api/challenges/{cid}/hint", {"content": f"h{i}"})   # 每条提示写一条事件
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        sock.sendall(f"GET /api/events/stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                     "Last-Event-ID: 1\r\nAccept: text/event-stream\r\n\r\n".encode())
        buf, end = b"", time.time() + 5
        while b"id: 3" not in buf and time.time() < end:
            buf += sock.recv(65536)
        sock.close()
        assert re.findall(r"^id: (\d+)", buf.decode("utf-8", "replace"), re.M) == ["2", "3"]
    finally:
        server.should_exit = True
        th.join(timeout=10)
    assert not th.is_alive(), "SSE 连接断开后服务没能退出"
