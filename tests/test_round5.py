"""第五轮：后端审查发现的问题（逐条回归）+ 新界面用到的接口。"""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import ctfswarm.engine as engine_mod
from ctfswarm import attachments
from ctfswarm.config import LLMEndpoint, SandboxConfig
from ctfswarm.llm import LLMClient, LLMResult, LLMUnavailableError, PooledLLMClient
from ctfswarm.platforms.base import Platform, PlatformChallenge
from ctfswarm.server import TOKEN_HEADER, _hostname, create_app
from tests.test_round4 import Scripted, _call, _cfg, _ctx, _reg, _swarm, _triaged

BASE = "http://127.0.0.1:8899"


def _app(data_dir):
    app = create_app(data_dir=data_dir, require_login=False)
    return app, TestClient(app, base_url=BASE), {TOKEN_HEADER: app.state.api_token}


# ================= 1. Host 头不能把路径"拼"进 URL 绕过登录 / CSRF =================
def test_hostname_rejects_paths_and_junk():
    assert _hostname("127.0.0.1:8899") == "127.0.0.1"
    assert _hostname("[::1]:8899") == "::1"
    assert _hostname("LocalHost") == "localhost"
    for bad in ("127.0.0.1:8899/api/inbound/x", "localhost/x", "a b", "127.0.0.1:8899?x", "evil@127.0.0.1",
                "127.0.0.1:8899#x", ""):
        assert _hostname(bad) == "", bad


def test_host_header_cannot_smuggle_a_path_past_login(data_dir):
    app, c, h = _app(data_dir)
    assert c.post("/api/users", json={"username": "admin", "password": "password123", "role": "admin"},
                  headers=h).json()["ok"]
    anon = TestClient(app, base_url=BASE)
    evil = {"Host": "127.0.0.1:8899/api/inbound/x"}
    assert anon.get("/api/config", headers=evil).status_code == 403
    r = anon.post("/api/users", json={"username": "evil", "password": "password123", "role": "admin"}, headers=evil)
    assert r.status_code == 403
    assert anon.get("/api/config").status_code == 401                           # 正常 Host 仍然要先登录
    assert [u["username"] for u in c.get("/api/users").json()] == ["admin"]       # 创建者已登录；没有混进别的管理员


def test_responses_forbid_framing(data_dir):
    _app_, c, _h = _app(data_dir)
    r = c.get("/")
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert c.get("/api/stats").headers["x-content-type-options"] == "nosniff"


# ================= 2. 平台凭据只发给平台自己 =================
class _Rec(BaseHTTPRequestHandler):
    seen: list = []
    other = 0

    def log_message(self, *a):
        pass

    def do_GET(self):
        _Rec.seen.append((self.server.server_port, self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
        if self.path.startswith("/redir"):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{_Rec.other}/moved.bin")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"DATA"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Rec)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_platform_credentials_never_leave_the_platform_host(tmp_path):
    plat_srv, other_srv = _serve(), _serve()
    try:
        _Rec.seen, _Rec.other = [], other_srv.server_port
        p = Platform(f"http://127.0.0.1:{plat_srv.server_port}", cookie="session=SECRET", token="TOK")
        ch = PlatformChallenge("1", "c", files=["/files/a.bin", "/redir/b.bin",
                                                f"http://127.0.0.1:{other_srv.server_port}/ext.bin"])
        saved = p.download_files(ch, str(tmp_path))
        assert sorted(os.path.basename(x) for x in saved) == ["a.bin", "b.bin", "ext.bin"]
        on_plat = [s for s in _Rec.seen if s[0] == plat_srv.server_port]
        elsewhere = [s for s in _Rec.seen if s[0] == other_srv.server_port]
        assert on_plat and all(s[2] == "session=SECRET" and s[3] == "Token TOK" for s in on_plat)
        assert len(elsewhere) == 2 and all(s[2] is None and s[3] is None for s in elsewhere)   # 外站 / 302 目标不带凭据
    finally:
        plat_srv.shutdown()
        other_srv.shutdown()


# ================= 3. 交互会话编号不复用 =================
async def test_session_ids_are_never_reused(bb):
    from ctfswarm.tools.sessions import _session_close, _session_start, close_all_sessions
    from ctfswarm.sysenv import detect_shell
    ctx = await _ctx(bb)
    kind = detect_shell(getattr(ctx.config.runtime, "shell", "auto")).kind
    exe = sys.executable.replace("\\", "/")
    cmd = ("& " if kind == "powershell" else "") + f'"{exe}" -c "import time; time.sleep(30)"'
    try:
        assert "s1" in await _session_start(ctx, {"command": cmd, "wait": 0.2})
        assert "s2" in await _session_start(ctx, {"command": cmd, "wait": 0.2})
        await _session_close(ctx, {"id": "s1"})
        assert "s3" in await _session_start(ctx, {"command": cmd, "wait": 0.2})
        assert set(ctx.sessions) == {"s2", "s3"}
        p2, p3 = ctx.sessions["s2"].proc, ctx.sessions["s3"].proc
        assert p2 is not p3 and p2.returncode is None                 # s2 没被新会话覆盖、也没丢
    finally:
        await close_all_sessions(ctx)
    assert p2.returncode is not None and p3.returncode is not None     # 收尾时两个都被结束


# ================= 4. 三角测量不改写已被领走 / 暂停 / 解出的题 =================
async def test_triage_does_not_overwrite_a_claimed_challenge(bb):
    from ctfswarm.agents.coordinator import triage_all
    cid = await bb.add_challenge("c")

    class Slow:
        async def chat(self, messages, **kw):
            assert await bb.claim_challenge(cid)          # 等模型回复的这几秒里 worker 领走了这道题
            return LLMResult(content=json.dumps([{"id": cid, "category": "web", "difficulty": "easy", "priority": 50}]))

    await triage_all(await bb.list_challenges(), Slow(), bb)
    c = await bb.get_challenge(cid)
    assert (c.status, c.assigned, c.category, c.difficulty) == ("running", 1, "web", "easy")
    assert not await bb.claim_challenge(cid)                                     # 不能被第二个 worker 重复领取


# ================= 5. 暂停期间发的提示，续打后能收到 =================
async def test_hint_sent_while_paused_reaches_the_resumed_session(bb):
    from ctfswarm.agents.solver import solve_challenge
    from ctfswarm.skills.loader import SkillLoader
    cfg = _cfg()
    cid = await bb.add_challenge("c", category="web")
    await bb.add_hint(cid, "旧提示 AAA", "human")
    ch = await bb.get_challenge(cid)
    a1 = await bb.start_attempt(cid, "s1", "m", "web")
    stops = iter([None, "paused"])

    async def stop():
        return next(stops, "paused")

    r1 = await solve_challenge(ch, cfg, bb, Scripted([_call("list_files", {}, "1"), _call("list_files", {}, "2")]),
                               _reg(), SkillLoader(), "s1", should_stop=stop, attempt_id=a1)
    assert r1.done_reason == "paused"
    await bb.finish_attempt(a1, "paused", r1.steps, 0, 0, 0.0, False)
    await bb.add_hint(cid, "暂停期间的新提示 BBB", "human")

    a2 = await bb.start_attempt(cid, "s2", "m", "web")
    second = Scripted([_call("give_up", {"reason": "x"}, "3")])
    await solve_challenge(ch, cfg, bb, second, _reg(), SkillLoader(), "s2", attempt_id=a2)
    injected = [m["content"] for m in second.seen[0] if m["role"] == "user" and "[人工提示]" in (m.get("content") or "")]
    assert any("BBB" in t for t in injected)                    # 新提示补发了
    assert not any("AAA" in t for t in injected)                # 开场已经带过的旧提示不重复补发


# ================= 6. 并发导入不重复建题 =================
async def test_concurrent_imports_do_not_create_duplicates(bb, tmp_path):
    from ctfswarm.platforms.sync import import_challenges

    class Slow:
        def list_challenges(self):
            return [PlatformChallenge("7", "x", category="web")]

        def get_challenge(self, ext_id):
            time.sleep(0.3)                                    # 取详情、下载附件需要时间
            return PlatformChallenge("7", "x", category="web")

        def download_files(self, ch, d):
            return []

    conn = {"id": "main", "type": "ctfd"}
    reps = await asyncio.gather(*(import_challenges(bb, conn, str(tmp_path), plat=Slow()) for _ in range(3)))
    assert sum(len(r.added) for r in reps) == 1
    assert len(await bb.list_challenges()) == 1


# ================= 7. 删除当前工作区被拒后控制台照常工作 =================
def test_refusing_to_delete_the_active_workspace_keeps_its_database_open(data_dir):
    _a, c, h = _app(data_dir)
    wid = c.post("/api/workspaces", json={"name": "B"}, headers=h).json()["id"]
    assert c.post("/api/workspaces/switch", json={"id": wid}, headers=h).json()["ok"]
    r = c.post("/api/workspaces/delete", json={"id": wid}, headers=h).json()
    assert not r["ok"] and "当前" in r["error"]
    assert c.get("/api/challenges").status_code == 200
    assert c.post("/api/challenges", json={"name": "still works"}, headers=h).json()["ok"]
    assert not c.post("/api/workspaces/delete", json={"id": "nope"}, headers=h).json()["ok"]


# ================= 8. target 网络模式：root 也改不了防火墙 =================
def _image_ready(image):
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=20).returncode == 0
    except Exception:
        return False


@pytest.mark.skipif(not _image_ready("hawflag:latest"), reason="需要 Docker 和本地构建的 hawflag:latest 镜像")
async def test_target_network_holds_even_for_root(tmp_path):
    from ctfswarm.sandbox import DockerSandbox
    cfg = SandboxConfig(mode="docker", image="hawflag:latest", network="target")     # 执行用户留空 = 镜像默认 root
    name = f"ctfswarm-test-r5-{os.getpid()}-{int(time.time())}"
    sb = DockerSandbox(cfg, name, str(tmp_path), targets=[("127.0.0.1", 9)], ws_key="test")
    await sb.start()

    def ex(cmd):
        r = subprocess.run(sb.exec_argv(cmd, sb.new_token()), capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr

    try:
        assert ex("id -u")[1].strip() == "0"
        assert ex("iptables -P OUTPUT ACCEPT && iptables -F OUTPUT")[0] != 0      # 没有 NET_ADMIN
        rules = subprocess.run(["docker", "exec", "-u", "0", sb.net_name, "iptables", "-S", "OUTPUT"],
                               capture_output=True, text=True, timeout=30).stdout
        assert "-P OUTPUT DROP" in rules
        assert ex("echo ok > /work/t && cat /work/t")[1].strip() == "ok"
    finally:
        await sb.close()
    for n in (name, sb.net_name):
        assert subprocess.run(["docker", "inspect", n], capture_output=True, timeout=20).returncode != 0


# ================= 9. 模型服务不可用不算这道题失败 =================
async def test_pool_reports_unavailable_only_when_every_model_is_down():
    class Down:
        ep, has_capacity = SimpleNamespace(model="a", vision=False), True

        async def chat(self, *a, **k):
            raise LLMUnavailableError("HTTP 503")

    class BadRequest(Down):
        async def chat(self, *a, **k):
            raise RuntimeError("LLM 请求被拒绝(HTTP 400)")

    with pytest.raises(LLMUnavailableError):
        await PooledLLMClient([Down(), Down()]).chat([{"role": "user", "content": "x"}])
    with pytest.raises(RuntimeError) as e:
        await PooledLLMClient([Down(), BadRequest()]).chat([{"role": "user", "content": "x"}])
    assert not isinstance(e.value, LLMUnavailableError)


async def test_retries_exhausted_and_bad_key_are_unavailable(monkeypatch):
    real_sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda *_a, **_k: real_sleep(0))     # 跳过退避等待
    c = LLMClient(LLMEndpoint("http://x", "k", "m"), max_retries=2)

    async def down(kwargs):
        raise ConnectionError("connection refused")

    c._create = down
    with pytest.raises(LLMUnavailableError):
        await c.chat([{"role": "user", "content": "x"}])

    class E401(Exception):
        status_code = 401

    async def unauthorized(kwargs):
        raise E401("bad key")

    c._create = unauthorized
    with pytest.raises(LLMUnavailableError):
        await c.chat([{"role": "user", "content": "x"}])


async def test_model_outage_backs_off_instead_of_burning_attempts(bb, monkeypatch):
    cid = await bb.add_challenge("c", category="web")
    calls = []

    async def fake_solve(*a, **k):
        calls.append(time.time())
        raise LLMUnavailableError("模型池全部不可用: HTTP 503")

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
    assert len(calls) == 1                                       # 退避期间没有再白跑
    assert await bb.failed_attempts(cid) == 0                    # 不计失败次数
    c = await bb.get_challenge(cid)
    assert c.status != "giveup"
    assert (await bb.attempts_for(cid))[0].reason == "llm_unavailable"
    assert max(sw._ep_down.values()) > time.time()                # 只是这个模型在退避
    assert any("不可用" in e.content for e in await bb.recent_events(limit=20))


# ================= 10. 预算：单题按重置以来算，整场按尝试记录算 =================
async def test_budget_accounting_survives_reset_and_delete(bb):
    cid = await bb.add_challenge("c")
    a = await bb.start_attempt(cid, "s", "m", "web")
    await bb.finish_attempt(a, "budget", 1, 10, 10, 5.0, False)
    bb._conn.execute("UPDATE attempts SET started_at=started_at-10 WHERE id=?", (a,))
    bb._conn.commit()
    assert await bb.spent_since_reset(cid) == 5.0
    await bb.update_challenge(cid, status="giveup")
    assert await bb.reset_challenge(cid)
    assert await bb.spent_since_reset(cid) == 0.0                # 重置 = 预算重新计
    assert await bb.total_cost() == 5.0
    assert await bb.delete_challenge(cid)
    assert await bb.total_cost() == 5.0                          # 删题不会让整场花费"变少"


# ================= 11. 附件：tar 只读需要的前几项 =================
def test_list_archive_streams_tar_members(tmp_path, monkeypatch):
    p = tmp_path / "x.tar.gz"
    src = tmp_path / "f.txt"
    src.write_text("x")
    with tarfile.open(p, "w:gz") as t:
        for i in range(50):
            t.add(str(src), arcname=f"f{i}.txt")

    def boom(self):
        raise AssertionError("不该把整个归档读一遍")

    monkeypatch.setattr(tarfile.TarFile, "getmembers", boom)
    got = attachments.list_archive(str(p), limit=3)
    assert [g[0] for g in got] == ["f0.txt", "f1.txt", "f2.txt"]


# ================= 12. 新界面用到的接口 =================
async def test_timeline_has_solves_and_spend(bb):
    c1 = await bb.add_challenge("a", points=100)
    a = await bb.start_attempt(c1, "w1", "m", "web")
    await bb.finish_attempt(a, "solved", 3, 10, 10, 0.5, True)
    await bb.release_challenge(c1, solved=True, flag="f", solved_by="m")
    c2 = await bb.add_challenge("b")
    await bb.mark_solved(c2, "f2", "team")
    await bb.add_challenge("not solved")
    d = await bb.timeline()
    assert [s["id"] for s in d["solves"]] == [c1, c2]
    assert d["solves"][0]["points"] == 100 and d["solves"][1]["by"] == "team"
    assert abs(sum(cst for _t, cst in d["spend"]) - 0.5) < 1e-9
    assert 0 < d["start"] <= d["solves"][0]["t"]


def test_dashboard_endpoints(data_dir):
    _a, c, h = _app(data_dir)
    cid = c.post("/api/challenges", json={"name": "x"}, headers=h).json()["id"]
    other = c.post("/api/challenges", json={"name": "y"}, headers=h).json()["id"]
    assert c.post(f"/api/challenges/{cid}/hint", json={"content": "看 /admin"}, headers=h).json()["ok"]
    assert c.post(f"/api/challenges/{other}/hint", json={"content": "别的题"}, headers=h).json()["ok"]
    st = c.get("/api/stats").json()
    for k in ("tokens", "version", "workers_busy", "workers_total", "cost_usd", "end_time"):
        assert k in st
    tl = c.get("/api/stats/timeline").json()
    assert {"start", "solves", "spend", "now", "end_time", "total_budget_usd"} <= set(tl)
    evs = c.get(f"/api/events/recent?challenge_id={cid}").json()
    assert evs and all(e["challenge_id"] == cid for e in evs)
    assert {e["challenge_id"] for e in c.get("/api/events/recent").json()} >= {cid, other}
    flags = c.get("/api/flags").json()
    assert flags == [] or "points" in flags[0]
