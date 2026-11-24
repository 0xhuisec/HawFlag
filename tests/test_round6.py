"""第六轮：第二轮审查发现的问题（逐条回归）。"""
import asyncio
import gzip
import json
import os
import tarfile
import time
from types import SimpleNamespace

import pytest

import ctfswarm.engine as engine_mod
from ctfswarm import attachments, secrets_store, webconfig
from ctfswarm.config import LLMEndpoint, ModelProfile, Models, Routing
from ctfswarm.llm import LLMUnavailableError
from ctfswarm.platforms.base import PlatformChallenge, SubmitResult
from ctfswarm.tools.registry import ToolContext
from tests.test_round4 import _cfg, _ctx, _swarm, _triaged


async def _run_until(sw, cond, timeout=15.0):
    task = asyncio.create_task(sw.run())
    end = time.time() + timeout
    while time.time() < end and not await cond():
        await asyncio.sleep(0.05)
    sw.stop()
    await asyncio.wait_for(task, 15)


# ================= 1. 附件损坏不会把 worker 带走，swarm 照常可停 =================
def test_list_archive_treats_a_corrupt_gzip_as_not_an_archive(tmp_path):
    p = tmp_path / "evidence.tar.gz"
    good = gzip.compress(b"x" * 4096)
    p.write_bytes(good[:20] + b"\x00garbage" * 50)          # 头是 gzip，后面坏了
    assert attachments.list_archive(str(p)) == []


async def test_workdir_failure_releases_the_challenge_and_keeps_the_swarm_alive(bb, monkeypatch):
    bad = await bb.add_challenge("broken", category="misc")
    good = await bb.add_challenge("fine", category="misc")
    solved = []

    def prep(self, c):
        if c.id == bad:
            raise OSError("磁盘满了")

    async def fake_solve(ch, *a, **k):
        solved.append(ch.id)
        from ctfswarm.agents.base import AgentResult
        return AgentResult("solved", 1, "flag{ok}")

    monkeypatch.setattr(engine_mod.Swarm, "_prepare_workdir", prep)
    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = _swarm(bb, concurrency=2)

    async def done():
        c = await bb.get_challenge(bad)
        return c.status == "giveup" and good in solved

    await _run_until(sw, done, timeout=30)
    c = await bb.get_challenge(bad)
    assert (c.status, c.assigned) == ("giveup", 0)          # 连续失败到上限才放弃，计数没泄漏
    assert good in solved                                    # 另一道题照常打
    evs = [e.content for e in await bb.recent_events(challenge_id=bad, limit=20)]
    assert any("准备工作目录失败" in e for e in evs)


async def test_run_cancels_remaining_workers_when_one_crashes(bb, monkeypatch):
    await bb.add_challenge("a", category="misc")
    started, cancelled = [], []

    async def worker(self, wid):
        started.append(wid)
        if wid == 1:
            await asyncio.sleep(0.1)
            raise RuntimeError("boom")
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled.append(wid)
            raise

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod.Swarm, "_worker", worker)
    sw = _swarm(bb, concurrency=3)
    with pytest.raises(RuntimeError):
        await asyncio.wait_for(sw.run(), 10)
    assert sorted(cancelled) == [2, 3]                       # 其余 worker 不会留在后台继续领题


# ================= 2. CLI import-ctfd：平台给的 id 不能拼出目录穿越 =================
async def test_cli_ctfd_import_cannot_escape_the_attachments_dir(bb, tmp_path, monkeypatch):
    from ctfswarm import cli
    seen = []

    class FakeCTFd:
        def __init__(self, **kw):
            pass

        def list_challenges(self):
            return [PlatformChallenge("/../../../outside", "x", category="web")]

        def get_challenge(self, ext_id):
            return PlatformChallenge(ext_id, "x", category="web", files=["/files/a"])

        def download_files(self, ch, dest):
            seen.append(dest)
            return []

    monkeypatch.setattr(cli, "CTFdPlatform", FakeCTFd)
    work = tmp_path / "runs"
    cfg = SimpleNamespace(ctfd=SimpleNamespace(token="t", base_url="http://x"),
                          runtime=SimpleNamespace(workdir=str(work)))
    ctx = SimpleNamespace(mode="yaml", cfg=cfg, bb=bb)
    await cli._cmd_import_ctfd(ctx, SimpleNamespace(skip_solved=False))
    root = os.path.realpath(work / "attachments")
    assert seen and os.path.realpath(seen[0]).startswith(root + os.sep)


# ================= 3. 命令输出边读边截，不整段留在内存 =================
async def test_huge_output_is_clipped_while_reading_and_middle_flag_is_found(bb):
    ctx = await _ctx(bb)
    from ctfswarm.tools.core import OutputCapture
    cap = OutputCapture(ctx, limit=1000)
    for i in range(2000):                                    # 约 2MB，flag 跨两块
        chunk = b"A" * 1023 + b"\n"
        if i == 1000:
            chunk = b"xx flag{spl"
        if i == 1001:
            chunk = b"it_across}\n" + b"B" * 1000
        cap.feed(chunk)
    assert len(cap.head) <= cap.head_max and len(cap.tail) <= cap.tail_max
    text = cap.render()
    assert "中间省略" in text and len(text) < 1400
    assert cap.hits == ["flag{split_across}"]


def test_partial_utf8_at_cut_points_decodes_cleanly():
    from ctfswarm.tools.core import _decode_part
    data = "中文内容".encode("utf-8")
    assert _decode_part(data[1:-1]) == "文内"


# ================= 4. 同一个错误 flag 不会被两个 worker 重复提交 =================
async def test_concurrent_identical_wrong_flags_are_submitted_once(bb):
    from ctfswarm.tools.core import _submit_flag
    cid = await bb.add_challenge("c", category="web", platform="ctfd", ext_id="9")
    ch = await bb.get_challenge(cid)
    calls = []

    class Plat:
        submit_interval = 0

        def submit(self, ext_id, flag):
            calls.append(flag)
            time.sleep(0.3)
            return SubmitResult("incorrect")

    plat = Plat()

    def ctx(name):
        c = ToolContext(config=_cfg(), bb=bb, challenge=ch, workdir=".", agent_name=name, platform=plat)
        return c

    outs = await asyncio.gather(_submit_flag(ctx("w1"), {"flag": "flag{decoy}"}),
                                _submit_flag(ctx("w2"), {"flag": "flag{decoy}"}))
    assert calls == ["flag{decoy}"]                          # 平台只收到一次
    assert any("另一个 worker" in o for o in outs)
    assert await bb.submission_status(cid, "flag{decoy}") == "incorrect"


# ================= 5. 改名不丢密钥；Key 回退只对 OpenAI 官方地址 =================
async def test_renaming_keeps_secrets(bb):
    await webconfig.update_models(bb, {"profiles": [{"id": "old", "base_url": "https://relay.example/v1", "model": "m",
                                                    "api_key": "sk-secret"}]})
    await webconfig.update_models(bb, {"profiles": [{"id": "new", "orig_id": "old", "base_url": "https://relay.example/v1",
                                                    "model": "m", "api_key": ""}]})
    prof = (await webconfig.get_public_models(bb))["profiles"]
    assert [p["id"] for p in prof] == ["new"] and prof[0]["api_key_set"]
    await webconfig.update_platforms(bb, [{"id": "p1", "type": "ctfd", "base_url": "http://x", "cookie": "c=1"}])
    await webconfig.update_platforms(bb, [{"id": "p2", "orig_id": "p1", "type": "ctfd", "base_url": "http://x", "cookie": ""}])
    assert (await webconfig.get_public_platforms(bb))[0]["cookie_set"]
    await webconfig.update_notify(bb, [{"id": "n1", "type": "webhook", "url": "https://hook.example/x"}])
    await webconfig.update_notify(bb, [{"id": "n2", "orig_id": "n1", "type": "webhook", "url": ""}])
    assert (await webconfig.get_public_notify(bb))[0]["url_set"]


def test_env_key_fallback_only_for_official_openai(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-from-env")
    assert webconfig._profile_endpoint({"base_url": "https://api.openai.com/v1"}).api_key == "sk-from-env"
    assert webconfig._profile_endpoint({"base_url": "https://relay.example.com/v1"}).api_key == ""
    assert webconfig._endpoint({"base_url": "http://127.0.0.1:9/v1"}).api_key == ""


# ================= 6. 统计接口不解析推送密钥 =================
def test_stats_does_not_resolve_notify_secrets(data_dir, monkeypatch):
    from fastapi.testclient import TestClient
    from ctfswarm.server import TOKEN_HEADER, create_app
    app = create_app(data_dir=data_dir, require_login=False)
    c = TestClient(app, base_url="http://127.0.0.1:8899")
    h = {TOKEN_HEADER: app.state.api_token}
    assert c.post("/api/notify", json={"channels": [{"id": "n", "type": "webhook", "url": "https://x/y"}]},
                  headers=h).json()["ok"]
    called = []
    monkeypatch.setattr(secrets_store, "resolve", lambda v: called.append(v) or "")
    st = c.get("/api/stats").json()
    assert st["setup"]["notify"] == 1 and called == []


# ================= 7. 一个模型坏了只影响用它的题 =================
async def test_broken_model_only_blocks_challenges_routed_to_it(bb, monkeypatch):
    good_ep, bad_ep = LLMEndpoint("http://good", "k", "good-m"), LLMEndpoint("http://bad", "k", "bad-m")
    models = Models(profiles=[ModelProfile("good", "good", good_ep), ModelProfile("bad", "bad", bad_ep)],
                    routing=Routing(solver="good", by_category={"pwn": "bad"}))
    pwn = await bb.add_challenge("p", category="pwn")
    web = await bb.add_challenge("w", category="web")
    tried = []

    async def fake_solve(ch, cfg, bb_, client, *a, **k):
        tried.append(ch.id)
        if client.clients[0].ep.model == "bad-m":
            raise LLMUnavailableError("LLM 请求被拒绝(HTTP 401): bad key")
        from ctfswarm.agents.base import AgentResult
        return AgentResult("solved", 1, "flag{w}")

    monkeypatch.setattr(engine_mod, "triage_all", _triaged)
    monkeypatch.setattr(engine_mod, "solve_challenge", fake_solve)
    sw = engine_mod.Swarm(_cfg(concurrency=1), bb, models)

    async def done():
        return (await bb.get_challenge(web)).status == "solved"

    await _run_until(sw, done, timeout=20)
    assert (await bb.get_challenge(web)).status == "solved"   # 没被坏模型拖住
    assert tried.count(pwn) == 1                              # 退避期间不再派题给只能用坏模型的题
    assert await bb.failed_attempts(pwn) == 0
    evs = [e.content for e in await bb.recent_events(limit=30)]
    assert any("bad-m" in e and "API Key" in e for e in evs)


# ================= 8. 解压：tar 逐个读，扫描条目数有上限；zip 先看条目数 =================
def test_safe_extract_streams_tar_and_caps_scanned_entries(tmp_path, monkeypatch):
    p = tmp_path / "dirs.tar"
    with tarfile.open(p, "w") as t:
        for i in range(300):
            ti = tarfile.TarInfo(f"d{i}")
            ti.type = tarfile.DIRTYPE
            t.addfile(ti)
        f = tmp_path / "late.txt"
        f.write_text("x")
        t.add(str(f), arcname="late.txt")
    monkeypatch.setattr(attachments, "MAX_SCAN_ENTRIES", 100)
    monkeypatch.setattr(tarfile.TarFile, "getmembers", lambda self: (_ for _ in ()).throw(AssertionError("不该整表读")))
    assert attachments.safe_extract(str(p), str(tmp_path / "out")) == 0   # 只看前 100 个条目就停


# ================= 9. 解出时间：同步改分值不会让曲线上的点跳到"现在" =================
async def test_team_solve_time_survives_later_updates(bb):
    cid = await bb.add_challenge("t", points=100)
    assert await bb.mark_solved(cid, "flag{t}", "team")
    t0 = (await bb.timeline())["solves"][0]["t"]
    time.sleep(0.05)
    await bb.update_challenge(cid, points=90)                  # 动态计分：同步时更新分值
    assert (await bb.timeline())["solves"][0]["t"] == t0
    await bb.update_challenge(cid, status="solved")
    assert await bb.reset_challenge(cid)
    assert (await bb.timeline())["solves"] == []


async def test_metrics_count_model_outages_as_interrupted(bb):
    cid = await bb.add_challenge("c")
    a = await bb.start_attempt(cid, "w", "m", "web")
    await bb.finish_attempt(a, "llm_unavailable", 1, 0, 0, 0.0, False)
    snap = await bb.metrics_snapshot()
    assert {r["result"] for r in snap["attempts"]} == {"interrupted"}
