"""外部 agent（Claude Code / Codex CLI）解题：全部用假 CLI（tests/fake_agent_cli.py），绝不启动真的 claude / codex。

假 CLI 会按 MCP 配置真的拉起 `hawflag.agent_mcp`，走 MCP 协议经桥接调用 HawFlag 的工具。
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import pytest

import hawflag.engine as engine_mod
from hawflag import webconfig
from hawflag.agents import external
from hawflag.agents.bridge import ToolBridge
from hawflag.agents.external import (AgentClient, AgentUnavailableError, StreamState, build_argv, clean_digest,
                                      mcp_server_argv, resolve_command, run_external, _unwrap_npm_shim)
from hawflag.config import (AgentSpec, Config, LLMEndpoint, ModelProfile, Models, Routing, RuntimeConfig,
                             SwarmConfig, agent_endpoint)
from hawflag.engine import Swarm
from hawflag.models import Status
from hawflag.paths import BUILTIN_SKILLS_DIR
from hawflag.skills.loader import SkillLoader
from hawflag.tools.core import build_core_tools
from hawflag.tools.registry import ToolContext, ToolRegistry

posix_only = pytest.mark.skipif(os.name == "nt", reason="假 CLI 用 shebang 脚本启动")
FAKE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_agent_cli.py")
FLAG = "flag{fake_agent}"


def _cfg(**sw):
    tmp = tempfile.mkdtemp()
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(concurrency=1, **sw),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


@pytest.fixture
def fake_cmd():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "fakeagent")
    with open(path, "w") as f:
        f.write(f"#!{sys.executable}\nimport runpy\nrunpy.run_path({FAKE!r}, run_name='__main__')\n")
    os.chmod(path, 0o755)
    return path


@pytest.fixture(autouse=True)
def fast_poll(monkeypatch):
    monkeypatch.setattr(external, "POLL", 0.2)


def _profile(cmd, agent="claude-code", **kw):
    spec = AgentSpec(agent=agent, command=cmd, **kw)
    return ModelProfile(id="ag", label="假 agent", endpoint=agent_endpoint(spec), kind="agent", agent=spec)


def _registry():
    r = ToolRegistry()
    for t in build_core_tools():
        r.register(t)
    return r


async def _setup(bb, category="pwn"):
    cid = await bb.add_challenge("pwn1", category=category, description="栈溢出，nc 1.2.3.4 9999")
    return await bb.get_challenge(cid)


async def _run(bb, prof, cfg=None, c=None, should_stop=None, progress=None):
    cfg = cfg or _cfg()
    c = c or await _setup(bb)
    aid = await bb.start_attempt(c.id, "solver-1", prof.agent.label_model, c.category, runner=prof.agent.agent)
    client = AgentClient(prof)
    progress = {} if progress is None else progress
    res = await run_external(c, cfg, bb, prof, client, _registry(), SkillLoader(BUILTIN_SKILLS_DIR), "solver-1",
                             should_stop=should_stop, attempt_id=aid, progress=progress)
    return res, client, cfg, c, progress


def _wd(cfg, c):
    return os.path.join(cfg.runtime.workdir, f"c{c.id}")


def _read(cfg, c, name):
    with open(os.path.join(_wd(cfg, c), name), encoding="utf-8") as f:
        return f.read()


def _gone(pid, wait=5.0):
    end = time.time() + wait
    while time.time() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        # 可能是还没被回收的僵尸进程
        try:
            st = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
            if not st or st.startswith("Z"):
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


# ================= 解出 / 放弃 / 记账 =================
@posix_only
async def test_claude_solves_via_mcp(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "solve")
    res, client, cfg, c, progress = await _run(bb, _profile(fake_cmd, model="sonnet", max_budget_usd=2))
    assert res.done_reason == "solved" and res.final_text == FLAG and res.digest == ""
    assert res.steps == 3 and progress["steps"] == 3          # Bash + remember + submit_flag
    assert abs(client.session_cost - 0.42) < 1e-9             # result 事件的 total_cost_usd
    assert client.session_prompt == 1000 and client.session_completion == 70
    assert (await bb.get_challenge(c.id)).status == Status.SOLVED
    f = await bb.list_findings(c.id)
    assert [(x.kind, x.key, x.value) for x in f] == [("offset", "ret 偏移", "72")]
    rec = json.loads(_read(cfg, c, "fake_first_argv.json"))
    argv = rec["argv"]
    assert argv[:1] == ["-p"] and "--strict-mcp-config" in argv and "--verbose" in argv
    assert argv[argv.index("--setting-sources") + 1] == "user"
    assert argv[argv.index("--permission-mode") + 1] == "acceptEdits"
    assert "mcp__hawflag" in argv[argv.index("--allowedTools") + 1]
    assert "--dangerously-skip-permissions" not in argv
    assert argv[argv.index("--model") + 1] == "sonnet" and argv[argv.index("--max-budget-usd") + 1] == "2"
    assert os.path.realpath(rec["cwd"]) == os.path.realpath(_wd(cfg, c))
    p = rec["prompt"]
    assert "pwn1" in p and "submit_flag" in p and "get_hints" in p and "题型专用指南" in p and "checksec" in p
    tools = json.loads(_read(cfg, c, "fake_first_tools.json"))
    assert {"submit_flag", "remember", "recall", "record_fact", "search_facts", "search_traces",
            "request_help", "give_up", "get_hints", "checksec"} <= set(tools)
    assert not {"run_shell", "read_file", "write_file", "list_files"} & set(tools)
    assert "http_request" not in tools                        # 别的题型的专用工具不给
    assert "正确" in _read(cfg, c, "fake_submit_result.txt") or "已记录 flag" in _read(cfg, c, "fake_submit_result.txt")
    evs = await bb.recent_events(challenge_id=c.id, limit=100)
    kinds = {(e.type, e.content.split(" ")[0]) for e in evs}
    assert ("tool_call", "$") in kinds and any(e.type == "think" and "先看看目录" in e.content for e in evs)
    assert any(e.type == "tool_result" and e.content.startswith("Bash -> ") for e in evs)
    assert any(e.type == "flag" and FLAG in e.content for e in evs)
    # 令牌文件 / MCP 配置是临时的，跑完就删了
    cfg_path = argv[argv.index("--mcp-config") + 1]
    assert not os.path.exists(cfg_path)
    # 子进程环境里没有 HawFlag 的其它密钥
    assert "CTFD_TOKEN" not in rec["env_keys"]


@posix_only
async def test_codex_solves_and_prices_tokens(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "solve")
    prof = _profile(fake_cmd, agent="codex", model="gpt-5", price_in=1.0, price_out=2.0)
    res, client, cfg, c, _ = await _run(bb, prof)
    assert res.done_reason == "solved" and res.final_text == FLAG and res.steps == 3
    assert client.session_prompt == 1000 and client.session_completion == 50
    assert abs(client.session_cost - (1000 * 1.0 + 50 * 2.0) / 1e6) < 1e-12
    argv = json.loads(_read(cfg, c, "fake_first_argv.json"))["argv"]
    assert argv[:3] == ["exec", "--json", "--skip-git-repo-check"] and argv[-1] == "-"
    assert argv[argv.index("-C") + 1] == _wd(cfg, c) and argv[argv.index("-m") + 1] == "gpt-5"
    assert 'sandbox_mode="workspace-write"' in argv and 'approval_policy="never"' in argv
    assert "sandbox_workspace_write.network_access=true" in argv
    assert "--dangerously-bypass-approvals-and-sandbox" not in argv


@posix_only
async def test_giveup_digest_and_flag_candidates(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "giveup")
    res, client, cfg, c, _ = await _run(bb, _profile(fake_cmd))
    assert res.done_reason == "giveup: 完全没有思路" and res.final_text == ""
    assert "```" not in res.digest and "##" not in res.digest and "**" not in res.digest
    assert "已确认：文件是 data" in res.digest and "flag{maybe_this}" in res.digest
    assert any(e.type == "digest" for e in await bb.recent_events(challenge_id=c.id, limit=50))
    assert (await bb.get_challenge(c.id)).status != Status.SOLVED


@posix_only
async def test_exit_without_flag_no_hints_no_resume(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "exit")
    res, client, cfg, c, _ = await _run(bb, _profile(fake_cmd))
    assert res.done_reason == "agent_exit" and res.digest.startswith("没找到 flag")
    assert not os.path.exists(os.path.join(_wd(cfg, c), "fake_resume_argv.json"))


@posix_only
async def test_resume_with_new_hints(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "hints")
    cfg = _cfg()
    c = await _setup(bb)
    wd = _wd(cfg, c)
    task = asyncio.ensure_future(_run(bb, _profile(fake_cmd), cfg=cfg, c=c))
    for _ in range(200):
        if os.path.exists(os.path.join(wd, "fake_stage1")):
            break
        await asyncio.sleep(0.05)
    await bb.add_hint(c.id, "试试格式化字符串", source="human")
    open(os.path.join(wd, "fake_go"), "w").close()
    res, client, _, _, _ = await asyncio.wait_for(task, 30)
    assert res.done_reason == "solved"
    assert "暂时没有新提示" in _read(cfg, c, "fake_hints_first.txt")
    rec = json.loads(_read(cfg, c, "fake_resume_argv.json"))
    assert rec["argv"][rec["argv"].index("--resume") + 1] == "11111111-2222-3333-4444-555555555555"
    assert "试试格式化字符串" in rec["prompt"] and "[人工提示]" in rec["prompt"]
    assert abs(client.session_cost - (0.42 + 0.1)) < 1e-9          # 两次进程的花费相加
    assert res.steps == 1 + 1                                       # 第一轮 Bash + 第二轮 submit_flag


# ================= 超时 / 停止 / 取消：整个进程树都要杀掉 =================
@posix_only
async def test_timeout_kills_process_tree(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "hang")
    t0 = time.time()
    res, client, cfg, c, _ = await _run(bb, _profile(fake_cmd, timeout_minutes=0.03))
    assert res.done_reason == "timeout" and time.time() - t0 < 20
    pid = int(_read(cfg, c, "fake_child.pid"))
    assert _gone(pid)


@posix_only
async def test_should_stop_kills_process_tree(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "stop")
    cfg = _cfg()
    c = await _setup(bb)
    calls = []

    async def stop():
        calls.append(1)
        return "aborted" if os.path.exists(os.path.join(_wd(cfg, c), "fake_child.pid")) else None

    res, *_ = await _run(bb, _profile(fake_cmd), cfg=cfg, c=c, should_stop=stop)
    assert res.done_reason == "aborted" and calls
    assert _gone(int(_read(cfg, c, "fake_child.pid")))


@posix_only
async def test_cancel_kills_process_tree(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "hang")
    cfg = _cfg()
    c = await _setup(bb)
    task = asyncio.ensure_future(_run(bb, _profile(fake_cmd), cfg=cfg, c=c))
    pidf = os.path.join(_wd(cfg, c), "fake_child.pid")
    for _ in range(200):
        if os.path.exists(pidf):
            break
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _gone(int(_read(cfg, c, "fake_child.pid")))


# ================= CLI 用不了：不算这道题失败 =================
@posix_only
@pytest.mark.parametrize("agent", ["claude-code", "codex"])
async def test_auth_error_is_unavailable(bb, monkeypatch, fake_cmd, agent):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "auth")
    with pytest.raises(AgentUnavailableError) as ei:
        await _run(bb, _profile(fake_cmd, agent=agent))
    assert "登录" in str(ei.value) or "API Key" in str(ei.value)
    helps = [e for e in await bb.recent_events(limit=20) if e.type == "help"]
    assert helps and "没能开始解题" in helps[0].content


@posix_only
async def test_bad_args_is_unavailable(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "badargs")
    with pytest.raises(AgentUnavailableError) as ei:
        await _run(bb, _profile(fake_cmd, extra_args="--bogus"))
    assert "unknown option" in str(ei.value)


async def test_missing_cli_is_unavailable(bb):
    with pytest.raises(AgentUnavailableError) as ei:
        await _run(bb, _profile("/nonexistent/dir/claude"))
    assert "找不到" in str(ei.value) and "npm install" in str(ei.value)
    with pytest.raises(AgentUnavailableError):
        await _run(bb, _profile("claude", extra_args='--x "unterminated'))


async def test_in_sandbox_requires_sandbox(bb):
    with pytest.raises(AgentUnavailableError) as ei:
        await _run(bb, _profile("claude", in_sandbox=True))
    assert "沙箱" in str(ei.value)


@posix_only
async def test_bypass_on_host_warns(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "exit")
    res, client, cfg, c, _ = await _run(bb, _profile(fake_cmd, permission="bypass"))
    argv = json.loads(_read(cfg, c, "fake_first_argv.json"))["argv"]
    assert "--dangerously-skip-permissions" in argv and "--permission-mode" not in argv
    helps = [e for e in await bb.recent_events(challenge_id=c.id, limit=50) if e.type == "help"]
    assert any("bypass" in e.content for e in helps)


# ================= 引擎集成 =================
def _agent_models(cmd, llm=True, **kw):
    prof = _profile(cmd, **kw)
    profs = [prof]
    if llm:
        profs.append(ModelProfile("cheap", "Cheap", LLMEndpoint("http://llm", "k", "cheap-model")))
    return Models(profiles=profs, routing=Routing(solver="ag", triage="", planner="ag", reviewer="ag",
                                                  writeup="ag", pool=["ag"] + (["cheap"] if llm else [])))


@posix_only
async def test_engine_runs_agent_and_settles(bb, monkeypatch, fake_cmd):
    monkeypatch.setenv("FAKE_AGENT_SCENARIO", "solve")

    async def no_solver(*a, **k):
        raise AssertionError("路由到 agent 时不能跑内置 solver")

    triaged = []

    async def fake_triage(cs, client, bb_, **k):
        triaged.append(client.clients[0].ep.model)
        for c in cs:
            if c.status == Status.PENDING:
                await bb_.update_challenge(c.id, status=Status.TRIAGED, difficulty="easy", priority=10)

    monkeypatch.setattr(engine_mod, "solve_challenge", no_solver)
    monkeypatch.setattr(engine_mod, "triage_all", fake_triage)
    cid = await bb.add_challenge("pwn1", category="pwn")
    sw = Swarm(_cfg(), bb, _agent_models(fake_cmd))
    await asyncio.wait_for(sw.run(), timeout=60)
    c = await bb.get_challenge(cid)
    assert c.status == Status.SOLVED and c.flag == FLAG
    a = (await bb.attempts_for(cid))[0]
    assert a.runner == "claude-code" and a.model == "claude-code" and a.solved and a.steps == 3
    assert abs(a.cost_usd - 0.42) < 1e-9 and a.prompt_tokens == 1000
    assert triaged == ["cheap-model"]                     # 分类用 LLM 条目，不用 agent


async def test_engine_missing_cli_backs_off_not_failure(bb, monkeypatch):
    sw = Swarm(_cfg(), bb, _agent_models("/nonexistent/claude", llm=False))
    cid = await bb.add_challenge("pwn1", category="pwn")
    await bb.update_challenge(cid, status=Status.TRIAGED)
    assert await bb.claim_challenge(cid)
    c = await bb.get_challenge(cid)
    await sw._attack("solver-1", c, "claim")
    c = await bb.get_challenge(cid)
    assert c.status != Status.GIVEUP and await bb.failed_attempts(cid) == 0
    a = (await bb.attempts_for(cid))[0]
    assert a.reason == "llm_unavailable" and a.runner == "claude-code"
    assert not sw._model_usable(c)                         # 退避中，先不派这道题
    assert any("找不到" in e.content for e in await bb.recent_events(limit=20) if e.type == "help")


# ================= 路由：agent 条目只用于解题 =================
def test_routing_never_uses_agent_for_aux():
    m = _agent_models("claude")
    assert m.resolve_agent("pwn").id == "ag"
    assert m.triage_endpoint().model == "cheap-model"
    assert m.aux_endpoint("planner").model == "cheap-model" and m.aux_endpoint("reviewer").model == "cheap-model"
    assert [e.model for e in m.writeup_endpoints()] == ["cheap-model"]
    assert [e.model for e in m.resolve("pwn")] == ["cheap-model"]      # 池里的 agent 被跳过
    # 单题 / 题型路由到 LLM 时不跑 agent
    m.routing.by_category = {"web": "cheap"}
    assert m.resolve_agent("web") is None and m.resolve("web")[0].model == "cheap-model"
    assert m.resolve_agent("web", "ag").id == "ag"                     # 单题指定优先
    # 只有 agent 条目：没有任何 LLM 可用
    only = _agent_models("claude", llm=False)
    assert only.triage_endpoint() is None and only.aux_endpoint("planner") is None
    assert only.resolve("pwn") == [] and only.writeup_endpoints() == []
    sw = Swarm(_cfg(), None, only)
    assert sw._aux_client("planner") is None and not sw._has_llm()
    sw2 = Swarm(_cfg(), None, m)
    assert sw2._aux_client("reviewer").clients[0].ep.model == "cheap-model"


async def test_agent_client_refuses_llm_calls():
    c = AgentClient(_profile("claude"))
    with pytest.raises(Exception):
        await c.chat([{"role": "user", "content": "hi"}])


# ================= 桥接：鉴权 / 工具范围 =================
def _ctx(bb, c, cfg):
    return ToolContext(config=cfg, bb=bb, challenge=c, workdir=_wd(cfg, c), agent_name="solver-1")


def _post(url, body=None, token=None, origin=None):
    req = urllib.request.Request(url, data=json.dumps(body or {}).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if origin:
        req.add_header("Origin", origin)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None


async def test_bridge_rejects_bad_auth_and_serves_tools(bb):
    cfg = _cfg()
    c = await _setup(bb, category="web")
    os.makedirs(_wd(cfg, c), exist_ok=True)
    br = ToolBridge(_registry(), _ctx(bb, c, cfg), "web")
    await br.start()
    try:
        assert br.url.startswith("http://127.0.0.1:")
        url = br.url + "/tools"
        st = await asyncio.to_thread(_post, url)
        assert st[0] == 401
        assert (await asyncio.to_thread(_post, url, None, "wrong-token"))[0] == 401
        assert (await asyncio.to_thread(_post, url, None, br.token, "http://evil.example"))[0] == 401
        code, data = await asyncio.to_thread(_post, url, None, br.token)
        names = {t["name"] for t in data["tools"]}
        assert code == 200 and "http_request" in names and "get_hints" in names and "checksec" not in names
        assert "run_shell" not in names
        code, data = await asyncio.to_thread(_post, br.url + "/call", {"name": "run_shell",
                                                                      "arguments": {"command": "id"}}, br.token)
        assert code == 200 and data["isError"] and "没有开放" in data["text"]
        await bb.add_hint(c.id, "看看 robots.txt", source="human")
        code, data = await asyncio.to_thread(_post, br.url + "/call", {"name": "get_hints", "arguments": {}},
                                             br.token)
        assert "robots.txt" in data["text"]
        code, data = await asyncio.to_thread(_post, br.url + "/call", {"name": "get_hints", "arguments": {}},
                                             br.token)
        assert "暂时没有新提示" in data["text"]
        assert br.rejected == 3
        code, data = await asyncio.to_thread(_post, br.url + "/call", {"name": "give_up",
                                                                      "arguments": {"reason": "x"}}, br.token)
        assert br.done.is_set() and "会话已经结束" in data["text"]
    finally:
        await br.stop()
    with pytest.raises(Exception):
        await asyncio.to_thread(_post, br.url + "/tools", None, br.token)


def _mcp_session(argv, msgs, timeout=20):
    p = subprocess.run(argv, input="".join(json.dumps(m) + "\n" for m in msgs).encode(), capture_output=True,
                       timeout=timeout)
    return [json.loads(x) for x in p.stdout.decode().splitlines() if x.strip()]


MCP_MSGS = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "recall", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 4, "method": "ping"},
    {"jsonrpc": "2.0", "id": 5, "method": "nope/what"},
]


async def test_mcp_server_over_http_and_spool(bb):
    cfg = _cfg()
    c = await _setup(bb)
    os.makedirs(_wd(cfg, c), exist_ok=True)
    priv = tempfile.mkdtemp()
    for mode in ("http", "spool"):
        spool = os.path.join(priv, "spool") if mode == "spool" else ""
        br = ToolBridge(_registry(), _ctx(bb, c, cfg), "pwn", spool_dir=spool)
        await br.start()
        tok = os.path.join(priv, f"tok-{mode}")
        with open(tok, "w") as f:
            f.write(br.token)
        try:
            argv = (mcp_server_argv(spool=spool, token_file=tok) if spool
                    else mcp_server_argv(url=br.url, token_file=tok))
            out = await asyncio.to_thread(_mcp_session, argv, MCP_MSGS)
            by = {m["id"]: m for m in out}
            assert set(by) == {1, 2, 3, 4, 5}                      # 通知不回
            assert by[1]["result"]["protocolVersion"] == "2025-03-26"
            assert by[1]["result"]["capabilities"]["tools"] is not None
            names = {t["name"] for t in by[2]["result"]["tools"]}
            assert {"submit_flag", "get_hints", "checksec", "cyclic"} <= names
            assert all("inputSchema" in t for t in by[2]["result"]["tools"])
            assert "暂无结构化记忆" in by[3]["result"]["content"][0]["text"] and not by[3]["result"]["isError"]
            assert by[4]["result"] == {} and by[5]["error"]["code"] == -32601
            # 令牌不对：工具调用返回错误，不会执行
            with open(tok, "w") as f:
                f.write("bad")
            out = await asyncio.to_thread(_mcp_session, argv, MCP_MSGS[:3])
            assert "error" in {m["id"]: m for m in out}[2]
        finally:
            await br.stop()
        assert br.rejected >= 1


def test_mcp_server_argv_is_isolated():
    argv = mcp_server_argv(url="http://127.0.0.1:1", token_file="/t")
    assert argv[0] == sys.executable and argv[1] == "-I" and argv[2] == "-c"
    assert "--token-file" in argv and "--token" not in argv          # 令牌不出现在进程列表里
    # 工作目录里放个同名模块也劫持不了（-I 不把当前目录放进 sys.path）
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "hawflag"))
    with open(os.path.join(d, "hawflag", "__init__.py"), "w") as f:
        f.write("raise SystemExit('hijacked')\n")
    with open(os.path.join(d, "json.py"), "w") as f:
        f.write("raise SystemExit('hijacked')\n")
    p = subprocess.run(argv[:4] + ["--help"], cwd=d, capture_output=True, text=True, timeout=20)
    assert p.returncode == 0 and "hijacked" not in p.stdout + p.stderr and "--spool" in p.stdout


# ================= 命令解析 / 流解析 / 其它 =================
def test_resolve_command_and_npm_shim(monkeypatch):
    d = tempfile.mkdtemp()
    js = os.path.join(d, "node_modules", "@anthropic-ai", "claude-code", "cli.js")
    os.makedirs(os.path.dirname(js))
    open(js, "w").close()
    node = os.path.join(d, "node.exe")
    open(node, "w").close()
    shim = os.path.join(d, "claude.cmd")
    with open(shim, "w") as f:
        f.write('@ECHO off\r\nSETLOCAL\r\nIF EXIST "%dp0%\\node.exe" (\r\n  SET "_prog=%dp0%\\node.exe"\r\n)\r\n'
                'endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  '
                '"%dp0%\\node_modules\\@anthropic-ai\\claude-code\\cli.js" %*\r\n')
    assert _unwrap_npm_shim(shim) == [node, os.path.normpath(js)]
    assert resolve_command(shim) == [node, os.path.normpath(js)]
    # 认不出来的 .cmd 原样用
    other = os.path.join(d, "codex.bat")
    with open(other, "w") as f:
        f.write("@echo off\r\necho hi\r\n")
    assert resolve_command(other) == [other]
    assert resolve_command("/nonexistent/claude") is None and resolve_command("") is None
    # PATH 里找（Windows 上 shutil.which 会按 PATHEXT 认 .cmd）
    exe = os.path.join(d, "mycli.cmd" if os.name == "nt" else "mycli")     # Windows 上没有扩展名的文件不算可执行
    open(exe, "w").close()
    os.chmod(exe, 0o755)
    monkeypatch.setenv("PATH", d)
    found = resolve_command("mycli")
    assert found and [os.path.normcase(x) for x in found] == [os.path.normcase(exe)]   # Windows 上扩展名大小写不定


def test_build_argv_codex_resume_and_bypass():
    spec = AgentSpec(agent="codex", permission="bypass", extra_args="--ephemeral -c 'x=\"a b\"'")
    argv = build_argv(spec, ["codex"], ["py", "-I", "-c", "boot", "--url", "u"], "", "/w", resume_id="sid")
    assert argv[:5] == ["codex", "exec", "resume", "sid", "--json"] and "-C" not in argv
    assert "--dangerously-bypass-approvals-and-sandbox" in argv and argv[-3:] == ["-c", 'x="a b"', "-"]
    assert 'mcp_servers.hawflag.args=["-I", "-c", "boot", "--url", "u"]' in argv
    spec = AgentSpec(agent="claude-code")
    argv = build_argv(spec, ["claude"], ["py"], "/m.json", "/w", resume_id="sid")
    assert argv[argv.index("--resume") + 1] == "sid" and "--max-budget-usd" not in argv and "--model" not in argv


def test_stream_parsing_claude_dedup_usage_and_truncation():
    st = StreamState("claude-code")
    big = "A" * 5000
    evs = []
    for blk in ({"type": "text", "text": "想法"}, {"type": "tool_use", "id": "t1", "name": "Bash",
                                                   "input": {"command": "cat x"}}):
        evs += st.feed({"type": "assistant", "message": {"id": "m1", "content": [blk],
                                                          "usage": {"input_tokens": 10, "output_tokens": 3}}})
    evs += st.feed({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                              "content": big}]}})
    assert st.steps == 1 and st.live_tokens() == (10, 3)        # 同一条消息的用量只算一次
    assert evs[0] == ("think", "想法") and evs[1] == ("tool_call", "$ cat x")
    assert evs[2][0] == "tool_result" and len(evs[2][1]) < 900
    st.feed({"type": "result", "subtype": "error_max_budget_usd", "is_error": True, "total_cost_usd": 1.5,
             "usage": {"input_tokens": 5, "output_tokens": 1}, "result": ""})
    assert st.cost == 1.5 and st.live_tokens() == (5, 1)
    assert st.feed("garbage") == [] and st.feed({"type": "assistant", "message": None}) == []


def test_clean_digest_limits():
    t = clean_digest("# 标题\n\n\n\n```py\nprint(1)\n```\n" + "字" * 2000)
    assert len(t) <= 600 and t.endswith("…") and "```" not in t and not t.startswith("#")


# ================= 配置：模型库里的 agent 条目 =================
async def test_webconfig_agent_profile_roundtrip(bb):
    await webconfig.update_models(bb, {"profiles": [
        {"id": "llm", "label": "LLM", "base_url": "https://a/v1", "model": "x", "api_key": "sk-LLM"},
        {"id": "cc", "label": "Claude Code", "kind": "agent", "agent": "claude-code", "command": "",
         "model": "opus", "extra_args": "--effort high", "timeout_minutes": 0.2, "max_budget_usd": "3",
         "permission": "weird", "api_key": "sk-ant-SECRET", "in_sandbox": "false"},
        {"id": "cx", "kind": "agent", "agent": "codex", "timeout_minutes": 99999, "permission": "bypass"},
    ], "routing": {"solver": "cc", "by_category": {"web": "llm"}}})
    pub = await webconfig.get_public_models(bb)
    assert "sk-ant-SECRET" not in json.dumps(pub)
    cc = next(p for p in pub["profiles"] if p["id"] == "cc")
    assert cc["api_key_set"] and cc["kind"] == "agent" and cc["timeout_minutes"] == 1.0
    assert cc["permission"] == "workdir" and cc["in_sandbox"] is False and cc["max_budget_usd"] == 3.0
    m = await webconfig.build_models(bb)
    p = m.get("cc")
    assert p.is_agent and p.agent.api_key == "sk-ant-SECRET" and p.agent.program == "claude"
    assert p.agent.model == "opus" and p.agent.extra_args == "--effort high" and p.endpoint.model == "claude-code/opus"
    cx = m.get("cx")
    assert cx.agent.program == "codex" and cx.agent.timeout_minutes == 1440 and cx.agent.permission == "bypass"
    assert not m.get("llm").is_agent and m.get("llm").kind == "llm"
    assert m.resolve_agent("pwn").id == "cc" and m.resolve_agent("web") is None
    # 留空 Key = 保留原值
    await webconfig.update_models(bb, {"profiles": [
        {"id": "cc", "orig_id": "cc", "kind": "agent", "agent": "claude-code", "api_key": ""}]})
    assert (await webconfig.build_models(bb)).get("cc").agent.api_key == "sk-ant-SECRET"
    # 额外参数引号没配对：整体不保存
    with pytest.raises(ValueError):
        await webconfig.update_models(bb, {"profiles": [
            {"id": "cc", "kind": "agent", "extra_args": '--x "oops'}]})
    assert (await webconfig.build_models(bb)).get("cc").agent.api_key == "sk-ant-SECRET"


def test_api_agent_detect_and_model_test(data_dir, monkeypatch):
    from fastapi.testclient import TestClient
    from hawflag.server import TOKEN_HEADER, create_app
    from hawflag.auth import required_role

    calls = []

    async def fake_detect(agent, command="", timeout=8.0):
        calls.append((agent, command))
        return {"found": agent == "codex", "path": "/x/" + agent if agent == "codex" else "",
                "version": "codex-cli 0.1" if agent == "codex" else ""}

    monkeypatch.setattr(external, "detect_agent", fake_detect)
    app = create_app(data_dir=data_dir, require_login=False)
    cl = TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token})
    r = cl.get("/api/agents/detect").json()
    assert r["claude-code"]["found"] is False and r["codex"] == {"found": True, "path": "/x/codex",
                                                                  "version": "codex-cli 0.1"}
    n = len(calls)
    cl.get("/api/agents/detect")
    assert len(calls) == n                                  # 缓存几秒
    assert required_role("GET", "/api/agents/detect") == "admin"
    r = cl.post("/api/models/test", json={"profile": {"kind": "agent", "agent": "codex"}}).json()
    assert r["ok"] and "codex-cli" in r["reply"]
    r = cl.post("/api/models/test", json={"profile": {"kind": "agent", "agent": "claude-code"}}).json()
    assert not r["ok"]
    assert cl.post("/api/models", json={"profiles": [
        {"id": "cc", "kind": "agent", "extra_args": '"bad'}]}).status_code == 400
    # 默认解题用 agent 时，启动不要求 LLM 的 API Key
    assert cl.post("/api/models", json={"profiles": [{"id": "cc", "kind": "agent", "agent": "claude-code"}],
                                        "routing": {"solver": "cc"}}).json()["ok"]


class _FakeBox:
    docker, name, user, network = "docker", "ctfswarm-x-c1-a1", "ctf", "full"

    def new_token(self):
        return "tok123"


def test_sandbox_argv_uses_env_file_and_group_wrapper(monkeypatch):
    priv = tempfile.mkdtemp()
    spec = AgentSpec(agent="claude-code", api_key="sk-ant-X")
    monkeypatch.setenv("CTFD_TOKEN", "leak")
    env = external.agent_env(spec)
    assert env["ANTHROPIC_API_KEY"] == "sk-ant-X" and "CTFD_TOKEN" not in env
    cli = build_argv(spec, ["claude"], ["python3", "-I", "/work/.hawflag-agent/agent_mcp.py", "--spool", "/s"],
                     "/work/.hawflag-agent/mcp.json", "/work")
    argv = external._sandbox_argv(_FakeBox(), env, spec, cli, priv, "tok123")
    assert argv[:3] == ["docker", "exec", "-i"] and argv[argv.index("-u") + 1] == "ctf"
    assert "sk-ant-X" not in " ".join(argv)                       # Key 不出现在本机进程列表里
    envf = argv[argv.index("--env-file") + 1]
    assert open(envf).read().count("ANTHROPIC_API_KEY=sk-ant-X") == 1
    if os.name != "nt":                                          # Windows 没有 POSIX 权限位（靠私有临时目录）
        assert oct(os.stat(envf).st_mode)[-3:] == "600"
    assert "/tmp/.cs_tok123" in argv and argv[-1].startswith("claude -p")


async def test_in_sandbox_needs_full_network(bb):
    box = _FakeBox()
    box.network = "target"
    cfg = _cfg()
    c = await _setup(bb)
    prof = _profile("claude", in_sandbox=True)
    with pytest.raises(AgentUnavailableError) as ei:
        await run_external(c, cfg, bb, prof, AgentClient(prof), _registry(), None, "solver-1", sandbox=box)
    assert "full" in str(ei.value)


def test_usage_summary_counts_agent_clients():
    from types import SimpleNamespace as NS
    from hawflag.engine import Swarm
    sw = Swarm.__new__(Swarm)
    sw._client_cache, sw._aux_cache = {}, {}
    sw._agent_clients = [NS(total_prompt=160602, total_completion=806)]
    assert Swarm._usage(sw) == {"prompt": 160602, "completion": 806}      # 以前：外部 agent 的 Token 汇总成 0


# ================= 安全审查 / API 报错 的识别与分类 =================
def test_stream_detects_safeguard_and_api_error():
    from hawflag.agents.external import _exit_reason, _Run
    # Claude Code 把 API 错误打印成一段文字，然后 result 报 success → 本应是 agent_exit
    st = StreamState("claude-code")
    st.feed({"type": "assistant", "message": {"id": "m1", "content": [
        {"type": "text", "text": "API Error: Opus 4.8's safeguards flagged this message. Details: `[cyber]`"}]}})
    st.feed({"type": "result", "subtype": "success", "is_error": False, "result": "done"})
    assert st.api_error and st.safeguard                      # 识别成被安全审查拦下
    spec = AgentSpec(agent="claude-code", command="claude")
    assert _exit_reason(spec, st, _Run()) == "agent_error"    # 不再当成正常退出

    # 普通 agent_exit（没解出但也没报错）仍然是 agent_exit
    st2 = StreamState("claude-code")
    st2.feed({"type": "assistant", "message": {"id": "m2", "content": [{"type": "text", "text": "试了几种思路都不行"}]}})
    st2.feed({"type": "result", "subtype": "success", "is_error": False, "result": "放弃"})
    assert not st2.api_error and _exit_reason(spec, st2, _Run()) == "agent_exit"

    # 瞬时 API 报错（非安全审查）：识别为 api_error，但 safeguard=False（可以重开）
    st3 = StreamState("codex")
    st3.feed({"type": "error", "message": "API Error: overloaded_error, please retry"})
    assert st3.api_error and not st3.safeguard


def test_agent_model_catalog():
    from hawflag.agents.external import agent_model_choices, AGENT_MODEL_CHOICES
    cc = [c["id"] for c in agent_model_choices("claude-code")]
    assert "opus" in cc and "claude-opus-5-5" in cc and "" in cc
    assert agent_model_choices("unknown") == []
    assert set(AGENT_MODEL_CHOICES) == {"claude-code", "codex"}
