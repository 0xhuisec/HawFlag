"""MEM 工作包：结构化记忆（remember/recall + findings 回灌）与题型专用工具的测试。

真实能测的就真测（RSA 弱密钥、crafted ELF、本地 http.server、strings/carve/stego 读字节）；
需要外部大程序（ROPgadget/gdb/objdump/binwalk/exiftool）或真 LLM 的用假对象 / 只验行为。
"""
import json
import os
import struct
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ctfswarm.agents.base import hint_label, run_agent_loop
from ctfswarm.config import Config, LLMEndpoint, RuntimeConfig, SwarmConfig
from ctfswarm.llm import LLMResult
from ctfswarm.models import FINDING_KINDS
from ctfswarm.paths import BUILTIN_SKILLS_DIR
from ctfswarm.tools import category as cat
from ctfswarm.tools.core import build_core_tools, format_findings
from ctfswarm.tools.registry import ToolContext, ToolRegistry


def _cfg(tmp):
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(max_steps=10),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


async def _ctx(bb, category="misc"):
    tmp = tempfile.mkdtemp()
    cid = await bb.add_challenge("c1", category=category)
    ch = await bb.get_challenge(cid)
    reg = ToolRegistry()
    for t in build_core_tools():
        reg.register(t)
    ctx = ToolContext(config=_cfg(tmp), bb=bb, challenge=ch, workdir=tmp, agent_name="s1")
    ctx.attempt_id = 7
    return ctx, reg, tmp


def _write(tmp, name, data: bytes) -> str:
    p = os.path.join(tmp, name)
    with open(p, "wb") as f:
        f.write(data)
    return name


def _make_elf(machine=0x3E, etype=3, entry=0x1149, cls64=True) -> bytes:
    ident = b"\x7fELF" + bytes([2 if cls64 else 1, 1, 1, 0]) + b"\x00" * 8
    if cls64:
        hdr = struct.pack("<HHIQQQIHHHHHH", etype, machine, 1, entry, 0, 0, 0, 64, 56, 0, 64, 0, 0)
    else:
        hdr = struct.pack("<HHIIIIIHHHHHH", etype, machine, 1, entry, 0, 0, 0, 52, 32, 0, 40, 0, 0)
    return ident + hdr


# ============ 结构化记忆 ============

async def test_remember_recall_and_event(bb):
    ctx, reg, _ = await _ctx(bb)
    out = await reg.call("remember", ctx, {"kind": "offset", "key": "ret 偏移", "value": "72"})
    assert "已记住" in out and "finding#" in out
    # 重复写同样的值 → 没变化
    out2 = await reg.call("remember", ctx, {"kind": "offset", "key": "ret 偏移", "value": "72"})
    assert "没变化" in out2
    # 更新
    out3 = await reg.call("remember", ctx, {"kind": "offset", "key": "ret 偏移", "value": "88"})
    assert "已更新" in out3
    # dead_end
    await reg.call("remember", ctx, {"kind": "dead_end", "key": "SQL 注入", "value": "参数被转义，无注入"})
    # 非法 kind 归一到 other
    await reg.call("remember", ctx, {"kind": "banana", "key": "x", "value": "y"})
    rc = await reg.call("recall", ctx, {})
    assert "ret 偏移 = 88" in rc and "已排除的方向" in rc and "SQL 注入" in rc
    # 写了 finding 活动事件
    evs = await bb.recent_events(challenge_id=ctx.challenge.id, limit=50)
    assert any(e.type == "finding" and "[offset]" in e.content for e in evs)
    # recall 按 kind 过滤
    only = await reg.call("recall", ctx, {"kind": "offset"})
    assert "ret 偏移" in only and "SQL 注入" not in only


async def test_remember_requires_key_value(bb):
    ctx, reg, _ = await _ctx(bb)
    assert "[error]" in await reg.call("remember", ctx, {"kind": "offset", "key": "", "value": "1"})


def test_format_findings_grouping():
    class F:
        def __init__(self, kind, key, value, confidence="confirmed"):
            self.kind, self.key, self.value, self.confidence = kind, key, value, confidence
    txt = format_findings([F("address", "libc base", "0x7f..", "likely"),
                           F("dead_end", "爆破", "太慢")])
    assert "（推测）" in txt and "已排除的方向" in txt
    assert format_findings([]) == ""


async def test_findings_reinjected_after_trim(bb):
    """findings_block 回调：内容变化时作为备忘消息放回对话末尾。"""
    ctx, reg, _ = await _ctx(bb)
    await reg.call("remember", ctx, {"kind": "key", "key": "AES key", "value": "deadbeef"})

    async def fblock():
        return format_findings(await bb.list_findings(ctx.challenge.id))

    class FC:
        async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
            # 第一次调用时，对话里应已包含关键信息备忘
            FC.saw = any("关键信息备忘" in (m.get("content") or "") and "AES key" in (m.get("content") or "")
                         for m in messages if isinstance(m.get("content"), str))
            return LLMResult(content="done", tool_calls=[])
    res = await run_agent_loop(FC(), "sys", "user", reg, ctx, max_steps=1, tool_category="misc",
                               findings_block=fblock)
    assert FC.saw
    assert res.done_reason in ("idle", "done", "max_steps")


def test_hint_label():
    assert hint_label("human") == "队友" and hint_label("reviewer") == "审查建议"
    assert hint_label("planner") == "规划建议" and hint_label("platform") == "平台官方"
    assert hint_label("") == "平台官方"


# ============ 题型过滤 ============

async def test_category_filtering(bb):
    ctx, reg, _ = await _ctx(bb)
    pwn = {s["function"]["name"] for s in reg.specs("pwn")}
    web = {s["function"]["name"] for s in reg.specs("web")}
    crypto = {s["function"]["name"] for s in reg.specs("crypto")}
    assert {"checksec", "cyclic", "rop_gadgets", "gdb_batch"} <= pwn
    assert "http_request" not in pwn and "rsa_attack" not in pwn
    assert {"http_request", "http_history"} <= web and "checksec" not in web
    assert {"rsa_attack", "factor", "crypto_identify"} <= crypto
    # 核心工具每个题型都可见
    assert "run_shell" in pwn and "remember" in web and "recall" in crypto


# ============ pwn / reverse ============

async def test_elf_info_and_checksec(bb):
    ctx, reg, tmp = await _ctx(bb, "pwn")
    name = _write(tmp, "a.out", _make_elf(machine=0x3E, etype=3, entry=0x1149))
    info = await reg.call("elf_info", ctx, {"path": name})
    assert "x86-64" in info and "0x1149" in info and "DYN" in info
    cs = await reg.call("checksec", ctx, {"path": name})
    assert "NX" in cs and "RELRO" in cs
    # 32 位
    name2 = _write(tmp, "b.out", _make_elf(machine=0x03, etype=2, entry=0x8048000, cls64=False))
    info2 = await reg.call("elf_info", ctx, {"path": name2})
    assert "i386" in info2 and "EXEC" in info2
    # 非 ELF
    name3 = _write(tmp, "c.txt", b"hello world not elf")
    assert "不是 ELF" in await reg.call("elf_info", ctx, {"path": name3})


async def test_cyclic_tools(bb):
    ctx, reg, _ = await _ctx(bb, "pwn")
    c = await reg.call("cyclic", ctx, {"length": 32})
    assert c.strip().endswith("aaaabaaacaaadaaaeaaafaaagaaahaaa") or "aaaabaaa" in c
    f = await reg.call("cyclic_find", ctx, {"value": "0x61616162"})
    assert "偏移 = 4" in f
    f2 = await reg.call("cyclic_find", ctx, {"value": "baaa"})
    assert "偏移 = 4" in f2


async def test_strings_grep(bb):
    ctx, reg, tmp = await _ctx(bb, "reverse")
    name = _write(tmp, "s.bin", b"\x00\x01trash" + b"flag{secret_here}" + b"\x00padding_here_long")
    out = await reg.call("strings_grep", ctx, {"path": name, "pattern": "flag"})
    assert "flag{secret_here}" in out
    # min_len 过滤
    out2 = await reg.call("strings_grep", ctx, {"path": name, "min_len": 50})
    assert "没有匹配" in out2 or out2.count("\n") <= 2


async def test_rop_gdb_missing_tool_no_crash(bb):
    ctx, reg, tmp = await _ctx(bb, "pwn")
    _write(tmp, "x.out", _make_elf())
    # 本机通常没有 ROPgadget/gdb：应给清楚提示或正常输出，绝不抛异常
    out = await reg.call("rop_gadgets", ctx, {"path": "x.out", "query": "pop rdi"})
    assert isinstance(out, str) and "[error] 工具" not in out
    out2 = await reg.call("gdb_batch", ctx, {"path": "x.out", "commands": ["info functions"]})
    assert isinstance(out2, str) and "[error] 工具" not in out2
    # 路径越界
    assert "越界" in await reg.call("rop_gadgets", ctx, {"path": "../../etc/passwd", "query": ""})


async def test_disasm_fallback(bb):
    ctx, reg, tmp = await _ctx(bb, "reverse")
    _write(tmp, "d.out", _make_elf())
    out = await reg.call("disasm", ctx, {"path": "d.out", "symbol_or_addr": "0x1149", "count": 10})
    assert isinstance(out, str) and "[error] 工具" not in out


# ============ crypto ============

async def test_crypto_identify(bb):
    ctx, reg, _ = await _ctx(bb, "crypto")
    assert "MD5" in await reg.call("crypto_identify", ctx, {"text": "d41d8cd98f00b204e9800998ecf8427e"})
    assert "Base64" in await reg.call("crypto_identify", ctx, {"text": "aGVsbG8gd29ybGQh"})
    assert "JWT" in await reg.call("crypto_identify", ctx, {"text": "aaa.bbb.ccc"})


async def test_rsa_known_factor_and_lowexp(bb):
    ctx, reg, _ = await _ctx(bb, "crypto")
    # 已知因子解密
    p, q, e = 10007, 10009, 17
    n = p * q
    phi = (p - 1) * (q - 1)
    d = cat._invmod(e, phi)
    m = 1234
    c = pow(m, e, n)
    out = await reg.call("rsa_attack", ctx, {"n": str(n), "e": str(e), "c": str(c), "extra": {"p": p}})
    assert f"m = {m}" in out
    # Fermat（p≈q，不给因子也能分解）
    out2 = await reg.call("rsa_attack", ctx, {"n": str(n), "e": str(e), "c": str(c)})
    assert f"m = {m}" in out2
    # 低指数开根
    e3, m3 = 3, 42
    n3 = 10007 * 10009 * 10037  # 足够大，使 m^3 < n3
    c3 = m3 ** 3
    out3 = await reg.call("rsa_attack", ctx, {"n": str(n3), "e": "3", "c": str(c3)})
    assert "开 3 次方根" in out3 and f"m = {m3}" in out3


async def test_rsa_common_modulus(bb):
    ctx, reg, _ = await _ctx(bb, "crypto")
    p, q = 10007, 10009
    n = p * q
    e1, e2 = 17, 65537  # gcd=1
    m = 999
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    out = await reg.call("rsa_attack", ctx,
                         {"n": str(n), "e": str(e1), "c": str(c1), "extra": {"e2": e2, "c2": c2}})
    assert f"m = {m}" in out and "共模" in out


async def test_factor(bb):
    ctx, reg, _ = await _ctx(bb, "crypto")
    out = await reg.call("factor", ctx, {"n": "589"})
    assert "19" in out and "31" in out
    out2 = await reg.call("factor", ctx, {"n": str(10007 * 10009)})
    assert "10007" in out2 and "10009" in out2


# ============ web ============

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"hello flag{web_ok}"
        self.send_response(200)
        self.send_header("X-Test", "yes")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(n)
        self.send_response(201)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


async def test_http_request_and_history(bb):
    ctx, reg, tmp = await _ctx(bb, "web")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        base = f"http://127.0.0.1:{port}"
        out = await reg.call("http_request", ctx, {"method": "GET", "url": base + "/"})
        assert "状态: 200" in out and "X-Test" in out and "flag{web_ok}" in out
        # POST 回显
        out2 = await reg.call("http_request", ctx, {"method": "POST", "url": base + "/x", "body": "ping123"})
        assert "状态: 201" in out2 and "ping123" in out2
        # 历史记录
        hist = await reg.call("http_history", ctx, {})
        assert "GET" in hist and "POST" in hist and str(port) in hist
        assert os.path.isfile(os.path.join(tmp, "http_history.jsonl"))
        # 非 http(s) 拒绝
        assert "只允许 http" in await reg.call("http_request", ctx, {"method": "GET", "url": "file:///etc/passwd"})
    finally:
        srv.shutdown()


# ============ misc ============

async def test_carve_finds_embedded(bb):
    ctx, reg, tmp = await _ctx(bb, "misc")
    data = b"JUNKHEADER" + b"PK\x03\x04" + b"x" * 20 + b"%PDF-1.4" + b"y" * 10
    _write(tmp, "blob.bin", data)
    out = await reg.call("carve", ctx, {"path": "blob.bin"})
    assert "ZIP" in out and "PDF" in out and "附加" in out


async def test_stego_png_trailer(bb):
    ctx, reg, tmp = await _ctx(bb, "misc")
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20 + b"IEND" + b"\x00\x00\x00\x00" + b"flag{hidden_after_iend}"
    _write(tmp, "p.png", png)
    out = await reg.call("stego_scan", ctx, {"path": "p.png"})
    assert "IEND 之后" in out and "flag{hidden_after_iend}" in out


# ============ solver 开场：分工 / 队友 / findings ============

async def test_solver_opening_direction_and_teammates(bb, monkeypatch):
    from ctfswarm.agents import solver as solvermod
    tmp = tempfile.mkdtemp()
    cid = await bb.add_challenge("c1", category="pwn")
    ch = await bb.get_challenge(cid)
    # 队友正在打的方向
    a_mate = await bb.start_attempt(cid, "mate", "gpt", "pwn")
    await bb.set_attempt_direction(a_mate, "走格式化字符串泄露 libc")
    a_self = await bb.start_attempt(cid, "s1", "claude", "pwn")
    await bb.upsert_finding(cid, "offset", "ret", "136")

    captured = {}

    async def fake_loop(**kwargs):
        captured["user"] = kwargs["user_prompt"]
        from ctfswarm.agents.base import AgentResult
        return AgentResult("idle", 0, "", [])

    monkeypatch.setattr(solvermod, "run_agent_loop", fake_loop)

    class FC:
        vision = False
        main_model = "claude"
    from ctfswarm.config import Config, LLMEndpoint, RuntimeConfig, SwarmConfig
    from ctfswarm.paths import BUILTIN_SKILLS_DIR
    from ctfswarm.skills.loader import SkillLoader
    cfg = Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                 swarm=SwarmConfig(max_steps=3),
                 runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"), skill_dir=BUILTIN_SKILLS_DIR))
    reg = ToolRegistry()
    for t in build_core_tools():
        reg.register(t)
    await solvermod.solve_challenge(ch, cfg, bb, FC(), reg, SkillLoader(BUILTIN_SKILLS_DIR), "s1",
                                    attempt_id=a_self, direction="打栈溢出 ret2libc")
    u = captured["user"]
    assert "你的分工" in u and "ret2libc" in u
    assert "队友正在做" in u and "格式化字符串" in u
    assert "已确认的关键信息" in u and "ret = 136" in u
    # 自己的方向不应出现在"队友正在做"里
    assert u.count("打栈溢出 ret2libc") == 1


def test_finding_kinds_const():
    assert "dead_end" in FINDING_KINDS and "offset" in FINDING_KINDS
