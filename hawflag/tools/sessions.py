"""交互式会话工具：持久的进程 / TCP 连接，支持多轮收发。

run_shell 是一次性执行，`nc` 交互、gdb、需要来回多轮的远程服务都很难打。这里提供：
  session_start  起一个会话：本地命令（经平台 shell），或直接 TCP/TLS 连 host:port（不依赖 nc，Windows 也能用）
  session_send   发送数据（文本或 hex 原始字节），可等待到某个提示串出现再返回
  session_read   读取新输出（同样可 until 等待）
  session_close  关闭
后台协程持续读输出进缓冲；每次 send/read 返回"自上次以来的新输出"。会话在本次解题结束时统一关闭。
"""
from __future__ import annotations

import asyncio
import ssl
import time

from .. import sysenv
from ..guard import require_approval
from .core import _child_env, _shell_for, clip_middle, scan_flags
from .registry import Tool, ToolContext

MAX_SESSIONS = 4
BUFFER_CAP = 1 << 20          # 每个会话最多缓存 1MB，超出丢最旧的
MAX_WAIT = 30.0


class Session:
    def __init__(self, sid: str, label: str):
        self.sid = sid
        self.label = label
        self.buf = bytearray()
        self.read_pos = 0
        self.closed = False
        self.close_reason = ""
        self._new_data = asyncio.Event()
        self._reader_task: asyncio.Task | None = None
        self.proc: asyncio.subprocess.Process | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.created = time.time()
        self.sandbox = None
        self.token = ""
        self.local_cmd = False      # 命令会话（bash / python -i / gdb …，本机或沙箱里）：往里发的内容等于执行命令
        self.typed = ""             # 还没以换行结束的输入（分几次发的一条命令，拼起来再过审批规则）

    # ---- 后台读 ----
    def _feed(self, chunk: bytes) -> None:
        self.buf += chunk
        if len(self.buf) > BUFFER_CAP:
            drop = len(self.buf) - BUFFER_CAP
            del self.buf[:drop]
            self.read_pos = max(0, self.read_pos - drop)
        self._new_data.set()

    async def _pump(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                self._feed(chunk)
        except Exception as e:  # noqa: BLE001
            self.close_reason = f"读取出错: {e}"
        finally:
            self.closed = True
            if not self.close_reason:
                self.close_reason = "对端已关闭 / 进程已退出"
            self._new_data.set()

    def start_pump(self, reader: asyncio.StreamReader) -> None:
        self._reader_task = asyncio.create_task(self._pump(reader))

    # ---- 收发 ----
    async def send(self, data: bytes) -> None:
        if self.closed:
            raise RuntimeError(f"会话已关闭：{self.close_reason}")
        if self.proc is not None:
            assert self.proc.stdin is not None
            self.proc.stdin.write(data)
            await self.proc.stdin.drain()
        elif self.writer is not None:
            self.writer.write(data)
            await self.writer.drain()

    async def read_new(self, wait: float, until: bytes = b"") -> bytes:
        """等待最多 wait 秒：有 until 时等到它出现在新数据里；否则等到有新数据后再静默 0.3s 收齐。"""
        deadline = time.monotonic() + max(0.0, wait)
        while True:
            new = bytes(self.buf[self.read_pos:])
            if until and until in new:
                break
            if not until and new:
                # 有数据了，再给一点时间把同一批输出收齐
                await asyncio.sleep(0.3)
                break
            if self.closed:
                break
            remain = deadline - time.monotonic()
            if remain <= 0:
                break
            self._new_data.clear()
            try:
                await asyncio.wait_for(self._new_data.wait(), timeout=remain)
            except asyncio.TimeoutError:
                break
        out = bytes(self.buf[self.read_pos:])
        self.read_pos = len(self.buf)
        return out

    async def close(self) -> None:
        self.closed = True
        if self.writer is not None:
            try:
                self.writer.close()
            except Exception:  # noqa: BLE001
                pass
        if self.sandbox is not None and self.token:
            self.sandbox.kill_nowait(self.token)   # 沙箱：容器里的那组进程
        if self.proc is not None:
            sysenv.kill_tree_nowait(self.proc)     # 先同步发出 kill：即使后面的 await 被取消也不会留下进程
            await sysenv.kill_tree(self.proc)
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except BaseException:  # noqa: BLE001
                pass


async def close_all_sessions(ctx: ToolContext) -> None:
    for s in list(ctx.sessions.values()):
        try:
            await s.close()
        except Exception:  # noqa: BLE001
            pass
    ctx.sessions.clear()


def _fmt(ctx: ToolContext, sess: Session, data: bytes, as_hex: bool) -> str:
    limit = ctx.config.runtime.shell_output_limit
    # 太长时保留开头和结尾：交互程序最要紧的是结尾（菜单、提问、提示符），而这些输出读过就不会再给第二次
    if as_hex:
        body = clip_middle(data.hex(), limit)
    else:
        body = clip_middle(sysenv.decode_output(data), limit)
    trunc = ""
    state = f"\n[会话 {sess.sid} 已关闭：{sess.close_reason}]" if sess.closed else ""
    hits = scan_flags(ctx, sysenv.decode_output(data))
    note = f"\n[swarm] ⚑ 输出中疑似 flag: {', '.join(hits)}（如确认请调用 submit_flag）" if hits else ""
    return (body if body else "(无新输出)") + trunc + state + note


def _wait(args: dict, default: float = 1.0) -> float:
    try:
        return max(0.0, min(float(args.get("wait", default)), MAX_WAIT))
    except (TypeError, ValueError):
        return default


def _payload(args: dict) -> bytes:
    if args.get("hex"):
        return bytes.fromhex(str(args.get("data", "")).replace(" ", ""))
    data = str(args.get("data", ""))
    if args.get("newline", True):
        data += "\n"
    return data.encode("utf-8")


def _get(ctx: ToolContext, args: dict) -> Session:
    sid = str(args.get("id", "")).strip()
    sess = ctx.sessions.get(sid)
    if sess is None:
        raise KeyError(f"没有会话 {sid!r}；现有：{', '.join(ctx.sessions) or '无'}")
    return sess


async def _session_start(ctx: ToolContext, args: dict) -> str:
    alive = {k: v for k, v in ctx.sessions.items() if not v.closed}
    if len(alive) >= MAX_SESSIONS:
        return f"[error] 同时最多 {MAX_SESSIONS} 个会话，先 session_close 不用的：{', '.join(alive)}"
    ctx.session_seq = max(ctx.session_seq, len(ctx.sessions)) + 1
    sid = f"s{ctx.session_seq}"
    host = str(args.get("host", "") or "").strip()
    command = str(args.get("command", "") or "").strip()
    try:
        if host and ctx.sandbox is not None:
            # 沙箱：在容器里连（遵守容器的网络策略），用管道和本机交互
            port = int(args.get("port"))
            use_tls = bool(args.get("tls", False))
            token = ctx.sandbox.new_token()
            proc = await sysenv.spawn(
                ctx.sandbox.tcp_argv(host, port, use_tls, token), env=_child_env(),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            sess = Session(sid, f"tcp{'+tls' if use_tls else ''}://{host}:{port}（沙箱内）")
            sess.proc, sess.sandbox, sess.token = proc, ctx.sandbox, token
            assert proc.stdout is not None
            sess.start_pump(proc.stdout)
        elif host:
            port = int(args.get("port"))
            use_tls = bool(args.get("tls", False))
            sslctx = None
            if use_tls:
                sslctx = ssl.create_default_context()
                sslctx.check_hostname = False          # CTF 靶机多为自签证书
                sslctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=sslctx), timeout=15)
            sess = Session(sid, f"tcp{'+tls' if use_tls else ''}://{host}:{port}")
            sess.writer = writer
            sess.start_pump(reader)
        elif command:
            denied = await require_approval(ctx, command)
            if denied:
                return denied
            token = ""
            if ctx.sandbox is not None:
                token = ctx.sandbox.new_token()
                argv = ctx.sandbox.exec_argv(command, token, interactive=True)
            else:
                argv = _shell_for(ctx).argv(command)
            # Windows：会话进程树进同一个 Job，关会话时一个不漏
            proc = await sysenv.spawn(argv, cwd=ctx.workdir, env=_child_env(), stdin=asyncio.subprocess.PIPE,
                                      stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            sess = Session(sid, f"$ {command}")
            sess.proc, sess.sandbox, sess.token = proc, ctx.sandbox, token
            # 沙箱里的命令会话也算：要不要审批交给 require_approval 按模式决定（local 模式 + 沙箱时它直接放行，
            # always 模式照样要批）。以前只标本机会话，approval=always 时开个沙箱 bash 就能绕过审批和自定义规则。
            sess.local_cmd = True
            assert proc.stdout is not None
            sess.start_pump(proc.stdout)
        else:
            return "[error] 需要 command（本地命令）或 host+port（TCP 连接）"
    except Exception as e:  # noqa: BLE001
        return f"[error] 会话启动失败: {e}"
    ctx.sessions[sid] = sess
    await ctx.bb.add_event(ctx.agent_name, "tool_call", f"⇄ {sid} 打开 {sess.label}", ctx.challenge.id)
    first = await sess.read_new(_wait(args, 1.5), str(args.get("until", "")).encode())
    return f"会话 {sid} 已建立（{sess.label}）。初始输出：\n" + _fmt(ctx, sess, first, bool(args.get("hex_output")))


async def _session_send(ctx: ToolContext, args: dict) -> str:
    try:
        sess = _get(ctx, args)
        data = _payload(args)
    except (KeyError, ValueError) as e:
        return f"[error] {e}"
    shown = data.hex() if args.get("hex") else data.decode("utf-8", "replace").rstrip("\n")
    await ctx.bb.add_event(ctx.agent_name, "tool_call", f"⇄ {sess.sid} → {shown[:300]}", ctx.challenge.id)
    if sess.local_cmd:
        # 命令会话：发进去的每一行都是要执行的命令，和 run_shell 一样先过高风险审批
        # （否则开一个 bash 会话就能绕过审批）。连到远程服务的 TCP 会话不检查：那是发给题目的数据。
        # 不截断：截掉开头会把命令词（rm -rf …）丢掉；规则匹配是线性的，长文本也不会卡住。
        text = sess.typed + data.decode("utf-8", "replace")
        denied = await require_approval(ctx, text)
        if denied:
            if sess.typed:
                # 前几次发的半行（比如 "rm -rf "）已经在进程的输入缓冲里了，管道上没法可靠地撤回：
                # 只清掉记录的话，下一次发的内容会接在它后面执行，却只按新内容审批。直接关掉会话。
                await sess.close()
                ctx.sessions.pop(sess.sid, None)
                return (denied + f"\n会话 {sess.sid} 里还留着没发完的半行命令，已关闭这个会话以免它和后面的输入"
                                 "拼在一起执行；需要的话重新开一个会话。")
            return denied
        sess.typed = "" if text.endswith(("\n", "\r")) else text.rsplit("\n", 1)[-1]
    try:
        await sess.send(data)
    except Exception as e:  # noqa: BLE001
        return f"[error] 发送失败: {e}"
    out = await sess.read_new(_wait(args), str(args.get("until", "")).encode())
    return _fmt(ctx, sess, out, bool(args.get("hex_output")))


async def _session_read(ctx: ToolContext, args: dict) -> str:
    try:
        sess = _get(ctx, args)
    except KeyError as e:
        return f"[error] {e}"
    out = await sess.read_new(_wait(args), str(args.get("until", "")).encode())
    return _fmt(ctx, sess, out, bool(args.get("hex_output")))


async def _session_close(ctx: ToolContext, args: dict) -> str:
    try:
        sess = _get(ctx, args)
    except KeyError as e:
        return f"[error] {e}"
    rest = bytes(sess.buf[sess.read_pos:])
    await sess.close()
    ctx.sessions.pop(sess.sid, None)
    tail = ("\n剩余未读输出：\n" + sysenv.decode_output(rest)[:2000]) if rest else ""
    return f"会话 {sess.sid} 已关闭。{tail}"


_WAIT = {"type": "number", "description": "最多等待秒数（默认 1，上限 30）"}
_UNTIL = {"type": "string", "description": "可选：等到输出里出现该字符串（如 '> ' 或 'Input:'）再返回"}
_HEXOUT = {"type": "boolean", "description": "以 hex 返回输出（二进制协议用）"}


def build_session_tools() -> list:
    return [
        Tool("session_start",
             "打开一个持久交互会话：给 command 则在本地起进程（如 gdb ./bin、python3 -i、nc host port）；"
             "给 host+port 则直接 TCP 连接远程服务（tls=true 走 TLS），无需 nc。返回会话 id 与初始输出。",
             {"type": "object", "properties": {
                 "command": {"type": "string"}, "host": {"type": "string"},
                 "port": {"type": "integer"}, "tls": {"type": "boolean"},
                 "wait": _WAIT, "until": _UNTIL, "hex_output": _HEXOUT}},
             _session_start),
        Tool("session_send",
             "向会话发送数据并返回新输出。默认文本末尾自动加换行；hex=true 时 data 为十六进制原始字节（不加换行）。",
             {"type": "object", "properties": {
                 "id": {"type": "string"}, "data": {"type": "string"},
                 "newline": {"type": "boolean"}, "hex": {"type": "boolean"},
                 "wait": _WAIT, "until": _UNTIL, "hex_output": _HEXOUT},
              "required": ["id", "data"]},
             _session_send),
        Tool("session_read", "读取会话自上次以来的新输出（可等待）。",
             {"type": "object", "properties": {
                 "id": {"type": "string"}, "wait": _WAIT, "until": _UNTIL, "hex_output": _HEXOUT},
              "required": ["id"]},
             _session_read),
        Tool("session_close", "关闭会话（本次解题结束时也会自动关闭全部会话）。",
             {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
             _session_close),
    ]


__all__ = ["build_session_tools", "close_all_sessions", "Session"]
