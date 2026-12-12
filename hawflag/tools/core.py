"""核心工具集：shell 执行、文件读写、黑板读写、flag 提交、求助/收尾。

真实攻击动作统一经 run_shell（在每题隔离工作目录里跑），遵循
"攻击能力来自 Bash + 预装工具"的思路。CTF 目标天然隔离，这里不做
网络范围拦截，但保留每题独立 workdir + 超时 + 回显截断。
"""
from __future__ import annotations

import asyncio
import os
import re
import time

from .. import sysenv, toolbox
from ..guard import require_approval
from ..models import FINDING_KINDS
from .registry import Tool, ToolContext

# ---------------- shell ----------------

MAX_SHELL_TIMEOUT = 1800        # 模型可自带 timeout，但不超过这个上限
_SECRET_ENV = re.compile(r"(API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|COOKIE|CREDENTIAL)", re.I)


def _child_env() -> dict:
    """子进程环境：去掉形似密钥的变量，避免题目里的 prompt injection 让 agent 把 Key 打印/外传。"""
    env = {k: v for k, v in os.environ.items() if not _SECRET_ENV.search(k)}
    env.setdefault("TERM", "xterm")
    env["PYTHONIOENCODING"] = "utf-8"      # Windows 下 Python 子进程默认按 GBK 输出
    env["PYTHONUNBUFFERED"] = "1"
    return toolbox.apply_env(env)           # 自定义工具包的目录加进 PATH


def _shell_for(ctx: ToolContext) -> "sysenv.ShellSpec":
    if ctx.shell is None:
        ctx.shell = sysenv.detect_shell(getattr(ctx.config.runtime, "shell", "auto"))
    return ctx.shell


async def _run_shell(ctx: ToolContext, args: dict) -> str:
    cmd = str(args.get("command", "")).strip()
    if not cmd:
        return "[error] command 为空"
    try:
        timeout = int(args.get("timeout") or ctx.config.swarm.step_timeout)
    except (TypeError, ValueError):
        timeout = ctx.config.swarm.step_timeout
    timeout = max(1, min(timeout, MAX_SHELL_TIMEOUT))
    limit = ctx.config.runtime.shell_output_limit
    shell = _shell_for(ctx)
    prune_processes(ctx)

    await ctx.bb.add_event(ctx.agent_name, "tool_call", f"$ {cmd}", ctx.challenge.id)
    denied = await require_approval(ctx, cmd)          # 高风险命令先等人工批准
    if denied:
        return denied
    token = ""
    if ctx.sandbox is not None:                     # 沙箱：在容器里执行
        token = ctx.sandbox.new_token()
        argv = ctx.sandbox.exec_argv(cmd, token)
    else:
        argv = shell.argv(cmd)
    try:
        # 独立进程组，超时时能连子孙进程一起杀；Windows 上整个进程树进同一个 Job，结束时一个不漏
        proc = await sysenv.spawn(argv, cwd=ctx.workdir, env=_child_env(), stdin=asyncio.subprocess.DEVNULL,
                                  stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    except Exception as e:  # noqa: BLE001
        return f"[error] 无法启动命令（{'沙箱' if token else 'shell=' + shell.label}）: {e}"
    ctx.procs.append(proc)

    cap = OutputCapture(ctx, limit)
    try:
        await asyncio.wait_for(_pump(proc, cap), timeout=timeout)
    except asyncio.TimeoutError:
        if token:
            await ctx.sandbox.kill(token)           # 沙箱：杀容器里的那组进程
        await sysenv.kill_tree(proc)
        partial = f"\n超时前的输出（末尾）：\n{cap.render(tail_only=2000)}" if cap.total else ""
        return (f"[timeout] 命令超过 {timeout}s 被终止（含其子进程）。"
                f"长时间运行/需要交互的程序请用 session_start；或缩小操作范围。{partial}{cap.flag_note()}")
    except BaseException:
        # 被取消（停止 / 中止 / 暂停 / 服务退出）：先同步杀掉整组进程再继续往上抛，保证不留孤儿进程
        if token:
            ctx.sandbox.kill_nowait(token)
        sysenv.kill_tree_nowait(proc)
        raise
    return f"[exit={proc.returncode}]\n{cap.render()}{cap.flag_note()}"


DRAIN_GRACE = 0.5    # 命令自己退出后，再等这么久把已经写出来的输出收完


async def _pump(proc, cap: "OutputCapture") -> None:
    """读输出直到命令结束。命令（shell）退出后，它用 & / nohup 留在后台的任务可能还攥着输出管道，
    一直等不到 EOF：以前会陪它等到超时，再把整组进程杀掉，返回 [timeout]。
    现在命令一退出就再收 DRAIN_GRACE 秒的输出然后返回；后台任务继续跑（由 ctx.procs 跟踪，会话结束时清理），
    它之后的输出在后台读掉丢弃，免得管道写满把它卡住。"""
    async def read_all(sink) -> None:
        while True:
            chunk = await proc.stdout.read(1 << 16)
            if not chunk:
                return
            if sink is not None:
                sink.feed(chunk)

    reader = asyncio.ensure_future(read_all(cap))
    waiter = asyncio.ensure_future(proc.wait())
    try:
        await asyncio.wait({reader, waiter}, return_when=asyncio.FIRST_COMPLETED)
        if not reader.done():
            await asyncio.wait({reader}, timeout=DRAIN_GRACE)
        await waiter
    except BaseException:
        reader.cancel()
        waiter.cancel()
        raise
    if not reader.done():
        reader.cancel()
        try:
            await reader
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass
        proc._hawflag_drain = asyncio.ensure_future(read_all(None))     # 留个引用，整组进程结束（EOF）时自己收尾


def _decode_part(data: bytes) -> str:
    """头 / 尾片段的两端可能切在多字节字符中间：先试着去掉两端几个字节按 UTF-8 解码，不行再走通用解码。"""
    for left in range(4):
        for right in range(4):
            try:
                return data[left:len(data) - right].decode("utf-8")
            except UnicodeDecodeError:
                continue
    # 不是 UTF-8（中文 Windows 的 GBK 等双字节编码）：两端同样可能切在半个字符上，去掉一个字节再试本地编码
    enc = sysenv.locale.getpreferredencoding(False) or "utf-8"
    if enc.lower().replace("-", "") != "utf8":
        for left in range(2):
            for right in range(2):
                try:
                    return data[left:len(data) - right].decode(enc)
                except (UnicodeDecodeError, LookupError):
                    continue
    return sysenv.decode_output(data)


class OutputCapture:
    """边读边留：只保留输出的开头和结尾各一段（中间只计字节数），并在重叠的滑动窗口里找 flag。

    以前是 communicate() 把全部输出读进内存再截断：yes / xxd 大文件 / 循环打印的 exp
    几秒就能吐出几百 MB，整个服务被拖垮。
    """
    WINDOW = 4096       # 相邻窗口重叠的字节数：跨块的 flag 也能完整落在某个窗口里

    def __init__(self, ctx: ToolContext, limit: int, tail_chars: int = 2000):
        self.ctx, self.limit = ctx, max(1, limit)
        self.tail_chars = min(tail_chars, self.limit // 3) if self.limit > 3 else 0
        self.head_max, self.tail_max = self.limit * 4, max(self.tail_chars, 2000) * 4
        self.head, self.tail = bytearray(), bytearray()
        self.total, self.carry, self.hits = 0, b"", []

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        room = self.head_max - len(self.head)
        rest = chunk
        if room > 0:
            self.head += chunk[:room]
            rest = chunk[room:]
        if rest:
            self.tail += rest
            if len(self.tail) > self.tail_max:
                del self.tail[:len(self.tail) - self.tail_max]
        window = self.carry + chunk
        if len(self.hits) < 5:
            for h in scan_flags(self.ctx, _decode_part(window)):
                if h not in self.hits and len(self.hits) < 5:
                    self.hits.append(h)
        self.carry = window[-self.WINDOW:]

    def render(self, tail_only: int = 0) -> str:
        if self.total <= len(self.head) + len(self.tail):            # 没丢过东西：和以前一样整段解码再截断
            full = sysenv.decode_output(bytes(self.head + self.tail))
            if tail_only:
                return full[-tail_only:]
            return clip_middle(full, self.limit, self.tail_chars or 2000)
        tail = _decode_part(bytes(self.tail))
        if tail_only:
            return tail[-tail_only:]
        omitted = self.total - len(self.head) - len(self.tail)
        head = _decode_part(bytes(self.head))[:max(0, self.limit - self.tail_chars)]
        return f"{head}\n...[中间省略 约 {omitted} 字节，共 {self.total} 字节]...\n{tail[-self.tail_chars:] if self.tail_chars else ''}"

    def flag_note(self) -> str:
        # 在截断前的完整输出里找 flag（提示放在末尾；截断保留头尾，提示不会被截掉）
        return (f"\n[swarm] ⚑ 回显中疑似 flag: {', '.join(self.hits)}（如确认请调用 submit_flag）"
                if self.hits else "")


def clip_middle(text: str, limit: int, tail: int = 2000) -> str:
    """超长时保留开头和结尾、省略中间：开头是上下文，报错和最终结果常在末尾。"""
    if limit <= 0 or len(text) <= limit:
        return text
    tail = min(tail, limit // 3)
    head = limit - tail
    return f"{text[:head]}\n...[中间省略 {len(text) - limit} 字符]...\n{text[-tail:]}"


def prune_processes(ctx: ToolContext) -> None:
    """去掉已经整组结束的进程记录。每步都调用：只有一直存活的进程组才会在会话结束时被清理，
    避免组号被系统复用后误杀无关进程。"""
    keep = []
    for p in ctx.procs:
        if sysenv.group_alive(p):
            keep.append(p)
        else:
            sysenv.release_job(p)                    # Windows：里面已经没有进程了，关掉 Job 句柄
    ctx.procs[:] = keep


async def cleanup_processes(ctx: ToolContext) -> None:
    """一次解题会话结束时，杀掉它用 & / nohup 等方式留在后台的进程（避免长期占用端口和 CPU）。"""
    prune_processes(ctx)
    procs, ctx.procs = list(ctx.procs), []
    for p in procs:
        await sysenv.kill_tree(p)


_REGEX_CACHE: dict = {}


def scan_flags(ctx: ToolContext, text: str, limit: int = 5) -> list:
    """按配置的 flag 正则找出所有不重复的候选（正则按字符串缓存编译）。"""
    pat = ctx.config.flag_regex
    rx = _REGEX_CACHE.get(pat)
    if rx is None:
        try:
            rx = re.compile(pat)
        except re.error:
            return []
        _REGEX_CACHE[pat] = rx
    seen: list = []
    for m in rx.finditer(text):
        v = m.group(0)
        if v not in seen:
            seen.append(v)
            if len(seen) >= limit:
                break
    return seen


def _scan_flag(ctx: ToolContext, text: str) -> str:
    hits = scan_flags(ctx, text, 1)
    return hits[0] if hits else ""


# ---------------- 文件 ----------------

async def _read_file(ctx: ToolContext, args: dict) -> str:
    path = str(args.get("path", "") or "").strip()
    if not path:
        return "[error] path 为空"
    full = _resolve(ctx, path)
    if not full:
        return "[error] 路径越界（只能访问本题工作目录与附件目录）"
    limit = ctx.config.runtime.shell_output_limit

    def read() -> bytes:
        fd = _open_checked(full, [ctx.workdir, ctx.challenge.files_dir], os.O_RDONLY)
        with os.fdopen(fd, "rb") as f:
            return f.read(limit + 1)
    try:
        data = await asyncio.to_thread(read)             # 放线程里：读慢盘 / 网络盘不卡住整个服务
    except _NotRegularFile:
        return f"[error] {path} 不是普通文件（管道 / 设备 / 套接字不能读）"
    except _Escaped:
        return "[error] 路径越界（只能访问本题工作目录与附件目录）"
    except Exception as e:  # noqa: BLE001
        return f"[error] 读取失败: {e}"
    text = data[:limit].decode("utf-8", errors="replace")
    extra = "\n...[已截断]" if len(data) > limit else ""
    return text + extra


async def _write_file(ctx: ToolContext, args: dict) -> str:
    path = str(args.get("path", "") or "").strip()
    content = str(args.get("content", "") or "")
    append = bool(args.get("append", False))
    if not path:
        return "[error] path 为空"
    full = _resolve(ctx, path, for_write=True)
    if not full:
        return "[error] 只能写入本题工作目录"
    if os.path.isdir(full):
        return f"[error] {path} 是目录，不能当文件写"

    def write() -> int:
        os.makedirs(os.path.dirname(full) or ".", exist_ok=True)
        # 不带 O_TRUNC 打开，验证过"打开的就是工作目录里的普通文件"之后再清空：万一路径被调包，也不会清掉别处的文件
        fd = _open_checked(full, [ctx.workdir], os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else 0))
        # newline="" 原样写入：Windows 下默认会把 \n 换成 \r\n，bash 脚本带 \r 会跑不起来
        with os.fdopen(fd, "a" if append else "w", encoding="utf-8", newline="") as f:
            if not append:
                f.truncate(0)
            f.write(content)
            f.flush()
            return os.fstat(f.fileno()).st_size
    try:
        total = await asyncio.to_thread(write)
    except _NotRegularFile:
        return f"[error] {path} 不是普通文件（管道 / 设备 / 套接字不能写）"
    except _Escaped:
        return "[error] 只能写入本题工作目录"
    except Exception as e:  # noqa: BLE001
        return f"[error] 写入失败: {e}"
    return f"已{'追加' if append else '写入'} {path}（本次 {len(content)} 字符，文件共 {total} 字节）"


async def _list_files(ctx: ToolContext, args: dict) -> str:
    out = []
    boxed = ctx.sandbox is not None                 # 沙箱里显示容器路径，模型写命令时直接能用
    for label, base, shown in (("workdir", ctx.workdir, "/work"),
                               ("attachments", ctx.challenge.files_dir, "/attachments")):
        if not base or not os.path.isdir(base):
            continue
        out.append(f"# {label}: {shown if boxed else base}")
        for root, _dirs, files in os.walk(base):
            for fn in files:
                p = os.path.relpath(os.path.join(root, fn), base).replace(os.sep, "/")  # Git Bash 不认反斜杠路径
                try:
                    sz = os.path.getsize(os.path.join(root, fn))
                except OSError:
                    sz = -1
                out.append(f"  {p} ({sz}B)")
    return "\n".join(out) or "(无文件)"


class _NotRegularFile(Exception):
    pass


class _Escaped(Exception):
    pass


def _open_checked(full: str, bases: list, flags: int) -> int:
    """打开 _resolve 校验过的路径，返回文件描述符。打开之后再验证一遍，保证"校验的"和"打开的"是同一个东西：

    - 沙箱模式下容器里的命令和这里操作的是同一个目录，可以在校验和打开之间把路径上的某一级换成符号链接，
      让本机去读写工作目录以外的文件。所以先打开父目录、确认它仍然在允许的目录里，再相对这个目录打开文件
      （最后一级不跟随符号链接）。
    - 只接受普通文件：命名管道（FIFO）一打开就会卡住，设备文件可以读到磁盘 / 内存。非阻塞方式打开，卡不住。
    """
    import stat
    extra = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_BINARY", 0)
    parent, name = os.path.split(full)
    if os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY"):
        dfd = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
        try:
            real = os.path.realpath(parent or ".")
            st, rst = os.fstat(dfd), os.stat(real)
            if (st.st_dev, st.st_ino) != (rst.st_dev, rst.st_ino) or \
                    not any(b and sysenv.same_or_inside(real, b) for b in bases):
                raise _Escaped(full)
            try:
                fd = os.open(name, flags | extra, 0o644, dir_fd=dfd)
            except OSError as e:
                import errno
                if e.errno in (errno.ELOOP, errno.EMLINK):       # 最后一级是符号链接（O_NOFOLLOW）
                    raise _Escaped(full) from None
                if e.errno == errno.ENXIO:                       # 没有读端的 FIFO / 套接字
                    raise _NotRegularFile(full) from None
                raise
        finally:
            os.close(dfd)
    else:                                                        # Windows：没有 dir_fd；建符号链接本身需要特权
        fd = os.open(full, flags | extra, 0o644)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _NotRegularFile(full)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _network_path(path: str) -> bool:
    """UNC / 设备路径：//host/share、\\\\host\\share，以及 Windows 同样认的混写 /\\host\\share、\\/host/share、
    \\\\?\\UNC\\…、\\\\.\\…。Windows 上光是解析（realpath）这种路径就会去连那台主机，并带上本机账号的认证信息。"""
    if path.replace("\\", "/").startswith("//"):
        return True
    if os.name == "nt":
        drive = os.path.splitdrive(path)[0]
        return bool(drive) and not re.fullmatch(r"[A-Za-z]:", drive)      # 盘符以外的"驱动器"都是网络 / 设备路径
    return False


def _resolve(ctx: ToolContext, path: str, for_write: bool = False):
    """把相对路径限制在 workdir（可写）或附件目录（只读）内，防越界（Windows 下大小写不敏感比较）。"""
    if _network_path(path):
        return None        # 必须在任何 realpath 之前拒绝：越界检查在解析之后，那时连接已经发出去了
    bases = [ctx.workdir] if for_write else [ctx.workdir, ctx.challenge.files_dir]
    if ctx.sandbox is not None:
        from ..sandbox import map_container_path
        mapped = map_container_path(path, ctx.workdir, ctx.challenge.files_dir)
        if mapped:
            path, base = mapped
            if base not in bases:
                return None                          # 例如往只读的 /attachments 写
            bases = [base]
    for base in bases:
        if not base:
            continue
        joined = os.path.join(base, path)
        if _network_path(joined) and not _network_path(base):
            return None                              # 工作目录本身在网络共享上时照常（那是用户自己配的）
        full = os.path.realpath(joined)
        if sysenv.same_or_inside(full, base):
            return full
    return None


# ---------------- 黑板 ----------------

async def _record_fact(ctx: ToolContext, args: dict) -> str:
    content = args.get("content", "").strip()
    if not content:
        return "[error] content 为空"
    kind = args.get("kind", "note")
    scope = args.get("scope", "challenge")
    cid = None if scope == "global" else ctx.challenge.id
    fid = await ctx.bb.add_fact(content, challenge_id=cid, kind=kind, source=ctx.agent_name)
    tag = "全局(跨题可复用)" if cid is None else "本题"
    return f"已登记 fact#{fid}（{tag}，kind={kind}）"


async def _search_facts(ctx: ToolContext, args: dict) -> str:
    q = args.get("query", "")
    facts = await ctx.bb.search_facts(query=q, challenge_id=ctx.challenge.id, include_global=True)
    if not facts:
        return "(无匹配 fact)"
    lines = []
    for f in facts[:30]:
        scope = "global" if f.challenge_id is None else f"c{f.challenge_id}"
        lines.append(f"{'📌' if f.pinned else ''}[{scope}|{f.kind}|{f.source}] {f.content}")
    return "\n".join(lines)


async def _search_traces(ctx: ToolContext, args: dict) -> str:
    """查看其他 worker 的执行轨迹（默认本题；scope=all 跨题），避免增援/重试时重复劳动。"""
    q = str(args.get("query", "") or "")
    scope = args.get("scope", "challenge")
    try:
        limit = max(1, min(int(args.get("limit", 40)), 120))
    except (TypeError, ValueError):
        limit = 40
    evs = await ctx.bb.search_events(
        query=q, challenge_id=None if scope == "all" else ctx.challenge.id,
        exclude_agent=ctx.agent_name, types=("tool_call", "tool_result", "submit", "help", "note", "digest"),
        limit=limit)
    if not evs:
        return "(没有其他 worker 的相关轨迹)"
    lines = []
    for e in reversed(evs):   # 时间正序
        where = "" if scope != "all" else f"c{e.challenge_id}|"
        lines.append(f"[{where}{e.agent}|{e.type}] {e.content[:600]}")
    return "\n".join(lines)


# ---------------- 结构化记忆（findings）----------------

# findings 分组展示的中文标签
KIND_LABEL = {
    "offset": "偏移", "address": "地址", "leak": "泄露", "key": "密钥 / 密钥片段",
    "credential": "凭据", "endpoint": "接口 / 端点", "vuln": "漏洞点", "file": "关键文件",
    "constraint": "约束条件", "intermediate": "中间结果", "flag_part": "flag 片段",
    "dead_end": "走不通的方向", "other": "其他",
}


def format_findings(findings) -> str:
    """把 findings 按 kind 分组成紧凑文本；dead_end 单列为"已排除的方向"。空列表返回空串。"""
    if not findings:
        return ""
    groups: dict = {}
    for f in findings:
        groups.setdefault(f.kind, []).append(f)
    lines: list = []
    for k in FINDING_KINDS:
        if k == "dead_end" or k not in groups:
            continue
        lines.append(f"· {KIND_LABEL.get(k, k)}：")
        for f in groups[k]:
            mark = "" if getattr(f, "confidence", "confirmed") == "confirmed" else "（推测）"
            lines.append(f"    - {f.key} = {f.value}{mark}")
    if "dead_end" in groups:
        lines.append("· 已排除的方向（不要重复走）：")
        for f in groups["dead_end"]:
            lines.append(f"    - {f.key}：{f.value}")
    return "\n".join(lines)


async def _remember(ctx: ToolContext, args: dict) -> str:
    kind = str(args.get("kind", "other") or "other").strip()
    key = str(args.get("key", "") or "").strip()
    value = str(args.get("value", "") or "").strip()
    confidence = str(args.get("confidence", "confirmed") or "confirmed").strip()
    if not key or not value:
        return "[error] key 和 value 都不能为空（key=名字，如 'ret 偏移'；value=内容，如 '72'）"
    nk = kind if kind in FINDING_KINDS else "other"
    fid, created, changed = await ctx.bb.upsert_finding(
        ctx.challenge.id, kind, key, value, confidence,
        agent=ctx.agent_name, attempt_id=getattr(ctx, "attempt_id", 0))
    await ctx.bb.add_event(ctx.agent_name, "finding", f"[{nk}] {key} = {value}"[:300], ctx.challenge.id)
    if created:
        status = "已记住"
    elif changed:
        status = "已更新"
    else:
        status = "没变化（已有相同记录）"
    tag = "已排除方向" if nk == "dead_end" else KIND_LABEL.get(nk, nk)
    return f"{status}：[{tag}] {key} = {value}（finding#{fid}）"


async def _recall(ctx: ToolContext, args: dict) -> str:
    kind = str(args.get("kind", "") or "").strip()
    kinds = [kind] if kind else None
    findings = await ctx.bb.list_findings(ctx.challenge.id, kinds)
    if not findings:
        return "(本题暂无结构化记忆；确认了关键信息就用 remember 记下)"
    return "本题已确认的关键信息：\n" + format_findings(findings)


# ---------------- flag / 收尾 ----------------

async def _submit_flag(ctx: ToolContext, args: dict) -> str:
    flag = str(args.get("flag", "") or "").strip()
    force = bool(args.get("force", False))
    if not flag:
        return "[error] flag 为空"
    if not force:
        flag = _clean_flag(ctx.config.flag_regex, flag)
    if not force and not re.search(ctx.config.flag_regex, flag):
        return (f"[warn] flag 不匹配格式正则，未提交：{flag}\n"
                "若格式确实如此，请带 force=true 重试。")

    # 接了平台（CTFd/GZCTF/自定义）：实时提交，由平台裁决对错
    if ctx.platform is not None and ctx.challenge.ext_id:
        prev = await ctx.bb.submission_status(ctx.challenge.id, flag)
        if prev == "incorrect":
            return (f"[已判错] 这个 flag 之前已被平台判为错误，不再重复提交：{flag}\n"
                    "很多平台会对错误提交扣分或限流。请检查格式/是否漏了变换/是不是中间值，或换个思路。")
        if prev == "correct":
            await _mark_solved(ctx, flag)
            return f"✅ 这个 flag 之前已被平台判定正确，本题解出：{flag}"
        if prev == "already_solved":
            await _mark_team_solved(ctx, flag)
            return _TEAM_SOLVED_TEXT
        res, submitted = await _platform_submit(ctx, flag)
        if not submitted:
            # 排队等提交锁的这段时间里，增援的另一个 worker 刚交过同一个 flag：直接用它的结果，不重复提交
            if res.status == "incorrect":
                return (f"[已判错] 另一个 worker 刚提交过同一个 flag，平台判为错误：{flag}\n"
                        "很多平台会对错误提交扣分或限流。请检查格式/是否漏了变换/是不是中间值，或换个思路。")
            if res.status == "already_solved":
                await _mark_team_solved(ctx, flag)
                return _TEAM_SOLVED_TEXT
            ctx.done, ctx.done_reason = True, "solved_elsewhere"
            return f"✅ 另一个 worker 刚提交了同一个 flag，平台判定正确，本题已解出：{flag}"
        if res.correct:
            return f"✅ 平台判定【正确】，本题解出：{flag}"
        if res.team_solved:
            return _TEAM_SOLVED_TEXT
        if res.status == "locked":
            # 平台拒收（提交次数用完 / 比赛暂停 / 登录失效）：不是"flag 错了"。把候选 flag 留给人处理，别再反复提交
            await ctx.bb.add_flag(ctx.challenge.id, flag, verified=False)
            await ctx.bb.add_event(ctx.agent_name, "help",
                                   f"平台拒绝了提交（{res.message[:200]}），候选 flag 需要人工处理：{flag}", ctx.challenge.id)
            return (f"[locked] 平台拒绝了这次提交：{res.message[:200]}（可能是提交次数用完、比赛暂停或登录失效，"
                    "并不代表 flag 错了）。不要再提交。候选 flag 已记录并通知队友；如果你确信它是对的，可以结束本题。")
        if res.status == "ratelimited":
            return "[ratelimited] 平台提交被限流，稍后再试这个 flag（先去推进别的点）。"
        if res.status == "incorrect":
            extra = f"（平台提示：{res.message[:160]}）" if res.message and res.message.lower() != "incorrect" else ""
            return (f"❌ 平台判定【错误】：{flag}。这个 flag 不对{extra}，继续分析——"
                    "检查格式/是否漏了变换/是不是中间值而非最终 flag。")
        if res.status == "pending":
            return f"[pending] 平台已受理但未在限定时间内返回结果：{res.message}。可稍后重试。"
        return f"[error] 平台提交异常({res.status}): {res.message}；可稍后重试。"

    # 未接平台：本地记录即算解出
    await _mark_solved(ctx, flag)
    return f"✅ 已记录 flag 并标记本题解出：{flag}（未接平台，请人工在比赛页提交）"


def _clean_flag(regex: str, flag: str) -> str:
    """模型有时把 flag 连同说明一起交上来（"The flag is flag{x}."、带反引号 / 引号 / 句号）：原样提交就是一次错误提交。
    只在很明确的情况下收拾：去掉两端的引号、反引号；flag 前后是一句话（有空白）或只跟着标点时，取出 flag 本身。
    flag 左边紧挨着的字母数字保留（DUCTF{..} 在默认正则下只匹配到 CTF{..}，不能把 DU 丢掉）。"""
    flag = flag.strip().strip("`'\"").strip()
    try:
        m = re.search(regex, flag)
    except re.error:
        return flag
    if not m or (m.start() == 0 and m.end() == len(flag)):
        return flag
    pre, post = flag[:m.start()], flag[m.end():]
    sentence = bool(re.search(r"\s", pre) or re.search(r"\s", post))
    only_punct = bool(post) and not post.strip(".。,，;；!！?？)）】]\"'`")
    if not sentence and not only_punct:
        return flag
    start = m.start()
    while start > 0 and (flag[start - 1].isalnum() or flag[start - 1] in "_-"):
        start -= 1
    return flag[start:m.end()]


SUBMIT_INTERVAL_DEFAULT = 6.0   # 同一平台两次提交的最小间隔（秒）；CTFd 默认每分钟最多 10 次


async def _platform_submit(ctx: ToolContext, flag: str):
    """按平台限速提交，返回 (结果, 这次是否真的提交了)。会话在提交途中被中断时，仍等平台返回并把结果落库，
    避免出现"平台已判对、本地却没记录"。"""
    plat = ctx.platform
    lock = getattr(plat, "_submit_lock", None)
    if lock is None:
        lock = plat._submit_lock = asyncio.Lock()
    try:
        interval = max(0.0, float(getattr(plat, "submit_interval", SUBMIT_INTERVAL_DEFAULT)))
    except (TypeError, ValueError):
        interval = SUBMIT_INTERVAL_DEFAULT
    async with lock:
        # 锁里再查一次：排队期间，增援同一道题的另一个 worker 可能刚提交过同一个 flag（比如同一个诱饵 flag）
        prev = await ctx.bb.submission_status(ctx.challenge.id, flag)
        if prev in ("incorrect", "correct", "already_solved"):
            from ..platforms.base import SubmitResult
            return SubmitResult(prev, "同一个 flag 刚被别的 worker 提交过"), False
        last = getattr(plat, "_last_submit", None)      # None=还没提交过（monotonic 可能从 0 开始计，不能用 0 代表"很久以前"）
        wait = (last + interval - time.monotonic()) if last is not None else 0.0
        if wait > 0:
            await asyncio.sleep(wait)
        fut = asyncio.ensure_future(asyncio.to_thread(plat.submit, ctx.challenge.ext_id, flag))
        try:
            res = await asyncio.shield(fut)
        except asyncio.CancelledError:
            try:
                await _record_result(ctx, flag, await fut)
            except Exception:  # noqa: BLE001
                pass
            raise
        finally:
            plat._last_submit = time.monotonic()
        await _record_result(ctx, flag, res)   # 在锁里落库：排在后面的 worker 一进锁就能看到这次的结果
        return res, True


async def _record_result(ctx: ToolContext, flag: str, res) -> None:
    await ctx.bb.record_submission(ctx.challenge.id, flag, res.status, ctx.agent_name)
    await ctx.bb.add_event(ctx.agent_name, "submit", f"{flag} -> {res.status}", ctx.challenge.id)
    if res.correct:
        await _mark_solved(ctx, flag)
    elif res.team_solved:
        await _mark_team_solved(ctx, flag)


_TEAM_SOLVED_TEXT = ("✅ 平台显示本队已经解出这道题（队友已提交，或之前已经交过）。平台没有判断这次提交的字符串是否正确，"
                     "所以不把它记为 flag。本题结束。")


async def _mark_team_solved(ctx: ToolContext, flag: str) -> None:
    """平台回 already_solved：题目记为"队伍已解"并结束本次会话。
    很多平台在队伍解出后不管交什么都回这个状态，所以不能把这次交的字符串当成确认过的 flag、
    不能当成线索分享给别的题，也不算这个模型解出的（和平台同步发现队友已解时的处理一致）。"""
    if await ctx.bb.mark_solved(ctx.challenge.id, "(平台显示已解)", solved_by="team"):
        await ctx.bb.add_event(ctx.agent_name, "note",
                               f"平台显示本队已解出这道题；本次提交的 {flag} 未经平台确认，仅作为候选保存", ctx.challenge.id)
        await ctx.bb.add_flag(ctx.challenge.id, flag, verified=False)
    ctx.done = True
    ctx.done_reason = "solved_elsewhere"


async def _mark_solved(ctx: ToolContext, flag: str) -> None:
    # 先把题目状态落库：即使会话随后被中断，解出也不会丢；在打同一题的其他 worker 下一步就会停下
    by = getattr(ctx.client, "main_model", "") or ctx.agent_name
    await ctx.bb.mark_solved(ctx.challenge.id, flag, solved_by=by)
    await ctx.bb.add_flag(ctx.challenge.id, flag, verified=True)
    await ctx.bb.add_event(ctx.agent_name, "flag", flag, ctx.challenge.id)
    await ctx.bb.add_fact(f"题《{ctx.challenge.name}》flag={flag}", challenge_id=None,
                          kind="flag", source=ctx.agent_name)
    ctx.solved_flag = flag
    ctx.done = True
    ctx.done_reason = "solved"


HELP_WAIT_TIMEOUT = 900.0      # wait=true 时最多等这么久（秒）；超时让 agent 先继续，求助仍挂在协助台
HELP_WAIT_POLL = 4.0           # 等待期间轮询协助台的间隔（秒）
_HELP_KINDS = ("info", "cookie", "file", "other")


async def _request_help(ctx: ToolContext, args: dict) -> str:
    q = str(args.get("question", "")).strip()
    kind = str(args.get("kind", "") or "info").strip().lower()
    if kind not in _HELP_KINDS:
        kind = "info"
    wait = bool(args.get("wait"))
    ctx.help_request = q
    await ctx.bb.add_event(ctx.agent_name, "help", q, ctx.challenge.id)
    aid = await ctx.bb.add_assist(ctx.challenge.id, ctx.agent_name, kind, q,
                                  attempt_id=ctx.attempt_id, waiting=wait)
    if ctx.on_help is not None:
        try:
            await ctx.on_help(q)
        except Exception:  # noqa: BLE001
            pass
    if not wait:
        return ("已把求助写入黑板 / 协助台并通知队友；如有人回复，会以「[人工提示]」出现在对话里。"
                "现在先换个思路继续推进，不要停下来等。")
    # wait=true：在协助台等人回填（await 期间让出事件循环，不卡别的题；暂停/中止会取消本会话，自然结束）
    await ctx.bb.add_event(ctx.agent_name, "note", f"等待人工协助中：{q[:200]}", ctx.challenge.id)
    waited = 0.0
    while waited < HELP_WAIT_TIMEOUT:
        await asyncio.sleep(HELP_WAIT_POLL)
        waited += HELP_WAIT_POLL
        st = await ctx.bb.assist_status(aid)
        if st == "answered":
            a = await ctx.bb.get_assist(aid) or {}
            ans = str(a.get("answer") or "").strip()
            files = [f for f in str(a.get("answer_files") or "").splitlines() if f.strip()]
            parts = ["【人工协助已送达】"]
            if ans:
                parts.append(ans)
            if files:
                parts.append("已为你放到附件目录的文件（用 list_files / read_file 读取）：\n"
                             + "\n".join(f"  - {f}" for f in files))
            parts.append("请据此继续解题。")
            return "\n".join(parts)
        if st in ("dismissed", ""):
            return "这条协助请求已被人工关闭 / 忽略。请换个思路继续，确实无路时再 give_up。"
    await ctx.bb.set_assist_waiting(aid, False)
    return ("等待人工协助超时；求助仍挂在协助台，回填后会以「[人工提示]」出现在对话里。"
            "先换个思路继续推进，不要干等。")


async def _give_up(ctx: ToolContext, args: dict) -> str:
    reason = args.get("reason", "").strip()
    ctx.done = True
    ctx.done_reason = f"giveup: {reason}"
    await ctx.bb.add_event(ctx.agent_name, "note", f"放弃: {reason}", ctx.challenge.id)
    return "已结束本次会话。"


async def _vps_client(ctx: ToolContext):
    """返回 (client, None) 或 (None, 错误字符串)。known_hosts 放在工作区根目录，整轮解题复用。"""
    from .. import vps as vpsmod
    cfg = getattr(ctx.config, "vps", None)
    if cfg is None or not cfg.ready:
        return None, "[error] 没有配置公网 VPS（在「配置 → 公网 VPS」里填主机和私钥并开启）"
    root = os.path.dirname(os.path.abspath(ctx.config.runtime.db_path)) or ctx.workdir
    kh = os.path.join(root, "vps_known_hosts")
    return vpsmod.VpsClient(cfg, kh), None


async def _vps_exec(ctx: ToolContext, args: dict) -> str:
    cmd = str(args.get("command", "")).strip()
    if not cmd:
        return "[error] command 为空"
    client, err = await _vps_client(ctx)
    if err:
        return err
    background = bool(args.get("background"))
    try:
        timeout = int(args.get("timeout") or 60)
    except (TypeError, ValueError):
        timeout = 60
    label = f"[VPS{' 后台' if background else ''}] $ {cmd}"
    await ctx.bb.add_event(ctx.agent_name, "tool_call", label, ctx.challenge.id)
    denied = await require_approval(ctx, f"ssh {client.cfg.address}: {cmd}")
    if denied:
        return denied
    code, out = await client.exec(cmd, timeout=timeout, background=background)
    scan_flags(ctx, out)
    return f"[exit={code}]\n{out}"


async def _vps_upload(ctx: ToolContext, args: dict) -> str:
    path = str(args.get("path", "")).strip()
    if not path:
        return "[error] path 为空"
    client, err = await _vps_client(ctx)
    if err:
        return err
    full = _resolve(ctx, path)
    if full is None or not os.path.isfile(full):
        return f"[error] 找不到文件：{path}（只能上传本题工作目录 / 附件目录里的文件）"
    from .. import vps as vpsmod
    if os.path.getsize(full) > vpsmod.MAX_UPLOAD:
        return f"[error] 文件太大（上限 {vpsmod.MAX_UPLOAD // (1024*1024)}MB）"
    name = os.path.basename(path.replace("\\", "/")) or "upload.bin"
    await ctx.bb.add_event(ctx.agent_name, "tool_call", f"[VPS] 上传 {name}", ctx.challenge.id)
    code, out = await client.upload(full, name)
    return out if code == 0 else f"[error] 上传失败：{out}"


def build_core_tools() -> list[Tool]:
    from .category import build_category_tools
    return [
        Tool("run_shell",
             "在本题隔离工作目录中执行一条 shell 命令（已装常见 CTF 工具则可直接用）。"
             "长任务请自带 timeout 或后台化。回显会自动扫描 flag。",
             {"type": "object", "properties": {
                 "command": {"type": "string", "description": "要执行的命令"},
                 "timeout": {"type": "integer", "description": "超时秒数，可选"},
             }, "required": ["command"]},
             _run_shell),
        Tool("read_file", "读取本题工作目录或附件目录中的文件（文本/十六进制友好，自动截断）。",
             {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
             _read_file),
        Tool("write_file", "在本题工作目录写文件（如脚本、payload）。内容很长时分多次写，第二次起带 append=true 追加。",
             {"type": "object", "properties": {
                 "path": {"type": "string"}, "content": {"type": "string"},
                 "append": {"type": "boolean", "description": "true=追加到文件末尾（默认覆盖）"}},
              "required": ["path", "content"]},
             _write_file),
        Tool("list_files", "列出本题工作目录与附件目录中的全部文件。",
             {"type": "object", "properties": {}}, _list_files),
        Tool("record_fact",
             "把一条有价值的发现写回黑板。scope=global 的 fact 可被其他题复用"
             "（如复用的凭据、公共基础设施、通用技巧）。",
             {"type": "object", "properties": {
                 "content": {"type": "string"},
                 "kind": {"type": "string", "description": "cred/endpoint/technique/artifact/note 等"},
                 "scope": {"type": "string", "enum": ["challenge", "global"]},
             }, "required": ["content"]},
             _record_fact),
        Tool("search_facts", "检索黑板上的共享知识（本题 + 全局）。开工前先查，避免重复劳动。",
             {"type": "object", "properties": {"query": {"type": "string"}}},
             _search_facts),
        Tool("search_traces",
             "查看其他 worker 的执行轨迹（命令/结果/提交/求助/阶段总结）。增援或重试时先看看别人试过什么，"
             "避免重复劳动。scope=all 可跨题检索（如找同一远程服务的利用方式）。",
             {"type": "object", "properties": {
                 "query": {"type": "string", "description": "关键词，可空"},
                 "scope": {"type": "string", "enum": ["challenge", "all"]},
                 "limit": {"type": "integer"}}},
             _search_traces),
        Tool("submit_flag", "确认拿到 flag 后提交，标记本题解出。",
             {"type": "object", "properties": {
                 "flag": {"type": "string"}, "force": {"type": "boolean"}},
              "required": ["flag"]},
             _submit_flag),
        Tool("request_help",
             "卡住时请求人工协助或跨题线索：question 写清进展、卡点、具体需要什么。"
             "kind：info=信息/思路，cookie=需要登录态/Cookie/凭据，file=需要人把某资源下载好放进来，other=其它。"
             "wait=true 表示没有它就没法继续（如必须的 Cookie、必须的资源文件）——工具会在「协助台」等人回填，"
             "并把回填的文本和文件路径直接返回给你（最多等一段时间，超时会让你先继续、求助仍挂着）；"
             "wait=false（默认）则写下求助后立刻换思路继续，不等人。",
             {"type": "object", "properties": {
                 "question": {"type": "string", "description": "进展 + 卡点 + 具体需要什么协助"},
                 "kind": {"type": "string", "enum": ["info", "cookie", "file", "other"],
                          "description": "协助类型（默认 info）"},
                 "wait": {"type": "boolean", "description": "true=没有它没法继续，等人回填再继续；false=写下就继续"}},
              "required": ["question"]},
             _request_help),
        Tool("give_up", "确实无从下手时结束本次会话（题目会落回待增援）。",
             {"type": "object", "properties": {"reason": {"type": "string"}}},
             _give_up),
        Tool("remember",
             "把本题一条已确认的关键信息记入结构化记忆（长对话被裁剪也不会丢，开场会自动带上）。"
             "kind 取 offset/address/leak/key/credential/endpoint/vuln/file/constraint/intermediate/flag_part/dead_end/other；"
             "kind=dead_end 表示'走不通的方向'（key=方向，value=为什么不行）。按 (题,kind,key) 去重更新。",
             {"type": "object", "properties": {
                 "kind": {"type": "string"},
                 "key": {"type": "string", "description": "名字，如 'ret 偏移'、'RSA 因子 p'、'/admin 注入点'"},
                 "value": {"type": "string"},
                 "confidence": {"type": "string", "enum": ["confirmed", "likely"]}},
              "required": ["kind", "key", "value"]},
             _remember),
        Tool("recall", "列出本题已记下的结构化关键信息（可用 kind 过滤）。",
             {"type": "object", "properties": {"kind": {"type": "string"}}},
             _recall),
        Tool("vps_exec",
             "在配置好的公网 VPS 上执行一条命令（通过 SSH）。用于需要公网出口的步骤：接收题目服务器的回连数据、"
             "托管文件让题目去取、临时起一个公网可达的服务做验证。要长期运行的监听进程设 background=true 放后台，"
             "再用本工具读它的日志文件看有没有数据进来。没配置 VPS 时会返回提示。",
             {"type": "object", "properties": {
                 "command": {"type": "string", "description": "在 VPS 上执行的命令"},
                 "background": {"type": "boolean", "description": "true=放后台长期运行（输出写到日志文件），立即返回"},
                 "timeout": {"type": "integer", "description": "超时秒数，可选（默认 60）"}},
              "required": ["command"]},
             _vps_exec),
        Tool("vps_upload",
             "把本题工作目录里的一个文件上传到公网 VPS（比如要托管给题目去下载的 payload 文件）。",
             {"type": "object", "properties": {"path": {"type": "string", "description": "本题工作目录/附件目录中的文件路径"}},
              "required": ["path"]},
             _vps_upload),
    ] + build_category_tools()
