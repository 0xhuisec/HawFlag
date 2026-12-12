"""Web 后端：FastAPI。所有配置在页面上填，落 SQLite；一键启停 swarm；实时进度。

路由总览：
  GET/POST /api/config           页面配置读写（密钥脱敏）
  POST     /api/llm/test         测试 solver LLM 连通
  GET/POST /api/challenges       列题 / 加题
  POST     /api/challenges/import-ctfd   从 CTFd 拉题
  GET      /api/flags            已解出 flag
  GET      /api/stats            统计（各状态计数 + token 用量）
  POST     /api/swarm/start|stop 启停
  GET      /api/swarm/status     运行态
  GET      /api/events?after=ID  活动流增量
  GET      /api/events/stream    SSE 实时推送
  GET      /api/challenges/{id}  单题详情（尝试记录/提示）
  POST     /api/challenges/{id}/hint|pause|resume|abort|reset|solve  人工干预
  GET      /api/stats/models     模型战绩
  GET/POST /api/notify (+/test, /types)  推送渠道
  POST     /api/sync/now         立即与平台同步
  GET      /api/env              运行环境（OS/shell）
  GET      /                     前端页面
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import hmac
import io
import json
import logging
import re
import os
import secrets
import sys
import time
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, attachments, readiness, secrets_store, toolbox, writeup
from . import notify as notify_mod
from .injection import detect as detect_injection
from . import sysenv, webconfig
from .config import env_var
from .blackboard import Blackboard
from .engine import Swarm
from .llm import LLMClient, PooledLLMClient
from .inbound import InboundHandler, TelegramPoller, verify_signature
from .models import CATEGORIES, FINDING_KINDS, Status
from .paths import BUILTIN_SKILLS_DIR
from .platforms import PLATFORM_TYPES, build_platform
from .platforms.sync import import_challenges, sync_once
from .auth import SESSION_COOKIE, SESSION_TTL, ControlStore, required_role
from .paths import WEB_DIR
from .workspaces import Workspaces
from .providers import PROVIDERS
from .recommend import GOALS, recommend
from .agents import external as external_agents

AGENT_DETECT_TTL = 5.0     # 秒：/api/agents/detect 的结果缓存

log = logging.getLogger("hawflag.server")

# ---- 访问控制 ----
# 控制台能驱动 agent 在本机执行任意 shell，所以必须挡住：
#   1) 跨站请求（你浏览的任意网页向 127.0.0.1:8899 发 POST）→ 写操作要求 Origin 同源 + 启动时随机 token 头；
#   2) DNS rebinding（恶意域名解析到 127.0.0.1 后同源读写）→ 所有请求校验 Host 白名单。
TOKEN_HEADER = "X-HawFlag-Token"
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


# Host 头只能是"主机名[:端口]"或"[IPv6][:端口]"。必须严格校验：Starlette 用 Host 头拼出 request.url，
# 像 "127.0.0.1:8899/api/inbound/x" 这样的 Host 会让 request.url.path 和真实路由路径不一致。
_HOST_RE = re.compile(r"^(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::\d{1,5})?$")


def _hostname(hostport: str) -> str:
    """'127.0.0.1:8899' / '[::1]:8899' / 'localhost' → 小写主机名（去端口、去 IPv6 方括号）；格式不对返回空串。"""
    hp = (hostport or "").strip().lower()
    if not _HOST_RE.match(hp):
        return ""
    if hp.startswith("["):
        return hp[1:hp.find("]")]
    return hp.rsplit(":", 1)[0] if ":" in hp else hp


def _allowed_name(h: str) -> str:
    """--allow-host 的值（可信配置）：去端口 / 方括号，允许裸 IPv6。"""
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[1:h.find("]")] if "]" in h else ""
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def _req_path(request: Request) -> str:
    """路由实际匹配的路径（ASGI scope 里的 path），不受 Host 头影响。访问控制、审计一律用它。"""
    return request.scope.get("path", "") or "/"


def _same(a: str, b: str) -> bool:
    """常量时间比较。按字节比：hmac.compare_digest 遇到非 ASCII 的 str 会抛 TypeError（变成 500）。"""
    return hmac.compare_digest(str(a).encode("utf-8", "surrogatepass"), str(b).encode("utf-8", "surrogatepass"))


def _host_check(request: Request, allowed_hosts: set):
    host_hdr = request.headers.get("host", "")
    name = _hostname(host_hdr)
    if not name or name not in allowed_hosts:
        return f"Host 不在白名单: {host_hdr!r}（如需远程访问，用 serve --allow-host 显式放行）"
    return None


def _csrf_check(request: Request, expected: str):
    """写请求：Origin 必须同源（有的话），且带上与会话/本次启动匹配的 token 头。"""
    host_hdr = request.headers.get("host", "")
    origin = request.headers.get("origin")
    if origin is not None:
        o = urlsplit(origin)
        if origin == "null" or o.netloc.lower() != host_hdr.lower():
            return f"跨站请求被拒绝（Origin={origin!r}）"
    sent = request.headers.get(TOKEN_HEADER, "")
    if not sent or not expected or not _same(sent, expected):
        return "缺少或错误的控制台 token（请刷新页面）"
    return None


def _guard(request: Request, allowed_hosts: set, token: str):
    """单人模式下的完整检查（保留给测试/兼容）：返回拒绝原因或 None。"""
    why = _host_check(request, allowed_hosts)
    if why or request.method in _SAFE_METHODS:
        return why
    return _csrf_check(request, token)


# 所有响应都带：禁止被别的网页用 iframe 嵌入（防止诱导点击"批准执行"/"启动解题"这类按钮）、禁止 MIME 嗅探
SECURITY_HEADERS = [(b"x-frame-options", b"DENY"), (b"content-security-policy", b"frame-ancestors 'none'"),
                    (b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"same-origin")]

# 未登录也能访问的路径（首页在未登录时显示登录页）
PUBLIC_PATHS = {"/", "/api/auth/login", "/api/auth/me"}
# 还没初始化（没有任何账号）时能访问的路径：只够显示初始化页、提交管理员账号密码
SETUP_PATHS = {"/", "/api/auth/me", "/api/auth/setup"}


def _is_loopback_ip(ip: str) -> bool:
    import ipaddress
    try:
        addr = ipaddress.ip_address((ip or "").split("%")[0])
        # ::ffff:127.0.0.1（双栈监听时的 IPv4 回环）：Python 3.13 以前 is_loopback 返回 False，结果随解释器版本变
        mapped = getattr(addr, "ipv4_mapped", None)
        return (mapped or addr).is_loopback
    except ValueError:
        return False


def is_local_request(request: Request) -> bool:
    """这个请求是不是从运行控制台的这台机器直接发来的：对端是回环地址，并且访问用的也是回环主机名。
    注意：本机上的端口转发（socat、ssh -L、nginx 不改 Host 的 proxy_pass）进来的请求也满足这两条，
    所以它只能用于方便性判断，不能用来跳过任何安全检查（初始化码一律要输）。"""
    ip = request.client.host if request.client else ""
    return _is_loopback_ip(ip) and _hostname(request.headers.get("host", "")) in _LOOPBACK_HOSTS


class AccessGuard:
    """访问控制中间件（纯 ASGI）。不用 BaseHTTPMiddleware：它包裹流式响应（SSE）时
    客户端断开不能可靠传到生成器，断开的连接会一直在后台轮询数据库。

    顺序：Host 白名单 → 登录与角色（还没初始化时只放行初始化页）→ 写请求的 Origin + CSRF token → 写操作记入操作记录。
    """

    def __init__(self, app, hosts: set, token: str, control=None, require_login: bool = True):
        self.app, self.hosts, self.token, self.control = app, hosts, token, control
        self.require_login = require_login

    async def _deny(self, scope, receive, send, status: int, why: str, request: Request, user=None):
        log.warning("拒绝请求 %s %s: %s", request.method, _req_path(request)[:200], why)
        # 只记已登录用户被拒的写操作（越权）。匿名请求被拒不记：否则谁都能不停发请求把操作记录 / 磁盘写满
        if request.method not in _SAFE_METHODS and user is not None:
            await self._audit(scope, request, user, status, f"拒绝: {why}")
        await JSONResponse({"ok": False, "error": why}, status_code=status)(scope, receive, send)

    async def _audit(self, scope, request: Request, user, status: int, detail: str = "") -> None:
        if self.control is None:
            return
        try:
            ip = (scope.get("client") or ("",))[0] or ""
            await self.control.add_audit(user.username if user else "local", user.role if user else "",
                                         ip, request.method, _req_path(request), status, detail)
        except Exception as e:  # noqa: BLE001 - 记录失败不影响请求本身
            log.warning("写操作记录失败: %s", e)

    async def _metrics_bearer_ok(self, request: Request) -> bool:
        want = await self.control.get_kv("metrics_token") if self.control else None
        got = request.headers.get("authorization", "")
        return bool(want) and got.startswith("Bearer ") and _same(got[7:], want)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        raw_send = send

        async def send(msg):     # noqa: F811 - 给所有响应加安全头
            if msg["type"] == "http.response.start":
                msg = {**msg, "headers": [*msg.get("headers", []), *SECURITY_HEADERS]}
            await raw_send(msg)

        request = Request(scope)
        path, method = _req_path(request), request.method
        why = _host_check(request, self.hosts)
        if why:
            await self._deny(scope, receive, send, 403, why, request)
            return
        if path.startswith("/api/inbound/"):          # 外部回调：由接口自己校验 HMAC 签名
            await self.app(scope, receive, send)
            return
        user = None
        enabled = self.control is not None and await self.control.accounts_enabled()
        if not enabled and self.control is not None and self.require_login:
            # 还没初始化：除了初始化页和它用到的接口、静态文件，其它一律不可用
            if path not in SETUP_PATHS and not path.startswith("/static/"):
                await self._deny(scope, receive, send, 401, "请先完成初始化：设置管理员账号和密码", request)
                return
        if enabled:
            user = await self.control.session_user(request.cookies.get(SESSION_COOKIE))
            public = path in PUBLIC_PATHS or path.startswith("/static/")
            if user is None and path == "/metrics" and await self._metrics_bearer_ok(request):
                public = True
            if user is None and not public:
                await self._deny(scope, receive, send, 401, "请先登录", request)
                return
            if user is not None:
                need = required_role(method, path)
                if not user.can(need):
                    await self._deny(scope, receive, send, 403, f"权限不足（需要 {need}）", request, user)
                    return
        if method not in _SAFE_METHODS:
            why = _csrf_check(request, user.csrf if user else self.token)
            if why:
                await self._deny(scope, receive, send, 403, why, request, user)
                return
        scope.setdefault("state", {})["user"] = user
        if method in _SAFE_METHODS:
            await self.app(scope, receive, send)
            return
        status = {"code": 0}

        async def send_wrapper(msg):
            if msg["type"] == "http.response.start":
                status["code"] = msg["status"]
            await send(msg)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            st = scope.get("state") or {}
            await self._audit(scope, request, st.get("audit_user") or user, status["code"], st.get("audit", ""))


SSE_BATCH = 500
SSE_RECHECK = 5      # 秒：实时流每隔这么久复查一次登录状态
INBOUND_MAX_BODY = 64 * 1024    # IM 回调正文上限
SSE_HEARTBEAT = 15   # 秒：空闲时发心跳注释，防止代理/浏览器认为连接已死


def sse_frame(event) -> str:
    """一条 SSE 消息：带 id，浏览器断线重连时会通过 Last-Event-ID 告诉服务端从哪里续上。"""
    return f"id: {event.id}\ndata: {json.dumps(vars(event), ensure_ascii=False)}\n\n"


def sse_start_id(request: Request, after: int) -> int:
    hdr = (request.headers.get("last-event-id") or "").strip()
    return int(hdr) if hdr.isdigit() else max(0, after)


class SwarmManager:
    """持有后台 swarm run 的生命周期。"""
    def __init__(self, bb: Blackboard, workdir: str, db_path: str, skill_dir: str):
        self.bb = bb
        self.workdir, self.db_path, self.skill_dir = workdir, db_path, skill_dir
        self.task: asyncio.Task | None = None
        self.swarm: Swarm | None = None

    @property
    def running(self) -> bool:
        return self.task is not None and not self.task.done()

    async def start(self) -> dict:
        # 整个启动过程串行：两次几乎同时的"启动"以前都能通过检查，先起的那个 swarm 就成了没人管、也停不掉的孤儿
        if getattr(self, "_start_lock", None) is None:
            self._start_lock = asyncio.Lock()
        async with self._start_lock:
            return await self._start()

    async def _start(self) -> dict:
        if self.running:
            return {"ok": False, "error": "swarm 已在运行"}
        cfg = await webconfig.build_config(self.bb, self.workdir, self.db_path, self.skill_dir)
        models = await webconfig.build_models(self.bb)
        eps = models.resolve()  # solver 默认端点（只含 LLM 条目）
        # 默认解题用外部 agent（Claude Code / Codex）时不需要 LLM 的 API Key（CLI 可以用自己的登录）
        if models.resolve_agent() is None and (not eps or not eps[0].api_key):
            return {"ok": False, "error": "默认解题模型没有 API Key（在「配置」页的模型库里填写）"}
        platforms = await webconfig.build_platforms(self.bb)
        self.swarm = Swarm(cfg, self.bb, models, platforms, persistent=True)
        self.task = asyncio.create_task(self._run())
        return {"ok": True}

    async def _run(self):
        try:
            await self.swarm.run()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            log.exception("swarm 运行异常: %s", e)
            await self.bb.add_event("system", "note", f"swarm 异常: {e}")

    async def stop(self) -> dict:
        if not self.running:
            return {"ok": True, "note": "未在运行"}
        if self.swarm:
            self.swarm.stop()  # 立即中断在跑的会话（正在执行的命令连同子进程一起结束）
        await self.bb.add_event("system", "note", "收到停止请求，正在中断在跑的 agent…")
        return {"ok": True}

    async def shutdown(self, timeout: float = 20.0) -> None:
        """服务退出前调用：先停 swarm 并等它收尾（杀掉子进程、记账），超时再强制取消。"""
        if not self.running or self.task is None:
            return
        if self.swarm:
            self.swarm.stop()
        try:
            await asyncio.wait_for(asyncio.shield(self.task), timeout)
        except asyncio.TimeoutError:
            self.task.cancel()
            try:
                await self.task
            except BaseException:  # noqa: BLE001
                pass
        except BaseException:  # noqa: BLE001
            pass

    def interrupt(self, cid: int, reason: str) -> None:
        if self.running and self.swarm:
            self.swarm.interrupt(cid, reason)

    def abort(self, cid: int) -> None:
        if self.running and self.swarm:
            self.swarm.abort(cid)

    def usage(self) -> dict:
        if not self.swarm:
            return {"prompt": 0, "completion": 0}
        return self.swarm._usage()


def create_app(data_dir: str, skill_dir: str | None = None, web_dir: str | None = None,
               allowed_hosts: "set[str] | list[str] | None" = None,
               api_token: str | None = None, require_login: bool = True) -> FastAPI:
    """allowed_hosts：额外放行的 Host（默认只放行回环地址）；api_token：写操作所需 token（默认每次启动随机）。
    require_login：必须登录才能用（默认）。还没有账号时先显示初始化页，设置管理员账号和密码；
    False = 单人模式（serve --no-login）：没有账号时不用登录，仅建议本机临时使用。"""
    os.makedirs(data_dir, exist_ok=True)
    web_dir = web_dir or WEB_DIR
    # 题型指南查找顺序：页面上编辑保存的覆盖（<数据目录>/skills）→ --skill-dir → 内置
    user_skill_dir = os.path.join(data_dir, "skills")
    skill_dir = os.pathsep.join(d for d in (user_skill_dir, skill_dir or "") if d)
    # 多比赛工作区：bb / mgr / workdir / db_path 指向"当前"工作区；切换时用 nonlocal 整体换掉，
    # 所有接口闭包读到的都是新值。打开过的工作区缓存起来，切回来不用重新打开。
    workspaces = Workspaces(data_dir)
    opened: dict = {}

    def _open_ws(wid: str):
        if wid not in opened:
            os.makedirs(workspaces.path(wid), exist_ok=True)
            dbp, wd = workspaces.db_path(wid), workspaces.workdir(wid)
            b = Blackboard(dbp)
            opened[wid] = (b, SwarmManager(b, wd, dbp, skill_dir), wd, dbp)
        return opened[wid]

    bb, mgr, workdir, db_path = _open_ws(workspaces.active)
    control = ControlStore(os.path.join(data_dir, "control.db"))   # 账号 / 会话 / 操作记录（全局）
    inbound_handler = InboundHandler(lambda: bb)                   # IM 消息 → 当前比赛的提示/审批

    async def _telegram_supervisor():
        """按推送配置维护 Telegram 收消息的后台任务（配置改了自动增删）。"""
        running: dict = {}
        try:
            while True:
                try:
                    chans = await webconfig.notify_channels(bb)
                except Exception:  # noqa: BLE001
                    chans = []
                wanted = {}
                for c in chans:
                    if (c.get("type") == "telegram" and c.get("inbound") and c.get("enabled", True)
                            and c.get("bot_token") and c.get("chat_id")):
                        k = "|".join((c.get("id", ""), hashlib.sha1(c["bot_token"].encode()).hexdigest(),
                                      str(c["chat_id"]), c.get("url", "")))
                        wanted[k] = c
                for k in list(running):
                    if k not in wanted or running[k].done():
                        running.pop(k).cancel()
                for k, c in wanted.items():
                    if k not in running:
                        running[k] = asyncio.create_task(TelegramPoller(c, inbound_handler, control, lambda: bb).run())
                await asyncio.sleep(15)
        finally:
            for t in running.values():
                t.cancel()

    async def _bootstrap_admin() -> None:
        """无人值守部署（Docker 等）：用环境变量预先创建管理员，不用再走初始化页。已有账号时不动。"""
        pw = env_var("ADMIN_PASSWORD")
        if not pw or await control.accounts_enabled():
            return
        name = env_var("ADMIN_USER").strip() or "admin"
        try:
            await control.create_first_admin(name, pw)
            log.info("已按环境变量 HAWFLAG_ADMIN_USER / HAWFLAG_ADMIN_PASSWORD 创建管理员 %s", name)
        except (ValueError, PermissionError) as e:
            log.warning("没有按环境变量创建管理员：%s", e)

    @asynccontextmanager
    async def lifespan(_app):
        secrets_store.set_backend(await control.get_kv("secret_backend") or "db")
        if require_login:
            await _bootstrap_admin()
            if not await control.accounts_enabled():
                port = getattr(app.state, "listen_port", None)
                link = f"\n  直接打开这个链接会自动填好初始化码：http://127.0.0.1:{port}/#setup-code={setup_code}" if port else ""
                print(f"首次使用：请打开控制台设置管理员账号和密码，初始化码：{setup_code}{link}",
                      file=sys.stderr, flush=True)
        tg = asyncio.create_task(_telegram_supervisor())
        try:        # 以前通过工具库装过、容器重建后丢了的工具：后台补装
            restored = await tools.restore()
            if restored:
                log.info("工具库：自动补装 %s", ", ".join(restored))
        except Exception as e:  # noqa: BLE001 - 补装失败不影响启动
            log.warning("工具库自动补装失败: %s", e)
        yield
        tg.cancel()
        # 服务退出（Ctrl+C）时停下所有工作区的解题：不留孤儿进程、在跑的题正确记账
        for _b, m, _w, _d in list(opened.values()):
            await m.shutdown()

    tools = toolbox.activate(os.path.join(data_dir, "toolbox"))

    app = FastAPI(title="HawFlag", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.bb = bb
    app.state.mgr = mgr
    app.state.workspaces = workspaces
    app.state.control = control
    hosts = _LOOPBACK_HOSTS | {h for h in (_allowed_name(x) for x in (allowed_hosts or [])) if h}
    token = api_token or secrets.token_urlsafe(32)
    app.state.api_token = token
    # 初始化码：设置管理员密码时必须输入。只打印在服务端控制台 / 日志里：能看到日志的人才是部署的人，
    # 免得别人抢先把管理员账号设成自己的。以前在本机打开时免输，但本机上的端口转发 / 反向代理进来的请求
    # 看起来也像"本机"（对端回环、Host 可以随便填），所以现在一律要输；控制台打印的链接会自动填好。
    raw_code = secrets.token_hex(4).upper()
    setup_code = f"{raw_code[:4]}-{raw_code[4:]}"
    app.state.setup_code = setup_code
    app.state.require_login = require_login

    app.add_middleware(AccessGuard, hosts=hosts, token=token, control=control, require_login=require_login)

    def _set_session(resp, request: Request, tok: str) -> None:
        resp.set_cookie(SESSION_COOKIE, tok, max_age=SESSION_TTL, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", path="/")

    def _user(request: Request):
        return (request.scope.get("state") or {}).get("user")

    def _note(request: Request, detail: str) -> None:
        """给这次写操作的操作记录补一句说明。"""
        request.scope.setdefault("state", {})["audit"] = detail[:500]

    # ---- 账号 / 登录 ----
    @app.get("/api/auth/me")
    async def auth_me(request: Request):
        u = _user(request)
        enabled = await control.accounts_enabled()
        pending = require_login and not enabled
        return {"accounts_enabled": enabled, "user": u.public() if u else None, "login_required": require_login,
                "setup_required": pending, "setup_code_required": pending}

    @app.post("/api/auth/setup")
    async def auth_setup(request: Request):
        """首次初始化：设置管理员账号和密码（只在还没有任何账号时可用），成功后直接登录。"""
        if not require_login:
            return JSONResponse({"ok": False, "error": "单人模式下请在「团队」页创建管理员"}, status_code=404)
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"ok": False, "error": "正文必须是 JSON"}, status_code=400)
        if await control.accounts_enabled():
            return JSONResponse({"ok": False, "error": "已经初始化过了，请直接登录"}, status_code=409)
        ip = request.client.host if request.client else ""
        if control.setup_throttled(ip):
            return JSONResponse({"ok": False, "error": "初始化码输错次数过多，请 10 分钟后再试"}, status_code=429)
        sent = re.sub(r"[\s-]", "", str(body.get("code", ""))).upper()
        if not _same(sent, setup_code.replace("-", "")):
            control.setup_note_fail(ip)
            _note(request, "初始化失败：初始化码不对")
            return JSONResponse({"ok": False, "error": "初始化码不对（看启动控制台的那个终端 / 容器日志里打印的初始化码）"},
                                status_code=403)
        name = str(body.get("username", "")).strip() or "admin"
        try:
            uid = await control.create_first_admin(name, str(body.get("password", "")))
        except PermissionError as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=409)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        _note(request, f"初始化：创建管理员 {name}")
        resp = JSONResponse({"ok": True})
        _set_session(resp, request, await control.create_session(uid))
        return resp

    @app.post("/api/auth/login")
    async def auth_login(request: Request):
        body = await request.json()
        name = str(body.get("username", ""))
        try:
            user, tok = await control.login(name, str(body.get("password", "")),
                                            request.client.host if request.client else "")
        except PermissionError as e:
            _note(request, f"登录失败: {name}")
            return JSONResponse({"ok": False, "error": str(e)}, status_code=401)
        _note(request, f"登录成功: {user.username}")
        request.scope["state"]["audit_user"] = user
        resp = JSONResponse({"ok": True, "user": user.public()})
        _set_session(resp, request, tok)
        return resp

    @app.post("/api/auth/logout")
    async def auth_logout(request: Request):
        await control.logout(request.cookies.get(SESSION_COOKIE))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    @app.post("/api/auth/password")
    async def auth_password(request: Request):
        u = _user(request)
        if u is None:
            return {"ok": False, "error": "单人模式没有账号密码"}
        body = await request.json()
        try:
            await control.change_password(u, str(body.get("old", "")), str(body.get("new", "")))
        except (PermissionError, ValueError) as e:
            return {"ok": False, "error": str(e)}
        # 改密码会让所有旧会话失效：给当前页面重新发一个会话，并返回新的 CSRF token 让页面继续可用
        tok = await control.create_session(u.id)
        fresh = await control.session_user(tok)
        resp = JSONResponse({"ok": True, "csrf": fresh.csrf if fresh else ""})
        _set_session(resp, request, tok)
        return resp

    @app.get("/api/users")
    async def users_list():
        return await control.list_users()

    @app.post("/api/users")
    async def users_create(request: Request):
        body = await request.json()
        first = not await control.accounts_enabled()
        role = str(body.get("role", "viewer"))
        if first and role != "admin":
            return {"ok": False, "error": "第一个账号必须是管理员（创建后即启用登录）"}
        try:
            uid = await control.create_user(str(body.get("username", "")), str(body.get("password", "")), role)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        _note(request, f"创建账号 {body.get('username', '')}（{role}）")
        resp = JSONResponse({"ok": True, "id": uid, "accounts_enabled": True})
        if first:   # 启用账号的同时让创建者保持登录，避免把自己锁在外面
            _set_session(resp, request, await control.create_session(uid))
        return resp

    @app.post("/api/users/{uid}")
    async def users_update(uid: int, request: Request):
        body = await request.json()
        try:
            await control.update_user(uid, role=body.get("role"),
                                      disabled=body.get("disabled") if "disabled" in body else None,
                                      password=body.get("password") or None)
        except (ValueError, KeyError) as e:
            return {"ok": False, "error": str(e).strip("'")}
        _note(request, f"修改账号 #{uid}: {', '.join(k for k in body if k != 'password')}"
                       + ("，重置密码" if body.get("password") else ""))
        return {"ok": True}

    @app.post("/api/users/{uid}/delete")
    async def users_delete(uid: int, request: Request):
        try:
            await control.delete_user(uid)
        except (ValueError, KeyError) as e:
            return {"ok": False, "error": str(e).strip("'")}
        _note(request, f"删除账号 #{uid}")
        return {"ok": True}

    @app.get("/api/audit")
    async def audit_list(limit: int = 200, username: str = ""):
        return await control.list_audit(max(1, min(limit, 2000)), username)

    @app.get("/api/providers")
    async def providers():
        return PROVIDERS

    @app.get("/api/config")
    async def get_config():
        return await webconfig.get_public_config(bb)

    @app.post("/api/config")
    async def set_config(req: Request):
        payload = await req.json()
        await webconfig.update_config(bb, payload)
        return {"ok": True}

    @app.get("/api/models")
    async def get_models():
        return await webconfig.get_public_models(bb)

    @app.post("/api/models")
    async def set_models(req: Request):
        try:
            await webconfig.update_models(bb, await req.json())
        except ValueError as e:                 # 外部 agent 条目的参数不对（如额外参数引号没配对）
            return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        return {"ok": True}

    @app.post("/api/models/test")
    async def model_test(req: Request):
        """测试连接。body.profile = 页面上这一行的当前内容（不用先保存）；
        只给 body.profile_id 时测已保存的那个；都没有就测默认解题模型。"""
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        body = body if isinstance(body, dict) else {}
        draft = body.get("profile")
        # 外部 agent 条目：不调模型（会花订阅额度），只检查 CLI 在不在、--version 能不能跑
        agent_d = draft if webconfig.is_agent_profile(draft) else None
        if agent_d is None and not isinstance(draft, dict) and body.get("profile_id"):
            prof = (await webconfig.build_models(bb)).get(body.get("profile_id", ""))
            if prof is not None and prof.is_agent:
                agent_d = {"agent": prof.agent.agent, "command": prof.agent.command}
        if agent_d is not None:
            try:
                c = webconfig.clean_agent_profile(agent_d)
            except ValueError as e:
                return {"ok": False, "error": str(e)}
            r = await external_agents.detect_agent(c["agent"], c["command"])
            if not r.get("found"):
                return {"ok": False, "error": r.get("error") or "找不到命令"}
            return {"ok": True, "model": c["model"] or c["agent"], "reply": f"{r.get('version', '')} · {r.get('path', '')}"[:200]}
        try:
            if isinstance(draft, dict):
                ep = await webconfig.draft_endpoint(bb, draft)
                if not str(draft.get("model") or "").strip():
                    return {"ok": False, "error": "请先填写 Model"}
            else:
                models = await webconfig.build_models(bb)
                pid = body.get("profile_id", "")
                prof = models.get(pid) if pid else None
                ep = prof.endpoint if prof else (models.resolve()[0] if models.resolve() else None)
                if not ep or not ep.api_key:
                    return {"ok": False, "error": "该模型没有 API Key"}
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        try:
            res = await LLMClient(ep, max_retries=1).chat(
                [{"role": "user", "content": "回复 OK 两个字母即可"}])
            return {"ok": True, "model": ep.model, "reply": res.content[:80]}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)[:500]}

    agent_detect_cache: dict = {}

    @app.get("/api/agents/detect")
    async def agents_detect():
        """本机有没有 Claude Code / Codex CLI（只跑 --version，不调用模型）。结果缓存几秒。
        另外按模型库里已保存的 agent 条目（可能填了自定义命令路径）各检测一次，放在 profiles 里。"""
        now = time.time()
        hit = agent_detect_cache.get("v")
        if hit and now - hit[0] < AGENT_DETECT_TTL:
            return hit[1]
        out: dict = {}
        jobs = {k: external_agents.detect_agent(k, "", timeout=5) for k in ("claude-code", "codex")}
        profs = {}
        for p in (await webconfig.build_models(bb)).profiles:
            if p.is_agent and p.agent.command:
                profs[p.id] = external_agents.detect_agent(p.agent.agent, p.agent.command, timeout=5)
        keys = list(jobs) + [("p", k) for k in profs]
        res = await asyncio.gather(*jobs.values(), *profs.values(), return_exceptions=True)
        for k, r in zip(keys, res):
            if isinstance(r, Exception):
                r = {"found": False, "path": "", "version": "", "error": str(r)[:200]}
            if isinstance(k, tuple):
                out.setdefault("profiles", {})[k[1]] = r
            else:
                out[k] = r
        agent_detect_cache["v"] = (now, out)
        return out

    @app.get("/api/agents/models")
    async def agent_models(agent: str = "claude-code", profile_id: str = ""):
        """外部 agent 可选的模型：常见选项 + 从 CLI --help 里尽力补捞的。给页面做下拉。"""
        agent = agent if agent in ("claude-code", "codex") else "claude-code"
        command = ""
        if profile_id:
            prof = (await webconfig.build_models(bb)).get(profile_id)
            if prof is not None and prof.is_agent:
                agent, command = prof.agent.agent, prof.agent.command
        try:
            return {"ok": True, "agent": agent, **await external_agents.detect_agent_models(agent, command)}
        except Exception as e:  # noqa: BLE001
            return {"ok": True, "agent": agent, "choices": external_agents.agent_model_choices(agent),
                    "detected": [], "error": str(e)[:200]}

    @app.post("/api/models/list")
    async def model_list(req: Request):
        """获取接口上可用的模型列表（/models）。body.profile = 页面上这一行的当前内容。"""
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        draft = body.get("profile") if isinstance(body, dict) else None
        if not isinstance(draft, dict):
            return JSONResponse({"ok": False, "error": "缺少 profile"}, status_code=400)
        try:
            ep = await webconfig.draft_endpoint(bb, {**draft, "model": draft.get("model") or "-"})
            ids = await webconfig.list_remote_models(ep)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:  # noqa: BLE001 - 有的接口不支持 /models：页面上仍可手填
            return {"ok": False, "error": f"这个接口没有返回模型列表（{str(e)[:300]}），请手动填写 Model"}
        if not ids:
            return {"ok": False, "error": "接口返回的模型列表是空的，请手动填写 Model"}
        return {"ok": True, "models": ids}

    @app.get("/api/challenges")
    async def list_challenges():
        cs = await bb.list_challenges()
        return [vars(c) for c in cs]

    @app.post("/api/challenges")
    async def add_challenge(req: Request):
        d = await req.json()
        name = (d.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "name 必填"}, status_code=400)
        cid = await bb.add_challenge(
            name=name, description=d.get("description", ""),
            remote=d.get("remote", ""), category=d.get("category", "unknown"),
            model_profile=d.get("model_profile", ""))
        return {"ok": True, "id": cid}

    @app.post("/api/challenges/upload")
    async def upload_challenge(
        name: str = Form(...), category: str = Form("unknown"),
        remote: str = Form(""), description: str = Form(""),
        model_profile: str = Form(""),
        files: list[UploadFile] = File(default=[]),
    ):
        name = name.strip()
        if not name:
            return JSONResponse({"ok": False, "error": "name 必填"}, status_code=400)
        cid = await bb.add_challenge(name=name, description=description,
                                     remote=remote, category=category,
                                     model_profile=model_profile)
        saved = 0
        real_files = [f for f in (files or []) if f and f.filename]
        if real_files:
            dest = os.path.join(workdir, "attachments", f"local_{cid}")
            os.makedirs(dest, exist_ok=True)
            for uf in real_files:
                # 防目录穿越；兼容 Windows 路径分隔符和非法字符
                safe = sysenv.safe_filename(os.path.basename(uf.filename.replace("\\", "/")), "")
                if not safe:
                    continue
                with open(os.path.join(dest, safe), "wb") as out:
                    while True:
                        chunk = await uf.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
                saved += 1
            await bb.update_challenge(cid, files_dir=dest)
        return {"ok": True, "id": cid, "files": saved}

    # ---- CTF 平台（多平台 / Cookie）----
    @app.get("/api/platforms/types")
    async def platform_types():
        return await webconfig.platform_type_list(bb, PLATFORM_TYPES)

    # ---- 自动识别平台接口（platforms/detect.py）：后台任务 + 轮询 ----
    detect_jobs: dict = {}

    async def _run_detect(job: dict, base_url: str, cookie: str, token: str, use_ai: bool, name: str = "",
                          lang: str = "zh") -> None:
        from .platforms import detect as pdetect
        client = None
        if use_ai:
            eps = [ep for ep in (await webconfig.build_models(bb)).resolve() if ep.api_key]
            if eps:
                client = PooledLLMClient([LLMClient(ep) for ep in eps])

        def on_step(key: str, n: int = 0) -> None:
            job["steps"].append({"k": key, "n": n})

        det = pdetect.Detector(base_url, cookie, token, client, on_step, lang=lang)
        outcome: dict = {}
        try:
            res = await det.run(use_ai)
            out = res.public()
            if res.kind == "generic":
                host = urlsplit(base_url).netloc
                # 起名：用户给连接填的名称 > 平台首页标题 > 域名
                tpl = await webconfig.save_platform_template(bb, name or res.title or host, res.config, host, res.model)
                out["template"] = webconfig.TEMPLATE_PREFIX + tpl["id"]
                out["template_name"] = tpl["name"]
            outcome = {"status": "done", "result": out}
        except pdetect.DetectError as e:
            outcome = {"status": "failed", "error": e.code, "detail": e.detail[:400]}
        except Exception as e:  # noqa: BLE001 - 模型不可用、平台返回了意料之外的东西
            outcome = {"status": "failed", "error": "error", "detail": str(e)[:400]}
        finally:
            # 先记账、再把任务标成结束：页面一看到"结束"，花费就已经在累计里了。失败也花了钱，照样记
            u = det.usage
            job["usage"] = {"model": u["model"], "tokens": u["prompt_tokens"] + u["completion_tokens"],
                            "cost_usd": u["cost_usd"]}
            try:
                if u["prompt_tokens"] or u["completion_tokens"]:
                    await bb.add_aux_cost("detect", 0, u["model"], u["prompt_tokens"], u["completion_tokens"], u["cost_usd"])
            finally:
                job.update(outcome or {"status": "failed", "error": "error", "detail": "cancelled"})

    @app.post("/api/platforms/detect")
    async def platform_detect(req: Request):
        body = await req.json()
        base_url = str(body.get("base_url") or "").strip().rstrip("/")
        if not re.match(r"^https?://[^/\s]+", base_url):
            return JSONResponse({"ok": False, "error": "bad_url"}, status_code=400)
        cookie, token = str(body.get("cookie") or ""), str(body.get("token") or "")
        # 页面上 Cookie 留空 = 用这条连接已经存着的；只在网址还是同一个站点时才用，免得把它发到别处
        conn = await _conn(str(body.get("conn_id") or ""))
        if conn and urlsplit(conn.get("base_url") or "").netloc == urlsplit(base_url).netloc:
            cookie, token = cookie or conn.get("cookie") or "", token or conn.get("token") or ""
        if any(j["status"] == "running" for j in detect_jobs.values()):
            return JSONResponse({"ok": False, "error": "busy"}, status_code=409)
        for old in sorted(detect_jobs, key=lambda k: detect_jobs[k]["at"])[:-5]:
            detect_jobs.pop(old, None)
        jid = secrets.token_hex(8)
        job = detect_jobs[jid] = {"status": "running", "steps": [], "at": time.time()}
        task = asyncio.create_task(_run_detect(job, base_url, cookie, token, bool(body.get("use_ai", True)),
                                               str(body.get("name") or "").strip()[:60], str(body.get("lang") or "zh")))
        job["task"] = task
        _note(req, f"自动识别平台接口：{urlsplit(base_url).netloc}")
        return {"ok": True, "job": jid}

    @app.get("/api/platforms/detect/{jid}")
    async def platform_detect_status(jid: str):
        job = detect_jobs.get(jid)
        if not job:
            return JSONResponse({"ok": False, "error": "gone"}, status_code=404)
        return {"ok": True, **{k: v for k, v in job.items() if k != "task"}}

    @app.delete("/api/platforms/templates/{tid}")
    async def platform_template_delete(tid: str, req: Request):
        tid = tid[len(webconfig.TEMPLATE_PREFIX):] if tid.startswith(webconfig.TEMPLATE_PREFIX) else tid
        if not await webconfig.delete_platform_template(bb, tid):
            return JSONResponse({"ok": False, "error": "没有这个自定义平台"}, status_code=404)
        _note(req, f"删除自定义平台 {tid}")
        return {"ok": True}

    @app.get("/api/platforms")
    async def list_platforms():
        return await webconfig.get_public_platforms(bb)

    @app.post("/api/platforms")
    async def save_platforms(req: Request):
        body = await req.json()
        items = body.get("platforms", body) if isinstance(body, dict) else body
        await webconfig.update_platforms(bb, items)
        return {"ok": True}

    async def _conn(conn_id: str):
        return (await webconfig.build_platforms(bb)).get(conn_id)

    @app.post("/api/platforms/test")
    async def test_platform(req: Request):
        conn = await _conn((await req.json()).get("conn_id", ""))
        if not conn:
            return {"ok": False, "error": "未找到该平台连接（先保存配置）"}
        ok, msg = await asyncio.to_thread(build_platform(conn).test)
        return {"ok": ok, "message": msg} if ok else {"ok": False, "error": msg}

    @app.post("/api/platforms/import")
    async def import_platform(req: Request):
        body = await req.json()
        conn = await _conn(body.get("conn_id", ""))
        if not conn:
            return {"ok": False, "error": "请先在「配置」页添加平台连接并选择"}
        if not conn.get("base_url"):
            return {"ok": False, "error": "该平台连接没有填网址"}
        skip_solved = bool(body.get("skip_solved", True))
        try:
            rep = await import_challenges(bb, conn, os.path.join(workdir, "attachments"), skip_solved)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"连接失败: {e}"}
        return {"ok": True, "added": len(rep.added), "skipped": rep.skipped, "errors": rep.errors[:20]}

    @app.post("/api/sync/now")
    async def sync_now():
        """立即与所有平台同步一次（运行中走引擎，带推送；未运行则直接同步）。"""
        if mgr.running and mgr.swarm:
            return {"ok": True, **(await mgr.swarm.sync_now())}
        conns = await webconfig.build_platforms(bb)
        if not conns:
            return {"ok": False, "error": "还没有平台连接"}
        rep = await sync_once(bb, conns, os.path.join(workdir, "attachments"))
        return {"ok": True, "added": len(rep.added), "team_solved": len(rep.team_solved),
                "hints": len(rep.hints), "errors": rep.errors}

    # ---- 单题详情与人工控制 ----
    async def _need(cid: int):
        c = await bb.get_challenge(cid)
        if not c:
            return None, JSONResponse({"ok": False, "error": "题目不存在"}, status_code=404)
        return c, None

    @app.get("/api/challenges/{cid}")
    async def challenge_detail(cid: int):
        c, err = await _need(cid)
        if err:
            return err
        files = await asyncio.to_thread(attachments.describe_dir, c.files_dir, 60) if c.files_dir else []
        return {"challenge": vars(c),
                "attempts": [vars(a) for a in await bb.attempts_for(cid, limit=30)],
                "hints": [vars(h) for h in await bb.hints_after(cid, 0)],
                "assists": await bb.assists_for(cid, "open"),
                "files": files, "injection": detect_injection(c.description),
                "writeups": await bb.writeup_langs_for(cid)}

    # ---- 密钥存储（数据库 / 系统钥匙串）----
    @app.get("/api/security/secrets")
    async def secrets_info():
        ok, msg = await asyncio.to_thread(secrets_store.keyring_available)
        return {"backend": secrets_store.backend(), "keyring_available": ok, "message": msg}

    @app.post("/api/security/secrets")
    async def secrets_switch(request: Request):
        target = str((await request.json()).get("backend", ""))
        if target not in secrets_store.BACKENDS:
            return JSONResponse({"ok": False, "error": "backend 只能是 db / keyring"}, status_code=400)
        if target == "keyring":
            ok, msg = await asyncio.to_thread(secrets_store.keyring_available)
            if not ok:
                return {"ok": False, "error": msg}
        secrets_store.set_backend(target)
        await control.set_kv("secret_backend", target)
        moved, failed = 0, []
        for w in workspaces.list():                     # 所有比赛工作区都迁过去（没打开过的也要，否则它们的密钥留在原处）
            try:
                b = _open_ws(w["id"])[0]
            except Exception as e:  # noqa: BLE001
                failed.append(f"{w['id']}: {e}")
                continue
            moved += await webconfig.migrate_secrets(b, target, failed)
        _note(request, f"密钥存储切换为 {target}，迁移 {moved} 条" + (f"，{len(failed)} 条没迁成" if failed else ""))
        return {"ok": True, "backend": target, "moved": moved, "failed": len(failed)}

    @app.get("/api/security/rules")
    async def security_rules():
        from .guard import DEFAULT_RULES
        return [{"pattern": p, "reason": r} for p, r in DEFAULT_RULES]

    # ---- 命令沙箱 ----
    @app.get("/api/sandbox/check")
    async def sandbox_check():
        from .sandbox import docker_status
        sb = await webconfig.build_sandbox(bb)
        return {**(await docker_status(sb.docker, sb.image)), "mode": sb.mode}

    @app.post("/api/sandbox/cleanup")
    async def sandbox_cleanup(request: Request):
        from .sandbox import remove_leftovers, workspace_key
        if mgr.running:
            return {"ok": False, "error": "正在解题，先停止再清理"}
        sb = await webconfig.build_sandbox(bb)
        n = await remove_leftovers(sb.docker, workspace_key(os.path.abspath(db_path)))
        _note(request, f"清理沙箱容器 {n} 个")
        return {"ok": True, "removed": n}

    # ---- 公网 VPS（vps.py）：解题需要公网出口时用 ----
    @app.post("/api/vps/test")
    async def vps_test(request: Request):
        from .vps import VpsClient
        cfg = await webconfig.build_vps(bb)
        if not cfg.host:
            return {"ok": False, "error": "没填 VPS 主机地址（先保存配置）"}
        if not cfg.ssh_key:
            return {"ok": False, "error": "没填私钥（先保存配置）"}
        kh = os.path.join(os.path.dirname(os.path.abspath(db_path)) or workdir, "vps_known_hosts")
        ok, msg = await VpsClient(cfg, kh).test()
        _note(request, f"测试 VPS 连接 {cfg.host}")
        return {"ok": ok, "message": msg} if ok else {"ok": False, "error": msg}

    # ---- 工具库：清单 / 检测 / 安装 / 自定义工具包 ----
    async def _tool_scope():
        sb = await webconfig.build_sandbox(bb)
        return sb if sb.mode == "docker" else None

    @app.get("/api/toolbox")
    async def toolbox_get():
        return await tools.snapshot(await _tool_scope())

    @app.post("/api/toolbox/refresh")
    async def toolbox_refresh():
        await tools.inventory(await _tool_scope(), refresh=True)
        return {"ok": True}

    @app.post("/api/toolbox/install")
    async def toolbox_install(req: Request):
        body = await req.json()
        ids = [str(x) for x in (body.get("ids") or []) if isinstance(x, str)][:100]
        if await _tool_scope() is not None:
            return JSONResponse({"ok": False, "error": "已开启 Docker 命令沙箱：工具要装在沙箱镜像里，请重新构建镜像"},
                                status_code=400)
        try:
            queued = tools.install(ids)
        except toolbox.ToolboxError as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        if not queued:
            return JSONResponse({"ok": False, "error": "没有可以安装的工具（已在安装，或这台机器上没有对应的安装方式）"},
                                status_code=400)
        _note(req, "安装工具：" + ", ".join(queued))
        return {"ok": True, "queued": queued}

    @app.post("/api/toolbox/settings")
    async def toolbox_settings(req: Request):
        body = await req.json()
        if "auto_restore" in body:
            tools.set_auto_restore(bool(body["auto_restore"]))
        for tid in body.get("forget") or []:
            tools.forget(str(tid))
        return {"ok": True}

    @app.post("/api/toolbox/custom")
    async def toolbox_upload(request: Request, name: str = Form(...), desc: str = Form(""), usage: str = Form(""),
                             file: UploadFile = File(...)):
        tmp = os.path.join(tools.root, f".upload-{secrets.token_hex(8)}")
        try:
            size = 0
            with open(tmp, "wb") as out:
                while True:
                    chunk = await file.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > toolbox.MAX_UPLOAD:
                        return JSONResponse({"ok": False, "error": f"文件太大（上限 {toolbox.MAX_UPLOAD >> 20}MB）"},
                                            status_code=413)
                    out.write(chunk)
            if not size:
                return JSONResponse({"ok": False, "error": "文件是空的"}, status_code=400)
            meta = await asyncio.get_running_loop().run_in_executor(
                None, tools.add_custom, name, desc, usage, file.filename or "tool", tmp)
        except toolbox.ToolboxError as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        _note(request, f"上传自定义工具 {meta['id']}（{meta['file']}，{meta['files']} 个文件）")
        return {"ok": True, "tool": meta}

    @app.post("/api/toolbox/custom/{cid}")
    async def toolbox_custom_update(cid: str, req: Request):
        body = await req.json()
        if not tools.update_custom(cid, str(body.get("desc", "")), str(body.get("usage", ""))):
            return JSONResponse({"ok": False, "error": "没有这个工具"}, status_code=404)
        return {"ok": True}

    @app.delete("/api/toolbox/custom/{cid}")
    async def toolbox_custom_delete(cid: str, request: Request):
        if not tools.remove_custom(cid):
            return JSONResponse({"ok": False, "error": "没有这个工具"}, status_code=404)
        _note(request, f"删除自定义工具 {cid}")
        return {"ok": True}

    # ---- 高风险命令审批 ----
    @app.get("/api/approvals")
    async def approvals(status: str = "pending", limit: int = 50):
        return await bb.list_approvals(status if status != "all" else "", max(1, min(limit, 500)))

    @app.post("/api/approvals/{aid}")
    async def approval_decide(aid: int, request: Request):
        decision = str((await request.json()).get("decision", ""))
        if decision not in ("approve", "deny"):
            return JSONResponse({"ok": False, "error": "decision 只能是 approve / deny"}, status_code=400)
        u = _user(request)
        ok = await bb.decide_approval(aid, "approved" if decision == "approve" else "denied",
                                      u.username if u else "local")
        _note(request, f"{'批准' if decision == 'approve' else '拒绝'}命令 #{aid}")
        return {"ok": ok} if ok else {"ok": False, "error": "这条审批已经处理过或已失效"}

    @app.post("/api/challenges/{cid}/hint")
    async def challenge_hint(cid: int, req: Request):
        c, err = await _need(cid)
        if err:
            return err
        content = str((await req.json()).get("content", "")).strip()
        if not content:
            return JSONResponse({"ok": False, "error": "提示内容为空"}, status_code=400)
        hid = await bb.add_hint(cid, content[:4000], source="human")
        await bb.add_event("human", "help", f"人工提示：{content[:300]}", cid)
        return {"ok": True, "id": hid, "delivered_live": c.status == Status.RUNNING}

    # ---- 旁路提问（agents/sideask.py）：问旁观的模型"这道题现在什么情况"，不打断正在解题的 agent ----
    ask_tasks: set = set()
    ask_pending: dict = {}             # 题目 id -> 正在回答的问题数

    async def _answer_ask(cid: int, question: str, lang: str) -> None:
        from .agents import sideask
        try:
            c = await bb.get_challenge(cid)
            ep = (await webconfig.build_models(bb)).aux_endpoint("reviewer")
            if c is None:
                return
            if ep is None or not ep.api_key:
                await bb.add_event("advisor", "answer", "没法回答：还没有带 API Key 的模型（在「配置 → 模型库」里添加）", cid)
                return
            client = PooledLLMClient([LLMClient(ep, max_retries=1)])
            events = await bb.recent_events(challenge_id=cid, limit=400)
            trace = [e for e in reversed(events) if e.type in sideask.TRACE_TYPES]
            workers = [w for w in (mgr.swarm.worker_snapshot() if (mgr.running and mgr.swarm) else [])
                       if w.get("challenge_id") == cid and w.get("state") == "working"]
            digests = [a for a in await bb.attempts_for(cid, limit=10) if a.digest]
            try:
                text = await sideask.answer(client, c, question, trace, await bb.list_findings(cid), digests, workers, lang)
            finally:
                if client.session_prompt or client.session_completion:
                    await bb.add_aux_cost("ask", cid, client.main_model, client.session_prompt,
                                          client.session_completion, client.session_cost)
            await bb.add_event("advisor", "answer", text, cid)
        except Exception as e:  # noqa: BLE001 - 模型超时 / 不可用：告诉提问的人，不影响解题
            log.warning("旁路提问失败（题目 %s）: %s", cid, e)
            try:
                await bb.add_event("advisor", "answer", f"没能回答：{str(e)[:300] or type(e).__name__}", cid)
            except Exception:  # noqa: BLE001
                pass
        finally:
            ask_pending[cid] = max(0, ask_pending.get(cid, 1) - 1)

    @app.post("/api/challenges/{cid}/ask")
    async def challenge_ask(cid: int, req: Request):
        c, err = await _need(cid)
        if err:
            return err
        body = await req.json()
        question = str(body.get("question", "")).strip()
        if not question:
            return JSONResponse({"ok": False, "error": "问题为空"}, status_code=400)
        if ask_pending.get(cid, 0) >= 3:
            return JSONResponse({"ok": False, "error": "这道题还有问题在回答中，等一下再问"}, status_code=429)
        ask_pending[cid] = ask_pending.get(cid, 0) + 1
        await bb.add_event("human", "ask", question[:1000], cid)
        task = asyncio.create_task(_answer_ask(cid, question[:1000], str(body.get("lang") or "zh")))
        ask_tasks.add(task)
        task.add_done_callback(ask_tasks.discard)
        _note(req, f"《{c.name}》旁路提问")
        return {"ok": True}

    @app.get("/api/challenges/{cid}/ask")
    async def challenge_ask_list(cid: int):
        evs = await bb.recent_events(challenge_id=cid, limit=2000)
        rows = [vars(e) for e in reversed(evs) if e.type in ("ask", "answer")][-100:]
        return {"ok": True, "items": rows, "pending": ask_pending.get(cid, 0)}

    # ---- 人工协助台（assists）：agent 用 request_help 求助 → 人在这里回填 cookie / 文件 / 信息 ----
    @app.get("/api/assists")
    async def assists_list(status: str = "open"):
        st = "" if status == "all" else (status or "open")
        return {"ok": True, "items": await bb.list_assists(st, 300),
                "open": await bb.open_assist_count()}

    @app.post("/api/assists/{aid}/respond")
    async def assist_respond(aid: int, request: Request,
                             answer: str = Form(""),
                             files: list[UploadFile] = File(default=[])):
        a = await bb.get_assist(aid)
        if a is None:
            return JSONResponse({"ok": False, "error": "协助请求不存在"}, status_code=404)
        if a["status"] != "open":
            return JSONResponse({"ok": False, "error": "这条协助请求已经处理过了"}, status_code=400)
        cid = a["challenge_id"]
        answer = (answer or "").strip()
        # 文件落到本题附件目录的 assist/ 子目录：agent 用 list_files / read_file 就能读到
        real = [f for f in (files or []) if f and f.filename]
        saved_rel: list[str] = []
        if real:
            base = a.get("files_dir") or os.path.join(workdir, "attachments", f"local_{cid}")
            dest = os.path.join(base, "assist")
            os.makedirs(dest, exist_ok=True)
            for uf in real:
                safe = sysenv.safe_filename(os.path.basename(uf.filename.replace("\\", "/")), "")
                if not safe:
                    continue
                with open(os.path.join(dest, safe), "wb") as out:
                    while True:
                        chunk = await uf.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
                saved_rel.append(f"assist/{safe}")
            if not a.get("files_dir"):
                await bb.update_challenge(cid, files_dir=base)
        if not answer and not saved_rel:
            return JSONResponse({"ok": False, "error": "回填文本和文件至少要有一个"}, status_code=400)
        u = _user(request)
        who = u.username if u else "human"
        if not await bb.answer_assist(aid, answer, "\n".join(saved_rel), who):
            return JSONResponse({"ok": False, "error": "这条协助请求已经处理过了"}, status_code=400)
        # 把回填作为提示喂回 agent（在打的会实时看到；重开后开场也会带上）
        lines = [answer] if answer else []
        if saved_rel:
            lines.append("已放入附件目录的协助资源（用 list_files / read_file 读取）：\n"
                         + "\n".join(f"  - {p}" for p in saved_rel))
        await bb.add_hint(cid, ("[人工协助] " + "\n".join(lines))[:4000], source="human")
        await bb.add_event(who, "help",
                           f"人工协助已回填（{a['kind']}）：{(answer or '；'.join(saved_rel))[:300]}", cid)
        # 若该题已放弃 / 卡住，回填后自动重开，让下一次尝试用上
        c = await bb.get_challenge(cid)
        reopened = False
        if c is not None and c.status in (Status.GIVEUP, Status.STUCK):
            reopened = await bb.reset_challenge(cid)
            if reopened:
                await bb.add_event("human", "note", "收到人工协助，自动重开本题", cid)
        _note(request, f"回填协助 #{aid}" + (f"（重开《{c.name}》）" if reopened and c else ""))
        return {"ok": True, "files": len(saved_rel), "reopened": reopened,
                "delivered_live": bool(c and c.status == Status.RUNNING)}

    @app.post("/api/assists/{aid}/dismiss")
    async def assist_dismiss(aid: int, request: Request):
        a = await bb.get_assist(aid)
        if a is None:
            return JSONResponse({"ok": False, "error": "协助请求不存在"}, status_code=404)
        u = _user(request)
        who = u.username if u else "human"
        if not await bb.dismiss_assist(aid, who):
            return JSONResponse({"ok": False, "error": "这条协助请求已经处理过了"}, status_code=400)
        await bb.add_event(who, "note", f"忽略协助请求 #{aid}", a["challenge_id"])
        _note(request, f"忽略协助 #{aid}")
        return {"ok": True}

    # ---- 结构化记忆（每道题的已确认关键信息）：agent 用 remember 写，人也可以在题目详情里加 / 改 / 删 ----
    @app.get("/api/challenges/{cid}/findings")
    async def findings_list(cid: int):
        _c, err = await _need(cid)
        if err:
            return err
        return [vars(f) for f in await bb.list_findings(cid)]

    @app.post("/api/challenges/{cid}/findings")
    async def findings_add(cid: int, request: Request):
        _c, err = await _need(cid)
        if err:
            return err
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"ok": False, "error": "正文必须是 JSON"}, status_code=400)
        kind = str(body.get("kind") or "other")
        key, value = str(body.get("key") or "").strip(), str(body.get("value") or "").strip()
        if kind not in FINDING_KINDS:
            return JSONResponse({"ok": False, "error": "未知的种类"}, status_code=400)
        if not key or not value:
            return JSONResponse({"ok": False, "error": "名字和值都要填"}, status_code=400)
        u = _user(request)
        who = u.username if u else "human"
        fid, created, changed = await bb.upsert_finding(cid, kind, key, value, str(body.get("confidence") or "confirmed"),
                                                        agent=who)
        if changed:
            await bb.add_event(who, "finding", f"[{kind}] {key[:200]} = {value[:300]}", cid)
        _note(request, f"{'新增' if created else '修改'}题 #{cid} 的关键信息 [{kind}] {key[:80]}")
        return {"ok": True, "id": fid, "created": created}

    @app.delete("/api/findings/{fid}")
    async def findings_delete(fid: int, request: Request):
        if not await bb.delete_finding(fid):
            return JSONResponse({"ok": False, "error": "这条关键信息不存在"}, status_code=404)
        _note(request, f"删除关键信息 #{fid}")
        return {"ok": True}

    async def _apply_action(cid: int, action: str, body: dict) -> tuple:
        """单题人工操作（单个和批量共用）。返回 (是否成功, 失败原因)。"""
        c = await bb.get_challenge(cid)
        if c is None:
            return False, "题目不存在"
        value = body.get("value")
        if action == "pause":
            ok = await bb.pause_challenge(cid)
            if ok:
                mgr.interrupt(cid, "paused")
        elif action == "resume":
            ok = await bb.resume_challenge(cid)
        elif action == "abort":
            if not mgr.running:
                return False, "当前没有在运行"
            mgr.abort(cid)
            ok = True
        elif action == "reset":
            ok = await bb.reset_challenge(cid)
            if not ok:
                return False, "题目正在被解，先暂停或中止后再重置"
        elif action == "solve":
            flag = str(body.get("flag", "")).strip() or "(人工标记已解)"
            ok = await bb.mark_solved(cid, flag, solved_by="manual")
            if ok:
                mgr.interrupt(cid, "solved_elsewhere")
        elif action == "delete":
            ok = await bb.delete_challenge(cid)
            if not ok:
                return False, "题目正在被解，先暂停或中止后再删除"
            return True, ""
        elif action == "set_model":
            await bb.update_challenge(cid, model_profile=str(value or ""))
            ok = True
        elif action == "set_category":
            if value not in CATEGORIES:
                return False, f"题型只能是 {', '.join(CATEGORIES)}"
            await bb.update_challenge(cid, category=value)
            ok = True
        elif action == "set_priority":
            try:
                await bb.update_challenge(cid, priority=int(value), priority_manual=1)   # 手动定的：之后的自动分类不覆盖
            except (TypeError, ValueError):
                return False, "优先级必须是整数"
            ok = True
        else:
            return False, f"未知操作 {action}"
        if ok:
            await bb.add_event("human", "note", f"人工操作：{action}" + (f" = {value}" if value is not None else ""), cid)
        return bool(ok), "" if ok else "当前状态下不能执行该操作"

    # ---- 题解（writeup.py）：查看 / 生成 / 人工编辑 / 下载 ----
    writeup_tasks: set = set()

    def _wu_lang(v) -> str:
        v = str(v or "").strip().lower()
        return v if v in writeup.LANGS else ""

    async def _body(req: Request) -> dict:
        try:
            b = await req.json()
        except Exception:  # noqa: BLE001
            return {}
        return b if isinstance(b, dict) else {}

    def _disposition(filename: str, fallback: str) -> str:
        """下载文件名：非 ASCII（中文题名等）按 RFC 5987 编码，旧浏览器退回 ASCII 名字。"""
        from urllib.parse import quote
        return f'attachment; filename="{fallback}"; filename*=UTF-8\'\'{quote(filename)}'

    @app.get("/api/challenges/{cid}/writeup")
    async def writeup_get(cid: int, lang: str = "zh"):
        c, err = await _need(cid)
        if err:
            return err
        lang = _wu_lang(lang) or "zh"
        ok, why = await writeup.availability(bb, c)
        return {"ok": True, "lang": lang, "langs": writeup.LANGS, "meta": await bb.writeups_meta(cid),
                "writeup": await bb.get_writeup(cid, lang), "can_generate": ok, "reason": why}

    @app.post("/api/challenges/{cid}/writeup")
    async def writeup_generate(cid: int, req: Request):
        c, err = await _need(cid)
        if err:
            return err
        lang = _wu_lang((await _body(req)).get("lang"))
        if not lang:
            return JSONResponse({"ok": False, "error": "不支持的语言"}, status_code=400)
        ok, why, messages = await writeup.prepare(bb, cid, lang)
        if not ok:
            return {"ok": False, "error": why}
        eps = (await webconfig.build_models(bb)).writeup_endpoints()
        if not eps or not eps[0].api_key:
            return {"ok": False, "error": "题解模型没有 API Key（在「配置」页的模型库里填写）"}
        if not await bb.writeup_begin(cid, lang, "manual"):
            return {"ok": False, "error": "这份题解正在生成中"}
        client = PooledLLMClient([LLMClient(ep) for ep in eps])
        task = asyncio.create_task(writeup.run(bb, client, cid, lang, messages, "manual"))
        writeup_tasks.add(task)
        task.add_done_callback(writeup_tasks.discard)
        _note(req, f"《{c.name}》生成题解（{writeup.LANGS[lang]}）")
        return {"ok": True, "status": "generating"}

    @app.post("/api/challenges/{cid}/writeup/save")
    async def writeup_save(cid: int, req: Request):
        c, err = await _need(cid)
        if err:
            return err
        body = await _body(req)
        lang = _wu_lang(body.get("lang"))
        if not lang:
            return JSONResponse({"ok": False, "error": "不支持的语言"}, status_code=400)
        content = body.get("content")
        if not isinstance(content, str):
            return JSONResponse({"ok": False, "error": "content 必须是文本"}, status_code=400)
        if len(content) > writeup.MAX_CONTENT_CHARS:
            return JSONResponse({"ok": False, "error": f"题解太长（上限 {writeup.MAX_CONTENT_CHARS} 字符）"},
                                status_code=400)
        if not await bb.writeup_save(cid, lang, content.strip()):
            return {"ok": False, "error": "这份题解正在生成中，生成完再保存"}
        _note(req, f"《{c.name}》编辑题解（{writeup.LANGS[lang]}）")
        return {"ok": True}

    @app.get("/api/challenges/{cid}/writeup.md")
    async def writeup_download(cid: int, lang: str = "zh"):
        c, err = await _need(cid)
        if err:
            return err
        lang = _wu_lang(lang) or "zh"
        w = await bb.get_writeup(cid, lang)
        if not w or not w["content"]:
            return JSONResponse({"ok": False, "error": "还没有这份题解"}, status_code=404)
        name = f"{sysenv.safe_filename(c.name, 'writeup')}-{lang}.md"
        return Response(w["content"].rstrip() + "\n", media_type="text/markdown; charset=utf-8",
                        headers={"Content-Disposition": _disposition(name, f"writeup-{cid}-{lang}.md")})

    @app.post("/api/challenges/batch")
    async def challenge_batch(req: Request):
        body = await req.json()
        ids = [int(i) for i in (body.get("ids") or []) if str(i).isdigit()]
        action = str(body.get("action", ""))
        results = {}
        for cid in ids:
            ok, why = await _apply_action(cid, action, body)
            results[cid] = "ok" if ok else why
        done = sum(1 for v in results.values() if v == "ok")
        _note(req, f"批量 {action}：{done}/{len(ids)} 成功")
        return {"ok": done > 0 or not ids, "done": done, "results": results}

    @app.post("/api/challenges/{cid}/{action}")
    async def challenge_action(cid: int, action: str, req: Request):
        c, err = await _need(cid)
        if err:
            return err
        body = {}
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            pass
        ok, why = await _apply_action(cid, action, body)
        if not ok and why.startswith("未知操作"):
            return JSONResponse({"ok": False, "error": why}, status_code=404)
        _note(req, f"《{c.name}》{action}")
        return {"ok": True} if ok else {"ok": False, "error": why}

    # ---- 共享线索 ----
    @app.get("/api/facts")
    async def facts_list(query: str = "", scope: str = "", kind: str = ""):
        cid = "global" if scope == "global" else (int(scope) if scope.isdigit() else None)
        return [vars(f) for f in await bb.list_facts(query, cid, kind)]

    @app.post("/api/facts")
    async def facts_add(req: Request):
        body = await req.json()
        content = str(body.get("content", "")).strip()
        if not content:
            return JSONResponse({"ok": False, "error": "内容为空"}, status_code=400)
        cid = body.get("challenge_id")
        u = _user(req)
        fid = await bb.add_fact(content[:4000], challenge_id=int(cid) if str(cid or "").isdigit() else None,
                                kind=str(body.get("kind") or "note"), source=f"human:{u.username if u else 'local'}",
                                pinned=bool(body.get("pinned")))
        return {"ok": True, "id": fid}

    @app.post("/api/facts/{fid}")
    async def facts_update(fid: int, req: Request):
        body = await req.json()
        fields = {k: body[k] for k in ("content", "kind", "pinned") if k in body}
        if "challenge_id" in body:
            cid = body.get("challenge_id")
            fields["challenge_id"] = int(cid) if str(cid or "").isdigit() else None
        ok = await bb.update_fact(fid, **fields)
        return {"ok": ok} if ok else {"ok": False, "error": "线索不存在"}

    @app.post("/api/facts/{fid}/delete")
    async def facts_delete(fid: int):
        ok = await bb.delete_fact(fid)
        return {"ok": ok} if ok else {"ok": False, "error": "线索不存在"}

    # ---- 题型指南（在线编辑）----
    def _skill_cats() -> list:
        return [c for c in CATEGORIES if c != "unknown"]

    def _override_path(cat: str) -> str:
        return os.path.join(user_skill_dir, cat, "SKILL.md")

    @app.get("/api/skills")
    async def skills_list():
        out = []
        for cat in _skill_cats():
            src = "override" if os.path.isfile(_override_path(cat)) else (
                "builtin" if os.path.isfile(os.path.join(BUILTIN_SKILLS_DIR, cat, "SKILL.md")) else "none")
            out.append({"category": cat, "source": src})
        return out

    @app.get("/api/skills/{cat}")
    async def skills_get(cat: str):
        if cat not in _skill_cats():
            return JSONResponse({"ok": False, "error": "未知题型"}, status_code=404)

        def read(p):
            try:
                with open(p, encoding="utf-8") as f:
                    return f.read()
            except OSError:
                return ""
        override = read(_override_path(cat))
        builtin = read(os.path.join(BUILTIN_SKILLS_DIR, cat, "SKILL.md"))
        return {"category": cat, "content": override or builtin, "source": "override" if override else "builtin",
                "builtin": builtin}

    @app.post("/api/skills/{cat}")
    async def skills_save(cat: str, req: Request):
        if cat not in _skill_cats():
            return JSONResponse({"ok": False, "error": "未知题型"}, status_code=404)
        content = str((await req.json()).get("content", ""))
        if not content.strip():
            return {"ok": False, "error": "内容为空（想恢复默认请用「恢复内置」）"}
        if len(content) > 100_000:
            return {"ok": False, "error": "内容太长（上限 100KB）"}
        p = _override_path(cat)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(content)
        _note(req, f"修改 {cat} 题型指南")
        return {"ok": True}

    @app.post("/api/skills/{cat}/reset")
    async def skills_reset(cat: str, req: Request):
        if cat not in _skill_cats():
            return JSONResponse({"ok": False, "error": "未知题型"}, status_code=404)
        try:
            os.remove(_override_path(cat))
        except FileNotFoundError:
            pass
        _note(req, f"恢复 {cat} 内置题型指南")
        return {"ok": True}

    # ---- IM 回复 → 提示（通用 webhook 入口；Telegram 走后台长轮询）----
    @app.post("/api/inbound/{channel_id}")
    async def inbound_webhook(channel_id: str, request: Request):
        # 这个接口不用登录（靠签名），所以先做便宜的检查：渠道存在且开了接收，正文不超过 64KB，然后才读正文、取密钥
        denied = JSONResponse({"ok": False, "error": "签名不对，或这个渠道没有开启接收"}, status_code=403)
        if not any(c.get("id") == channel_id and c.get("inbound") and c.get("enabled", True)
                   for c in await webconfig._notify_raw(bb)):
            return denied
        clen = request.headers.get("content-length", "")
        if clen.isdigit() and int(clen) > INBOUND_MAX_BODY:
            return JSONResponse({"ok": False, "error": "正文太大"}, status_code=413)
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > INBOUND_MAX_BODY:
                return JSONResponse({"ok": False, "error": "正文太大"}, status_code=413)
        ch = next((c for c in await webconfig.notify_channels(bb)
                   if c.get("id") == channel_id and c.get("inbound") and c.get("enabled", True)), None)
        if ch is None or not verify_signature(ch.get("secret", ""), raw,
                                              (request.headers.get("x-hawflag-signature")
                                               or request.headers.get("x-ctfswarm-signature", ""))):
            return denied
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return JSONResponse({"ok": False, "error": "正文必须是 JSON"}, status_code=400)
        cid = None
        if data.get("challenge") not in (None, ""):
            c = await inbound_handler._find(bb, str(data["challenge"]))
            if c is None:
                return {"ok": False, "error": f"找不到题目 {data['challenge']}"}
            cid = c.id
        answer = await inbound_handler.handle(str(data.get("text", "")), cid, f"inbound:{channel_id}")
        await control.add_audit(f"inbound:{channel_id}", "", request.client.host if request.client else "",
                                "POST", _req_path(request), 200, str(data.get("text", ""))[:200])
        return {"ok": True, "reply": answer}

    # ---- 监控指标（Prometheus）----
    def _esc(v) -> str:
        return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")

    @app.get("/metrics")
    async def metrics():
        snap = await bb.metrics_snapshot()
        lines = ["# HELP hawflag_challenges 各状态的题目数", "# TYPE hawflag_challenges gauge"]
        for st, n in sorted(snap["status"].items()):
            lines.append(f'hawflag_challenges{{status="{_esc(st)}"}} {n}')
        lines += ["# HELP hawflag_cost_usd 估算总花费（美元）", "# TYPE hawflag_cost_usd gauge",
                  f"hawflag_cost_usd {snap['cost']:.6f}",
                  "# HELP hawflag_tokens_total 累计 token", "# TYPE hawflag_tokens_total counter",
                  f'hawflag_tokens_total{{kind="prompt"}} {snap["tokens"]["prompt"]}',
                  f'hawflag_tokens_total{{kind="completion"}} {snap["tokens"]["completion"]}',
                  "# HELP hawflag_attempts_total 解题尝试次数", "# TYPE hawflag_attempts_total counter"]
        for a in snap["attempts"]:
            lines.append(f'hawflag_attempts_total{{model="{_esc(a["model"])}",result="{a["result"]}"}} {a["n"]}')
        lines += ["# HELP hawflag_submissions_total 平台提交次数", "# TYPE hawflag_submissions_total counter"]
        for st, n in sorted(snap["submissions"].items()):
            lines.append(f'hawflag_submissions_total{{status="{_esc(st)}"}} {n}')
        sw = mgr.swarm if mgr.running else None
        workers = sw.worker_snapshot() if sw else []
        lines += ["# HELP hawflag_running 是否在解题", "# TYPE hawflag_running gauge",
                  f"hawflag_running {1 if mgr.running else 0}",
                  "# HELP hawflag_workers 各状态的 worker 数", "# TYPE hawflag_workers gauge"]
        for state in ("working", "idle"):
            lines.append(f'hawflag_workers{{state="{state}"}} {sum(1 for w in workers if w.get("state") == state)}')
        lines += ["# HELP hawflag_llm_errors_total 模型调用失败次数（本次运行）", "# TYPE hawflag_llm_errors_total counter"]
        for cl in (sw._client_cache.values() if sw else []):
            lines.append(f'hawflag_llm_errors_total{{model="{_esc(cl.ep.model)}"}} {cl.errors}')
        lines += ["# HELP hawflag_pending_approvals 等待批准的命令数", "# TYPE hawflag_pending_approvals gauge",
                  f"hawflag_pending_approvals {snap['pending_approvals']}",
                  "# HELP hawflag_events 活动记录条数", "# TYPE hawflag_events gauge",
                  f"hawflag_events {snap['events']}"]
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/api/security/metrics")
    async def metrics_token_info():
        return {"token_set": bool(await control.get_kv("metrics_token"))}

    @app.post("/api/security/metrics")
    async def metrics_token_set(request: Request):
        action = str((await request.json()).get("action", "regenerate"))
        if action == "clear":
            await control.set_kv("metrics_token", "")
            _note(request, "清除监控 token")
            return {"ok": True, "token": ""}
        tok = secrets.token_urlsafe(24)
        await control.set_kv("metrics_token", tok)
        _note(request, "重新生成监控 token")
        return {"ok": True, "token": tok}      # 只在这里显示一次

    # ---- 数据导出 ----
    EXPORT_TABLES = ("challenges", "attempts", "flags", "facts", "hints", "submissions", "approvals", "writeups")

    @app.get("/api/export/{name}")
    async def export(name: str):
        stamp = time.strftime("%Y%m%d-%H%M")
        prefix = f"ctfswarm-{workspaces.active}-"
        m = re.fullmatch(r"writeups-(zh|en|ja|ko)\.md", name)
        if m:      # 某种语言的全部题解，合成一个 Markdown 文件
            lang = m.group(1)
            body = writeup.export_markdown(await bb.export_writeups(lang), lang)
            fname = f"{prefix}writeups-{lang}-{stamp}.md"
            return Response(body, media_type="text/markdown; charset=utf-8",
                            headers={"Content-Disposition": f'attachment; filename="{fname}"'})
        if name == "all.json":
            data = {t: await bb.export_rows(t) for t in EXPORT_TABLES}
            data["model_stats"] = await bb.model_stats()
            data["exported_at"] = time.time()
            body = json.dumps(data, ensure_ascii=False, indent=1)
            return Response(body, media_type="application/json; charset=utf-8",
                            headers={"Content-Disposition": f'attachment; filename="{prefix}all-{stamp}.json"'})
        table = name[:-4] if name.endswith(".csv") else ""
        if table not in EXPORT_TABLES:
            return JSONResponse({"ok": False, "error": "可导出：" + ", ".join(f"{t}.csv" for t in EXPORT_TABLES)
                                 + ", all.json"}, status_code=404)
        rows = await bb.export_rows(table)
        buf = io.StringIO()
        if rows:
            w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
            w.writeheader()
            # 题目名 / 描述 / agent 输出都是外来内容：以 = + - @ 开头的单元格在 Excel 里会被当成公式执行
            # （可以把别的单元格里的 flag 发到外面），前面加个单引号让它只是文字
            w.writerows({k: ("'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v)
                         for k, v in r.items()} for r in rows)
        # 带 BOM：Excel 直接打开中文不乱码
        return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{prefix}{table}-{stamp}.csv"'})

    # ---- 多比赛工作区 ----
    @app.get("/api/workspaces")
    async def ws_list():
        return {"active": workspaces.active, "items": workspaces.list()}

    @app.post("/api/workspaces")
    async def ws_create(req: Request):
        body = await req.json()
        wid = workspaces.create(str(body.get("name", "")))
        nb = _open_ws(wid)[0]
        if body.get("copy_settings", True):   # 默认沿用当前比赛的模型、平台、推送等配置
            for k, v in (await bb.all_settings()).items():
                await nb.set_setting(k, v)
            # 钥匙串模式：复制过来的是指向原比赛钥匙串条目的引用，给新比赛另存一份自己的
            await webconfig.migrate_secrets(nb, secrets_store.backend(), rehome=True)
        return {"ok": True, "id": wid}

    @app.post("/api/workspaces/switch")
    async def ws_switch(req: Request):
        nonlocal bb, mgr, workdir, db_path
        wid = str((await req.json()).get("id", ""))
        if not workspaces.exists(wid):
            return JSONResponse({"ok": False, "error": "工作区不存在"}, status_code=404)
        if wid != workspaces.active and mgr.running:
            return {"ok": False, "error": "当前比赛正在解题，先停止再切换"}
        bb, mgr, workdir, db_path = _open_ws(wid)
        workspaces.set_active(wid)
        if secrets_store.backend() == "keyring":            # 钥匙串模式：这个比赛里还是明文的密钥也迁过去
            await webconfig.migrate_secrets(bb, "keyring")
        app.state.bb, app.state.mgr = bb, mgr
        return {"ok": True, "id": wid}

    @app.post("/api/workspaces/rename")
    async def ws_rename(req: Request):
        body = await req.json()
        try:
            workspaces.rename(str(body.get("id", "")), str(body.get("name", "")))
        except (ValueError, KeyError, OSError) as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True}

    @app.post("/api/workspaces/delete")
    async def ws_delete(req: Request):
        wid = str((await req.json()).get("id", ""))
        entry = opened.get(wid)
        if entry and entry[1].running:
            return {"ok": False, "error": "这个比赛正在解题，先停止"}
        try:
            workspaces.check_delete(wid)           # 先检查再关库：不能删的（当前 / 默认）绝不能把它的数据库关掉
        except KeyError:
            return {"ok": False, "error": "工作区不存在"}
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        try:
            try:      # 钥匙串模式：先把这个比赛存在钥匙串里的密钥取回库里（随后连库一起删掉），不在钥匙串里留垃圾
                await webconfig.migrate_secrets(_open_ws(wid)[0], "db")
            except Exception as e:  # noqa: BLE001
                log.warning("清理工作区 %s 的钥匙串条目失败: %s", wid, e)
            entry = opened.get(wid)
            if entry:
                await entry[0].close()
                opened.pop(wid, None)
            workspaces.delete(wid)
        except (ValueError, KeyError, OSError) as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True}

    # ---- Worker 实时面板 ----
    @app.get("/api/workers")
    async def workers():
        return mgr.swarm.worker_snapshot() if (mgr.running and mgr.swarm) else []

    # ---- 按战绩推荐模型 ----
    @app.get("/api/models/recommend")
    async def models_recommend(goal: str = "", min_attempts: int = 0):
        models = await webconfig.build_models(bb)
        r = models.routing
        g = goal if goal in GOALS else r.auto_goal
        n = min_attempts if min_attempts > 0 else r.auto_min_attempts
        return {"goal": g, "min_attempts": n, "mode": r.auto,
                "items": recommend(await bb.model_stats(), models.profiles, n, g),
                "current": r.by_category}

    @app.post("/api/models/recommend/apply")
    async def models_recommend_apply(request: Request):
        """把推荐结果写进"按题型指定"的路由（管理员操作）。"""
        body = await request.json()
        models = await webconfig.build_models(bb)
        r = models.routing
        rec = recommend(await bb.model_stats(), models.profiles,
                        int(body.get("min_attempts") or r.auto_min_attempts), body.get("goal") or r.auto_goal)
        cats = body.get("categories") or list(rec)
        pub = await webconfig.get_public_models(bb)
        routing = pub["routing"]
        routing["by_category"] = {**routing.get("by_category", {}),
                                  **{c: rec[c]["profile"] for c in cats if c in rec}}
        await bb.set_setting("routing", json.dumps(routing))
        _note(request, "按战绩更新路由：" + ", ".join(f"{c}→{rec[c]['profile']}" for c in cats if c in rec))
        return {"ok": True, "by_category": routing["by_category"]}

    # ---- 模型战绩 ----
    @app.get("/api/stats/models")
    async def model_stats(since_hours: float = 0):
        """since_hours>0 时只统计最近 N 小时开始的尝试（调路由后看新数据）。"""
        since = time.time() - since_hours * 3600 if since_hours > 0 else 0
        return await bb.model_stats(since=since)

    # ---- 推送 ----
    @app.get("/api/notify/types")
    async def notify_types():
        return {"types": notify_mod.CHANNEL_TYPES, "events": notify_mod.EVENTS}

    @app.get("/api/notify")
    async def get_notify():
        return await webconfig.get_public_notify(bb)

    @app.post("/api/notify")
    async def save_notify(req: Request):
        body = await req.json()
        items = body.get("channels", body) if isinstance(body, dict) else body
        await webconfig.update_notify(bb, items)
        return {"ok": True}

    @app.post("/api/notify/test")
    async def test_notify(req: Request):
        cid = (await req.json()).get("id", "")
        ch = next((c for c in await webconfig.notify_channels(bb) if c.get("id") == cid), None)
        if not ch:
            return {"ok": False, "error": "未找到该渠道（先保存配置）"}
        ok, msg = await asyncio.to_thread(notify_mod.test_channel, ch)
        return {"ok": ok} if ok else {"ok": False, "error": msg}

    # ---- 运行环境 ----
    @app.get("/api/env")
    async def env_info():
        cfg_swarm = (await webconfig.get_public_config(bb)).get("swarm", {})
        sh = sysenv.detect_shell(cfg_swarm.get("shell", "auto"))
        return {"os": sysenv.os_label(), "shell": sh.label, "shell_path": sh.exe,
                "shell_choices": list(sysenv.SHELL_CHOICES)}

    @app.get("/api/flags")
    async def flags():
        cs = await bb.list_challenges(status=Status.SOLVED)
        langs = await bb.writeup_langs()
        return [{"id": c.id, "name": c.name, "category": c.category, "flag": c.flag, "points": c.points,
                 "solved_by": c.solved_by, "cost_usd": c.cost_usd, "writeups": langs.get(c.id, [])} for c in cs]

    @app.get("/api/stats")
    async def stats():
        cs = await bb.list_challenges()
        counts: dict[str, int] = {}
        for c in cs:
            counts[c.status] = counts.get(c.status, 0) + 1
        sw = (await webconfig.get_public_config(bb)).get("swarm", {})
        ws = mgr.swarm.worker_snapshot() if (mgr.running and mgr.swarm) else []
        profiles = (await webconfig.get_public_models(bb))["profiles"]
        # 首次使用引导：只给数量，不含任何配置内容
        setup = {"models_with_key": sum(1 for p in profiles if p.get("api_key_set")),
                 "platforms": len(await webconfig.get_public_platforms(bb)),
                 "notify": len(await webconfig._notify_raw(bb)),     # 只数条数：不解析密钥（钥匙串读取会阻塞）
                 "attempts": sum((await bb.attempt_counts()).values())}
        return {"total": len(cs), "counts": counts, "cost_usd": round(await bb.total_cost(), 4),
                "points": sum(c.points for c in cs if c.status == Status.SOLVED),
                "points_total": sum(c.points for c in cs), "setup": setup,
                "tokens": sum(c.tokens for c in cs), "version": __version__,
                "workers_busy": sum(1 for w in ws if w.get("state") == "working"),
                "workers_total": sum(1 for w in ws if w.get("state") != "exited"),
                "open_assists": await bb.open_assist_count(),
                "running": mgr.running, "usage": mgr.usage(),
                "last_sync": mgr.swarm.last_sync if mgr.swarm else {},
                # 比赛时间与整场预算（页面倒计时 / 冲刺提示用）
                "end_time": sw.get("end_time", 0), "endgame_minutes": sw.get("endgame_minutes", 30),
                "total_budget_usd": sw.get("total_budget_usd", 0), "now": time.time(),
                "halted": mgr.swarm.halted if mgr.swarm else ""}

    @app.get("/api/readiness")
    async def readiness_check():
        """开打前配置体检：列出会拖垮解题成功率的坑（文案在前端按 code 本地化）。"""
        pub = await webconfig.get_public_models(bb)
        sw = (await webconfig.get_public_config(bb)).get("swarm", {})
        return {"ok": True, "warnings": readiness.check(pub["profiles"], pub["routing"], sw)}

    @app.get("/api/stats/timeline")
    async def stats_timeline():
        """总览页进度曲线：解出时间点 + 累计花费；带上比赛结束时间和整场预算（画剩余时间与预算线）。"""
        d = await bb.timeline()
        sw = (await webconfig.get_public_config(bb)).get("swarm", {})
        d.update({"now": time.time(), "end_time": sw.get("end_time", 0),
                  "total_budget_usd": sw.get("total_budget_usd", 0)})
        return d

    @app.get("/api/swarm/status")
    async def swarm_status():
        return {"running": mgr.running, "usage": mgr.usage()}

    @app.post("/api/swarm/start")
    async def swarm_start():
        return await mgr.start()

    @app.post("/api/swarm/stop")
    async def swarm_stop():
        return await mgr.stop()

    @app.get("/api/events")
    async def events(after: int = 0, limit: int = 200):
        evs = await bb.events_after(after, limit)
        return [vars(e) for e in evs]

    @app.get("/api/events/recent")
    async def events_recent(limit: int = 300, challenge_id: int = 0):
        """最近 N 条事件（升序）。页面打开时先拉这些，再从最新一条开始订阅实时流，不再从头重放全部历史。
        challenge_id>0 时只取这道题的（单题详情的日志页用）。"""
        evs = await bb.recent_events(challenge_id=challenge_id or None, limit=max(1, min(limit, 2000)))
        return [vars(e) for e in reversed(evs)]

    @app.get("/api/events/stream")
    async def events_stream(request: Request, after: int = 0):
        start = sse_start_id(request, after)
        state = (getattr(request, "scope", None) or {}).get("state") or {}
        session_tok = request.cookies.get(SESSION_COOKIE) if state.get("user") is not None else None
        anon = state.get("user") is None        # 单人模式 / 还没有账号时匿名连上的流：启用账号后也要断开

        my_bb = bb                      # 这条流属于连接建立时的那个比赛工作区

        async def gen():
            last, idle, checked = start, 0.0, time.monotonic()
            yield "retry: 3000\n\n"
            while True:
                # 登录状态每隔几秒复查一次：账号被停用 / 删除、改了密码、退出登录、会话过期后，
                # 已经连着的实时流也要断开（以前只在连接建立时检查，之后能一直看到新动态和 flag）
                if time.monotonic() - checked >= SSE_RECHECK:
                    checked = time.monotonic()
                    if (await control.session_user(session_tok) is None if session_tok is not None
                            else anon and await control.accounts_enabled()):
                        yield "event: auth\ndata: expired\n\n"          # 让页面回到登录页，而不是停在一份不再更新的画面上
                        return
                if bb is not my_bb:
                    # 有人切换了比赛：事件编号是每个比赛各自的，接着用旧编号去新比赛里查会漏掉 / 错位。
                    # 通知页面重新加载（题目、统计也都要换成新比赛的）
                    yield "event: workspace\ndata: switched\n\n"
                    return
                evs = await my_bb.events_after(last, SSE_BATCH)
                for e in evs:
                    last = e.id
                    yield sse_frame(e)
                if len(evs) >= SSE_BATCH:
                    continue                      # 有积压：连续推送，不等待
                idle = 0.0 if evs else idle + 1.0
                if idle >= SSE_HEARTBEAT:
                    idle = 0.0
                    yield ": ping\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ---- 前端静态文件 ----
    if os.path.isdir(web_dir):
        def _asset_ver(url: str) -> str:
            try:
                return str(int(os.path.getmtime(os.path.join(web_dir, url[len("/static/"):]))))
            except OSError:
                return "0"

        @app.get("/")
        async def index(request: Request):
            # 单人模式注入本次启动的 token；启用账号后：未登录显示登录页（只能用来登录），
            # 已登录注入该会话的 CSRF token。跨站页面读不到这些（同源策略 + Host 白名单）。
            user = _user(request)
            enabled = await control.accounts_enabled()
            setup = require_login and not enabled           # 还没初始化：显示"设置管理员密码"
            page = "login.html" if (setup or (user is None and enabled)) else "index.html"
            with open(os.path.join(web_dir, page), encoding="utf-8") as f:
                html = f.read()
            if setup:
                html = html.replace("</head>", '<meta name="hawflag-mode" content="setup">\n'
                                    '<meta name="hawflag-setup-code" content="1">\n</head>', 1)
            # 静态资源带上版本号（文件修改时间）：升级后浏览器不会拿旧缓存的 JS/CSS 配新页面
            html = re.sub(r'(/static/[\w.-]+\.(?:css|js))(?=")', lambda m: f"{m.group(1)}?v={_asset_ver(m.group(1))}", html)
            meta = f'<meta name="hawflag-token" content="{user.csrf if user else token}">'
            return HTMLResponse(html.replace("</head>", meta + "\n</head>", 1),
                                headers={"Cache-Control": "no-store"})
        app.mount("/static", StaticFiles(directory=web_dir), name="static")

    return app
