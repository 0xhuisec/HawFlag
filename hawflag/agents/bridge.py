"""外部 agent 的工具桥接：每次尝试一个，只在 127.0.0.1 上监听随机端口，凭随机 Bearer 令牌访问。

外部 agent（Claude Code / Codex CLI）通过 MCP 服务 `hawflag.agent_mcp` 调到这里，这里用本次尝试的
ToolContext 执行 ToolRegistry 里的工具，行为和内置 solver 一致（submit_flag 解出 / give_up 结束都会置 ctx.done）。
只开放黑板 / flag / 记忆类工具和本题型专用工具；run_shell / read_file / write_file 不开放（CLI 自己有）。

沙箱模式下容器里的 MCP 服务不一定能连到本机回环地址，改走共享目录（spool）：
MCP 服务写 req-<id>.json，这里轮询读走、执行，再写 resp-<id>.json。
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets

from ..tools.registry import ToolContext, ToolRegistry
from .base import hint_label

log = logging.getLogger("hawflag.bridge")

# 开放给外部 agent 的通用工具（另加 get_hints 和本题型的专用工具）
BRIDGE_TOOLS = ("submit_flag", "remember", "recall", "record_fact", "search_facts", "search_traces",
                "request_help", "give_up", "vps_exec", "vps_upload",
              )
# 绝不开放：外部 agent 自己有文件 / shell 工具，开放了等于绕过它自己的权限控制
_NEVER = {"run_shell", "read_file", "write_file", "list_files", "view_image"}

MAX_BODY = 1 << 20           # 请求体上限 1MB
HEADER_TIMEOUT = 30
SPOOL_POLL = 0.15

GET_HINTS_SPEC = {"name": "get_hints",
                  "description": "查看这道题自上次调用以来新收到的提示（队友 / 平台 / 审查建议）。每隔几步调用一次。",
                  "inputSchema": {"type": "object", "properties": {}}}

DONE_NOTE = ("\n[HawFlag] 本次会话已经结束：不要再调用任何工具，用两三句话总结后直接结束。")


class ToolBridge:
    def __init__(self, registry: ToolRegistry, ctx: ToolContext, category: str = "",
                 spool_dir: str = "", on_call=None):
        self.registry = registry
        self.ctx = ctx
        self.category = category or ""
        self.spool_dir = spool_dir
        self.on_call = on_call               # (name, args, text) -> None：每次调用后回调（统计 / 事件）
        self.token = secrets.token_urlsafe(32)
        self.done = asyncio.Event()          # ctx.done 置位后设置：运行器据此尽快结束 CLI
        self.calls = 0
        self.rejected = 0                    # 被拒绝的请求数（令牌不对 / 来路不对）
        self._server = None
        self._spool_task = None
        self._tasks: set = set()
        self.port = 0

    # ---- 工具 ----
    def tool_names(self) -> list:
        names = [n for n in BRIDGE_TOOLS if self.registry.get(n)]
        for t in self.registry.tools():
            if t.name in _NEVER or t.name in names or not t.categories:
                continue
            if self.category and self.category in t.categories:
                names.append(t.name)
        return names

    def tool_specs(self) -> list:
        out = []
        for n in self.tool_names():
            t = self.registry.get(n)
            out.append({"name": t.name, "description": t.description,
                        "inputSchema": t.parameters or {"type": "object", "properties": {}}})
        out.append(GET_HINTS_SPEC)
        return out

    async def call(self, name: str, args) -> tuple:
        """执行一次工具调用，返回 (文本, 是否出错)。"""
        if not isinstance(args, dict):
            return "[error] 工具参数必须是 JSON 对象", True
        self.calls += 1
        if self.ctx.done:
            return "[HawFlag] 本次会话已经结束，不再执行工具。" + DONE_NOTE, True
        if name == "get_hints":
            text = await self._get_hints()
        elif name in self.tool_names():
            text = await self.registry.call(name, self.ctx, args)
        else:
            return f"[error] HawFlag 没有开放这个工具：{name}", True
        if self.on_call is not None:
            try:
                self.on_call(name, args, text)
            except Exception:  # noqa: BLE001
                pass
        if self.ctx.done:
            self.done.set()
            text += DONE_NOTE
        return text, text.startswith("[error]")

    async def _get_hints(self) -> str:
        ctx = self.ctx
        hints = await ctx.bb.hints_after(ctx.challenge.id, ctx.last_hint_id)
        if not hints:
            return "(暂时没有新提示)"
        ctx.last_hint_id = hints[-1].id
        await ctx.bb.add_event(ctx.agent_name, "note", f"已收到 {len(hints)} 条提示", ctx.challenge.id)
        return "新提示（请结合它调整思路）：\n" + "\n".join(f"- （{hint_label(h.source)}）{h.content}" for h in hints)

    async def dispatch(self, op: str, payload: dict) -> dict:
        if op == "tools":
            return {"tools": self.tool_specs()}
        if op == "call":
            text, err = await self.call(str(payload.get("name") or ""), payload.get("arguments") or {})
            return {"text": text, "isError": err}
        raise KeyError(op)

    def _authorized(self, token: str) -> bool:
        return bool(token) and hmac.compare_digest(token.encode("utf-8"), self.token.encode("utf-8"))

    # ---- HTTP（127.0.0.1）----
    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        if self.spool_dir:
            os.makedirs(self.spool_dir, exist_ok=True)
            try:
                os.chmod(self.spool_dir, 0o777)     # 容器里的用户（不一定和本机同一个 uid）也要能写请求文件
            except OSError:
                pass
            self._spool_task = asyncio.ensure_future(self._spool_loop())
            return
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), 2)
            except Exception:  # noqa: BLE001
                pass
            self._server = None
        if self._spool_task is not None:
            self._spool_task.cancel()
            try:
                await self._spool_task
            except BaseException:  # noqa: BLE001
                pass
            self._spool_task = None
        for t in list(self._tasks):            # 还在执行的工具调用（如长时间的 gdb）一并取消
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    def _track(self, coro) -> None:
        t = asyncio.ensure_future(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            status, body = await self._serve_one(reader)
        except asyncio.CancelledError:
            writer.close()
            raise
        except Exception as e:  # noqa: BLE001
            status, body = 500, {"error": str(e)[:200]}
        finally:
            if task is not None:
                self._tasks.discard(task)
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        reason = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
                  413: "Payload Too Large", 500: "Internal Server Error"}.get(status, "Error")
        try:
            writer.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\n"
                         f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode("ascii") + data)
            await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()

    async def _serve_one(self, reader) -> tuple:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            return 400, {"error": "bad request"}
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return 400, {"error": "bad request"}
        method, path = parts[0].upper(), parts[1]
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        auth = headers.get("authorization", "")
        token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        # 浏览器发来的请求（带 Origin）一律拒绝：令牌之外再挡一层（DNS 重绑定之类）
        if "origin" in headers or not self._authorized(token):
            self.rejected += 1
            return 401, {"error": "unauthorized"}
        if method != "POST":
            return 404, {"error": "not found"}
        try:
            n = int(headers.get("content-length", "0") or 0)
        except ValueError:
            return 400, {"error": "bad content-length"}
        if n < 0 or n > MAX_BODY:
            return 413, {"error": "too large"}
        try:
            raw = await asyncio.wait_for(reader.readexactly(n), HEADER_TIMEOUT) if n else b"{}"
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ValueError):
            return 400, {"error": "bad body"}
        if not isinstance(payload, dict):
            return 400, {"error": "bad body"}
        op = path.strip("/").split("?", 1)[0]
        try:
            return 200, await self.dispatch(op, payload)
        except KeyError:
            return 404, {"error": "not found"}

    # ---- 共享目录（沙箱容器里的 MCP 服务用）----
    async def _spool_loop(self) -> None:
        busy: set = set()
        while True:
            try:
                names = os.listdir(self.spool_dir)
            except OSError:
                names = []
            for fn in names:
                if not (fn.startswith("req-") and fn.endswith(".json")) or fn in busy:
                    continue
                busy.add(fn)
                self._track(self._spool_one(fn, busy))
            await asyncio.sleep(SPOOL_POLL)

    async def _spool_one(self, fn: str, busy: set) -> None:
        path = os.path.join(self.spool_dir, fn)
        rid = fn[len("req-"):-len(".json")]
        try:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    payload = json.load(f)
            except (OSError, ValueError):
                payload = None
            try:
                os.remove(path)
            except OSError:
                pass
            if not isinstance(payload, dict) or not self._authorized(str(payload.get("token") or "")):
                self.rejected += 1
                body = {"error_status": 401}
            else:
                try:
                    body = await self.dispatch(str(payload.get("op") or ""), payload)
                except KeyError:
                    body = {"error_status": 404}
            out = os.path.join(self.spool_dir, f"resp-{rid}.json")
            tmp = out + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(body, f, ensure_ascii=False)
            os.chmod(tmp, 0o644)
            os.replace(tmp, out)
        except Exception as e:  # noqa: BLE001
            log.warning("处理桥接请求 %s 失败: %s", fn, e)
        finally:
            busy.discard(fn)
