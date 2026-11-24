"""给外部 agent（Claude Code / Codex CLI）用的 MCP stdio 服务：把 HawFlag 的工具（submit_flag、remember …）
转发到引擎为这次尝试起的桥接服务。

    python -m ctfswarm.agent_mcp --url http://127.0.0.1:<port> --token-file <文件>
    python -m ctfswarm.agent_mcp --url http://127.0.0.1:<port> --token <随机串>
    python3 agent_mcp.py --spool /work/.hawflag-agent/spool --token-file …   （沙箱容器里：走共享目录，不走网络）

只用标准库、不 import 本包的其它模块：沙箱模式下这个文件会被单独拷进容器里运行。
MCP stdio 传输：每行一条 JSON-RPC 2.0 消息（UTF-8）。实现 initialize / ping / tools/list / tools/call。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

SERVER_NAME = "hawflag"
DEFAULT_PROTOCOL = "2025-06-18"
CALL_TIMEOUT = 1800          # 秒：单次工具调用最长等多久（gdb / 等人工审批 / 平台提交都可能比较慢）
SPOOL_POLL = 0.1

INSTRUCTIONS = ("HawFlag 解题平台的工具：拿到 flag 立刻 submit_flag；确认的关键信息用 remember 记下；"
                "每隔几步 get_hints 看新提示；卡住 request_help；确实无路 give_up。")


class BridgeError(RuntimeError):
    pass


class HttpBridge:
    """通过本机回环地址上的桥接服务调用（带 Bearer 令牌；不走系统代理）。"""

    def __init__(self, url: str, token: str, timeout: float = CALL_TIMEOUT):
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, op: str, payload: dict) -> dict:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(f"{self.url}/{op}", data=data, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            raise BridgeError(f"HawFlag 桥接返回 HTTP {e.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise BridgeError(f"连不上 HawFlag 桥接（这次尝试可能已经结束）：{e}") from None


class SpoolBridge:
    """通过共享目录交换请求 / 应答文件（沙箱容器里用：容器不一定能连到本机的回环地址）。"""

    def __init__(self, spool: str, token: str, timeout: float = CALL_TIMEOUT):
        self.spool = spool
        self.token = token
        self.timeout = timeout

    def request(self, op: str, payload: dict) -> dict:
        rid = uuid.uuid4().hex
        req = os.path.join(self.spool, f"req-{rid}.json")
        resp = os.path.join(self.spool, f"resp-{rid}.json")
        tmp = req + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"token": self.token, "op": op, **payload}, f, ensure_ascii=False)
            os.replace(tmp, req)          # 原子出现：桥接那边不会读到写了一半的文件
        except OSError as e:
            raise BridgeError(f"写桥接请求失败：{e}") from None
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            if os.path.exists(resp):
                try:
                    with open(resp, "r", encoding="utf-8") as f:
                        data = json.load(f)
                except (OSError, ValueError):
                    time.sleep(SPOOL_POLL)
                    continue
                try:
                    os.remove(resp)
                except OSError:
                    pass
                if isinstance(data, dict) and data.get("error_status"):
                    raise BridgeError(f"HawFlag 桥接拒绝了请求（{data.get('error_status')}）")
                return data if isinstance(data, dict) else {}
            time.sleep(SPOOL_POLL)
        try:
            os.remove(req)
        except OSError:
            pass
        raise BridgeError("等 HawFlag 桥接应答超时（这次尝试可能已经结束）")


class McpServer:
    def __init__(self, bridge, out=None):
        self.bridge = bridge
        self.out = out if out is not None else sys.stdout.buffer

    def send(self, msg: dict) -> None:
        self.out.write(json.dumps(msg, ensure_ascii=False).encode("utf-8") + b"\n")
        self.out.flush()

    def handle(self, msg: dict):
        """处理一条消息，返回要回的消息（通知 / 应答类消息返回 None）。"""
        if not isinstance(msg, dict) or "method" not in msg:
            return None
        mid, method = msg.get("id"), msg.get("method")
        params = msg.get("params") or {}
        if mid is None:                       # 通知（notifications/initialized 等）不回
            return None
        try:
            if method == "initialize":
                ver = params.get("protocolVersion") if isinstance(params, dict) else None
                result = {"protocolVersion": ver if isinstance(ver, str) and ver else DEFAULT_PROTOCOL,
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": SERVER_NAME, "version": "1.0"},
                          "instructions": INSTRUCTIONS}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                data = self.bridge.request("tools", {})
                result = {"tools": data.get("tools") or []}
            elif method == "tools/call":
                name = str(params.get("name") or "")
                args = params.get("arguments") or {}
                try:
                    data = self.bridge.request("call", {"name": name, "arguments": args})
                    text, is_err = str(data.get("text", "")), bool(data.get("isError"))
                except BridgeError as e:
                    text, is_err = f"[error] {e}", True
                result = {"content": [{"type": "text", "text": text}], "isError": is_err}
            elif method in ("resources/list", "prompts/list"):
                result = {method.split("/")[0]: []}
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"不支持的方法：{method}"}}
        except BridgeError as e:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": str(e)}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def serve(self, inp=None) -> int:
        inp = inp if inp is not None else sys.stdin.buffer
        for raw in inp:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                self.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "JSON 解析失败"}})
                continue
            batch = msg if isinstance(msg, list) else [msg]
            for m in batch:
                reply = self.handle(m)
                if reply is not None:
                    self.send(reply)
        return 0


def _read_token(args) -> str:
    if args.token:
        return args.token
    if args.token_file:
        with open(args.token_file, "r", encoding="utf-8") as f:
            return f.read().strip()
    return os.environ.get("HAWFLAG_BRIDGE_TOKEN", "")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ctfswarm.agent_mcp", description="HawFlag MCP 工具服务（给外部 agent 用）")
    ap.add_argument("--url", default="", help="桥接服务地址（http://127.0.0.1:<端口>）")
    ap.add_argument("--spool", default="", help="改用共享目录交换请求（沙箱容器里）")
    ap.add_argument("--token", default="", help="桥接令牌（建议用 --token-file，避免出现在进程列表里）")
    ap.add_argument("--token-file", default="")
    ap.add_argument("--timeout", type=float, default=CALL_TIMEOUT)
    args = ap.parse_args(argv)
    token = _read_token(args)
    if args.spool:
        bridge = SpoolBridge(args.spool, token, args.timeout)
    elif args.url:
        bridge = HttpBridge(args.url, token, args.timeout)
    else:
        ap.error("需要 --url 或 --spool")
        return 2
    return McpServer(bridge).serve()


if __name__ == "__main__":
    sys.exit(main())
