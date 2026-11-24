"""假的 Claude Code / Codex CLI（测试用，不调用任何模型）。

按 argv 判断扮演谁（有 exec 子命令 = codex），从 MCP 配置里找到 HawFlag 的 MCP 服务命令并真的启动它，
走 MCP 协议调工具；同时按真实 CLI 的格式输出 stream-json / JSONL。场景由环境变量 FAKE_AGENT_SCENARIO 决定。
"""
import json
import os
import subprocess
import sys
import time

SCEN = os.environ.get("FAKE_AGENT_SCENARIO", "solve")
FLAG = os.environ.get("FAKE_AGENT_FLAG", "flag{fake_agent}")


def emit(ev):
    sys.stdout.write(json.dumps(ev, ensure_ascii=False) + "\n")
    sys.stdout.flush()


class Mcp:
    def __init__(self, command, args):
        self.p = subprocess.Popen([command] + list(args), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.n = 0
        r = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "fake", "version": "0"}})
        assert r["result"]["serverInfo"]["name"] == "hawflag", r
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, msg):
        self.p.stdin.write((json.dumps(msg) + "\n").encode())
        self.p.stdin.flush()

    def rpc(self, method, params):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("mcp server closed")
            msg = json.loads(line)
            if msg.get("id") == self.n:
                return msg

    def tools(self):
        return [t["name"] for t in self.rpc("tools/list", {})["result"]["tools"]]

    def call(self, name, args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})["result"]
        return r["content"][0]["text"]

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except Exception:
            self.p.kill()


def mcp_from_argv(argv):
    if "exec" in argv:                                    # codex: -c mcp_servers.hawflag.command=... / args=[...]
        cmd = args = None
        for i, a in enumerate(argv):
            if a == "-c" and i + 1 < len(argv):
                kv = argv[i + 1]
                if kv.startswith("mcp_servers.hawflag.command="):
                    cmd = json.loads(kv.split("=", 1)[1])
                elif kv.startswith("mcp_servers.hawflag.args="):
                    args = json.loads(kv.split("=", 1)[1])
        return cmd, args
    path = argv[argv.index("--mcp-config") + 1]
    with open(path, encoding="utf-8") as f:
        srv = json.load(f)["mcpServers"]["hawflag"]
    return srv["command"], srv["args"]


def main():
    argv = sys.argv[1:]
    codex = "exec" in argv
    prompt = sys.stdin.read()
    resumed = "--resume" in argv or "resume" in argv
    tag = "resume" if resumed else "first"
    with open(f"fake_{tag}_argv.json", "w") as f:
        json.dump({"argv": argv, "prompt": prompt, "cwd": os.getcwd(),
                   "env_keys": sorted(os.environ)}, f)
    sid = "11111111-2222-3333-4444-555555555555"

    if SCEN == "auth":
        if codex:
            emit({"type": "thread.started", "thread_id": sid})
            emit({"type": "turn.failed", "error": {"message": "401 Unauthorized: please run codex login"}})
        else:
            emit({"type": "result", "subtype": "success", "is_error": True,
                  "result": "Invalid API key · Please run /login", "session_id": sid, "total_cost_usd": 0})
        sys.exit(1)
    if SCEN == "badargs":
        sys.stderr.write("error: unknown option '--bogus'\n")
        sys.exit(2)

    if codex:
        emit({"type": "thread.started", "thread_id": sid})
        emit({"type": "turn.started"})
    else:
        emit({"type": "system", "subtype": "init", "session_id": sid, "model": "fake",
              "mcp_servers": [{"name": "hawflag", "status": "connected"}]})

    def tool_events(name, args, result, idx):
        if codex:
            item = {"id": f"item_{idx}", "type": "mcp_tool_call", "server": "hawflag", "tool": name,
                    "arguments": args, "status": "in_progress"}
            emit({"type": "item.started", "item": item})
            emit({"type": "item.completed", "item": {**item, "status": "completed",
                                                     "result": {"content": [{"type": "text", "text": result}]}}})
        else:
            emit({"type": "assistant", "message": {"id": f"msg_{idx}", "content": [
                {"type": "tool_use", "id": f"tu_{idx}", "name": f"mcp__hawflag__{name}", "input": args}],
                "usage": {"input_tokens": 100, "output_tokens": 10}}, "session_id": sid})
            emit({"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": f"tu_{idx}", "content": [{"type": "text", "text": result}]}]}})

    def shell_events(cmd, out, idx):
        if codex:
            item = {"id": f"item_{idx}", "type": "command_execution", "command": cmd, "aggregated_output": "",
                    "exit_code": None, "status": "in_progress"}
            emit({"type": "item.started", "item": item})
            emit({"type": "item.completed", "item": {**item, "aggregated_output": out, "exit_code": 0,
                                                     "status": "completed"}})
        else:
            emit({"type": "assistant", "message": {"id": f"msg_{idx}", "content": [
                {"type": "text", "text": f"先看看目录 {idx}"},
                {"type": "tool_use", "id": f"tu_{idx}", "name": "Bash", "input": {"command": cmd}}],
                "usage": {"input_tokens": 100, "output_tokens": 10}}, "session_id": sid})
            emit({"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": f"tu_{idx}", "content": out}]}})

    def finish(text, cost=0.42):
        if codex:
            emit({"type": "item.completed", "item": {"id": "item_99", "type": "agent_message", "text": text}})
            emit({"type": "turn.completed", "usage": {"input_tokens": 1000, "cached_input_tokens": 200,
                                                      "output_tokens": 50}})
        else:
            emit({"type": "assistant", "message": {"id": "msg_end", "content": [{"type": "text", "text": text}],
                                                   "usage": {"input_tokens": 10, "output_tokens": 5}}})
            emit({"type": "result", "subtype": "success", "is_error": False, "result": text, "session_id": sid,
                  "total_cost_usd": cost, "num_turns": 3,
                  "usage": {"input_tokens": 900, "cache_creation_input_tokens": 50, "cache_read_input_tokens": 50,
                            "output_tokens": 70}})

    if SCEN in ("hang", "stop"):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        with open("fake_child.pid", "w") as f:
            f.write(str(child.pid))
        shell_events("sleep 120", "", 1)
        time.sleep(120)
        return

    cmd, args = mcp_from_argv(argv)
    mcp = Mcp(cmd, args)
    with open(f"fake_{tag}_tools.json", "w") as f:
        json.dump(mcp.tools(), f)

    if SCEN == "solve":
        shell_events("ls -la", "total 0\nflag.txt", 1)
        r = mcp.call("remember", {"kind": "offset", "key": "ret 偏移", "value": "72"})
        tool_events("remember", {"kind": "offset", "key": "ret 偏移", "value": "72"}, r, 2)
        r = mcp.call("submit_flag", {"flag": FLAG})
        tool_events("submit_flag", {"flag": FLAG}, r, 3)
        with open("fake_submit_result.txt", "w") as f:
            f.write(r)
        finish("已提交 flag。")
    elif SCEN == "giveup":
        shell_events("file chall", "chall: data\n候选 flag{maybe_this}", 1)
        r = mcp.call("give_up", {"reason": "完全没有思路"})
        tool_events("give_up", {"reason": "完全没有思路"}, r, 2)
        finish("## 总结\n**已确认**：文件是 data。\n```\n没有思路\n```\n建议：换个方向。")
    elif SCEN == "exit":
        shell_events("strings chall", "nothing", 1)
        finish("没找到 flag。试过 strings。")
    elif SCEN == "hints":
        if not resumed:
            r = mcp.call("get_hints", {})
            with open("fake_hints_first.txt", "w") as f:
                f.write(r)
            shell_events("strings chall", "nothing", 1)
            open("fake_stage1", "w").close()
            for _ in range(100):                       # 等测试加一条提示
                if os.path.exists("fake_go"):
                    break
                time.sleep(0.05)
            finish("第一轮没解出来。")
        else:
            r = mcp.call("get_hints", {})
            with open("fake_hints_resume.txt", "w") as f:
                f.write(r)
            r = mcp.call("submit_flag", {"flag": FLAG})
            tool_events("submit_flag", {"flag": FLAG}, r, 5)
            finish("按提示解出来了。", cost=0.1)
    mcp.close()


if __name__ == "__main__":
    main()
