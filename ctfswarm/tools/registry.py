"""工具框架：对标 ARTEX 的"handler 绑代码、描述可配、行为不可改"。

- Tool: name + description + JSON-Schema 参数 + 异步 handler
- ToolRegistry: 注册 + 导出 OpenAI tools 规格 + 分发调用
- ToolContext: 一次 solver 会话的运行上下文（黑板/题目/工作目录/状态）
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from ..blackboard import Blackboard
from ..config import Config
from ..models import Challenge


@dataclass
class ToolContext:
    config: Config
    bb: Blackboard
    challenge: Challenge
    workdir: str
    agent_name: str
    platform: object = None    # Optional[Platform]；有则 submit_flag 实时打到该平台
    attempt_id: int = 0        # 本次会话对应的 attempt（remember 写 findings 时带上）
    # 会话级可变状态（工具通过它向 agent 循环发信号）
    done: bool = False
    done_reason: str = ""
    solved_flag: str = ""
    help_request: str = ""
    # 运行期资源
    shell: Any = None                       # sysenv.ShellSpec，懒探测
    sessions: dict = field(default_factory=dict)        # 交互式会话 id -> Session
    session_seq: int = 0                                 # 会话编号只增不减：关掉 s1 后新开的不会和在用的 s2 重名
    pending_images: list = field(default_factory=list)  # view_image 待注入的图片 [(label, data_url)]
    vision: bool = False                    # 当前主用模型是否支持图片
    last_hint_id: int = 0                   # 已注入对话的最后一条提示 id
    on_help: Any = None                     # async (question) -> None：求助时推送通知
    procs: list = field(default_factory=list)   # run_shell 启动过的进程（结束时清理残留的后台进程）
    client: Any = None                      # 本次会话的模型客户端（记录"谁解出的"）
    on_tool: Any = None                     # (name, args) -> None：每次调用工具前回调（worker 实时面板）
    notify: Any = None                      # async (event, title, text)：推送（审批、提示注入等）
    sandbox: Any = None                     # 命令沙箱（None=直接在本机执行）
    injection_seen: set = field(default_factory=set)   # 本次会话已经提醒过的可疑片段


ToolHandler = Callable[[ToolContext, dict], Awaitable[str]]


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict           # JSON Schema (object)
    handler: ToolHandler
    categories: Optional[list[str]] = None  # 限定仅某些题型可见；None=全可见

    def spec(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def tools(self) -> list[Tool]:
        return list(self._tools.values())

    def specs(self, category: Optional[str] = None) -> list[dict]:
        out = []
        for t in self._tools.values():
            if t.categories and category and category not in t.categories:
                continue
            out.append(t.spec())
        return out

    async def call(self, name: str, ctx: ToolContext, args: dict) -> str:
        t = self._tools.get(name)
        if not t:
            return f"[error] 未知工具: {name}"
        try:
            return await t.handler(ctx, args)
        except Exception as e:  # noqa: BLE001
            return f"[error] 工具 {name} 执行异常: {e}"
