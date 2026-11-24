"""核心数据模型。"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Status(str, Enum):
    PENDING = "pending"      # 未开始
    TRIAGED = "triaged"      # 已分类定级
    RUNNING = "running"      # 有 worker 在打
    SOLVED = "solved"        # 已拿 flag
    STUCK = "stuck"          # 卡住，等增援
    GIVEUP = "giveup"        # 放弃（预算/步数耗尽）
    PAUSED = "paused"        # 人工暂停：不会被领取，在打的 agent 会在下一步停下


# 不算"打不出来"的结束原因：被人工/系统中断，不计失败次数、不写阶段总结、不计入模型战绩
# llm_unavailable：模型服务不可用（断网 / 限流 / 5xx / Key 失效），不是这道题的问题
INTERRUPT_REASONS = ("stopped", "solved_elsewhere", "paused", "aborted", "llm_unavailable")
# 这些结束原因的会话会保留存档，下次领到这道题时接着打（而不是从头开始）
RESUMABLE_REASONS = ("stopped", "paused", "error", "llm_unavailable")

# 已知常见 CTF 题型（含车联网/IoT）
CATEGORIES = ["web", "crypto", "reverse", "pwn", "misc", "car", "unknown"]


@dataclass
class Challenge:
    id: int
    name: str
    category: str = "unknown"
    difficulty: str = "unknown"      # easy/medium/hard/unknown
    description: str = ""
    files_dir: str = ""              # 附件所在目录（只读源）
    remote: str = ""                 # host:port（如有远程服务）
    status: str = Status.PENDING
    priority: int = 0                # 越大越先打
    assigned: int = 0                # 当前在打的 worker 数
    flag: str = ""
    platform: str = "local"          # local / ctfd ...
    ext_id: str = ""                 # 平台侧题目 id（CTFd challenge_id）
    model_profile: str = ""          # 单题指定的模型 profile id（空=按路由）
    platform_conn: str = ""          # 来自哪个平台连接 id（提交 flag 时路由）
    cost_usd: float = 0.0            # 累计花费（按模型单价估算）
    tokens: int = 0                  # 累计 token（prompt+completion）
    solved_by: str = ""              # 谁解出的：模型名 / team（平台同步）/ manual（人工标记）
    points: int = 0                  # 平台给的分值（0=未知）
    solves: int = -1                 # 平台上已解出的队伍数（-1=未知）
    created_at: float = 0.0
    updated_at: float = 0.0


@dataclass
class Fact:
    """黑板上的共享知识。challenge_id=None 表示全局（跨题复用）。"""
    id: int
    challenge_id: Optional[int]
    kind: str                        # cred / endpoint / hint / technique / artifact ...
    content: str
    source: str = ""                 # 哪个 agent/题产出
    created_at: float = 0.0
    pinned: bool = False             # 置顶：开场信息和检索结果里排在最前


@dataclass
class Event:
    """执行轨迹（给 UI / 复盘 / worker 互查）。"""
    id: int
    challenge_id: Optional[int]
    agent: str
    type: str                        # tool_call / tool_result / note / flag / help ...
    content: str
    created_at: float = 0.0


@dataclass
class Hint:
    """给某道题的提示：人工在页面上发送，或平台同步拉到的官方 hint。"""
    id: int
    challenge_id: int
    content: str
    source: str = "human"            # human / platform
    created_at: float = 0.0


@dataclass
class Attempt:
    """一次解题会话（一个 worker 打一道题从开始到结束）。用于阶段总结、模型战绩、预算。"""
    id: int
    challenge_id: int
    agent: str = ""
    model: str = ""
    category: str = ""
    started_at: float = 0.0
    ended_at: float = 0.0
    reason: str = ""                 # solved / giveup:... / max_steps / idle / error / budget / stopped ...
    steps: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    solved: bool = False
    digest: str = ""                 # 未解出时的阶段总结（试过什么/排除了什么/下一步）
    resumed_from: int = 0            # 接着哪一次被中断的尝试继续的（0=从头开始）
    direction: str = ""              # 这次会话分到的方向（增援 / 重试时由规划器分配；空=自由发挥）
    runner: str = ""                 # 谁在打：""=内置 solver，claude-code / codex = 外部 agent


# 结构化记忆的种类：每道题自己的"已确认关键信息"，按 (题, 种类, 名字) 去重更新，不怕长对话被裁剪
FINDING_KINDS = ("offset", "address", "leak", "key", "credential", "endpoint", "vuln", "file",
                 "constraint", "intermediate", "flag_part", "dead_end", "other")


@dataclass
class Finding:
    """一道题的一条结构化关键信息（偏移、密钥片段、确认的漏洞点、走不通的方向……）。"""
    id: int
    challenge_id: int
    kind: str
    key: str                         # 名字：如 "ret 偏移"、"RSA n 的因子 p"、"/admin 注入点"
    value: str
    confidence: str = "confirmed"    # confirmed（验证过）/ likely（推测）
    agent: str = ""
    attempt_id: int = 0
    created_at: float = 0.0
    updated_at: float = 0.0
