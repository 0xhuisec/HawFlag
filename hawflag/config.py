"""配置加载：解析 config.yaml，解析出两档 LLM 端点与运行参数。"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml


def env_var(name: str, default: str = "") -> str:
    """读环境变量：新名字 HAWFLAG_<name> 优先，旧名字 CTFSWARM_<name>（改名前的部署）照样认。"""
    return os.environ.get(f"HAWFLAG_{name}") or os.environ.get(f"CTFSWARM_{name}") or default


@dataclass
class LLMEndpoint:
    base_url: str
    api_key: str
    model: str
    temperature: float = 0.2
    max_tokens: int = 4096
    timeout: int = 120
    price_in: float = 0.0      # 输入单价：美元 / 百万 token（0=不计费）
    price_out: float = 0.0     # 输出单价：美元 / 百万 token
    max_concurrency: int = 0   # 同时最多几个请求（0=不限）；满了优先用池里有空的其它模型，都满了就排队
    vision: bool = False       # 是否支持图片输入（view_image 工具需要）
    param_style: str = "auto"  # auto / standard / reasoning：推理模型（o 系列等）要用 max_completion_tokens、不传 temperature

    def cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        return (prompt_tokens * self.price_in + completion_tokens * self.price_out) / 1_000_000

    @classmethod
    def from_dict(cls, d: dict) -> "LLMEndpoint":
        key_env = d.get("api_key_env", "OPENAI_API_KEY")
        api_key = os.environ.get(key_env, "")
        return cls(
            base_url=d["base_url"],
            api_key=api_key,
            model=d["model"],
            temperature=float(d.get("temperature", 0.2)),
            max_tokens=int(d.get("max_tokens", 4096)),
            timeout=int(d.get("timeout", 120)),
            price_in=float(d.get("price_in", 0) or 0),
            price_out=float(d.get("price_out", 0) or 0),
            vision=bool(d.get("vision", False)),
            param_style=str(d.get("param_style", "auto") or "auto"),
            max_concurrency=int(d.get("max_concurrency", 0) or 0),
        )


AGENT_KINDS = ("claude-code", "codex")
AGENT_PERMISSIONS = ("workdir", "bypass")
AGENT_DEFAULT_COMMAND = {"claude-code": "claude", "codex": "codex"}


@dataclass
class AgentSpec:
    """外部编码 agent（Claude Code / Codex CLI）的配置：kind="agent" 的模型库条目用它代替 LLM 端点去解题。"""
    agent: str = "claude-code"         # claude-code / codex
    command: str = ""                  # 命令（空=按 agent 取 claude / codex，在 PATH 里找；Windows 认 .cmd）
    model: str = ""                    # 传给 CLI 的 --model / -m（空=CLI 自己的默认模型）
    extra_args: str = ""               # 额外参数（按 shell 规则拆分）
    timeout_minutes: float = 30.0      # 单次会话（含带提示续一轮）的总时长上限
    max_budget_usd: float = 0.0        # 只对 claude 有效：--max-budget-usd（0=不传）
    permission: str = "workdir"        # workdir=只放行它的文件 / shell 工具；bypass=跳过所有权限检查（危险）
    api_key: str = ""                  # 有值时作为 ANTHROPIC_API_KEY / OPENAI_API_KEY 传给 CLI；空=用 CLI 自己的登录
    in_sandbox: bool = False           # 在本次尝试的 Docker 沙箱容器里运行 CLI（镜像里要装好 CLI）
    price_in: float = 0.0              # codex 不报花费：按 token 用这两个单价估算（美元 / 百万 token）
    price_out: float = 0.0

    @property
    def program(self) -> str:
        return (self.command or "").strip() or AGENT_DEFAULT_COMMAND.get(self.agent, self.agent)

    @property
    def label_model(self) -> str:
        """记进尝试记录 / 战绩的"模型名"：agent 名 + 模型（如 claude-code/sonnet）。"""
        return f"{self.agent}/{self.model}" if self.model else self.agent


@dataclass
class ModelProfile:
    """模型库里的一个具名模型。kind="agent" 时 agent 有值，endpoint 只是占位（记账 / 退避用，不会拿去调 LLM）。"""
    id: str
    label: str
    endpoint: LLMEndpoint
    kind: str = "llm"                  # llm / agent
    agent: Optional[AgentSpec] = None

    @property
    def is_agent(self) -> bool:
        return self.kind == "agent" and self.agent is not None


def agent_endpoint(spec: AgentSpec) -> LLMEndpoint:
    """agent 条目的占位端点：base_url 用 agent:// 前缀，保证不会被当成 OpenAI 兼容接口调用。"""
    return LLMEndpoint(base_url=f"agent://{spec.agent}", api_key="", model=spec.label_model,
                       price_in=spec.price_in, price_out=spec.price_out)


@dataclass
class Routing:
    """模型路由规则。"""
    solver: str = ""                       # 解题默认用哪个 profile id
    triage: str = ""                       # 分类用哪个 profile id（空=复用 solver）
    by_category: dict = field(default_factory=dict)  # {题型: profile_id} 覆盖
    pool: list = field(default_factory=list)         # 故障转移 + 增援换模型的有序池
    auto: str = "off"            # off / suggest / auto：按模型战绩推荐（auto=直接用于路由，优先级在"按题型"之前）
    auto_goal: str = "rate"      # rate=解出率优先；value=性价比优先
    auto_min_attempts: int = 3   # 某模型在某题型至少尝试过几次，才参与推荐
    writeup: str = ""            # 写题解用哪个 profile id（空=复用 solver）
    planner: str = ""            # 增援 / 重试时分配方向用哪个 profile id（空=复用 triage，再空=solver）
    reviewer: str = ""           # 审查在打会话用哪个 profile id（空=复用 triage，再空=solver）


@dataclass
class Models:
    """模型库 + 路由；负责把"这道题该用哪个(些)模型"解析成有序端点列表。"""
    profiles: list = field(default_factory=list)     # list[ModelProfile]
    routing: Routing = field(default_factory=Routing)
    auto_by_category: dict = field(default_factory=dict)   # 自动模式下按战绩算出的 {题型: profile_id}

    def get(self, pid: str) -> Optional[ModelProfile]:
        for p in self.profiles:
            if p.id == pid:
                return p
        return None

    def get_llm(self, pid: str) -> Optional[ModelProfile]:
        """只认 LLM 条目（agent 条目不能拿去做分类 / 规划 / 审查 / 题解，也不能进故障转移池）。"""
        p = self.get(pid) if pid else None
        return p if p is not None and not p.is_agent else None

    def _llm_profiles(self) -> list:
        return [p for p in self.profiles if not p.is_agent]

    def _valid(self, ids: list) -> list:
        seen, out = set(), []
        for i in ids:
            if i and i not in seen and self.get_llm(i):
                seen.add(i); out.append(i)
        return out

    def _primary(self, category: str = "", challenge_pid: str = "") -> str:
        # 按优先级取第一个"还存在"的模型：单题指定的模型后来被删 / 改名了，要接着看题型路由和默认模型，
        # 而不是直接掉到故障转移池或列表里的第一个
        candidates = [challenge_pid, self.auto_by_category.get(category),
                      self.routing.by_category.get(category), self.routing.solver]
        return next((c for c in candidates if c and self.get(c)), "")

    def resolve_agent(self, category: str = "", challenge_pid: str = "") -> Optional[ModelProfile]:
        """这道题路由到的主用条目是外部 agent 时返回它（此时不跑内置 solver，故障转移池也不用）。"""
        p = self.get(self._primary(category, challenge_pid))
        return p if p is not None and p.is_agent else None

    def resolve(self, category: str = "", challenge_pid: str = "",
                worker_index: int = 0) -> list:
        """返回有序 LLMEndpoint 列表：第一个是主用，其余用于故障转移。只含 LLM 条目
        （主用是 agent 条目时由 resolve_agent 处理；这里跳过它，剩下的是池 / 第一个 LLM 条目）。

        优先级：单题指定 > 按题型 > solver 默认；再拼上故障转移池。
        worker_index>0（增援的第 N 个 worker）时轮转，使其主用不同模型。
        """
        primary = self._primary(category, challenge_pid)
        ids = self._valid([primary] + list(self.routing.pool))
        if not ids:
            llm = self._llm_profiles()
            ids = [llm[0].id] if llm else []
        if worker_index and len(ids) > 1:
            k = worker_index % len(ids)
            ids = ids[k:] + ids[:k]
        return [self.get(i).endpoint for i in ids if self.get(i)]

    def _team_ids(self, category: str = "", challenge_pid: str = "") -> list:
        """增援"战队"轮换序列：主用 + 故障转移池，去重保留存在的，保持顺序。
        和 resolve 不同，这里**保留外部 agent 条目**——池里放了强模型 agent 时，增援的 worker 能轮到它。"""
        primary = self._primary(category, challenge_pid)
        seen, out = set(), []
        for i in [primary] + list(self.routing.pool):
            if i and i not in seen and self.get(i):     # get 而非 get_llm：agent 也算
                seen.add(i); out.append(i)
        return out

    def worker_profile(self, category: str = "", challenge_pid: str = "",
                       worker_index: int = 0) -> Optional[ModelProfile]:
        """这道题第 worker_index 个 worker 该用的模型条目（可能是 LLM，也可能是 agent）。
        主用 + 池组成战队，增援 / 重试时按 worker_index 轮到不同的一个——这才是真正的"多模型解题"。
        worker_index=0 恒为主用（向后兼容）。"""
        ids = self._team_ids(category, challenge_pid)
        if not ids:
            llm = self._llm_profiles()
            return llm[0] if llm else None
        if worker_index and len(ids) > 1:
            k = worker_index % len(ids)
            ids = ids[k:] + ids[:k]
        return self.get(ids[0])

    def llm_failover(self, primary_id: str, category: str = "", challenge_pid: str = "") -> list:
        """给定选中的 LLM 条目 id，返回 [它] + 池里其余 LLM 条目的端点（供单个 worker 内部故障转移）。
        池里的 agent 条目在这里被跳过（agent 不参与单 worker 的故障转移，只作为战队的一员整槽轮换）。"""
        ids = self._valid([primary_id] + list(self.routing.pool))
        if not ids:
            llm = self._llm_profiles()
            ids = [llm[0].id] if llm else []
        return [self.get(i).endpoint for i in ids if self.get(i)]

    def writeup_endpoints(self) -> list:
        """写题解用的有序端点：指定的题解模型（没指定就用解题默认模型），再拼上故障转移池。agent 条目跳过。"""
        ids = self._valid([self.routing.writeup or self.routing.solver] + list(self.routing.pool))
        if not ids:
            llm = self._llm_profiles()
            ids = [llm[0].id] if llm else []
        return [self.get(i).endpoint for i in ids if self.get(i)]

    def triage_endpoint(self) -> Optional[LLMEndpoint]:
        llm = self._llm_profiles()
        p = self.get_llm(self.routing.triage) or self.get_llm(self.routing.solver) or (llm[0] if llm else None)
        return p.endpoint if p else None

    def aux_endpoint(self, role: str) -> Optional[LLMEndpoint]:
        """规划（planner）/ 审查（reviewer）用的端点：指定的 profile > triage > solver > 第一个（都只认 LLM 条目）。"""
        p = self.get_llm(getattr(self.routing, role, "") or "")
        return p.endpoint if p else self.triage_endpoint()

    @classmethod
    def single(cls, solver: "LLMEndpoint", triage: Optional["LLMEndpoint"] = None) -> "Models":
        """从单一 solver/triage 端点构造（CLI/简单场景的兼容路径）。"""
        profs = [ModelProfile("solver", "Solver", solver)]
        routing = Routing(solver="solver", triage="solver")
        if triage is not None and triage is not solver:
            profs.append(ModelProfile("triage", "Triage", triage))
            routing.triage = "triage"
        return cls(profiles=profs, routing=routing)


@dataclass
class SwarmConfig:
    concurrency: int = 4
    max_steps: int = 80
    step_timeout: int = 90
    challenge_budget_usd: float = 0.0
    reinforce: bool = True
    history_tokens: int = 48000     # 单次会话对话历史的 token 上限（超出后从最旧的工具输出开始省略）
    reinforce_step_bonus: float = 1.5   # 增援 / 重试 / hard 题的这次会话多给多少倍步数（难题需要更长链路才收尾）
    total_budget_usd: float = 0.0   # 整场比赛的花费上限（0=不限），到了自动停止
    end_time: float = 0.0           # 比赛结束时间（Unix 秒，0=不设），到点自动停止
    endgame_minutes: float = 30.0   # 结束前多少分钟进入冲刺：不再开打没碰过的难题，所有在打的题都可以增援
    reinforce_after_minutes: float = 10.0   # 一道题打了这么久还没解出，就允许增援（不只限 hard）
    reinforce_after_failures: int = 1       # 一道题失败过这么多次，就允许增援
    schedule_by_points: bool = True # 领题顺序参考平台分值与解出队伍数
    auto_extract: bool = True       # 开打前把 zip / tar 附件自动解压到工作目录（有大小上限）
    events_max_rows: int = 200000   # 活动记录最多保留多少条（0=不限）
    events_max_days: float = 0      # 活动记录最多保留多少天（0=不限）
    reinforce_directions: bool = True       # 增援 / 重试开打前先用便宜模型分配一个和队友不同的方向
    agent_failover: bool = True             # 外部 agent 不可用 / 反复异常时，这道题转给模型库里的 LLM 接着打
    reinforce_max: int = 2                  # 同一道题最多同时有几个 worker 在打（含增援）
    multi_model_blitz: bool = False         # 多模型齐攻（默认关）：开后难题立刻多派不同模型并发同打，并把并发上限抬到战队规模
    reviewer_enabled: bool = True           # 定期审查在打的会话，打转时发换方向建议
    review_after_minutes: float = 8.0       # 会话开打满这么久才审查
    review_interval_minutes: float = 6.0    # 同一会话两次审查的最短间隔
    review_min_steps: int = 12              # 会话至少走了这么多步才审查


@dataclass
class RuntimeConfig:
    workdir: str = "./runs"
    db_path: str = "./ctfswarm.db"
    skill_dir: str = ""        # 额外的题型指南目录（多个用系统路径分隔符分隔）；留空只用内置指南
    shell_output_limit: int = 12000   # 单次工具输出进入对话的字符上限（超出保留头尾）
    shell: str = "auto"        # auto / bash / sh / powershell / cmd（auto 按平台自动选）


@dataclass
class SecurityConfig:
    """本机保护：高风险命令审批、提示注入提醒。"""
    approval: str = "local"         # off / local（只在命令直接跑在本机时审批）/ always
    approval_timeout: int = 600     # 秒：等这么久没人批就当拒绝
    approval_rules: list = field(default_factory=list)   # 额外规则 [{"pattern": 正则, "reason": 说明}]
    injection_guard: bool = True    # 输出/描述里出现疑似针对 AI 的指令时提醒 agent


@dataclass
class SandboxConfig:
    """命令沙箱：off=命令直接在本机执行；docker=每次尝试一个容器。"""
    mode: str = "off"
    image: str = "hawflag:latest"   # 用项目自带的 Dockerfile 构建：docker build -t hawflag .
    network: str = "full"            # none / full / target（只能连题目目标）
    user: str = ""                   # 容器里执行命令的用户；target 模式建议用镜像里的非 root 用户（自带镜像是 ctf）
    cpus: str = "2"
    memory: str = "2g"
    pids: int = 512
    docker: str = "docker"           # docker 命令（也可以填 podman）


@dataclass
class SyncConfig:
    """比赛中定时与平台同步：新题入库、队友已解自动标记、平台新放的 hint 推给在打的 agent。"""
    enabled: bool = False
    interval: int = 120        # 秒
    auto_import: bool = True
    detail_budget: int = 5     # 每轮最多额外查看几道（非正在打的）题的详情找新 hint；0=全部


@dataclass
class WriteupConfig:
    """题解：题目解出后按解题记录整理一份 Markdown 题解（见 writeup.py）。"""
    auto: bool = False         # 解出后自动生成（网页控制台默认开启，见 webconfig.DEFAULTS）
    langs: list = field(default_factory=lambda: ["zh"])   # 自动生成哪些语言：zh / en / ja / ko


@dataclass
class CTFdConfig:
    base_url: str
    token: str

    @classmethod
    def from_dict(cls, d: dict) -> Optional["CTFdConfig"]:
        if not d or not d.get("base_url"):
            return None
        token = os.environ.get(d.get("token_env", "CTFD_TOKEN"), "")
        return cls(base_url=d["base_url"], token=token)


@dataclass
class Config:
    solver: LLMEndpoint
    triage: LLMEndpoint
    swarm: SwarmConfig
    runtime: RuntimeConfig
    flag_regex: str = r"(flag|FLAG|ctf|CTF)\{[^}]{1,200}\}"
    ctfd: Optional[CTFdConfig] = None
    root: Path = field(default_factory=Path.cwd)
    sync: SyncConfig = field(default_factory=SyncConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    vps: "VpsConfig" = field(default_factory=lambda: __import__("hawflag.vps", fromlist=["VpsConfig"]).VpsConfig())
    notify: list = field(default_factory=list)   # 推送渠道配置 list[dict]，见 notify.py
    writeup: WriteupConfig = field(default_factory=WriteupConfig)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "Config":
        path = Path(path)
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f)

        llm = raw.get("llm", {})
        solver = LLMEndpoint.from_dict(llm["solver"])
        triage_d = llm.get("triage")
        triage = LLMEndpoint.from_dict(triage_d) if triage_d else solver

        swarm_d = raw.get("swarm", {})
        swarm = SwarmConfig(
            concurrency=int(swarm_d.get("concurrency", 4)),
            max_steps=int(swarm_d.get("max_steps", 80)),
            step_timeout=int(swarm_d.get("step_timeout", 90)),
            history_tokens=int(swarm_d.get("history_tokens", 48000)),
            reinforce_step_bonus=float(swarm_d.get("reinforce_step_bonus", 1.5) or 1.5),
            multi_model_blitz=bool(swarm_d.get("multi_model_blitz", False)),
            challenge_budget_usd=float(swarm_d.get("challenge_budget_usd", 0.0)),
            reinforce=bool(swarm_d.get("reinforce", True)),
            reinforce_directions=bool(swarm_d.get("reinforce_directions", True)),
            agent_failover=bool(swarm_d.get("agent_failover", True)),
            reinforce_max=max(1, min(8, int(swarm_d.get("reinforce_max", 2) or 2))),
            reviewer_enabled=bool(swarm_d.get("reviewer_enabled", True)),
            review_after_minutes=float(swarm_d.get("review_after_minutes", 8)),
            review_interval_minutes=float(swarm_d.get("review_interval_minutes", 6)),
            review_min_steps=int(swarm_d.get("review_min_steps", 12)),
        )

        rt_d = raw.get("runtime", {})
        root = path.resolve().parent
        runtime = RuntimeConfig(
            workdir=str((root / rt_d.get("workdir", "./runs")).resolve()),
            db_path=str((root / rt_d.get("db_path", "./ctfswarm.db")).resolve()),
            skill_dir=str((root / rt_d["skill_dir"]).resolve()) if rt_d.get("skill_dir") else "",
            shell_output_limit=int(rt_d.get("shell_output_limit", 12000)),
            shell=str(rt_d.get("shell", "auto")),
        )


        flag_regex = raw.get("flag", {}).get("regex", cls.flag_regex)
        ctfd = CTFdConfig.from_dict(raw.get("ctfd", {}))
        return cls(
            solver=solver, triage=triage, swarm=swarm, runtime=runtime,
            flag_regex=flag_regex, ctfd=ctfd, root=root,
            notify=list(raw.get("notify", []) or []),
        )
