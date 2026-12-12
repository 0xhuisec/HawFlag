"""Swarm 引擎：asyncio 并行调度多个 solver，动态增援卡住的难题。

流程：
  1) coordinator 批量三角测量（题型/难度/优先级）
  2) N 个 worker 协程并行：各自领一道未解的题去打
  3) 无新题可领且开启 reinforce → 空闲 worker 去增援 running 的难题
  4) 全部 solved / giveup（且非常驻模式）或用户停止 → 结束；增援者在别人解出后立即止损
"""
from __future__ import annotations

import asyncio
import inspect
import logging
import math
import os
import shutil
import time

from .agents.coordinator import triage_all
from .agents import planner, reviewer
from . import attachments, writeup
from .agents.solver import solve_challenge
from .agents.external import AgentClient, run_external
from .blackboard import Blackboard
from .config import Config, LLMEndpoint, Models
from .platforms import build_platform
from .llm import LLMClient, LLMUnavailableError, MalformedResponseError, PooledLLMClient
from .models import INTERRUPT_REASONS, Challenge, Status
from .skills.loader import SkillLoader
from .notify import Notifier
from .platforms.sync import rate_limited, sync_once
from .recommend import recommend
from .sandbox import DockerSandbox, SandboxError, docker_status, parse_targets, remove_leftovers, workspace_key
from .tools.core import build_core_tools
from .tools.media import build_media_tools
from .tools.registry import ToolRegistry
from .tools.sessions import build_session_tools

log = logging.getLogger("hawflag.engine")

_ACTIVE_STATES = (Status.PENDING, Status.TRIAGED, Status.STUCK, Status.RUNNING)
MAINTENANCE_INTERVAL = 3600   # 秒：活动记录清理等维护任务的间隔
AUTO_ROUTING_INTERVAL = 600   # 秒：自动选模型模式下按战绩刷新路由的间隔


def schedule_score(c: Challenge, max_points: int, max_solves: int, use_points: bool = True) -> float:
    """领题顺序：三角测量的优先级为主；平台给了分值/解出队伍数时再加分——
    分值越高越值得打；解出的队伍越多，通常越容易（对数缩放，避免一道题压过其它所有信号）。"""
    s = float(c.priority)
    if use_points:
        if c.points > 0 and max_points > 0:
            s += 20.0 * c.points / max_points
        if c.solves >= 0 and max_solves > 0:
            s += 20.0 * math.log1p(c.solves) / math.log1p(max_solves)
    return s


def _accepts_kw(fn, name: str) -> bool:
    """fn 能不能收这个关键字参数（显式参数或 **kwargs）。看不出来时按不能收处理。"""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def prioritize_live(endpoints: list, down_until: dict, now: float, ep_key) -> list:
    """把眼下在退避中（_ep_down）的模型端点稳定地排到最后：健康的先试、坏的留作最后的故障转移。
    全都在退避中时保持原样——宁可试一个可能没好的，也不把这道题搁置。"""
    live = [e for e in endpoints if down_until.get(ep_key(e), 0) <= now]
    down = [e for e in endpoints if down_until.get(ep_key(e), 0) > now]
    return live + down


class Swarm:
    def __init__(self, config: Config, bb: Blackboard, models: Models | None = None,
                 platforms: dict | None = None, persistent: bool = False):
        self.cfg = config
        self.bb = bb
        # 多模型：用 Models 做路由；未传则从单一 solver/triage 端点兼容构造
        self.models = models or Models.single(config.solver, config.triage)
        self._client_cache: dict[tuple, LLMClient] = {}
        self.skills = SkillLoader(config.runtime.skill_dir)
        self.registry = ToolRegistry()
        for t in build_core_tools() + build_session_tools() + build_media_tools():
            self.registry.register(t)
        self.notifier = Notifier(getattr(config, "notify", []))
        # 平台连接：{conn_id: 连接配置}；按题目的 platform_conn 实例化适配器（缓存）
        self.platforms = platforms or {}
        self._plat_cache: dict = {}
        self._stop = False
        # persistent=True（Web 控制台）：题全部结束后 worker 也不退出，继续等新加的题，直到用户停止
        self.persistent = persistent
        self._active = 0            # 正在打题的 worker 数
        self._abort: dict = {}      # cid -> 请求中止的时间戳（只中止在此之前开始的会话）
        self.last_sync: dict = {}   # 最近一次平台同步的摘要（给页面看）
        # 正在进行的解题会话：每次会话是一个独立 task，停止/中止/暂停/别人已解出时直接取消它，
        # 不用等当前这条（可能很长的）命令跑完；取消时 run_shell 会把整组进程杀掉。
        self._live: dict = {}        # cid -> {task: 开始时间}
        self._interrupts: dict = {}  # task -> 中断原因（stopped / aborted / paused / solved_elsewhere）
        self._wake: asyncio.Event | None = None   # 停止时叫醒空闲 worker（在 run() 里创建，绑定当前事件循环）
        self.halted = ""            # 自动停止的原因（time / budget），给页面显示
        self.workers: dict = {}     # worker 实时状态（页面"Worker 实时面板"）
        self._sync_state: dict = {}  # 平台同步的轮转位置
        self._sync_backoff = 1       # 平台限流时把同步间隔成倍拉长
        self._prep_locks: dict = {}  # cid -> 锁：同一道题的附件拷贝 / 解压不并发（增援时两个 worker 同时开打）
        self._prep_fails: dict = {}  # cid -> 准备工作目录连续失败的次数（附件坏了重试也没用，到上限就放弃）
        self._ep_down: dict = {}     # 模型端点 -> 不可用到什么时候（这期间不派题给只能用它的题）
        self._ep_backoff: dict = {}  # 模型端点 -> 当前退避秒数（连续不可用时翻倍，恢复正常后清零）
        self._ep_marked: dict = {}   # 模型端点 -> 最近一次被标成不可用的时间
        self._writeup_tasks: set = set()   # 解出后自动生成题解的后台任务
        self._untriaged: set = set()       # 还没分类就被领走的题，分类循环会补上
        self._agent_clients: list = []     # 外部 agent 每次尝试一个记账客户端：结束时的 Token 汇总要算上它们
        self._aux_cache: dict[tuple, LLMClient] = {}   # 规划 / 审查用的客户端（只试一次，不长时间重试退避）
        self._reviewed: dict = {}          # attempt_id -> 上次审查的时间（同一会话按间隔审查，不重复刷）
        self._agent_failed: dict = {}      # 题目 id -> 外部 agent 在这道题上异常结束的次数（到了就转给 LLM）

    IDLE_POLL = 2.0
    REVIEW_POLL = 30.0      # 秒：审查循环多久看一次在打的会话
    REVIEW_TRACE = 20       # 审查时带上被审查会话最近多少条轨迹
    OPENING_TRIAGE_TIMEOUT = 45
    MAX_ATTEMPTS = 3   # 一道题反复打不出的上限，到了标 giveup，避免无限重领

    def _platform_for(self, challenge):
        conn_id = challenge.platform_conn
        if not conn_id or conn_id not in self.platforms:
            return None
        if conn_id not in self._plat_cache:
            self._plat_cache[conn_id] = build_platform(self.platforms[conn_id])
        return self._plat_cache[conn_id]

    # ---- 模型客户端：按端点缓存 LLMClient，按路由组装故障转移池 ----
    def _client_for(self, ep: LLMEndpoint) -> LLMClient:
        sig = (ep.base_url, ep.model, ep.api_key)
        c = self._client_cache.get(sig)
        if c is None:
            c = LLMClient(ep)
            self._client_cache[sig] = c
        return c

    def _pool_for(self, endpoints: list) -> PooledLLMClient:
        if not endpoints:  # 极端兜底：用 triage 或第一个 profile
            ep = self.models.triage_endpoint()
            endpoints = [ep] if ep else []
        return PooledLLMClient([self._client_for(e) for e in endpoints])

    @property
    def triage_client(self) -> PooledLLMClient:
        ep = self.models.triage_endpoint()
        return self._pool_for([ep] if ep else [])

    def _has_llm(self) -> bool:
        """模型库里有没有 LLM 条目（只配了外部 agent 时没有：分类 / 规划 / 审查 / 题解都跳过）。"""
        return self.models.triage_endpoint() is not None

    def _aux_client(self, role: str):
        """规划（planner）/ 审查（reviewer）用的客户端：Routing.planner / reviewer > triage > solver。
        每次调用新建一个池（池上的 session_* 就是这一次调用的用量，用来记账）；底层客户端按端点缓存。
        只试一次、不退避重试：规划 / 审查是锦上添花，模型有问题就直接跳过，不能拖住开打。"""
        ep = self.models.aux_endpoint(role)
        if ep is None:
            return None
        sig = (ep.base_url, ep.model, ep.api_key)
        c = self._aux_cache.get(sig)
        if c is None:
            c = LLMClient(ep, max_retries=1)
            self._aux_cache[sig] = c
        return PooledLLMClient([c])

    async def _record_aux(self, kind: str, cid: int, client) -> None:
        """把规划 / 审查调用的花费记进黑板（计入整场预算和这道题的花费）。"""
        try:
            pt = int(getattr(client, "session_prompt", 0) or 0)
            ct = int(getattr(client, "session_completion", 0) or 0)
            cost = float(getattr(client, "session_cost", 0.0) or 0.0)
            if pt or ct or cost:
                model = getattr(client, "main_model", "") or ""
                await self.bb.add_aux_cost(kind, cid, model if isinstance(model, str) else "", pt, ct, cost)
        except Exception as e:  # noqa: BLE001 - 记账失败不影响解题
            log.warning("记录%s花费失败: %s", kind, e)

    def _usage(self) -> dict:
        cs = list(self._client_cache.values()) + list(self._aux_cache.values()) + self._agent_clients
        return {"prompt": sum(c.total_prompt for c in cs),
                "completion": sum(c.total_completion for c in cs)}

    def interrupt(self, cid: int, reason: str) -> int:
        """立即中断某道题正在进行的所有会话（reason 记入尝试记录，不计失败次数）。返回中断的会话数。"""
        n = 0
        current = asyncio.current_task()
        for task in list(self._live.get(cid, {})):
            if task.done() or task in self._interrupts:
                continue
            self._interrupts[task] = reason
            if task is not current:     # 由会话自己触发（如每步检查发现整场预算用完）时不取消自己，正常返回即可
                task.cancel()
            n += 1
        return n

    def _live_cost(self, cid: int | None = None) -> float:
        groups = [self._live.get(cid, {})] if cid is not None else list(self._live.values())
        clients = {id(cl): cl for g in groups for _, cl in g.values()}
        return sum(getattr(cl, "session_cost", 0.0) for cl in clients.values())

    def _endgame(self) -> bool:
        sw = self.cfg.swarm
        end, mins = float(getattr(sw, "end_time", 0) or 0), float(getattr(sw, "endgame_minutes", 0) or 0)
        return end > 0 and mins > 0 and 0 < end - time.time() <= mins * 60

    async def _check_global(self) -> str:
        """整场比赛层面的自动停止：比赛时间到了，或整场花费达到上限。返回停止原因（空=继续）。"""
        if self.halted:
            return self.halted
        sw = self.cfg.swarm
        end = float(getattr(sw, "end_time", 0) or 0)
        if end > 0 and time.time() >= end:
            return await self._halt("time", "比赛时间已到")
        total = float(getattr(sw, "total_budget_usd", 0) or 0)
        if total > 0:
            spent = await self.bb.total_cost() + self._live_cost()
            if spent >= total:
                return await self._halt("budget", f"整场估算花费 ${spent:.2f} 达到上限 ${total:g}")
        return ""

    async def _halt(self, kind: str, msg: str) -> str:
        if not self.halted:
            self.halted = kind
            log.warning("自动停止：%s", msg)
            await self.bb.add_event("system", "note", f"自动停止：{msg}")
            await self._notify("halted", "自动停止解题", msg)
            self.stop()
        return self.halted

    def abort(self, cid: int) -> None:
        """中止某道题当前所有会话（不计失败次数，题目回到待打）。"""
        self._abort[cid] = time.time()
        self.interrupt(cid, "aborted")

    async def _notify(self, event: str, title: str, text: str = "", challenge=None, flag: str = "") -> None:
        try:
            sent = await self.notifier.notify(event, title, text, challenge=challenge, flag=flag)
            for channel_id, mid in sent or []:
                if challenge is not None:
                    await self.bb.record_notify_msg(channel_id, mid, challenge.id)
        except Exception as e:  # noqa: BLE001 - 推送失败绝不影响解题
            log.warning("推送失败: %s", e)

    def _notifier_for(self, challenge):
        async def send(event: str, title: str, text: str = ""):
            await self._notify(event, title, text, challenge)
        return send

    def stop(self) -> None:
        """请求停止：立即中断所有在跑的会话（正在执行的命令连同子进程一起杀掉），空闲 worker 立即退出。"""
        self._stop = True
        for cid in list(self._live):
            self.interrupt(cid, "stopped")
        if self._wake is not None:
            self._wake.set()

    async def _idle_wait(self) -> None:
        if self._wake is None:
            await asyncio.sleep(self.IDLE_POLL)
            return
        try:
            await asyncio.wait_for(self._wake.wait(), timeout=self.IDLE_POLL)
        except asyncio.TimeoutError:
            pass

    def _prepare_workdir(self, c: Challenge) -> None:
        workdir = os.path.join(self.cfg.runtime.workdir, f"c{c.id}")
        os.makedirs(workdir, exist_ok=True)
        # 把附件拷进工作目录，隔离原始文件
        if c.files_dir and os.path.isdir(c.files_dir):
            for name in os.listdir(c.files_dir):
                src = os.path.join(c.files_dir, name)
                dst = os.path.join(workdir, name)
                if os.path.exists(dst):
                    continue
                try:
                    if os.path.isdir(src):
                        shutil.copytree(src, dst)
                    else:
                        shutil.copy2(src, dst)
                except Exception as e:  # noqa: BLE001
                    log.warning("拷贝附件失败 %s: %s", src, e)
                    continue
                if getattr(self.cfg.swarm, "auto_extract", True) and os.path.isfile(dst):
                    self._auto_extract(dst)

    def _auto_extract(self, path: str) -> None:
        """zip / tar 附件解压到 <名称>_extracted/（只做一次；有大小、数量上限和路径穿越防护）。"""
        dest = path + "_extracted"
        if os.path.exists(dest) or not attachments.list_archive(path, limit=1):
            return
        try:
            n = attachments.safe_extract(path, dest)
            log.info("自动解压 %s → %d 个文件", os.path.basename(path), n)
        except Exception as e:  # noqa: BLE001
            log.warning("自动解压失败 %s: %s", path, e)

    async def _next_assignment(self):
        """返回 (challenge, mode)；mode in {'claim','join'}；无则 None。"""
        if await self._check_global():
            return None, None
        challenges = await self.bb.list_challenges()
        endgame = self._endgame()
        # 路由到的模型（含故障转移池）全都暂时不可用的题先不派：别的题照常打，不让一个坏掉的模型拖住整个 swarm
        claimable = [c for c in challenges
                     if c.status in (Status.PENDING, Status.TRIAGED, Status.STUCK) and self._model_usable(c)]
        if endgame and claimable:
            # 冲刺阶段：从没碰过的难题大概率打不完，先不开
            counts = await self.bb.attempt_counts()
            claimable = [c for c in claimable if not (c.difficulty == "hard" and counts.get(c.id, 0) == 0)]
        use_points = bool(getattr(self.cfg.swarm, "schedule_by_points", True))
        max_points = max((c.points for c in challenges), default=0)
        max_solves = max((c.solves for c in challenges), default=0)
        claimable.sort(key=lambda c: (-schedule_score(c, max_points, max_solves, use_points), c.id))
        # 1) 先领没人打的（按调度分数）
        for c in claimable:
            if await self.bb.claim_challenge(c.id):
                if c.status == Status.PENDING:
                    # 还没分类就领走了（分类模型慢 / 限流，分类循环还在重试）：记下来，分类循环之后补上，
                    # 否则它离开 pending 后再也不会被分类，以后每次都按 unknown 打
                    self._untriaged.add(c.id)
                return c, "claim"
        # 2) 增援：值得多派一个 worker 的在打题目（原子 join，上限可配置，防并发超额）
        base_cap = max(1, int(getattr(self.cfg.swarm, "reinforce_max", 2) or 2))
        blitz = bool(getattr(self.cfg.swarm, "multi_model_blitz", False))
        if self.cfg.swarm.reinforce:
            for c in challenges:
                # 多模型齐攻（开关）：难题的并发上限抬到"战队规模"，让池里每个不同模型都能同时上
                cap = base_cap
                if blitz and c.difficulty == "hard":
                    cap = max(cap, min(8, len(self.models._team_ids(c.category, c.model_profile))))
                if (cap > 1 and c.status == Status.RUNNING and c.assigned < cap and self._model_usable(c)
                        and await self._wants_help(c, endgame)):
                    if await self.bb.join_challenge(c.id, cap=cap):
                        return c, "join"
        return None, None

    async def _wants_help(self, c: Challenge, endgame: bool) -> bool:
        """难题、冲刺阶段、打了很久还没出、或已经失败过的题，值得派第二个 worker 换个模型/思路。"""
        if c.difficulty == "hard" or endgame:
            return True
        sw = self.cfg.swarm
        mins = float(getattr(sw, "reinforce_after_minutes", 0) or 0)
        starts = [st for st, _ in self._live.get(c.id, {}).values()]
        if mins > 0 and starts and time.time() - min(starts) >= mins * 60:
            return True
        fails = int(getattr(sw, "reinforce_after_failures", 0) or 0)
        return fails > 0 and await self.bb.failed_attempts(c.id) >= fails

    def _all_settled(self, challenges: list[Challenge]) -> bool:
        return all(c.status in (Status.SOLVED, Status.GIVEUP) for c in challenges)

    def _stop_check(self, cid: int, client=None, started: float = 0.0, progress: dict | None = None):
        """给 agent 循环的每步检查：用户停止 / 人工中止或暂停 / 已被解出 / 超出单题预算 → 提前结束。
        （停止/中止/暂停平时由 interrupt() 立即生效，这里是兜底；预算只能在步与步之间判断。）"""
        budget = float(getattr(self.cfg.swarm, "challenge_budget_usd", 0) or 0)

        async def check():
            if progress is not None:
                progress["steps"] = progress.get("steps", 0) + 1
            if self._stop:
                return "stopped"
            if self._abort.get(cid, 0) > started:
                return "aborted"
            if await self._check_global():
                return "stopped"
            c = await self.bb.get_challenge(cid)
            if c is not None:
                if c.status == Status.SOLVED:
                    return "solved_elsewhere"
                if c.status == Status.PAUSED:
                    return "paused"
                if budget > 0:
                    # 算上同一道题所有在跑会话的花费（增援时两个 worker 一起花钱）
                    clients = {id(cl): cl for _, cl in self._live.get(cid, {}).values()}
                    if client is not None:
                        clients[id(client)] = client
                    live = sum(getattr(cl, "session_cost", 0.0) for cl in clients.values())
                    if await self.bb.spent_since_reset(cid) + live >= budget:
                        return "budget"
            return None
        return check

    def worker_snapshot(self) -> list:
        """给页面的 worker 实时状态（步数、花费在读取时现算）。"""
        now = time.time()
        out = []
        for name, w in sorted(self.workers.items()):
            d = {k: v for k, v in w.items() if k not in ("progress", "client")}
            if w.get("state") == "working":
                d["steps"] = (w.get("progress") or {}).get("steps", 0)
                d["cost"] = round(getattr(w.get("client"), "session_cost", 0.0), 4)
                d["elapsed"] = round(now - w.get("started", now), 1)
            out.append(d)
        return out

    def _on_tool(self, name: str):
        def cb(tool: str, args: dict):
            w = self.workers.get(name)
            if w is None:
                return
            if tool == "run_shell":
                what = "$ " + str(args.get("command", ""))
            elif tool in ("write_file", "read_file", "view_image"):
                what = f"{tool} {args.get('path', '')}"
            elif tool == "session_send":
                what = f"⇄ {args.get('id', '')} → {str(args.get('data', ''))[:60]}"
            elif tool == "submit_flag":
                what = "提交 flag"
            else:
                what = tool
            w["action"], w["action_at"] = what[:160], time.time()
        return cb

    async def refresh_auto_routing(self) -> dict:
        """自动模式：按最新战绩更新"题型→模型"（每次维护循环都会刷新）。"""
        r = self.models.routing
        if getattr(r, "auto", "off") != "auto":
            self.models.auto_by_category = {}
            return {}
        try:
            rec = recommend(await self.bb.model_stats(), self.models.profiles, r.auto_min_attempts, r.auto_goal)
        except Exception as e:  # noqa: BLE001
            log.warning("按战绩推荐模型失败: %s", e)
            return {}
        self.models.auto_by_category = {cat: v["profile"] for cat, v in rec.items()}
        if rec:
            log.info("按战绩自动选模型：%s", ", ".join(f"{k}→{v}" for k, v in self.models.auto_by_category.items()))
        return rec

    async def _worker(self, wid: int):
        name = f"solver-{wid}"
        self.workers[name] = {"name": name, "state": "idle"}
        try:
            await self._worker_loop(name)
        finally:
            self.workers[name] = {"name": name, "state": "exited"}

    async def _worker_loop(self, name: str):
        while not self._stop:
            c, mode = await self._next_assignment()
            if c is None:
                # 没活可领：非常驻模式下，全部结束、或已没有任何 worker 在打（不会再产生可领的题）就退出；
                # 否则继续等——别的 worker 失败释放的题、运行中新加的题都还需要人手
                if not self.persistent:
                    # 非常驻模式：已经没有可领或正在打的题（剩下的都已解出/放弃/暂停）就退出。
                    # 有题在 running 说明别的 worker 还在打，它失败释放后还需要人手，继续等。
                    cs = await self.bb.list_challenges()
                    if not any(x.status in _ACTIVE_STATES for x in cs):
                        return
                await self._idle_wait()
                continue
            self._active += 1
            try:
                await self._attack(name, c, mode)
            except Exception as e:  # noqa: BLE001 - 兜底：记下来继续领下一道，worker 不能因为一道题挂掉
                log.exception("[%s] 处理《%s》时出现意外错误: %s", name, c.name, e)
                try:
                    await self.bb.add_event(name, "help", f"处理这道题时出现意外错误：{e}", c.id)
                except Exception:  # noqa: BLE001
                    pass
                await asyncio.sleep(2)
            finally:
                self._active -= 1

    async def _attack(self, name: str, c: Challenge, mode: str) -> None:
        claimed_at = time.time()     # "中止"按这个时间算：准备附件 / 起沙箱期间点的中止也要生效
        # 拿到最新状态
        fresh = await self.bb.get_challenge(c.id)
        if not fresh or fresh.status in (Status.SOLVED, Status.PAUSED):
            # 已领取/增援过（assigned 已 +1），跳过前必须释放，否则计数泄漏
            await self.bb.release_challenge(c.id, solved=False)
            return
        budget = float(getattr(self.cfg.swarm, "challenge_budget_usd", 0) or 0)
        spent = await self.bb.spent_since_reset(fresh.id) if budget > 0 else 0.0
        if budget > 0 and spent >= budget:
            log.info("[%s] 《%s》已花费 $%.3f，达到单题预算，放弃", name, fresh.name, spent)
            await self.bb.release_challenge(fresh.id, solved=False, giveup=True)
            await self._notify("giveup", f"放弃《{fresh.name}》", f"达到单题预算 ${budget:g}", fresh)
            return
        # 拷贝 / 解压附件可能很慢（大压缩包），放到线程里做，不卡住其它 worker 和网页
        lock = self._prep_locks.setdefault(fresh.id, asyncio.Lock())
        try:
            async with lock:
                await asyncio.to_thread(self._prepare_workdir, fresh)
        except Exception as e:  # noqa: BLE001 - 附件损坏 / 磁盘问题：这次先不打，题目放回去
            log.exception("[%s] 准备《%s》的工作目录失败: %s", name, fresh.name, e)
            n = self._prep_fails[fresh.id] = self._prep_fails.get(fresh.id, 0) + 1
            giveup = n >= self.MAX_ATTEMPTS
            await self.bb.release_challenge(fresh.id, solved=False, giveup=giveup)
            await self.bb.add_event(name, "help", f"准备工作目录失败（附件损坏或磁盘问题？）：{e}"
                                    + ("；已连续失败多次，先放弃这道题，处理好附件后可以「重置重打」" if giveup else ""),
                                    fresh.id)
            if giveup:
                await self._notify("giveup", f"放弃《{fresh.name}》", f"准备工作目录失败：{e}", fresh)
            await asyncio.sleep(2)
            return
        attempt_id, sandbox, task = None, None, None
        try:
            # 按 单题指定 > 题型 > 默认 解析模型；增援的第 N 个 worker、以及第 N 次重试都轮到不同模型
            failures = await self.bb.failed_attempts(fresh.id)
            worker_index = max(0, fresh.assigned - 1) + failures
            # 难题 / 增援 / 重试：这次会话多给些步数。比赛里大量尝试都卡在 max_steps 却没收尾——
            # hard 题本来就需要更长的利用链，固定 40 步根本不够，反复撞墙重开只是空转烧 token。
            base_steps = int(self.cfg.swarm.max_steps)
            bonus = float(getattr(self.cfg.swarm, "reinforce_step_bonus", 1.5) or 1.0)
            step_budget = base_steps
            if bonus > 1.0 and (mode == "join" or failures > 0 or fresh.difficulty == "hard"):
                step_budget = int(base_steps * bonus)
            # 按 worker 槽位选模型：主用 + 故障转移池组成"战队"，增援 / 重试的第 N 个 worker 轮到池里不同的
            # 一个（池里现在也可以放外部 agent 强模型）。修复了"主用是 agent 时所有增援还用同一个 agent"的问题，
            # 也让"flash 主攻 + 强模型增援"这种真正的多模型解题成为可能。
            chosen = self.models.worker_profile(fresh.category, fresh.model_profile, worker_index)
            agent_prof = chosen if (chosen is not None and chosen.is_agent) else None
            if agent_prof is not None:
                why = self._agent_failover_reason(fresh, agent_prof)
                if why:
                    await self.bb.add_event(name, "note", f"{agent_prof.label} {why}，这次改用模型库里的 LLM 接着打", fresh.id)
                    agent_prof = None
            if agent_prof is not None:
                endpoints = [agent_prof.endpoint]
                client = AgentClient(agent_prof)
                self._agent_clients.append(client)
            else:
                # 选中的是 LLM：以它为主用，池里其余 LLM 作故障转移；agent 不可用降级时退回常规解析
                if chosen is not None and not chosen.is_agent:
                    endpoints = self.models.llm_failover(chosen.id, fresh.category, fresh.model_profile)
                else:
                    endpoints = self.models.resolve(fresh.category, fresh.model_profile, worker_index)
                # 眼下在退避中的端点（刚报过 llm_unavailable）排到最后：别每道题都先拿没额度/抽风的模型白试一遍
                endpoints = prioritize_live(endpoints, self._ep_down, time.time(), self._ep_key)
                if not endpoints:  # 没有任何可用模型 → 不是本题的问题，放弃并提示
                    log.error("[%s] 无可用模型，放弃《%s》", name, fresh.name)
                    await self.bb.release_challenge(fresh.id, solved=False, giveup=True)
                    return
                client = self._pool_for(endpoints)
            runner = agent_prof.agent.agent if agent_prof is not None else ""
            log.info("[%s] %s 《%s》(%s/%s) 用模型 %s%s", name,
                     "增援" if mode == "join" else "开打", fresh.name,
                     fresh.category, fresh.difficulty, endpoints[0].model,
                     f" (+{len(endpoints)-1}备用)" if len(endpoints) > 1 else "")
            # 增援 / 重试：先给这次会话分一个和队友、和之前失败尝试都不同的方向（失败就照旧自由发挥）。
            # 必须在 start_attempt 之前：这时 live_directions 里只有队友，没有自己
            direction = ""
            if getattr(self.cfg.swarm, "reinforce_directions", True) and (mode == "join" or failures > 0):
                direction = await self._plan_direction(name, fresh)
            started = time.time()
            attempt_id = await self.bb.start_attempt(fresh.id, name, endpoints[0].model, fresh.category,
                                                     runner=runner, direction=direction)
            progress = {"steps": 0}

            async def on_help(question: str):
                await self._notify("help", f"《{fresh.name}》求助", question, fresh)

            self.workers[name] = {"name": name, "state": "working", "challenge_id": fresh.id,
                                  "challenge": fresh.name, "category": fresh.category, "mode": mode,
                                  "model": endpoints[0].model, "attempt_id": attempt_id, "started": started,
                                  "max_steps": step_budget, "direction": direction, "runner": runner,
                                  "action": "", "action_at": 0, "progress": progress, "client": client}
            sandbox = None
            sb_cfg = getattr(self.cfg, "sandbox", None)
            if sb_cfg is not None and sb_cfg.mode == "docker":
                key = workspace_key(os.path.abspath(self.cfg.runtime.db_path))
                sandbox = DockerSandbox(sb_cfg, f"ctfswarm-{key}-c{fresh.id}-a{attempt_id}",
                                        os.path.abspath(os.path.join(self.cfg.runtime.workdir, f"c{fresh.id}")),
                                        os.path.abspath(fresh.files_dir) if fresh.files_dir else "",
                                        parse_targets(fresh.remote or fresh.description), ws_key=key)
                try:
                    await sandbox.start()
                except SandboxError as e:
                    # 沙箱起不来是环境问题，不算这道题的失败：停下整个 swarm 并提示
                    await self.bb.finish_attempt(attempt_id, "stopped", 0, 0, 0, 0.0, False)
                    await self.bb.release_challenge(fresh.id, solved=False)
                    self.workers[name] = {"name": name, "state": "idle"}
                    await self._halt("sandbox", str(e))
                    return
            if agent_prof is not None:
                # 外部 agent：停止检查会被频繁轮询，步数由运行器按工具调用次数自己记（不传 progress 给检查函数）
                task = asyncio.ensure_future(run_external(
                    fresh, self.cfg, self.bb, agent_prof, client, self.registry, self.skills, name,
                    platform=self._platform_for(fresh), should_stop=self._stop_check(fresh.id, client, claimed_at),
                    on_help=on_help, attempt_id=attempt_id, on_tool=self._on_tool(name),
                    notify=self._notifier_for(fresh), sandbox=sandbox, direction=direction, progress=progress))
            else:
                extra = {"direction": direction} if direction and _accepts_kw(solve_challenge, "direction") else {}
                if step_budget != base_steps and _accepts_kw(solve_challenge, "max_steps"):
                    extra["max_steps"] = step_budget
                task = asyncio.ensure_future(solve_challenge(
                    fresh, self.cfg, self.bb, client,
                    self.registry, self.skills, name, platform=self._platform_for(fresh),
                    should_stop=self._stop_check(fresh.id, client, claimed_at, progress), on_help=on_help,
                    attempt_id=attempt_id, on_tool=self._on_tool(name), notify=self._notifier_for(fresh),
                    sandbox=sandbox, **extra))
        except BaseException as e:
            # 领到题之后、解题任务起来之前出的任何错（模型路由、建沙箱、解析题目地址……）都要把题放回去：
            # 以前这里的异常只会被外层记一条日志，题目永远卡在"进行中"、尝试记录也不结束。
            self.workers[name] = {"name": name, "state": "idle"}
            if sandbox is not None:
                try:
                    await asyncio.shield(sandbox.close())
                except Exception:  # noqa: BLE001
                    pass
            if attempt_id is not None:
                await self.bb.finish_attempt(attempt_id, "stopped", 0, 0, 0, 0.0, False)
            if not isinstance(e, Exception):                # 被取消（服务退出）：放回去再继续往上抛
                await self.bb.release_challenge(fresh.id, solved=False)
                raise
            log.exception("[%s] 开打《%s》前的准备出错: %s", name, fresh.name, e)
            n = self._prep_fails[fresh.id] = self._prep_fails.get(fresh.id, 0) + 1
            giveup = n >= self.MAX_ATTEMPTS
            await self.bb.release_challenge(fresh.id, solved=False, giveup=giveup)
            await self.bb.add_event(name, "help", f"开打前的准备出错：{e}"
                                    + ("；已连续失败多次，先放弃这道题" if giveup else ""), fresh.id)
            await asyncio.sleep(2)
            return
        self._prep_fails.pop(fresh.id, None)
        live = self._live.setdefault(fresh.id, {})
        live[task] = (started, client)
        result = None
        outer_cancelled = False
        try:
            result = await task
            reason = result.done_reason
        except asyncio.CancelledError:
            reason = self._interrupts.get(task)
            if reason is None:
                # 不是定向中断，而是整个 worker 被取消（服务退出 / Ctrl+C）：记账后继续往上抛
                reason, outer_cancelled = "stopped", True
        except (LLMUnavailableError, MalformedResponseError) as e:
            # 模型服务的问题（断网 / 限流 / 5xx / Key 失效 / 返回 200 却不是聊天回复）：
            # 不算这道题失败，会话存档留着，退避后接着打。否则中转短暂抽风几秒，整个题板就都被判放弃了
            reason = "llm_unavailable"
            await self._llm_unavailable(name, endpoints, e)
        except Exception as e:  # noqa: BLE001
            log.exception("[%s] 解题异常: %s", name, e)
            reason = "error"
        finally:
            live.pop(task, None)
            if not live:
                self._live.pop(fresh.id, None)
            self._interrupts.pop(task, None)
            self.workers[name] = {"name": name, "state": "idle"}
            if sandbox is not None:
                await asyncio.shield(sandbox.close())   # 删除这次尝试的容器（连同里面的后台进程）
        try:
            await self._settle(name, fresh, client, endpoints, attempt_id, reason, result, progress)
        finally:
            if outer_cancelled:
                raise asyncio.CancelledError()

    async def _plan_direction(self, name: str, c: Challenge) -> str:
        """调规划模型分方向，返回给 solver 的方向文字（空=自由发挥）。任何失败都返回空，不影响开打。"""
        try:
            if await self._check_global():          # 整场时间 / 预算到了：不再花钱规划
                return ""
            client = self._aux_client("planner")
            if client is None:
                return ""
            digests = [a for a in await self.bb.attempts_for(c.id, limit=10) if a.digest][:3]
            findings = await self.bb.list_findings(c.id)
            mates = await self.bb.live_directions(c.id)
            rejected = await self.bb.rejected_flags(c.id)
            try:
                plan = await planner.propose_direction(client, c, digests, findings, mates, rejected)
            finally:
                await self._record_aux("plan", c.id, client)
            text = planner.format_plan(plan)
            if text:
                await self.bb.add_event(name, "direction", text, c.id)
                log.info("[%s] 《%s》分到方向：%s", name, c.name, plan.get("direction", ""))
            return text
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - 规划是附加功能，出错照旧开打
            log.warning("[%s] 给《%s》规划方向出错，照旧自由发挥: %s", name, c.name, e)
            return ""

    # ---- 审查：定期看一眼在打的会话，打转时发换方向建议（只建议，不强行终止）----
    async def _review_loop(self):
        while not self._stop:
            try:
                await self._review_round()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("审查循环异常: %s", e)
            for _ in range(max(1, int(self.REVIEW_POLL))):
                if self._stop:
                    return
                await asyncio.sleep(1)

    async def _review_round(self) -> None:
        sw = self.cfg.swarm
        if not getattr(sw, "reviewer_enabled", True) or self._stop or self.halted:
            return
        now = time.time()
        after = max(0.0, float(getattr(sw, "review_after_minutes", 8) or 0)) * 60
        interval = max(60.0, float(getattr(sw, "review_interval_minutes", 6) or 0) * 60)
        min_steps = int(getattr(sw, "review_min_steps", 12) or 0)
        live: set = set()
        due = []
        for name, w in list(self.workers.items()):
            if w.get("state") != "working" or not w.get("attempt_id"):
                continue
            aid = w["attempt_id"]
            live.add(aid)
            if w.get("runner"):                      # 外部 agent 的会话暂不审查
                continue
            if now - float(w.get("started", now)) < after:
                continue
            if int((w.get("progress") or {}).get("steps", 0)) < min_steps:
                continue
            last = self._reviewed.get(aid)
            if last is not None and now - last < interval:
                continue
            due.append((name, dict(w)))
        # 已经结束的会话不再记着
        self._reviewed = {k: v for k, v in self._reviewed.items() if k in live}
        for name, w in due:
            if self._stop or not getattr(self.cfg.swarm, "reviewer_enabled", True):
                return
            if await self._check_global():
                return
            self._reviewed[w["attempt_id"]] = time.time()   # 先记上：这次审查失败也要等一个间隔再试
            await self._review_one(name, w)

    async def _review_one(self, name: str, w: dict) -> None:
        cid, aid = w.get("challenge_id"), w.get("attempt_id")
        try:
            c = await self.bb.get_challenge(cid)
            if c is None or c.status != Status.RUNNING:
                return
            mine = next((d for d in await self.bb.live_directions(cid) if d.get("attempt_id") == aid), None)
            if mine is None or mine.get("runner"):       # 会话已经结束 / 是外部 agent
                return
            client = self._aux_client("reviewer")
            if client is None:
                return
            started = float(w.get("started", 0) or 0)
            events = await self.bb.recent_events(challenge_id=cid, limit=200)
            trace = [e for e in reversed(events)
                     if e.agent == name and e.type in reviewer.TRACE_TYPES and e.created_at >= started]
            trace = trace[-self.REVIEW_TRACE:]
            findings = await self.bb.list_findings(cid)
            digests = [a for a in await self.bb.attempts_for(cid, limit=10) if a.digest and a.id != aid][:3]
            meta = {"agent": name, "model": w.get("model", ""),
                    "steps": int((w.get("progress") or {}).get("steps", 0)),
                    "elapsed": time.time() - started if started else 0}
            try:
                res = await reviewer.review(client, c, meta, trace, findings, digests, mine.get("direction", ""))
            finally:
                await self._record_aux("review", cid, client)
            if res is None:
                return
            verdict, advice, reason = res["verdict"], res.get("advice", ""), res.get("reason", "")
            text = f"{name}：{reviewer.VERDICT_LABELS.get(verdict, verdict)}"
            if reason:
                text += f" — {reason}"
            if advice:
                text += f"\n建议：{advice}"
            await self.bb.add_event("reviewer", "review", text, cid)
            log.info("[reviewer] 《%s》%s", c.name, text.replace("\n", " "))
            if verdict == "on_track":
                return
            cur = self.workers.get(name) or {}
            if cur.get("state") != "working" or cur.get("attempt_id") != aid:
                return                                   # 审查期间会话已经结束，建议不用发了
            if verdict == "stop":
                hint = ("审查员认为当前这条路希望不大" + (f"：{advice}" if advice else "")
                        + "。如果你也这么判断，记下走不通的方向，总结后 give_up。")
            else:
                hint = advice or "审查员认为你在原地打转，换一个切入点。"
            # 提示按题目发：同一道题的队友也会看到，写明是给谁的
            await self.bb.add_hint(cid, f"（给 {name}）{hint}", source="reviewer")
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - 审查是附加功能，出错跳过
            log.warning("审查 %s（题目 %s）出错，跳过: %s", name, cid, e)

    LLM_BACKOFF_MIN, LLM_BACKOFF_MAX = 30.0, 300.0

    @staticmethod
    def _ep_key(ep) -> tuple:
        return (getattr(ep, "base_url", ""), getattr(ep, "model", ""))

    AGENT_FAILOVER_AFTER = 1     # 外部 agent 在同一道题上异常结束这么多次后，转给 LLM

    def _fallback_llm(self, c: Challenge) -> list:
        """外部 agent 用不了时可以顶上的 LLM 端点（有 Key、眼下没在退避的）。"""
        if not getattr(self.cfg.swarm, "agent_failover", True):
            return []
        now = time.time()
        return [e for e in self.models.resolve(c.category, c.model_profile, 0)
                if getattr(e, "api_key", "") and self._ep_down.get(self._ep_key(e), 0) <= now]

    def _agent_failover_reason(self, c: Challenge, ap) -> str:
        """这道题本来路由到外部 agent：现在该不该改用 LLM。返回原因（空=照常用 agent）。"""
        if not self._fallback_llm(c):
            return ""
        if self._ep_down.get(self._ep_key(ap.endpoint), 0) > time.time():
            return "暂时不可用"
        n = self._agent_failed.get(c.id, 0)
        return f"在这道题上已经异常结束 {n} 次" if n >= self.AGENT_FAILOVER_AFTER else ""

    def _model_usable(self, c: Challenge) -> bool:
        """这道题路由到的模型（主用 + 故障转移池）里还有没有眼下可用的。"""
        ap = self.models.resolve_agent(c.category, c.model_profile)
        eps = [ap.endpoint] if ap is not None else self.models.resolve(c.category, c.model_profile, 0)
        now = time.time()
        if not eps or any(self._ep_down.get(self._ep_key(e), 0) <= now for e in eps):
            return True
        return ap is not None and bool(self._fallback_llm(c))     # agent 不可用，但有 LLM 可以顶上

    async def _llm_unavailable(self, name: str, endpoints: list, err: Exception) -> None:
        """这次用到的模型全都不可用：这些模型一段时间内不再派题（连续出现时翻倍，最长 5 分钟）。
        只影响路由到它们的题，其它题照常打。"""
        now, fresh = time.time(), []
        for ep in endpoints:
            k = self._ep_key(ep)
            if self._ep_down.get(k, 0) > now:
                continue                            # 已经在退避中（别的 worker 先报了）
            b = min(self.LLM_BACKOFF_MAX, max(self.LLM_BACKOFF_MIN, self._ep_backoff.get(k, 0) * 2))
            self._ep_backoff[k], self._ep_down[k], self._ep_marked[k] = b, now + b, now
            fresh.append((ep, b))
        if not fresh:
            return
        text = str(err)[:300]
        auth = any(f"HTTP {c}" in text for c in (401, 403, 404))
        names = "、".join(f"{getattr(ep, 'model', '?')}" for ep, _ in fresh)
        msg = (f"模型 {names} 不可用，{int(max(b for _, b in fresh))} 秒内不再派题给只能用它的题"
               + ("（像是 API Key 或模型名不对，去配置页检查）" if auth else "") + f"：{text}")
        log.warning("[%s] %s", name, msg)
        try:
            await self.bb.add_event("swarm", "help", msg)
        except Exception:  # noqa: BLE001
            pass

    async def _settle(self, name, fresh: Challenge, client, endpoints, attempt_id, reason, result, progress):
        """一次会话结束后的记账：尝试记录、释放题目、放弃判定、推送。"""
        if reason != "llm_unavailable" and client.session_prompt:
            last_ok = getattr(client, "last_ok", {}) or {}
            for ep in endpoints:
                # 只有在被标成"不可用"之后又正常回复过，才算恢复、退避清零。
                # 这个会话在模型出问题之前用过它不算：否则刚设的退避马上被清掉，题又被派给坏掉的模型。
                k = self._ep_key(ep)
                if last_ok.get(getattr(ep, "model", ""), 0) > self._ep_marked.get(k, 0):
                    self._ep_backoff.pop(k, None)
                    self._ep_down.pop(k, None)
                    self._ep_marked.pop(k, None)
        if isinstance(client, AgentClient):
            # 外部 agent 自己出的问题（重开会话也没救回来）：记下来，下次这道题转给 LLM
            if reason in ("agent_error", "error"):
                self._agent_failed[fresh.id] = self._agent_failed.get(fresh.id, 0) + 1
            elif reason == "solved":
                self._agent_failed.pop(fresh.id, None)
        solved = reason == "solved"
        await self.bb.finish_attempt(
            attempt_id, reason=reason[:200], steps=result.steps if result else progress.get("steps", 0),
            prompt_tokens=client.session_prompt, completion_tokens=client.session_completion,
            cost_usd=client.session_cost, solved=solved,
            digest=(getattr(result, "digest", "") or "") if result else "", model=client.main_model)

        if solved:
            flag = result.final_text
            await self.bb.release_challenge(fresh.id, solved=True, flag=flag, solved_by=client.main_model)
            self.interrupt(fresh.id, "solved_elsewhere")    # 立刻停掉还在打同一题的其他 worker
            log.info("[%s] 《%s》解出 flag=%s", name, fresh.name, flag)
            await self._notify("solved", f"解出《{fresh.name}》",
                               f"{fresh.category} · 模型 {client.main_model} · {result.steps} 步 · "
                               f"${client.session_cost:.3f}", fresh, flag=flag)
            self._spawn_writeup(fresh.id)
            return
        if reason in INTERRUPT_REASONS:
            # 不是本 worker 的失败：只释放，不计失败次数（solved/paused 状态由 SQL 保持）
            await self.bb.release_challenge(fresh.id, solved=False)
            log.info("[%s] 《%s》提前结束: %s", name, fresh.name, reason)
            return
        # 失败次数存在库里（自上次重置以来），到上限写终态 giveup（不再重领，保证收敛）。
        # 模型主动放弃时：若池里还有别的模型可轮换，就算一次失败让下个模型换思路再试；
        # 只有一个模型可用时直接放弃（同一模型重来大概率还是放弃，白烧 token）。超预算直接放弃。
        failures = await self.bb.failed_attempts(fresh.id)
        model_gave_up = reason.startswith("giveup")
        giveup = (reason == "budget" or failures >= self.MAX_ATTEMPTS
                  or (model_gave_up and len(endpoints) <= 1))
        await self.bb.release_challenge(fresh.id, solved=False, giveup=giveup)
        log.info("[%s] 《%s》结束: %s%s", name, fresh.name, reason,
                 "（已放弃）" if giveup else f"（第{failures}次，待换模型重试）")
        if giveup:
            await self._notify("giveup", f"放弃《{fresh.name}》", f"原因：{reason}", fresh)

    # ---- 题解：解出后在后台按配置的语言自动生成（不占 worker；失败只记录，页面上可以重新生成）----
    def _spawn_writeup(self, cid: int) -> None:
        wc = getattr(self.cfg, "writeup", None)
        if not wc or not wc.auto or not wc.langs:
            return
        t = asyncio.create_task(self._auto_writeup(cid, list(wc.langs)))
        self._writeup_tasks.add(t)
        t.add_done_callback(self._writeup_tasks.discard)

    def _writeup_client(self, endpoints: list):
        return self._pool_for(endpoints)

    async def _auto_writeup(self, cid: int, langs: list) -> None:
        try:
            eps = self.models.writeup_endpoints()
            if not eps:
                return
            client = self._writeup_client(eps)
            budget = self.cfg.swarm.total_budget_usd
            for lang in langs:
                if budget > 0 and await self.bb.total_cost() >= budget:
                    log.info("已到整场预算，跳过自动生成题解（题目 %s）", cid)
                    return
                res = await writeup.generate(self.bb, client, cid, lang, source="auto")
                if not res.get("ok"):
                    log.info("题目 %s 的%s题解没有生成：%s", cid, writeup.LANGS.get(lang, lang), res.get("error"))
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - 题解是附加功能，出错不影响解题
            log.warning("自动生成题解出错（题目 %s）: %s", cid, e)

    async def _sync_loop(self):
        """比赛中定时与平台同步：新题入库、队友已解自动标记、平台新 hint 推给在打的 agent。"""
        sc = self.cfg.sync
        att_root = os.path.join(self.cfg.runtime.workdir, "attachments")
        while not self._stop:
            await self.sync_now(att_root, sc.auto_import)
            for _ in range(int(sc.interval) * self._sync_backoff):
                if self._stop:
                    return
                await asyncio.sleep(1)

    async def sync_now(self, att_root: str | None = None, auto_import: bool = True) -> dict:
        att_root = att_root or os.path.join(self.cfg.runtime.workdir, "attachments")
        try:
            # 正在打的题每轮都看有没有新 hint；其它题每轮轮流看一小批，避免请求太多被平台限流
            rep = await sync_once(self.bb, self.platforms, att_root, auto_import,
                                  detail_budget=getattr(self.cfg.sync, "detail_budget", 5),
                                  hot_ids=set(self._live), state=self._sync_state)
        except Exception as e:  # noqa: BLE001
            log.warning("平台同步异常: %s", e)
            self.last_sync = {"at": time.time(), "error": str(e)}
            return self.last_sync
        limited = getattr(rep, "rate_limited", None)       # sync_once 直接标出来；老式报告才退回看错误文字
        if limited is None:
            limited = any(rate_limited(x) for x in rep.errors)
        self._sync_backoff = min(self._sync_backoff * 2, 16) if limited else 1
        if limited:
            log.warning("平台限流，同步间隔临时放大到 %d 倍", self._sync_backoff)
        for cid, nm in rep.added:
            await self._notify("new_challenge", f"平台新题《{nm}》", "已自动入库，等待分类后开打")
        for cid, nm in rep.team_solved:
            self.interrupt(cid, "solved_elsewhere")
            await self._notify("team_solved", f"《{nm}》已被队友解出", "已停止本地解题")
        for cid, nm in getattr(rep, "reopened", []):
            await self._notify("new_challenge", f"重开《{nm}》", "平台放出新提示，自动重开已放弃的题再试")
        self.last_sync = {"at": time.time(), "added": len(rep.added), "team_solved": len(rep.team_solved),
                          "hints": len(rep.hints), "reopened": len(getattr(rep, "reopened", [])),
                          "errors": rep.errors, "backoff": self._sync_backoff, "details": rep.details}
        if rep.added or rep.team_solved or rep.hints or getattr(rep, "reopened", []):
            log.info("平台同步：新题 %d，队友已解 %d，新提示 %d，重开 %d", len(rep.added), len(rep.team_solved),
                     len(rep.hints), len(getattr(rep, "reopened", [])))
        return self.last_sync

    async def prune_events(self) -> int:
        sw = self.cfg.swarm
        try:
            n = await self.bb.prune_events(getattr(sw, "events_max_rows", 0), getattr(sw, "events_max_days", 0))
            if n:
                log.info("活动记录清理：删除 %d 条旧记录", n)
            return n
        except Exception as e:  # noqa: BLE001
            log.warning("活动记录清理失败: %s", e)
            return 0

    async def _maintenance_loop(self):
        while not self._stop:
            await self.prune_events()
            await self.refresh_auto_routing()
            await asyncio.sleep(AUTO_ROUTING_INTERVAL if self.models.routing.auto == "auto" else MAINTENANCE_INTERVAL)

    async def _triage_loop(self):
        """周期性三角测量：让运行期间新加入的题也能被分类/定级/获得增援资格。"""
        while not self._stop:
            try:
                await self._triage_round()
            except Exception as e:  # noqa: BLE001
                log.warning("三角测量循环异常: %s", e)
            await asyncio.sleep(8)

    async def _triage_round(self) -> None:
        """一轮分类：pending 的题，加上还没分类就被领走、仍在打的题。"""
        cs = await self.bb.list_challenges()
        # 已解出 / 已放弃 / 被删掉的题不用再分类了
        live = {c.id: c for c in cs if c.status not in (Status.SOLVED, Status.GIVEUP)}
        self._untriaged &= set(live)
        retry = {cid for cid in self._untriaged if live[cid].status != Status.PENDING}
        todo = [c for c in live.values() if c.status == Status.PENDING or c.id in retry]
        if not todo:
            return
        if not self._has_llm():          # 只配了外部 agent：没有分类模型，题目按默认值直接可领
            return
        if retry:
            await triage_all(todo, self.triage_client, self.bb, retry_ids=retry)
        else:
            await triage_all(todo, self.triage_client, self.bb)
        # 拿到结果（或连续失败到上限、按默认值放行）的题不再重试；还在失败计数里的下一轮接着试
        fails = self.bb.__dict__.get("_triage_fails", {})
        self._untriaged -= {c.id for c in todo if c.id not in fails}

    async def run(self):
        os.makedirs(self.cfg.runtime.workdir, exist_ok=True)
        self._wake = asyncio.Event()
        if self._stop:
            self._wake.set()
        n_stale = await self.bb.reset_stale_running()
        if n_stale:
            log.info("复位 %d 道上次残留的 running 题", n_stale)
        n_open = await self.bb.close_orphan_attempts()
        if n_open:
            log.info("结束 %d 条上次进程退出时没来得及结束的尝试记录（存档保留，可以接着打）", n_open)
        challenges = await self.bb.list_challenges()
        if not challenges and not self.persistent:
            log.warning("没有题目。先用 `ctf-swarm add` 添加。")
            return
        log.info("三角测量 %d 道题...", len(challenges))
        try:
            if not self._has_llm():
                raise RuntimeError("模型库里没有 LLM 条目（只有外部 agent），跳过分类")
            # 开场分类最多等 45 秒：分类模型慢 / 不通时不能把所有 worker 和"停止"按钮一起卡住几分钟。
            # 没分完的题留给后台的分类循环，worker 照常先打已经能打的题。
            await asyncio.wait_for(triage_all(challenges, self.triage_client, self.bb), timeout=self.OPENING_TRIAGE_TIMEOUT)
        except asyncio.TimeoutError:
            log.warning("开场三角测量超过 %d 秒，先开打，剩下的题后台继续分类", self.OPENING_TRIAGE_TIMEOUT)
        except Exception as e:  # noqa: BLE001 - 分类失败不应阻止开打（pending 题照样可领）
            log.warning("开场三角测量失败，按默认优先级开打: %s", e)

        await self.refresh_auto_routing()        # 自动选模型：开打前先按战绩算好路由
        sb_cfg = getattr(self.cfg, "sandbox", None)
        if sb_cfg is not None and sb_cfg.mode == "docker":
            st = await docker_status(sb_cfg.docker, sb_cfg.image)
            if not st.get("ok"):
                await self._halt("sandbox", st.get("error", "Docker 不可用"))
                return
            if not st.get("image_present"):
                await self._halt("sandbox", f"沙箱镜像 {sb_cfg.image} 不在本地，先构建：docker build -t {sb_cfg.image} .")
                return
            n = await remove_leftovers(sb_cfg.docker, workspace_key(os.path.abspath(self.cfg.runtime.db_path)))
            if n:
                log.info("清理了 %d 个上次残留的沙箱容器", n)
        n = max(1, self.cfg.swarm.concurrency)
        log.info("启动 %d 个 solver 并行解题。", n)
        bg = [asyncio.create_task(self._triage_loop()), asyncio.create_task(self._maintenance_loop()),
              asyncio.create_task(self._review_loop())]
        if getattr(self.cfg, "sync", None) and self.cfg.sync.enabled and self.platforms:
            bg.append(asyncio.create_task(self._sync_loop()))
        workers = [asyncio.ensure_future(self._worker(i + 1)) for i in range(n)]
        try:
            await asyncio.gather(*workers)
        finally:
            # 某个 worker 异常退出时 gather 会先抛出、却不会停掉其它 worker：
            # 它们会继续在后台领题，而控制台已经认为"没在运行"、停不掉。这里统一取消。
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            for t in bg:
                t.cancel()
            for t in bg:
                try:
                    await t
                except asyncio.CancelledError:
                    pass
            # 命令行一次性运行：等刚解出的题把题解写完再退出（网页控制台里进程不退出，后台继续写）
            if self._writeup_tasks and not self.persistent:
                pending = list(self._writeup_tasks)
                log.info("等待 %d 道题的题解生成完成…", len(pending))
                _, late = await asyncio.wait(pending, timeout=300)
                for t in late:
                    t.cancel()

        # 汇总
        final = await self.bb.list_challenges()
        solved = [c for c in final if c.status == Status.SOLVED]
        log.info("==== 结束：解出 %d/%d ====", len(solved), len(final))
        for c in final:
            mark = "✅" if c.status == Status.SOLVED else "❌"
            log.info("  %s #%d 《%s》 %s %s", mark, c.id, c.name, c.category,
                     c.flag if c.flag else f"({c.status})")
        u = self._usage()
        cost = sum(c.cost_usd for c in final)
        log.info("Token 用量：prompt=%d completion=%d，估算花费 $%.3f", u["prompt"], u["completion"], cost)
        await self._notify("run_end", f"运行结束：解出 {len(solved)}/{len(final)}",
                           "\n".join(f"{'✅' if c.status == Status.SOLVED else '❌'} {c.name}" for c in final[:30])
                           + f"\n估算花费 ${cost:.3f}")
