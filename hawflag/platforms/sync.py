"""平台导入与比赛中自动同步（server / engine / cli 共用）。

- import_challenges：拉题入库（按 连接+题目id 去重，下载附件），手动"拉取平台题目"和自动同步都用它；
- sync_once：一轮同步——新题入库、平台显示已解（队友交了）的题本地标记已解、
  平台新放出的 hint 写进 hints 表（在打这道题的 agent 下一步就会收到）。
平台适配器是同步 urllib，统一放线程里跑，不阻塞事件循环。
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from dataclasses import dataclass, field

from .. import sysenv
from ..blackboard import Blackboard
from ..models import Status
from . import build_platform
from .base import RateLimited

log = logging.getLogger("hawflag.sync")

# 平台自由分类 → 本框架题型
CAT_MAP = {
    "web": "web", "crypto": "crypto", "cryptography": "crypto", "reverse": "reverse",
    "reversing": "reverse", "rev": "reverse", "pwn": "pwn", "binary": "pwn",
    "exploitation": "pwn", "misc": "misc", "forensics": "misc", "forensic": "misc",
    "osint": "misc", "stego": "misc", "car": "car", "iot": "car", "automotive": "car",
}


def map_category(cat: str) -> str:
    return CAT_MAP.get((cat or "").strip().lower(), "unknown")


@dataclass
class SyncReport:
    added: list = field(default_factory=list)          # [(cid, name)]
    team_solved: list = field(default_factory=list)    # [(cid, name)]
    hints: list = field(default_factory=list)          # [(cid, name, hint)]
    reopened: list = field(default_factory=list)       # [(cid, name)]：平台放出新 hint 后自动重开的放弃题
    skipped: int = 0
    details: int = 0                                   # 本轮请求了几次题目详情
    errors: list = field(default_factory=list)
    rate_limited: bool = False                         # 这一轮有平台限流（引擎据此放大同步间隔）


# 同一个比赛库 + 平台连接的导入串行执行：自动同步、"立即同步"和手动拉题可能同时跑，
# 否则"先查有没有 → 下载附件 → 再插入"之间会插进另一次导入，同一道题入库两次（附件 .part 文件也会互相覆盖）。
_IMPORT_LOCKS: dict = {}


# 导入时取详情 / 下附件失败的次数：{(库, 连接, 题目 id): 次数}。失败的题先不入库，下一轮同步再试；
# 连着失败 IMPORT_RETRIES 轮（链接本身是坏的、接口一直报错）就按手头有的信息入库，免得这道题永远进不来。
_IMPORT_FAILS: dict = {}
IMPORT_RETRIES = 3


_HTTP_429 = re.compile(r"\bHTTP 429\b|too many requests", re.I)


def rate_limited(err) -> bool:
    """这个异常是不是平台限流。只看适配器抛出的异常本身（RateLimited，或 "HTTP 429" / "Too Many Requests" 字样）：
    以前在拼好的错误文字里找 "429"，题目 id 1429、错误页里的请求号都会被当成限流，整轮同步被跳过、间隔翻倍。"""
    return isinstance(err, RateLimited) or bool(_HTTP_429.search(str(err)))


def _compose_description(detail) -> str:
    return (detail.description or "") + (f"\n\n[连接信息] {detail.connection_info}" if detail.connection_info else "")


def _import_lock(bb: Blackboard, conn_id: str) -> asyncio.Lock:
    key = (id(asyncio.get_running_loop()), getattr(bb, "db_path", id(bb)), conn_id)
    lock = _IMPORT_LOCKS.get(key)
    if lock is None:
        lock = _IMPORT_LOCKS[key] = asyncio.Lock()
    return lock


async def import_challenges(bb: Blackboard, conn: dict, att_root: str, skip_solved: bool = True,
                            plat=None, listing: list | None = None) -> SyncReport:
    """把平台上尚未入库的题导入黑板。listing 可传入已拉好的列表避免重复请求。"""
    async with _import_lock(bb, conn["id"]):
        return await _import_locked(bb, conn, att_root, skip_solved, plat, listing)


async def _import_locked(bb: Blackboard, conn: dict, att_root: str, skip_solved: bool,
                         plat, listing: list | None) -> SyncReport:
    rep = SyncReport()
    plat = plat or build_platform(conn)
    chals = listing if listing is not None else await asyncio.to_thread(plat.list_challenges)
    for c in chals:
        if (skip_solved and c.solved) or await bb.find_by_conn(conn["id"], str(c.ext_id)):
            rep.skipped += 1
            continue
        key = (getattr(bb, "db_path", id(bb)), conn["id"], str(c.ext_id))
        last_try = _IMPORT_FAILS.get(key, 0) + 1 >= IMPORT_RETRIES
        try:
            detail = await asyncio.to_thread(plat.get_challenge, c.ext_id)
        except Exception as e:  # noqa: BLE001
            log.warning("取题目详情失败 %s/%s: %s", conn["id"], c.ext_id, e)
            rep.errors.append(f"{conn['id']}/{c.ext_id}: {e}")
            if rate_limited(e):
                rep.rate_limited = True
                break                                   # 被限流：这一轮不再请求这个平台，下一轮接着导
            if not last_try:
                # 平台一时出错（5xx / 超时）：先不入库。入了库以后的同步不会再补描述、目标地址和附件，
                # agent 会对着一道空题白打。
                _IMPORT_FAILS[key] = _IMPORT_FAILS.get(key, 0) + 1
                continue
            detail = c
        fdir = os.path.join(att_root, sysenv.safe_filename(f"{conn['id']}_{c.ext_id}"))
        try:
            saved = await asyncio.to_thread(plat.download_files, detail, fdir) if detail.files else []
        except Exception as e:  # noqa: BLE001 - 下载器自己会跳过坏链接，这里再兜一层：一道题出错不能卡住后面的题
            log.warning("下载附件出错 %s/%s: %s", conn["id"], c.ext_id, e)
            saved = []
        if len(saved) < len(detail.files or []) and not last_try:
            _IMPORT_FAILS[key] = _IMPORT_FAILS.get(key, 0) + 1
            rep.errors.append(f"{conn['id']}/{c.ext_id}: 附件只下载到 {len(saved)}/{len(detail.files)} 个，下一轮同步重试")
            continue
        _IMPORT_FAILS.pop(key, None)
        desc = _compose_description(detail)
        cid = await bb.add_challenge(
            name=detail.name or c.name, description=desc, files_dir=fdir if saved else "",
            remote=detail.connection_info or "", category=map_category(detail.category or c.category),
            platform=conn.get("type", ""), ext_id=str(c.ext_id), platform_conn=conn["id"],
            points=int(detail.value or c.value or 0), solves=c.solves if c.solves >= 0 else detail.solves)
        for h in getattr(detail, "hints", []) or []:
            await bb.add_hint(cid, h, source="platform")
        if len(saved) < len(detail.files or []):
            await bb.add_event("sync", "note", f"附件没有下全（{len(saved)}/{len(detail.files)}），"
                                               "多次重试仍失败；可以手动下载后放进题目的附件目录", cid)
        rep.added.append((cid, detail.name or c.name))
    return rep


async def sync_once(bb: Blackboard, conns: dict, att_root: str, auto_import: bool = True,
                    detail_budget: int = 0, hot_ids=(), state: dict | None = None) -> SyncReport:
    """对所有平台连接做一轮同步。单个平台出错不影响其它平台。

    detail_budget>0 时节流：正在打的题（hot_ids）每轮都查详情找新 hint，其它未解题每轮轮流查
    detail_budget 道（state 记录轮转位置）；平台返回 429 时本轮立即停止再请求这个平台。
    """
    total = SyncReport()
    state = state if state is not None else {}
    hot_ids = set(hot_ids or ())
    for conn_id, conn in conns.items():
        if not conn.get("base_url"):
            continue
        plat = build_platform(conn)
        try:
            listing = await asyncio.to_thread(plat.list_challenges)
        except Exception as e:  # noqa: BLE001
            total.errors.append(f"{conn_id}: {e}")
            total.rate_limited = total.rate_limited or rate_limited(e)
            continue
        # 1) 新题
        if auto_import:
            try:
                rep = await import_challenges(bb, conn, att_root, skip_solved=True, plat=plat, listing=listing)
                total.added += rep.added
                total.errors += rep.errors
                if rep.rate_limited:
                    total.rate_limited = True
                    continue                            # 导入时已被限流：这一轮不再请求这个平台
            except Exception as e:  # noqa: BLE001
                total.errors.append(f"{conn_id} 导入: {e}")
                if rate_limited(e):
                    total.rate_limited = True
                    continue
        # 2) 分值/解出数、队友已解
        pending = []
        for pc in listing:
            local = await bb.find_by_conn(conn_id, str(pc.ext_id))
            if local is None:
                continue
            fields = {}
            if pc.value and int(pc.value) != local.points:
                fields["points"] = int(pc.value)          # 动态计分：分值会随解出队伍数变化
            if pc.solves >= 0 and pc.solves != local.solves:
                fields["solves"] = pc.solves
            if fields:
                await bb.update_challenge(local.id, **fields)
            if local.status == Status.SOLVED:
                continue
            if pc.solved:
                if await bb.mark_solved(local.id, "(平台显示已解)", solved_by="team"):
                    await bb.add_event("sync", "note", f"平台显示《{local.name}》已被本队解出，停止本地解题",
                                       local.id)
                    total.team_solved.append((local.id, local.name))
                continue
            pending.append((pc, local))
        # 3) 新 hint：需要逐题请求详情 → 节流
        hot = [x for x in pending if x[1].id in hot_ids]
        cold = [x for x in pending if x[1].id not in hot_ids]
        if detail_budget and detail_budget > 0 and cold:
            off = state.get(conn_id, 0) % len(cold)
            rotated = cold[off:] + cold[:off]
            picked = hot + rotated[:detail_budget]
            state[conn_id] = off + min(detail_budget, len(cold))
        else:
            picked = hot + cold
        for pc, local in picked:
            try:
                detail = await asyncio.to_thread(plat.get_challenge, pc.ext_id)
                total.details += 1
            except Exception as e:  # noqa: BLE001
                if rate_limited(e):
                    total.errors.append(f"{conn_id}: {e}")
                    total.rate_limited = True
                    break                                   # 被限流：本轮不再请求这个平台
                continue
            # 平台后来补上 / 改了题目信息（重新部署后的新地址、导入时没取到的描述）：跟着更新
            upd = {}
            new_remote = (detail.connection_info or "").strip()
            if new_remote and new_remote != (local.remote or ""):
                upd["remote"] = new_remote
            new_desc = _compose_description(detail)
            if new_desc and (not (local.description or "").strip() or "remote" in upd) and new_desc != local.description:
                upd["description"] = new_desc
            if upd:
                await bb.update_challenge(local.id, **upd)
                if "remote" in upd:
                    await bb.add_event("sync", "help", f"平台更新了连接信息：{new_remote[:200]}", local.id)
            new_hint = False
            for h in getattr(detail, "hints", []) or []:
                if not await bb.has_hint(local.id, h):
                    await bb.add_hint(local.id, h, source="platform")
                    await bb.add_event("sync", "help", f"平台新提示：{h[:300]}", local.id)
                    total.hints.append((local.id, local.name, h))
                    new_hint = True
            # 平台中途放出新 hint，而这道题已经被放弃 / 卡住：自动重开重试（真实比赛里 hint 常能解锁放弃的题）。
            # reset_challenge 只在没人正在打时生效，并会重置失败计数，给它带着新 hint 再来一轮。
            if new_hint and local.status in (Status.GIVEUP, Status.STUCK):
                if await bb.reset_challenge(local.id):
                    await bb.add_event("sync", "note",
                                       f"平台放出新提示，自动重开已放弃的《{local.name}》再试一轮", local.id)
                    total.reopened.append((local.id, local.name))
    return total
