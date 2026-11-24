"""coordinator：开场对所有题做快速三角测量（题型/难度/优先级），写回黑板。

用便宜的 triage 模型，一次性批量分类，不进 ReAct 循环——要的就是快。
优先级策略：easy 高于 hard（先拿下送分题），已知题型高于 unknown。
"""
from __future__ import annotations

import json
import logging

from ..blackboard import Blackboard
from ..llm import LLMClient
from ..models import CATEGORIES, Challenge, Status

log = logging.getLogger("ctfswarm.coord")

TRIAGE_SYSTEM = """你是 CTF 赛事指挥。给你一批题目的名称与描述，为每道题判断：
- category: 从 [web, crypto, reverse, pwn, misc, car, unknown] 选一个（car=车联网/IoT/CAN）
- difficulty: easy / medium / hard
- priority: 0-100，越高越先打。送分题(easy/描述清晰/常见套路)给高分，深坑(hard/信息少)给低分。
只输出 JSON 数组，每个元素 {id, category, difficulty, priority}，不要多余文字。"""

_DIFF_BONUS = {"easy": 40, "medium": 20, "hard": 0, "unknown": 10}


TRIAGE_BATCH = 20          # 一次请求最多分类多少道题：太多时回复容易被 max_tokens 截断，整批都解析不出来
TRIAGE_MAX_FAILS = 3       # 一道题连着这么多轮都没拿到分类结果，就按默认值放行（不能因为分类模型有问题就一直不打）


async def triage_all(challenges: list[Challenge], client: LLMClient, bb: Blackboard,
                     retry_ids: set | None = None) -> None:
    """retry_ids：还没分类就被 worker 领走的题（已经不是 pending 了），也要补上分类。"""
    retry_ids = retry_ids or set()
    pending = [c for c in challenges if c.status == Status.PENDING or c.id in retry_ids]
    fails = bb.__dict__.setdefault("_triage_fails", {})
    for i in range(0, len(pending), TRIAGE_BATCH):
        await _triage_batch(pending[i:i + TRIAGE_BATCH], client, bb, fails)


async def _triage_batch(pending: list, client: LLMClient, bb: Blackboard, fails: dict) -> None:
    payload = [{"id": c.id, "name": c.name, "description": c.description[:800],
                "remote": c.remote} for c in pending]
    user = "题目列表：\n" + json.dumps(payload, ensure_ascii=False, indent=2)

    try:
        res = await client.chat(
            [{"role": "system", "content": TRIAGE_SYSTEM}, {"role": "user", "content": user}],
            temperature=0.0,
        )
        verdicts = _parse_json_array(res.content)
    except Exception as e:  # noqa: BLE001
        log.warning("三角测量失败（下一轮重试）: %s", e)
        verdicts = []

    by_id: dict = {}
    for v in verdicts:
        if isinstance(v, dict):
            try:
                by_id[int(v.get("id"))] = v   # 模型可能把 id 写成字符串
            except (TypeError, ValueError):
                continue
    for c in pending:
        v = by_id.get(c.id)
        if v is None:
            # 这道题没拿到结果（请求失败、回复格式不对、被截断）：先留在待分类，下一轮再试。
            # 以前会直接记成 unknown/unknown：一次限流就让整批题永久丢掉题型、难度和优先级。
            fails[c.id] = fails.get(c.id, 0) + 1
            if fails[c.id] < TRIAGE_MAX_FAILS:
                continue
            v = {}
        fails.pop(c.id, None)
        cat, diff, pri = _normalize_verdict(v)
        if c.category in CATEGORIES and c.category != "unknown":
            cat = c.category   # 加题时明确选的、或平台给的题型优先；模型只给"自动判断"的题定题型
        await bb.apply_triage(c.id, cat, diff, pri)
        log.info("三角测量 #%d 《%s》 -> %s/%s pri=%d", c.id, c.name, cat, diff, pri)


_DIFFICULTIES = ("easy", "medium", "hard")


def _normalize_verdict(v: dict) -> tuple[str, str, int]:
    """容错清洗模型输出：大小写、未知取值、非数字 priority 都不能让三角测量崩掉。"""
    cat = str(v.get("category") or "unknown").strip().lower()
    if cat not in CATEGORIES:
        cat = "unknown"
    diff = str(v.get("difficulty") or "unknown").strip().lower()
    if diff not in _DIFFICULTIES:
        diff = "unknown"
    try:
        base_pri = int(float(v.get("priority", 10)))
    except (TypeError, ValueError):
        base_pri = 10
    base_pri = max(0, min(100, base_pri))
    return cat, diff, base_pri + _DIFF_BONUS.get(diff, 10)


def _parse_json_array(text: str):
    """从模型回复里取出 JSON 数组：容忍 ```json 代码块、前后的说明文字、以及 {"results": [...]} 这样多包一层的对象。"""
    text = (text or "").strip()
    candidates = [text]
    start, end = text.find("["), text.rfind("]")
    if start != -1 and end > start:
        candidates.append(text[start:end + 1])
    for cand in candidates:
        try:
            data = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for v in data.values():
                if isinstance(v, list):
                    return v
    return []
