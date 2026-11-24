"""planner：增援 / 重试开打前，用便宜模型给这次会话分一个方向，避免和队友、和之前失败的尝试撞车。

一次 JSON 调用，不进 ReAct 循环。任何失败（超时 / 模型出错 / 回复解析不了）都返回空方向：
照旧自由发挥，绝不能让增援卡住。
"""
from __future__ import annotations

import asyncio
import json
import logging

log = logging.getLogger("ctfswarm.planner")

PLAN_TIMEOUT = 40          # 秒：规划调用的总时限（含故障转移）
MAX_DIRECTION = 300        # 方向文字上限（字符）
MAX_ITEM = 160             # avoid 每一条 / subgoal 的上限

PLANNER_SYSTEM = """你是 CTF 战队的队长，负责给一位即将开打（增援或重试）的队员分配一个具体的攻击方向。
你会看到：题目信息、之前失败尝试的阶段总结、已确认的关键信息（含已排除的方向）、队友正在做的方向、平台判错过的 flag。
要求：
- direction：一个具体、可执行、和队友正在做的方向明显不同的切入点（一两句话，写清楚先做什么）；
  不要重复已排除的方向，也不要泛泛地说"仔细分析"。
- avoid：这位队员不要再走的路（已证明走不通 / 队友正在做），最多 5 条短语。
- subgoal：第一阶段要拿到的具体中间结果（例如"确认溢出偏移"、"拿到 /admin 的源码"）。
只输出一个 JSON 对象：{"direction": "...", "avoid": ["..."], "subgoal": "..."}，不要多余文字。"""


def empty_plan() -> dict:
    return {"direction": "", "avoid": [], "subgoal": ""}


def parse_json_object(text: str):
    """从模型回复里取出 JSON 对象：容忍 ```json 代码块和前后的说明文字。取不到返回 None。"""
    text = (text or "").strip()
    candidates = [text]
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start:end + 1])
    for cand in candidates:
        try:
            data = json.loads(cand)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(data, dict):
            return data
        if isinstance(data, list) and data and isinstance(data[0], dict):
            return data[0]
    return None


def _clip(s, n: int) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


def _findings_text(findings) -> str:
    lines = []
    for f in list(findings or [])[:40]:
        kind = getattr(f, "kind", "") or (f.get("kind") if isinstance(f, dict) else "")
        key = getattr(f, "key", "") or (f.get("key") if isinstance(f, dict) else "")
        value = getattr(f, "value", "") or (f.get("value") if isinstance(f, dict) else "")
        conf = getattr(f, "confidence", "") or (f.get("confidence", "") if isinstance(f, dict) else "")
        mark = "（推测）" if conf == "likely" else ""
        lines.append(f"- [{kind}] {_clip(key, 80)} = {_clip(value, 200)}{mark}")
    return "\n".join(lines)


def _digests_text(digests) -> str:
    out = []
    for d in list(digests or [])[:4]:
        if isinstance(d, str):
            text, head = d, ""
        else:
            text = getattr(d, "digest", "") or ""
            head = f"{getattr(d, 'model', '')} · {getattr(d, 'reason', '')}"
        if text:
            out.append((f"【{head}】\n" if head else "") + _clip(text, 900))
    return "\n\n".join(out)


def challenge_brief(challenge) -> str:
    parts = [f"题目：{getattr(challenge, 'name', '')}",
             f"题型：{getattr(challenge, 'category', '')} / 难度：{getattr(challenge, 'difficulty', '')}"]
    if getattr(challenge, "remote", ""):
        parts.append(f"远程：{challenge.remote}")
    desc = getattr(challenge, "description", "") or ""
    if desc:
        parts.append("描述：\n" + desc[:1500])
    return "\n".join(parts)


def _normalize(data) -> dict:
    if not isinstance(data, dict):
        return empty_plan()
    avoid = data.get("avoid") or []
    if isinstance(avoid, str):
        avoid = [avoid]
    if not isinstance(avoid, list):
        avoid = []
    avoid = [_clip(a, MAX_ITEM) for a in avoid if isinstance(a, (str, int, float)) and str(a).strip()][:5]
    direction = data.get("direction") or ""
    subgoal = data.get("subgoal") or ""
    return {"direction": _clip(direction if isinstance(direction, str) else "", MAX_DIRECTION),
            "avoid": avoid,
            "subgoal": _clip(subgoal if isinstance(subgoal, str) else "", MAX_ITEM)}


async def propose_direction(client, challenge, digests=None, findings=None, live_directions=None,
                            rejected_flags=None, timeout: float = PLAN_TIMEOUT) -> dict:
    """返回 {"direction": str, "avoid": [str], "subgoal": str}；失败时 direction 为空。"""
    try:
        sections = [challenge_brief(challenge)]
        dt = _digests_text(digests)
        if dt:
            sections.append("之前失败尝试的阶段总结：\n" + dt)
        ft = _findings_text(findings)
        if ft:
            sections.append("已确认的关键信息（dead_end = 已排除的方向）：\n" + ft)
        mates = [d for d in (live_directions or []) if isinstance(d, dict)]
        if mates:
            sections.append("队友正在做：\n" + "\n".join(
                f"- {d.get('agent', '')}（{d.get('model', '')}）："
                + (_clip(d.get('direction'), 200) or "自由发挥（没分方向）") for d in mates))
        if rejected_flags:
            sections.append("平台判错过的 flag：" + "、".join(_clip(f, 80) for f in list(rejected_flags)[:8]))
        user = "\n\n".join(sections) + "\n\n请给这位新队员分配方向，只输出 JSON。"
        res = await asyncio.wait_for(client.chat(
            [{"role": "system", "content": PLANNER_SYSTEM}, {"role": "user", "content": user}],
            temperature=0.3), timeout=timeout)
        plan = _normalize(parse_json_object(getattr(res, "content", "") or ""))
        if not plan["direction"]:
            log.info("规划没有给出可用的方向（《%s》），照旧自由发挥", getattr(challenge, "name", ""))
        return plan
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        log.warning("规划方向超时（《%s》），照旧自由发挥", getattr(challenge, "name", ""))
    except Exception as e:  # noqa: BLE001 - 规划失败绝不影响开打
        log.warning("规划方向失败（《%s》），照旧自由发挥: %s", getattr(challenge, "name", ""), e)
    return empty_plan()


def format_plan(plan: dict) -> str:
    """把规划结果拼成一段给 solver / 活动记录看的方向说明。"""
    if not plan or not plan.get("direction"):
        return ""
    text = plan["direction"]
    if plan.get("subgoal"):
        text += f"\n先拿到：{plan['subgoal']}"
    if plan.get("avoid"):
        text += "\n不要再走：" + "；".join(plan["avoid"])
    return text[:1000]
