"""reviewer：定期看一眼正在打的会话，判断它是不是在原地打转，必要时给一条换方向的建议。

一次 JSON 调用。只给建议（写进提示表，正在打的 agent 下一步就会收到），从不强行终止会话。
任何失败都返回 None（这次跳过审查），绝不影响解题。
"""
from __future__ import annotations

import asyncio
import logging

from .planner import _clip, _digests_text, _findings_text, challenge_brief, parse_json_object

log = logging.getLogger("ctfswarm.reviewer")

REVIEW_TIMEOUT = 40
VERDICTS = ("on_track", "change_direction", "stop")
VERDICT_LABELS = {"on_track": "方向正确", "change_direction": "建议换方向", "stop": "建议止损"}
TRACE_TYPES = ("think", "tool_call", "tool_result", "note", "finding")
TRACE_ITEM_CHARS = 400
TRACE_MAX_ITEMS = 30

REVIEWER_SYSTEM = """你是 CTF 战队里经验丰富的审查员。你会看到一位队员正在打的题目、他分到的方向、已确认的关键信息、
之前失败尝试的总结，以及他最近的操作轨迹（思考 / 工具调用 / 工具输出）。判断他现在的状态：
- on_track：在稳步推进（有新信息、在验证合理的假设），不用打扰。
- change_direction：在原地打转、钻牛角尖、反复做同一类无效尝试，或明显忽略了关键线索——给出具体的新方向。
- stop：继续下去基本没有希望（例如方向已被证伪且没有别的线索），建议他总结后放弃，把机会留给别的模型。
advice 要具体、可执行（一两句话，指出下一步做什么、看哪条线索），on_track 时可以留空。
只输出一个 JSON 对象：{"verdict": "on_track|change_direction|stop", "advice": "...", "reason": "..."}，不要多余文字。"""


def _trace_text(recent_trace) -> str:
    lines = []
    for e in list(recent_trace or [])[-TRACE_MAX_ITEMS:]:
        if isinstance(e, str):
            lines.append(_clip(e, TRACE_ITEM_CHARS))
            continue
        etype = getattr(e, "type", "") or (e.get("type", "") if isinstance(e, dict) else "")
        content = getattr(e, "content", "") or (e.get("content", "") if isinstance(e, dict) else "")
        lines.append(f"[{etype}] {_clip(content, TRACE_ITEM_CHARS)}")
    return "\n".join(lines)


def _normalize(data):
    if not isinstance(data, dict):
        return None
    verdict = str(data.get("verdict") or "").strip().lower()
    if verdict not in VERDICTS:
        return None
    advice = data.get("advice") or ""
    reason = data.get("reason") or ""
    return {"verdict": verdict,
            "advice": _clip(advice if isinstance(advice, str) else "", 600),
            "reason": _clip(reason if isinstance(reason, str) else "", 300)}


async def review(client, challenge, attempt=None, recent_trace=None, findings=None, digests=None,
                 direction: str = "", timeout: float = REVIEW_TIMEOUT):
    """返回 {"verdict": "on_track"|"change_direction"|"stop", "advice": str, "reason": str}；失败返回 None。
    attempt：dict（agent / model / steps / elapsed 秒）或 Attempt 对象，只用来给审查员一点背景。"""
    try:
        sections = [challenge_brief(challenge)]
        if attempt is not None:
            get = (attempt.get if isinstance(attempt, dict) else lambda k, d=None: getattr(attempt, k, d))
            meta = [f"队员：{get('agent', '')}（模型 {get('model', '')}）"]
            if get("steps", None) is not None:
                meta.append(f"已经走了 {get('steps', 0)} 步")
            if get("elapsed", None):
                meta.append(f"打了 {int(float(get('elapsed', 0)) // 60)} 分钟")
            sections.append("，".join(meta))
        sections.append("他分到的方向：" + (_clip(direction, 400) if direction else "没分方向（自由发挥）"))
        ft = _findings_text(findings)
        if ft:
            sections.append("已确认的关键信息（dead_end = 已排除的方向）：\n" + ft)
        dt = _digests_text(digests)
        if dt:
            sections.append("之前失败尝试的阶段总结：\n" + dt)
        tt = _trace_text(recent_trace)
        sections.append("最近的操作轨迹（旧→新）：\n" + (tt or "（没有记录）"))
        user = "\n\n".join(sections) + "\n\n请给出审查结论，只输出 JSON。"
        res = await asyncio.wait_for(client.chat(
            [{"role": "system", "content": REVIEWER_SYSTEM}, {"role": "user", "content": user}],
            temperature=0.0), timeout=timeout)
        out = _normalize(parse_json_object(getattr(res, "content", "") or ""))
        if out is None:
            log.info("审查回复解析不了（《%s》），跳过这次审查", getattr(challenge, "name", ""))
        return out
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        log.warning("审查超时（《%s》），跳过", getattr(challenge, "name", ""))
    except Exception as e:  # noqa: BLE001 - 审查失败绝不影响解题
        log.warning("审查失败（《%s》），跳过: %s", getattr(challenge, "name", ""), e)
    return None
