"""通用 ReAct 工具调用循环（OpenAI tools 协议）。

solver / coordinator 都复用它：给定 system+user、工具集、上下文，
反复 调用模型→执行工具→回灌结果，直到 ctx.done 或步数耗尽。
"""
from __future__ import annotations

import hashlib
import json
import re
import logging
from collections import deque
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional

from ..injection import detect as detect_injection, warning as injection_warning
from ..llm import ContextLengthError, LLMClient, strip_images
from ..tools.core import clip_middle, prune_processes
from ..tools.registry import ToolContext, ToolRegistry

log = logging.getLogger("hawflag.agent")


# 提示来源 → 展示标签（人工 / 平台 / 审查角色 / 规划角色）。solver 开场列表也用它。
_HINT_LABELS = {"human": "队友", "platform": "平台官方", "reviewer": "审查建议", "planner": "规划建议"}


def hint_label(source: str) -> str:
    return _HINT_LABELS.get(source or "", "平台官方")


@dataclass
class AgentResult:
    done_reason: str
    steps: int
    final_text: str
    messages: list = field(default_factory=list)   # 本次会话完整对话（阶段总结用）
    digest: str = ""                                # 未解出时的阶段总结


_HISTORY_BUDGET = 60000          # 没有 token 统计时的历史字符上限（粗略对应约 15-20k token）
_LOW_WATER = 0.6                 # 超预算时一次裁到预算的 60%：之后很多步都不用再改动旧消息，提示缓存能持续命中
_PLACEHOLDER = "[较旧的工具输出已省略以节省上下文；需要可重新执行]"
_ARGS_PLACEHOLDER = '{"_omitted": "较旧的调用参数已省略"}'
_MAX_CTX_SHRINKS = 3             # 上下文超长时最多逐级收紧几次
_OUTPUT_SLACK = 2000             # 工具输出上限之外，给末尾的提示（疑似 flag 等）留的余量

# 重复操作检测：同样的调用 / 同样的输出反复出现时提醒换思路，仍然重复就结束这次尝试（记为 loop）
REPEAT_WINDOW = 12               # 在最近多少次调用里统计完全相同的调用
REPEAT_WARN, REPEAT_STOP = 3, 5
SPRINT_STEPS = 6                 # 一次会话最后这么多步进入"收尾冲刺"：催模型直接产出并提交，别再探索
# 同样的调用、不管输出：输出里常有一两处每次都变（Date 头、Set-Cookie、随机 nonce、耗时），
# 只按"调用+输出"计数就永远抓不到原地打转。门槛比完全相同的调用高一些，给正常的轮询（等服务起来、看日志）留余地
CALL_REPEAT_WARN, CALL_REPEAT_STOP = 5, 8


def _trivial_output(out: str) -> bool:
    """没有实际内容的工具输出：只有一行退出码 / 超时提示，或者总共没几个字。"""
    body = re.sub(r"^\[(?:exit=-?\d+|timeout)\][^\n]*\n?", "", out or "", count=1).strip()
    return len(body) < 8
SAME_OUTPUT_WARN, SAME_OUTPUT_STOP = 4, 6
_REPEAT_EXEMPT = {"session_read", "session_send"}   # 交互会话里重复发同样的菜单选项、轮询读取是正常的
# 这些工具的输出来自题目数据 / 目标服务，可能夹带针对 AI 的指令
_UNTRUSTED_OUTPUT = {"run_shell", "read_file", "session_start", "session_send", "session_read"}


class HistoryBudget:
    """把"历史 token 上限"换算成字符预算。

    不同内容的 字符/token 比例差别很大（中文≈1，英文和代码≈3-4，十六进制更低），
    这里用上一次请求的真实 prompt_tokens 校准比例，比固定按字符估算准得多。
    """

    def __init__(self, max_tokens: int = 0):
        self.max_tokens = max(0, int(max_tokens or 0))
        self.chars_per_token = 0.0

    def observe(self, chars_sent: int, prompt_tokens: int) -> None:
        if chars_sent > 0 and prompt_tokens > 0:
            r = max(0.5, min(chars_sent / prompt_tokens, 6.0))
            self.chars_per_token = r if not self.chars_per_token else 0.7 * self.chars_per_token + 0.3 * r

    @property
    def chars(self) -> int:
        if not self.max_tokens:
            return _HISTORY_BUDGET
        return int(self.max_tokens * (self.chars_per_token or 3.0))


def _msg_chars(messages: list) -> int:
    n = 0
    for m in messages:
        c = m.get("content") or ""
        n += sum(len(p.get("text", "")) for p in c if isinstance(p, dict)) if isinstance(c, list) else len(c)
        for tc in m.get("tool_calls") or []:
            n += len(tc.get("function", {}).get("arguments") or "")
    return n


def repair_history(messages: list) -> list:
    """补齐没有结果的工具调用（会话在执行工具途中被中断时会出现），保证 tool_call↔tool 一一对应。"""
    out: list = []
    i = 0
    while i < len(messages):
        m = messages[i]
        out.append(m)
        i += 1
        ids = [tc.get("id") for tc in (m.get("tool_calls") or [])] if m.get("role") == "assistant" else []
        if not ids:
            continue
        answered = set()
        while i < len(messages) and messages[i].get("role") == "tool":
            answered.add(messages[i].get("tool_call_id"))
            out.append(messages[i])
            i += 1
        for tid in ids:
            if tid not in answered:
                out.append({"role": "tool", "tool_call_id": tid, "content": "[会话被中断，这次调用没有执行完]"})
    return out


def _canon_args(raw: str) -> str:
    try:
        return json.dumps(json.loads(raw or "{}"), sort_keys=True, ensure_ascii=False)
    except (json.JSONDecodeError, TypeError):
        return raw or ""


def _parse_args(raw: str, finish_reason: str):
    """解析工具参数；返回 (args, 错误说明)。参数被截断/不是对象时给出能让模型自行纠正的说明。"""
    try:
        args = json.loads(raw or "{}")
    except json.JSONDecodeError as e:
        why = "（模型输出达到长度上限被截断）" if finish_reason == "length" else ""
        return None, (f"[error] 工具参数不是合法的 JSON{why}：{e}。没有执行这次调用。"
                      "请缩短参数后重试；大段内容请拆成多次 write_file（第二次起带 append=true 追加写入）。")
    if not isinstance(args, dict):
        return None, "[error] 工具参数必须是 JSON 对象（形如 {\"key\": value}），没有执行这次调用。"
    return args, ""


def _trim_history(messages: list[dict], budget: int = _HISTORY_BUDGET, keep_recent: int = 6,
                  trim_args: bool = False, low_water: float = _LOW_WATER) -> None:
    """就地裁剪：只把较旧的 tool 输出替换成占位符，绝不删消息。

    保留 system / 首条 user / 最近 keep_recent 条完整，从最旧的 tool 消息开始缩。
    超出预算时一次裁到 budget×low_water（滞后式）：裁剪会改动较早的消息、让模型供应商的
    提示缓存从那里开始失效；一次多裁一些，接下来很多步都不用再动旧消息。
    只动 content，tool_call↔tool 配对始终完整，协议不破。
    """
    def size(m: dict) -> int:
        c = m.get("content") or ""
        n = sum(len(p.get("text", "")) for p in c if isinstance(p, dict)) if isinstance(c, list) else len(c)
        for tc in m.get("tool_calls") or []:
            n += len(tc.get("function", {}).get("arguments") or "")
        return n

    def total() -> int:
        return sum(size(m) for m in messages)

    if total() <= budget:
        return
    budget = int(budget * low_water)
    cutoff = len(messages) - keep_recent
    for i, m in enumerate(messages):
        if i >= cutoff:
            break
        if m.get("role") == "tool" and isinstance(m.get("content"), str) and len(m["content"]) > len(_PLACEHOLDER):
            m["content"] = _PLACEHOLDER
            if total() <= budget:
                return
    if not trim_args:
        return
    # 仍超：再把较旧 assistant 调用里的大参数（如 write_file 的整段脚本）换成占位 JSON
    for i, m in enumerate(messages):
        if i >= cutoff:
            break
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function", {})
            if len(fn.get("arguments") or "") > len(_ARGS_PLACEHOLDER):
                fn["arguments"] = _ARGS_PLACEHOLDER
        if total() <= budget:
            return


async def run_agent_loop(
    client: LLMClient,
    system_prompt: str,
    user_prompt: str,
    registry: ToolRegistry,
    ctx: ToolContext,
    max_steps: int,
    tool_category: str | None = None,
    should_stop: Optional[Callable[[], Awaitable[Optional[str]]]] = None,
    initial_messages: Optional[list] = None,
    checkpoint: Optional[Callable[[list], Awaitable[None]]] = None,
    history_tokens: int = 0,
    findings_block: Optional[Callable[[], Awaitable[str]]] = None,
) -> AgentResult:
    """should_stop：每步开始前调用；返回非空原因（如 solved_elsewhere/stopped）即提前结束，
    用于增援场景下别的 worker 已解出、或用户点了停止时及时止损。
    initial_messages：接着之前被中断的会话继续（system 会换成本次的 system_prompt）。
    checkpoint：每步结束时调用，保存当前对话，用于中断后续打。
    history_tokens：历史 token 上限（0=按字符估算）。
    findings_block：返回当前"已确认关键信息"文本的异步回调（内容变化时作为备忘消息放回对话末尾，
    保证历史裁剪不会连带把关键信息裁掉；base 不直接依赖具体题目，只认这个回调）。"""
    if initial_messages:
        messages: list[dict] = repair_history([dict(m) for m in initial_messages])
        messages[0] = {"role": "system", "content": system_prompt}
        if user_prompt:
            messages.append({"role": "user", "content": user_prompt})
    else:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
    tool_specs = registry.specs(category=tool_category)
    specs_chars = len(json.dumps(tool_specs, ensure_ascii=False))
    budget = HistoryBudget(history_tokens)
    recent_calls: deque = deque(maxlen=REPEAT_WINDOW)
    last_out, same_out_run = "", 0
    final_text = ""
    idle_nudges = 0  # 连续"只说话不动手"的次数
    image_msgs: list = []   # 带图片的消息下标：模型看过一次后换成文字占位
    last_findings = ""      # 上次注入的 findings 备忘内容（变化时才重新注入，避免重复）
    sprinted = False        # 收尾冲刺提示只发一次

    def finish(reason: str, steps: int) -> AgentResult:
        return AgentResult(reason, steps, final_text, messages)

    for step in range(max_steps):
        if should_stop is not None:
            reason = await should_stop()
            if reason:
                return finish(reason, step)
        # 收尾冲刺：步数快用尽时提醒模型别再做探索性操作，立刻基于当前最优假设产出并提交，
        # 避免像比赛里那样把 40 步全花在摸接口 / 反复读同一个文件、却从不收口到最终 payload。
        if not sprinted and max_steps > SPRINT_STEPS * 2 and step >= max_steps - SPRINT_STEPS:
            sprinted = True
            messages.append({"role": "user", "content":
                f"[swarm] ⏳ 本次尝试只剩约 {max_steps - step} 步就要结束。现在不要再做探索性操作，"
                "基于目前最可能正确的假设，直接写出并运行 exploit / 构造 payload / 发起利用，拿到 flag 就立刻 submit_flag。"
                "如果确实还缺一个关键值，就用这几步集中把它拿到，别再重复已经做过的检查。"})
        prune_processes(ctx)
        await _inject_hints(ctx, messages)
        _trim_history(messages, budget=budget.chars)
        # 关键信息备忘：findings 变化时作为一条 user 备注放回对话末尾（裁剪只动 tool 输出，不会把它裁掉），
        # 保证确认过的偏移 / 地址 / 密钥片段 / 漏洞点等不随旧消息被省略
        if findings_block is not None:
            try:
                block = await findings_block()
            except Exception:  # noqa: BLE001
                block = ""
            if block and block != last_findings:
                last_findings = block
                messages.append({"role": "user", "content":
                                 "[关键信息备忘]（系统自动汇总本题已确认信息，供随时查阅，不必回复）：\n" + block})
        shrinks = 0
        while True:
            try:
                sent = _msg_chars(messages) + specs_chars
                result = await client.chat(messages, tools=tool_specs, tool_choice="auto")
                budget.observe(sent, getattr(result, "prompt_tokens", 0) or 0)
                break
            except ContextLengthError:
                if shrinks >= _MAX_CTX_SHRINKS:
                    raise
                shrinks += 1
                log.warning("上下文超长，第 %d 次收紧历史后重试", shrinks)
                _trim_history(messages, budget=budget.chars >> shrinks,
                              keep_recent=max(2, 6 - 2 * shrinks), trim_args=True)
        for i in image_msgs:      # 图片只看一次
            m = messages[i]
            texts = [p.get("text", "") for p in m["content"] if isinstance(p, dict) and p.get("type") == "text"]
            m["content"] = " ".join(texts) + "（图片已查看，已从上下文移除）"
        image_msgs.clear()
        final_text = result.content or final_text
        thought = (result.content or "").strip()
        if thought:
            # 模型的文字说明（为什么这样做 / 下一步打算）记成"思考"，活动页能看到它的思路，不只是命令
            try:
                await ctx.bb.add_event(ctx.agent_name, "think", thought[:800], ctx.challenge.id)
            except Exception:  # noqa: BLE001 - 记日志失败不影响解题
                pass

        if not result.tool_calls:
            if ctx.done:
                return finish(ctx.done_reason or "done", step + 1)
            idle_nudges += 1
            if idle_nudges >= 2:
                # 连续空转 → 结束，避免烧钱
                return finish("idle", step + 1)
            messages.append({"role": "assistant", "content": result.content or ""})
            messages.append({"role": "user", "content":
                "请继续动手：用工具推进，或在确实无路时调用 give_up。不要只描述计划。"})
            continue
        idle_nudges = 0

        # 组装带 tool_calls 的 assistant 消息（OpenAI 规范）
        messages.append({
            "role": "assistant",
            "content": result.content or "",
            "tool_calls": [{
                "id": tc["id"], "type": "function",
                "function": {"name": tc["name"], "arguments": tc["arguments"]},
            } for tc in result.tool_calls],
        })

        out_limit = ctx.config.runtime.shell_output_limit + _OUTPUT_SLACK
        looping = False
        for tc in result.tool_calls:
            args, err = _parse_args(tc["arguments"], result.finish_reason)
            if ctx.on_tool is not None and not err:
                try:
                    ctx.on_tool(tc["name"], args)
                except Exception:  # noqa: BLE001
                    pass
            out = err if err else await registry.call(tc["name"], ctx, args)
            note = ""
            if tc["name"] not in _REPEAT_EXEMPT:
                digest = hashlib.sha1(out.encode("utf-8", "replace")).hexdigest()
                # "重复调用"= 同样的调用 + 同样的结果。同一条命令结果在变（轮询日志、等服务起来）不算原地打转
                call = tc["name"] + ":" + _canon_args(tc["arguments"])
                sig = call + "#" + digest
                recent_calls.append(sig)
                same_calls = recent_calls.count(sig)
                same_args = sum(1 for s in recent_calls if s.rsplit("#", 1)[0] == call)
                # "输出一直一样"只看有内容的输出：mkdir / gcc / chmod / cp 这些成功了都只回一行 [exit=0]，
                # 连着几条不同的命令都没输出是正常干活，不是死循环
                if _trivial_output(out):
                    same_out_run, last_out = 0, ""
                else:
                    same_out_run = same_out_run + 1 if digest == last_out else 1
                    last_out = digest
                if (same_calls >= REPEAT_STOP or same_out_run >= SAME_OUTPUT_STOP
                        or same_args >= CALL_REPEAT_STOP):
                    looping = True
                    note = "\n[swarm] ⛔ 一直在重复同样的操作，本次尝试到此结束；下一位会参考你的阶段总结换个思路。"
                elif same_calls >= REPEAT_WARN:
                    note = (f"\n[swarm] ⚠ 这是你最近第 {same_calls} 次执行完全相同的调用，结果不会变。"
                            "换个思路，或者 request_help / give_up。")
                elif same_args >= CALL_REPEAT_WARN:
                    note = (f"\n[swarm] ⚠ 这是你最近第 {same_args} 次执行同样的调用（结果只有细微差别）。"
                            "如果是在等什么，先 sleep 一会儿再看；否则换个思路，或者 request_help / give_up。")
                elif same_out_run >= SAME_OUTPUT_WARN:
                    note = f"\n[swarm] ⚠ 已连续 {same_out_run} 次得到完全相同的输出，换个方法。"
            note += await _injection_note(ctx, tc["name"], out)
            messages.append({
                "role": "tool", "tool_call_id": tc["id"],
                # 头尾保留式截断：结尾的"疑似 flag"等提示不会被截掉
                "name": tc["name"], "content": clip_middle(out, out_limit) + note,
            })
            await ctx.bb.add_event(ctx.agent_name, "tool_result",
                                   f"{tc['name']} -> {out[:800]}", ctx.challenge.id)

        if ctx.pending_images:
            parts: list = [{"type": "text", "text": "[view_image] " + ", ".join(p for p, _ in ctx.pending_images)}]
            parts += [{"type": "image_url", "image_url": {"url": u}} for _, u in ctx.pending_images]
            ctx.pending_images.clear()
            messages.append({"role": "user", "content": parts})
            image_msgs.append(len(messages) - 1)

        if checkpoint is not None:
            try:
                await checkpoint(messages)
            except Exception as e:  # noqa: BLE001 - 存档失败不影响解题
                log.warning("会话存档失败: %s", e)

        if ctx.done:
            return finish(ctx.done_reason or "done", step + 1)
        if looping:
            await ctx.bb.add_event(ctx.agent_name, "note", "检测到重复操作，结束本次尝试", ctx.challenge.id)
            return finish("loop", step + 1)

    return finish("max_steps", max_steps)


def snapshot(messages: list, last_hint_id: int, steps: int) -> str:
    """会话存档（去掉图片，体积受历史预算约束）。"""
    return json.dumps({"messages": strip_images(messages), "last_hint_id": last_hint_id, "steps": steps},
                      ensure_ascii=False)


async def _injection_note(ctx: ToolContext, tool: str, out: str) -> str:
    """输出里有疑似针对 AI 的指令：给模型加一句提醒，并记一条活动（同一片段每次会话只提醒一次）。"""
    sec = getattr(ctx.config, "security", None)
    if tool not in _UNTRUSTED_OUTPUT or (sec is not None and not sec.injection_guard):
        return ""
    hits = [h for h in detect_injection(out) if h not in ctx.injection_seen]
    if not hits:
        return ""
    ctx.injection_seen.update(hits)
    await ctx.bb.add_event(ctx.agent_name, "injection", f"{tool} 输出里有疑似提示注入：{'；'.join(hits)}",
                           ctx.challenge.id)
    if ctx.notify is not None:
        try:
            await ctx.notify("injection", f"《{ctx.challenge.name}》疑似提示注入", "；".join(hits))
        except Exception:  # noqa: BLE001
            pass
    return "\n" + injection_warning(hits)


async def _inject_hints(ctx: ToolContext, messages: list) -> None:
    """把人工/平台的新提示作为 user 消息插入对话（每个 agent 各自记录已读位置）。"""
    try:
        hints = await ctx.bb.hints_after(ctx.challenge.id, ctx.last_hint_id)
    except Exception:  # noqa: BLE001
        return
    if not hints:
        return
    ctx.last_hint_id = hints[-1].id
    lines = [f"- （{hint_label(h.source)}）{h.content}" for h in hints]
    srcs = {h.source for h in hints}
    # 人工 / 平台沿用「[人工提示]」横幅；审查 / 规划角色单独标注，便于区分来源
    if srcs <= {"reviewer", "planner"} and len(srcs) == 1:
        tag = f"[{hint_label(next(iter(srcs)))}]"
    else:
        tag = "[人工提示]"
    messages.append({"role": "user", "content":
                     f"{tag} 收到新的提示，请结合它调整思路：\n" + "\n".join(lines)})
    await ctx.bb.add_event(ctx.agent_name, "note", f"已收到 {len(hints)} 条提示", ctx.challenge.id)
