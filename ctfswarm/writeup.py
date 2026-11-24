"""题解（writeup）：题目解出后，按这道题的解题记录（思路、命令、输出、提交）整理一份 Markdown 题解。

- 支持 简体中文 / English / 日本語 / 한국어，每种语言单独一份，可以重新生成、人工编辑、导出。
- 只整理日志里真实发生过的内容：解出那次会话的过程 + 之前走不通的方向（阶段总结）+ 队友/平台提示。
- 模型用配置里的"题解模型"（没指定就用解题默认模型），花费计入整场花费。
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Optional

log = logging.getLogger("ctfswarm.writeup")

# 语言代码 → 写给模型的语言名
LANGS = {"zh": "简体中文", "en": "English", "ja": "日本語", "ko": "한국어"}

MAX_LOG_CHARS = 24000          # 解题过程日志进入提示词的字符上限（超出时保留开头和结尾，省略中间）
MAX_CONTENT_CHARS = 40000      # 题解正文上限

SYSTEM_PROMPT = """你是 CTF 战队的技术写手，负责把队里 agent 的解题记录整理成题解（writeup），给队友复盘和以后参考。
写作要求：
1. 只根据给出的记录写：不要编造记录里没有出现的命令、输出、数值或结论；记录里没有体现的环节就略过，或注明"记录中未体现"。
2. 结构（标题用目标语言）：
   # 题目名
   一行摘要：题型 · 分值 · flag
   ## 概述：一段话说明题目是什么、解法的关键思路
   ## 分析：一步步说明是怎么发现突破口的（关键观察、关键输出）
   ## 解题步骤：按顺序列出步骤，关键命令 / 脚本用代码块原样给出；很长的输出只保留关键几行
   ## Flag：给出 flag
   ## 踩坑记录：之前走不通的方向及原因（只有记录里有时才写这一节）
3. 记录里出现的密码、Cookie、Token、API Key 等凭据一律用 *** 代替（flag 本身照写）。
4. 只输出 Markdown 正文，不要用代码块包住整篇，不要写开场白或结束语。"""


def _clip(text: str, head: int, tail: int = 0) -> str:
    text = (text or "").strip()
    if len(text) <= head + tail + 20:
        return text
    omitted = len(text) - head - tail
    return text[:head] + f"\n…（省略 {omitted} 字符）…\n" + (text[-tail:] if tail else "")


_EVENT_FMT = {   # 事件类型 → (标签, 保留开头字符数, 保留结尾字符数)
    "think": ("思路", 800, 0),
    "tool_call": ("命令", 1500, 0),
    "tool_result": ("输出", 1200, 400),
    "note": ("备注", 600, 0),
    "submit": ("提交", 400, 0),
    "flag": ("FLAG", 300, 0),
    "help": ("求助", 600, 0),
}


def _format_events(events: list) -> str:
    """把活动记录格式化成给模型看的过程日志；太长时保留开头约 30% 和结尾约 70%（解法通常在后面）。"""
    lines = []
    for e in events:
        fmt = _EVENT_FMT.get(e.type)
        if not fmt:
            continue
        label, head, tail = fmt
        body = _clip(e.content, head, tail)
        if body:
            lines.append(f"[{label}] {body}")
    total = sum(len(x) + 1 for x in lines)
    if total <= MAX_LOG_CHARS:
        return "\n".join(lines)
    first, last, used = [], [], 0
    for x in lines:                                   # 开头 30%
        if used + len(x) > MAX_LOG_CHARS * 0.3:
            break
        first.append(x); used += len(x) + 1
    used_tail = 0
    for x in reversed(lines[len(first):]):            # 结尾 70%
        if used_tail + len(x) > MAX_LOG_CHARS * 0.7:
            break
        last.append(x); used_tail += len(x) + 1
    last.reverse()
    skipped = len(lines) - len(first) - len(last)
    return "\n".join(first + [f"…（中间省略 {skipped} 条记录）…"] + last)


def _resume_chain(solved, attempts: list) -> list:
    """解出那次会话 + 它接着的那几段被中断的会话（沿 resumed_from 往回找），旧→新。"""
    by_id = {a.id: a for a in attempts}
    chain, seen, cur = [], set(), solved
    while cur is not None and cur.id not in seen:
        chain.append(cur)
        seen.add(cur.id)
        cur = by_id.get(cur.resumed_from) if cur.resumed_from else None
    chain.reverse()
    return chain


async def _solve_record(bb, challenge) -> tuple:
    """(解出那次会话的信息, 过程日志文字)。没有本地解题记录（队友解出 / 人工标记且没跑过）时日志为空。

    只看上次重置以后的记录：重置 = 之前的解法被判为误判，不能拿旧日志配新 flag。
    解出的会话如果是接着被中断（停止 / 暂停 / 重启）的会话打的，前面那几段（可能是别的 worker 名字）也一起算进来，
    否则关键的分析和命令都在前一段里，题解只剩最后两步。"""
    reset_at = await bb.reset_time(challenge.id)
    attempts = await bb.attempts_since_reset(challenge.id)          # 新→旧；续打链不会跨过重置
    solved = next((a for a in attempts if a.solved and a.ended_at), None)
    if solved:
        chain = _resume_chain(solved, attempts)
        events, seen = [], set()
        for a in chain:
            end = (a.ended_at or solved.ended_at) + 5
            for e in await bb.events_between(challenge.id, a.agent, a.started_at - 1, end):
                if e.id not in seen:                                 # 同一个 worker 前后两段的时间窗可能重叠
                    seen.add(e.id)
                    events.append(e)
        events.sort(key=lambda e: e.id)
        agents = " → ".join(dict.fromkeys(a.agent for a in chain))
        info = f"{agents} · {solved.model} · {sum(a.steps for a in chain)} 步"
        if len(chain) > 1:
            info += f" · 中途被中断后接着打，共 {len(chain)} 段会话"
    else:
        events = await bb.events_between(challenge.id, start=reset_at, limit=400)
        info = "本地记录（没有标记为解出的会话，可能是人工标记 / 队友解出）"
    if not any(e.type in ("tool_call", "tool_result", "think") for e in events):
        return info, ""
    return info, _format_events(events)


async def availability(bb, challenge) -> tuple:
    """快速判断能不能生成（页面用，不组装提示词）：返回 (能否生成, 不能时的原因)。"""
    if challenge.status != "solved":
        return False, "题目解出后才能生成题解"
    if not await bb.has_events(challenge.id, ("tool_call", "tool_result", "think"), since=await bb.reset_time(challenge.id)):
        return False, "这道题没有本地解题记录（可能是队友解出或人工标记），无法生成题解"
    return True, ""


async def prepare(bb, challenge_id: int, lang: str) -> tuple:
    """检查能否生成并组装好发给模型的消息：返回 (ok, 不能生成的原因, messages)。"""
    if lang not in LANGS:
        return False, "不支持的语言", []
    c = await bb.get_challenge(challenge_id)
    if c is None:
        return False, "题目不存在", []
    if c.status != "solved":
        return False, "题目解出后才能生成题解", []
    info, log_text = await _solve_record(bb, c)
    if not log_text:
        return False, "这道题没有本地解题记录（可能是队友解出或人工标记），无法生成题解", []

    parts = ["【题目信息】", f"题名：{c.name}", f"题型：{c.category} · 难度：{c.difficulty}"
             + (f" · 分值：{c.points}" if c.points else "")]
    if c.remote:
        parts.append(f"远程服务：{c.remote}")
    if c.flag:
        parts.append(f"Flag：{c.flag}")
    if c.description:
        parts.append("描述：\n" + _clip(c.description, 3000))
    hints = await bb.hints_after(c.id, 0)
    if hints:
        parts += ["", "【队友 / 平台提示】"] + [f"- {_clip(h.content, 500)}" for h in hints[:10]]
    digests = [a for a in await bb.attempts_for(c.id, limit=20) if a.digest and not a.solved][:3]
    if digests:
        parts += ["", "【之前走不通的方向（失败尝试的阶段总结）】"]
        parts += [f"- {a.model}：{_clip(a.digest, 800)}" for a in reversed(digests)]
    parts += ["", f"【解出过程日志】（{info}，按时间顺序）", log_text, "",
              f"请据此写题解。全文使用{LANGS[lang]}书写（标题、正文、列表都用{LANGS[lang]}；"
              f"命令、代码、输出和 flag 保持原样）。"]
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": "\n".join(parts)}]
    return True, "", messages


_OPEN_FENCE = re.compile(r"^(`{3,}|~{3,})\s*(markdown|md)?\s*$", re.I)
_ANY_FENCE = re.compile(r"^\s*(?:`{3,}|~{3,})")


def clean_output(text: str) -> str:
    """去掉模型偶尔包在整篇外面的 ```markdown 代码块、首尾空白，并限制长度。

    题解里几乎总有代码块，所以不能要求里面没有 ```：
    - 第一行是带 markdown/md 的围栏（```markdown、````md、~~~markdown），最后一行是同种字符、不短于它的空围栏 → 直接剥掉；
    - 第一行是不带语言的 ``` → 保守一些：里面的围栏行成对、并且有 Markdown 标题才剥（整篇本来就以代码块开头结尾的不动）。"""
    text = (text or "").strip()
    lines = text.split("\n")
    m = _OPEN_FENCE.match(lines[0].strip()) if len(lines) >= 2 else None
    if m:
        fence, last = m.group(1), lines[-1].strip()
        closes = len(last) >= len(fence) and set(last) == {fence[0]}
        inner = lines[1:-1]
        if closes and (m.group(2) or (sum(1 for x in inner if _ANY_FENCE.match(x)) % 2 == 0
                                      and any(re.match(r"#{1,6} ", x) for x in inner))):
            text = "\n".join(inner).strip()
    return text[:MAX_CONTENT_CHARS]


async def run(bb, client, challenge_id: int, lang: str, messages: list, source: str = "manual") -> bool:
    """调用模型生成并保存（调用前须已用 bb.writeup_begin 占位）。成功返回 True；失败会记下原因。"""
    name = LANGS.get(lang, lang)
    beat = asyncio.create_task(_keep_alive(bb, challenge_id, lang))
    try:
        res = await client.chat(messages, temperature=0.3)
        content = clean_output(res.content)
        if not content:
            raise RuntimeError("模型返回了空内容")
        await bb.writeup_finish(challenge_id, lang, content, model=res.model or "", source=source,
                                prompt_tokens=res.prompt_tokens, completion_tokens=res.completion_tokens,
                                cost_usd=res.cost_usd)
        await bb.add_event("writeup", "note", f"题解已生成（{name}）", challenge_id)
        return True
    except asyncio.CancelledError:
        try:
            await bb.writeup_fail(challenge_id, lang, "cancelled")
        except Exception:  # noqa: BLE001 - 进程退出时数据库可能已关闭
            pass
        raise
    except Exception as e:  # noqa: BLE001
        log.warning("生成题解失败（题目 %s，%s）: %s", challenge_id, lang, e)
        await bb.writeup_fail(challenge_id, lang, str(e))
        await bb.add_event("writeup", "note", f"题解生成失败（{name}）：{str(e)[:200]}", challenge_id)
        return False
    finally:
        beat.cancel()


async def _keep_alive(bb, challenge_id: int, lang: str) -> None:
    """生成期间定时续约"生成中"状态：别的进程打开同一个库、页面查看时，都不会把它当成已中断。"""
    touch = getattr(bb, "writeup_touch", None)
    if touch is None:
        return
    while True:
        await asyncio.sleep(getattr(bb, "WRITEUP_HEARTBEAT", 30))
        try:
            await touch(challenge_id, lang)
        except Exception:  # noqa: BLE001 - 续约失败不影响生成本身
            pass


async def generate(bb, client, challenge_id: int, lang: str, source: str = "manual") -> dict:
    """检查 → 占位 → 生成，一步完成（引擎在解出后自动生成时用）。"""
    ok, why, messages = await prepare(bb, challenge_id, lang)
    if not ok:
        return {"ok": False, "error": why}
    if not await bb.writeup_begin(challenge_id, lang, source):
        return {"ok": False, "error": "这道题的这份题解正在生成中"}
    done = await run(bb, client, challenge_id, lang, messages, source)
    return {"ok": done} if done else {"ok": False, "error": "生成失败"}


EXPORT_TEXT = {   # 导出汇总文件里的固定文字
    "zh": ("题解汇总", "目录", "导出时间", "共 {n} 篇"),
    "en": ("Writeups", "Contents", "Exported", "{n} writeups"),
    "ja": ("Writeup 一覧", "目次", "エクスポート日時", "全 {n} 件"),
    "ko": ("풀이 모음", "목차", "내보낸 시각", "총 {n}편"),
}


def export_markdown(rows: list, lang: str, title: str = "", now: Optional[float] = None) -> str:
    """把一种语言的全部题解合成一个 Markdown 文件：标题、目录，然后逐篇（篇与篇之间用分隔线）。"""
    head, toc, stamp, count = EXPORT_TEXT.get(lang, EXPORT_TEXT["en"])
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(now or time.time()))
    out = [f"# {title or head}", "", f"{stamp}: {when} · {count.format(n=len(rows))}", "", f"## {toc}", ""]
    for i, r in enumerate(rows, 1):
        pts = f" · {r['points']}" if r.get("points") else ""
        out.append(f"{i}. [{r['name']}](#wu-{r['challenge_id']}) — {r['category']}{pts}")
    for r in rows:
        out += ["", "---", "", f'<a id="wu-{r["challenge_id"]}"></a>', "", _demote_headings(r["content"].strip())]
    return "\n".join(out).rstrip() + "\n"


def _demote_headings(md: str) -> str:
    """标题降一级（汇总文件只有一个一级标题）；代码块里以 # 开头的行（注释、提示符）不动。"""
    lines, fence = [], None
    for line in md.split("\n"):
        m = re.match(r"^\s*(`{3,}|~{3,})", line)
        if m:
            mark = m.group(1)[0] * 3
            if fence is None:
                fence = mark
            elif mark == fence:
                fence = None
        elif fence is None and re.match(r"^#{1,5} ", line):
            line = "#" + line
        lines.append(line)
    return "\n".join(lines)
