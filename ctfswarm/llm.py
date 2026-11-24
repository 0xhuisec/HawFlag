"""OpenAI 兼容 LLM 客户端：异步、工具调用、重试、用量计量。

只依赖 openai>=1.x 的 AsyncOpenAI；base_url 可指向任意兼容端点
（官方 OpenAI / 本地 vLLM / 中转）。
"""
from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from openai import AsyncOpenAI

from .config import LLMEndpoint

log = logging.getLogger("ctfswarm.llm")


# OpenAI 的推理模型（o1 / o3 / o4-mini…、gpt-5 系列）不接受 max_tokens 和非默认的 temperature，
# 要改用 max_completion_tokens。推理过程本身也占输出额度，所以给一个更高的下限，避免只想不答就被截断。
_REASONING_NAME = re.compile(r"^(o\d|gpt-5(?!-chat))", re.I)
REASONING_MIN_TOKENS = 16384


def is_reasoning_model(ep) -> bool:
    style = (getattr(ep, "param_style", "auto") or "auto").lower()
    if style == "reasoning":
        return True
    if style == "standard":
        return False
    name = (ep.model or "").rsplit("/", 1)[-1]      # 兼容 "openai/o3" 这类带前缀的中转模型名
    return bool(_REASONING_NAME.match(name))


class ContextLengthError(RuntimeError):
    """请求超出模型上下文窗口；调用方应裁剪历史后重试，而不是判本题失败。"""


class LLMUnavailableError(RuntimeError):
    """模型服务不可用：断网、限流、5xx 重试耗尽，或 Key / 模型名不对（401/403/404）。

    这是服务或配置的问题，不是题目打不出来：调用方不该把它算成这道题失败一次，而应退避一会儿再领题。
    请求本身有问题（400/422，和对话内容有关）不在此列，仍按普通错误处理。
    """


_CTX_MARKERS = ("context_length", "context length", "maximum context", "context window",
                "too many tokens", "prompt is too long", "input is too long", "reduce the length",
                "tokens exceed", "exceeds the model")


def _is_context_error(e: Exception) -> bool:
    msg = str(e).lower()
    return any(m in msg for m in _CTX_MARKERS)


def _retry_after(e: Exception) -> Optional[float]:
    """读 429/503 响应里的 Retry-After（秒）；没有或解析不了返回 None。"""
    resp = getattr(e, "response", None)
    headers = getattr(resp, "headers", None)
    if not headers:
        return None
    for key in ("retry-after-ms", "retry-after"):
        v = headers.get(key)
        if v:
            try:
                sec = float(v) / (1000 if key.endswith("ms") else 1)
                return max(0.0, min(sec, 60.0))
            except ValueError:
                continue
    return None


@dataclass
class LLMResult:
    """一次模型调用的结果。"""
    content: str
    tool_calls: list[dict] = field(default_factory=list)  # [{id, name, arguments(str)}]
    finish_reason: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    raw: Any = None
    model: str = ""            # 实际应答的模型（故障转移后可能不是主用）
    cost_usd: float = 0.0      # 本次调用按端点单价估算的花费


POOL_COOLDOWN = 60.0     # 秒：故障转移池里，一个模型失败后这段时间内排到其它模型后面


class MalformedResponseError(RuntimeError):
    """接口返回了 200，但内容不是一条聊天回复。"""


class LLMClient:
    """包一个 OpenAI 兼容端点；提供带工具的 chat。"""

    def __init__(self, ep: LLMEndpoint, max_retries: int = 4):
        self.ep = ep
        self.max_retries = max_retries
        self._client = AsyncOpenAI(
            base_url=ep.base_url,
            api_key=ep.api_key or "sk-none",  # 某些本地端点不校验 key
            timeout=ep.timeout,
            max_retries=0,   # 重试统一由下面的循环负责；SDK 默认再重试 2 次会叠成 3×3 次
        )
        # 进程级累计用量（粗略成本观测）
        self.total_prompt = 0
        self.total_completion = 0
        self.errors = 0                 # 调用失败次数（含会重试的），给监控指标用
        # 参数风格：推理模型用 max_completion_tokens、不传 temperature。识别不了的模型若被端点以
        # "参数不支持"拒绝，也会自动切换并立即重试（见 _adapt_params）
        self._inflight = 0
        self._sem: Optional[asyncio.Semaphore] = None   # 懒创建，绑定到实际运行的事件循环
        self._reasoning = is_reasoning_model(ep)
        self._use_completion_tokens = self._reasoning
        self._send_temperature = not self._reasoning

    @property
    def has_capacity(self) -> bool:
        n = int(getattr(self.ep, "max_concurrency", 0) or 0)
        return n <= 0 or self._inflight < n

    async def _create(self, kwargs: dict):
        """真正发请求：受该端点的并发上限约束（超了就排队）。"""
        n = int(getattr(self.ep, "max_concurrency", 0) or 0)
        if n > 0 and self._sem is None:
            self._sem = asyncio.Semaphore(n)
        self._inflight += 1
        try:
            if self._sem is not None:
                async with self._sem:
                    return await self._client.chat.completions.create(**kwargs)
            return await self._client.chat.completions.create(**kwargs)
        finally:
            self._inflight -= 1

    def build_kwargs(self, messages: list, tools: Optional[list] = None, tool_choice: str = "auto",
                     temperature: Optional[float] = None) -> dict:
        kwargs: dict[str, Any] = {"model": self.ep.model, "messages": messages}
        if self._use_completion_tokens:
            kwargs["max_completion_tokens"] = (max(self.ep.max_tokens, REASONING_MIN_TOKENS)
                                               if self._reasoning else self.ep.max_tokens)
        else:
            kwargs["max_tokens"] = self.ep.max_tokens
        if self._send_temperature:
            kwargs["temperature"] = self.ep.temperature if temperature is None else temperature
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = tool_choice
        return kwargs

    def _adapt_params(self, err: Exception) -> bool:
        """端点因参数不支持而拒绝时，改用推理模型的参数写法。每种参数最多调整一次，返回是否有调整。"""
        msg = str(err).lower()
        changed = False
        if (not self._use_completion_tokens and "max_tokens" in msg
                and ("max_completion_tokens" in msg or "unsupported" in msg or "not supported" in msg)):
            self._use_completion_tokens = True
            self._reasoning = True
            changed = True
        if (self._send_temperature and "temperature" in msg
                and any(w in msg for w in ("unsupported", "not supported", "does not support",
                                           "only the default", "only supports"))):
            self._send_temperature = False
            changed = True
        if changed:
            log.info("模型 %s 不接受部分参数，已自动改用推理模型参数重试", self.ep.model)
        return changed

    async def chat(
        self,
        messages: list[dict],
        tools: Optional[list[dict]] = None,
        tool_choice: str = "auto",
        temperature: Optional[float] = None,
    ) -> LLMResult:
        last_err: Optional[Exception] = None
        attempt = 0
        malformed = 0
        while attempt < self.max_retries:
            kwargs = self.build_kwargs(messages, tools, tool_choice, temperature)
            try:
                resp = await self._create(kwargs)
                return self._parse(resp)
            except Exception as e:  # noqa: BLE001 - 端点差异大，统一处理
                last_err = e
                self.errors += 1
                if isinstance(e, MalformedResponseError):
                    malformed += 1
                    if malformed >= 2:          # 重试一次还是这样：是确定性的问题，按普通错误结束这次会话
                        raise
                status = getattr(e, "status_code", None)
                # 上下文超长：单独抛出，让 agent 循环裁剪历史后重试
                if status in (400, 413, 422) and _is_context_error(e):
                    raise ContextLengthError(f"超出上下文窗口(HTTP {status}): {e}") from e
                # 参数不被支持（推理模型）：换参数写法立即重试，不计入重试次数
                if status in (400, 422) and self._adapt_params(e):
                    continue
                # 鉴权 / 模型名不对：服务端配置问题，重试无意义
                if status in (401, 403, 404):
                    raise LLMUnavailableError(f"LLM 请求被拒绝(HTTP {status}): {e}") from e
                # 其它客户端错误（除 429 限流）：请求本身有问题，直接抛出
                if status in (400, 422):
                    raise RuntimeError(f"LLM 请求被拒绝(HTTP {status}): {e}") from e
                attempt += 1
                if attempt >= self.max_retries:
                    break
                # 优先遵守服务端 Retry-After；否则指数退避。加抖动，避免多个 worker 同时被限流后又同时撞上去
                wait = _retry_after(e)
                if wait is None:
                    wait = min(2 ** attempt, 8)
                wait += random.uniform(0, 1)
                log.warning("LLM 调用失败(第%d次): %s；%.1fs 后重试", attempt + 1, e, wait)
                await asyncio.sleep(wait)
        raise LLMUnavailableError(f"LLM 调用重试耗尽: {last_err}")

    @property
    def signature(self) -> tuple:
        return (self.ep.base_url, self.ep.model, self.ep.api_key)

    def _parse(self, resp: Any) -> LLMResult:
        choices = getattr(resp, "choices", None)
        msg = getattr(choices[0], "message", None) if choices else None
        if msg is None:
            # 200 但不是聊天回复（空 choices、{"error": ...}、网关的 HTML 页）：报成普通错误。
            # 不能算"模型服务不可用"——那会让会话反复退避重试同一个注定失败的请求。
            raise MalformedResponseError(f"模型返回的不是有效回复：{str(resp)[:200]}")
        choice = choices[0]
        tool_calls: list[dict] = []
        for i, tc in enumerate(msg.tool_calls or []):
            fn = getattr(tc, "function", None)
            args = getattr(fn, "arguments", None)
            if args is not None and not isinstance(args, str):       # 有的兼容接口直接给对象而不是 JSON 字符串
                args = json.dumps(args, ensure_ascii=False)
            tool_calls.append({
                "id": getattr(tc, "id", None) or f"call_{i}",
                "name": getattr(fn, "name", "") or "",
                "arguments": args or "{}",
            })
        content = msg.content
        if isinstance(content, list):                                # 有的模型把正文拆成多段（思考 + 文本）：只取文本段
            content = "".join((p.get("text") or "") if isinstance(p, dict) and p.get("type", "text") == "text"
                              else (p if isinstance(p, str) else "") for p in content)
        elif content is not None and not isinstance(content, str):
            content = str(content)
        usage = getattr(resp, "usage", None)
        pt = getattr(usage, "prompt_tokens", 0) or 0
        ct = getattr(usage, "completion_tokens", 0) or 0
        self.total_prompt += pt
        self.total_completion += ct
        return LLMResult(
            content=content or "",
            tool_calls=tool_calls,
            finish_reason=choice.finish_reason or "",
            prompt_tokens=pt,
            completion_tokens=ct,
            raw=resp,
            model=self.ep.model,
            cost_usd=self.ep.cost(pt, ct),
        )


class PooledLLMClient:
    """按有序子客户端做故障转移：主用失败（限流/5xx/网络）就切下一个。

    非流式整段返回，所以某个子客户端抛错即可安全切换，不会污染对话历史。
    与 LLMClient 接口一致（有 .chat），可直接传给 agent 循环。
    """
    def __init__(self, clients: list[LLMClient]):
        assert clients, "PooledLLMClient 需要至少一个子客户端"
        self.clients = clients
        # 本池（= 一次解题会话）的计量：用于单题预算、模型战绩
        self.session_prompt = 0
        self.session_completion = 0
        self.session_cost = 0.0
        self.models_used: dict = {}     # model -> 成功应答次数
        self.last_ok: dict = {}         # model -> 最近一次成功应答的时间（引擎据此判断"坏掉的模型恢复了没有"）

    @property
    def primary_model(self) -> str:
        return self.clients[0].ep.model

    @property
    def vision(self) -> bool:
        return bool(getattr(self.clients[0].ep, "vision", False))

    @property
    def main_model(self) -> str:
        """本会话里应答最多的模型（战绩归属）；还没调用过则为主用模型。"""
        if not self.models_used:
            return self.primary_model
        return max(self.models_used.items(), key=lambda kv: kv[1])[0]

    @property
    def total_prompt(self) -> int:
        return sum(c.total_prompt for c in self.clients)

    @property
    def total_completion(self) -> int:
        return sum(c.total_completion for c in self.clients)

    async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
        last_err: Optional[Exception] = None
        ctx_err: Optional[ContextLengthError] = None
        all_unavailable = True
        # 主用模型并发已满时，先用池里还有空位的其它模型；都满了就按原顺序排队
        order = [c for c in self.clients if getattr(c, "has_capacity", True)] + \
                [c for c in self.clients if not getattr(c, "has_capacity", True)]
        # 刚失败过（不可用 / 重试用尽）的模型冷却期内排到最后：否则每次调用都要先在坏掉的主用模型上
        # 把重试和退避耗完（几十秒），才轮到其实好好的备用模型
        now = time.monotonic()
        if len(order) > 1:
            order = [c for c in order if (getattr(c, "_cool_until", None) or 0) <= now] + \
                    [c for c in order if (getattr(c, "_cool_until", None) or 0) > now]
        for i, c in enumerate(order):
            try:
                msgs = messages if getattr(c.ep, "vision", False) else strip_images(messages)
                res = await c.chat(msgs, tools=tools, tool_choice=tool_choice,
                                   temperature=temperature)
                self.session_prompt += res.prompt_tokens
                self.session_completion += res.completion_tokens
                self.session_cost += res.cost_usd
                self.models_used[res.model] = self.models_used.get(res.model, 0) + 1
                self.last_ok[res.model] = time.time()
                c._cool_until = None
                return res
            except Exception as e:  # noqa: BLE001
                last_err = e
                # 只有"服务不可用"类的失败（断网 / 超时 / 限流 / 5xx 重试耗尽、Key 失效、返回的不是聊天回复）才冷却。
                # 冷却记在各会话共用的客户端上：400/422 这类和某段对话内容有关的拒绝若也冷却，
                # 一个会话的坏请求就会把所有会话的主用模型降级 60 秒。
                transient = isinstance(e, (LLMUnavailableError, MalformedResponseError))
                if transient:
                    c._cool_until = time.monotonic() + POOL_COOLDOWN
                # 200 但不是聊天回复（中转在过载 / 限流时常这样回）也按"不可用"算：让引擎退避，而不是记一次失败马上重领
                all_unavailable = all_unavailable and transient
                if isinstance(e, ContextLengthError):
                    ctx_err = e   # 换个窗口更大的模型可能就能过；都不行再让调用方裁剪
                if i + 1 < len(order):
                    log.warning("模型 %s 失败，故障转移到下一个: %s", c.ep.model, e)
        if ctx_err is not None:
            raise ctx_err
        if all_unavailable and last_err is not None:
            raise LLMUnavailableError(f"模型池全部不可用: {last_err}")
        raise RuntimeError(f"模型池全部失败: {last_err}")


def strip_images(messages: list) -> list:
    """把消息里的图片块换成文字占位（给不支持视觉的模型用；无图片时原样返回同一对象）。"""
    if not any(isinstance(m.get("content"), list) for m in messages):
        return messages
    out = []
    for m in messages:
        c = m.get("content")
        if isinstance(c, list):
            texts = [p.get("text", "") if p.get("type") == "text" else "[图片：当前模型不支持查看]"
                     for p in c if isinstance(p, dict)]
            m = {**m, "content": "\n".join(t for t in texts if t)}
        out.append(m)
    return out
